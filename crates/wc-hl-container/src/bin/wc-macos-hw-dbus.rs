#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]
//! Serve the guest system bus from the host. Separate connections let clients
//! address each service by its unique owner, including ObjectManager calls and
//! `NameOwnerChanged` disconnect tracking for `net.reactivated.Fprint` and
//! `org.freedesktop.GeoClue2`.
use std::collections::VecDeque;
#[cfg(any(target_os = "macos", test))]
use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::os::fd::AsFd;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};
#[cfg(any(target_os = "macos", test))]
use wc_hl_container::{client::ContainerClient, macos_apps, ns};
use wc_hl_container::{
    hw_bluetooth as bt, hw_brightness as br, hw_dictation as dictation, hw_fingerprint as fp,
    hw_locale_timedate as lt, hw_location as loc, hw_print as print, hw_sidecar as sidecar,
    hw_udisks as udisks, hw_wifi as nm,
};
use wc_unix_ipc::{PollEntry, poll_fds};

const UPOWER_SERVICE: &str = "org.freedesktop.UPower";
const UPOWER_PATH: &str = "/org/freedesktop/UPower";
const UPOWER_IFACE: &str = "org.freedesktop.UPower";
const UPOWER_DISPLAY_DEVICE_PATH: &str = "/org/freedesktop/UPower/devices/DisplayDevice";
const UPOWER_DEVICE_IFACE: &str = "org.freedesktop.UPower.Device";
const UPOWER_KBD_BACKLIGHT_PATH: &str = "/org/freedesktop/UPower/KbdBacklight";
const UPOWER_KBD_BACKLIGHT_IFACE: &str = "org.freedesktop.UPower.KbdBacklight";

const HARDWARE_POWER_IFACE: &str = "org.waycompose.Hardware.Power";
const SYSTEMD1_ERR_ACCESS_DENIED: &str = "org.freedesktop.systemd1.AccessDenied";

/// Spec-compliance wrapper for `org.freedesktop.UDisks2` calls from GVFS
/// (`gvfs-udisks2-volume-monitor` / `cosmic-applet-files`) that `Udisks2Service`
/// does not handle directly (e.g. `Manager.ResolveDevice`, `Manager.Can*`,
/// `Manager.SupportedEncryptionTypes`, and safe `Properties.GetAll` on root).
struct Udisks2DbusAugment<B: udisks::Udisks2Backend> {
    backend: Arc<B>,
    next_serial: u32,
}

impl<B: udisks::Udisks2Backend> Udisks2DbusAugment<B> {
    fn new(backend: Arc<B>) -> Self {
        Self {
            backend,
            next_serial: 100_000,
        }
    }

    fn alloc_serial(&mut self) -> u32 {
        let s = self.next_serial;
        self.next_serial = self.next_serial.wrapping_add(1).max(100_000);
        s
    }

    fn try_handle_raw(&mut self, raw: &[u8]) -> io::Result<Option<Vec<Vec<u8>>>> {
        let msg = nm::DbusMessage::decode(raw)?;
        if msg.msg_type != nm::MSG_TYPE_METHOD_CALL {
            return Ok(None);
        }
        let path = msg.path.as_deref().unwrap_or("");
        let iface = msg.interface.as_deref().unwrap_or("");
        let member = msg.member.as_deref().unwrap_or("");
        let dest = msg.sender.as_deref();

        if path == udisks::UDISKS2_MANAGER_PATH
            && matches!(iface, udisks::UDISKS2_MANAGER_IFACE | "")
        {
            match member {
                "ResolveDevice" => {
                    let snap = self.backend.snapshot();
                    let mut matched_paths: Vec<String> = Vec::new();
                    let mut want_path: Option<String> = None;
                    let mut want_uuid: Option<String> = None;
                    let mut want_label: Option<String> = None;
                    let mut r = nm::DbusReader::new(&msg.body, msg.endian);
                    if let Ok(entries) = r.read_array(8, |dr| {
                        dr.align_to(8)?;
                        let k = dr.get_str()?;
                        let v = dr.get_variant()?;
                        Ok((k, v))
                    }) {
                        for (k, v) in entries {
                            let val_str = match v {
                                nm::DbusVal::Str(s) => Some(s),
                                nm::DbusVal::Bytes(mut b) => {
                                    if b.last() == Some(&0) {
                                        b.pop();
                                    }
                                    String::from_utf8(b).ok()
                                }
                                _ => None,
                            };
                            if let Some(s) = val_str {
                                match k.as_str() {
                                    "path" => want_path = Some(s),
                                    "uuid" => want_uuid = Some(s),
                                    "label" => want_label = Some(s),
                                    _ => {}
                                }
                            }
                        }
                    }
                    for block in &snap.blocks {
                        let path_ok = want_path
                            .as_deref()
                            .is_none_or(|p| p == block.device || block.mount_points.iter().any(|m| m == p));
                        let uuid_ok = want_uuid.as_deref().is_none_or(|u| u == block.id_uuid);
                        let label_ok = want_label.as_deref().is_none_or(|l| l == block.id_label);
                        if (want_path.is_some() || want_uuid.is_some() || want_label.is_some())
                            && path_ok
                            && uuid_ok
                            && label_ok
                        {
                            matched_paths.push(block.object_path());
                        }
                    }
                    let mut w = nm::DbusWriter::new_le();
                    w.put_array(4, |w| {
                        for obj_path in &matched_paths {
                            w.put_obj_path(obj_path);
                        }
                    });
                    let serial = self.alloc_serial();
                    let reply = dbus_method_return(serial, msg.serial, dest, Some("ao"), w.finish());
                    return Ok(Some(vec![reply.encode()]));
                }
                "CanFormat" | "CanCheck" | "CanRepair" | "CanResize" => {
                    let mut w = nm::DbusWriter::new_le();
                    w.put_bool(false);
                    w.put_str("");
                    let serial = self.alloc_serial();
                    let reply = dbus_method_return(serial, msg.serial, dest, Some("bs"), w.finish());
                    return Ok(Some(vec![reply.encode()]));
                }
                _ => {}
            }
        }

        if iface == nm::DBUS_PROPS_IFACE
            && member == "Get"
            && path == udisks::UDISKS2_MANAGER_PATH
        {
            let mut r = nm::DbusReader::new(&msg.body, msg.endian);
            if let (Ok(prop_iface), Ok(prop_name)) = (r.get_str(), r.get_str())
                && matches!(prop_iface.as_str(), udisks::UDISKS2_MANAGER_IFACE | "")
                && prop_name == "SupportedEncryptionTypes"
            {
                let mut w = nm::DbusWriter::new_le();
                w.put_variant_str_array(&[]);
                let serial = self.alloc_serial();
                let reply = dbus_method_return(serial, msg.serial, dest, Some("v"), w.finish());
                return Ok(Some(vec![reply.encode()]));
            }
        }

        Ok(None)
    }
}

struct HostPowerDbusHandler {
    dispatcher: br::sleep::HostPowerDispatcher,
    next_serial: u32,
}

impl HostPowerDbusHandler {
    fn new(dispatcher: br::sleep::HostPowerDispatcher) -> Self {
        Self {
            dispatcher,
            next_serial: 1,
        }
    }

    fn alloc_serial(&mut self) -> u32 {
        let s = self.next_serial;
        self.next_serial = self.next_serial.wrapping_add(1).max(1);
        s
    }

    fn put_prop(&self, w: &mut nm::DbusWriter, prop: &str) -> bool {
        match prop {
            "AllowHostPower" => {
                w.put_variant_bool(self.dispatcher.is_allowed());
                true
            }
            "CanPowerOff" => {
                w.put_variant_str(self.dispatcher.can_power_off());
                true
            }
            "CanReboot" => {
                w.put_variant_str(self.dispatcher.can_reboot());
                true
            }
            "CanSuspend" => {
                w.put_variant_str(self.dispatcher.can_suspend());
                true
            }
            _ => false,
        }
    }

    /// Intercept `org.waycompose.Hardware.Power` method and property calls on
    /// `/org/waycompose/Hardware`. Returns `Ok(None)` when the message belongs to
    /// another interface (e.g. `org.waycompose.Hardware.Display`).
    fn try_handle_raw(&mut self, raw: &[u8]) -> io::Result<Option<Vec<Vec<u8>>>> {
        let msg = nm::DbusMessage::decode(raw)?;
        if msg.msg_type != nm::MSG_TYPE_METHOD_CALL {
            return Ok(None);
        }
        let path = msg.path.as_deref().unwrap_or("");
        if path != br::HARDWARE_DBUS_PATH {
            return Ok(None);
        }
        let iface = msg.interface.as_deref().unwrap_or("");
        let member = msg.member.as_deref().unwrap_or("");
        let dest = msg.sender.as_deref();

        if iface == nm::DBUS_PROPS_IFACE && matches!(member, "Get" | "GetAll") {
            let mut r = nm::DbusReader::new(&msg.body, msg.endian);
            let target_iface = r.get_str()?;
            if target_iface != HARDWARE_POWER_IFACE {
                return Ok(None);
            }
            let serial = self.alloc_serial();
            let reply = if member == "Get" {
                let prop = r.get_str()?;
                let mut w = nm::DbusWriter::new_le();
                if self.put_prop(&mut w, &prop) {
                    dbus_method_return(serial, msg.serial, dest, Some("v"), w.finish())
                } else {
                    dbus_error_reply(
                        serial,
                        msg.serial,
                        dest,
                        "org.freedesktop.DBus.Error.UnknownProperty",
                        &format!("unknown property {HARDWARE_POWER_IFACE}.{prop}"),
                    )
                }
            } else {
                let mut w = nm::DbusWriter::new_le();
                w.put_array(8, |w| {
                    for key in ["AllowHostPower", "CanPowerOff", "CanReboot", "CanSuspend"] {
                        w.put_dict_entry_sv(key, |w| {
                            let _ = self.put_prop(w, key);
                        });
                    }
                });
                dbus_method_return(serial, msg.serial, dest, Some("a{sv}"), w.finish())
            };
            return Ok(Some(vec![reply.encode()]));
        }

        if iface != HARDWARE_POWER_IFACE {
            return Ok(None);
        }

        let serial = self.alloc_serial();
        let reply = match member {
            "GetPolicy" => {
                let mut w = nm::DbusWriter::new_le();
                w.put_bool(self.dispatcher.is_allowed());
                dbus_method_return(serial, msg.serial, dest, Some("b"), w.finish())
            }
            "CanPowerOff" => {
                let mut w = nm::DbusWriter::new_le();
                w.put_str(self.dispatcher.can_power_off());
                dbus_method_return(serial, msg.serial, dest, Some("s"), w.finish())
            }
            "CanReboot" => {
                let mut w = nm::DbusWriter::new_le();
                w.put_str(self.dispatcher.can_reboot());
                dbus_method_return(serial, msg.serial, dest, Some("s"), w.finish())
            }
            "CanSuspend" => {
                let mut w = nm::DbusWriter::new_le();
                w.put_str(self.dispatcher.can_suspend());
                dbus_method_return(serial, msg.serial, dest, Some("s"), w.finish())
            }
            "Execute" => {
                let mut r = nm::DbusReader::new(&msg.body, msg.endian);
                let requested = r.get_str()?;
                match br::sleep::parse_host_power_action(&requested) {
                    Some(action) => match self.dispatcher.execute_action(action) {
                        Ok(()) => dbus_method_return(serial, msg.serial, dest, None, Vec::new()),
                        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                            dbus_error_reply(
                                serial,
                                msg.serial,
                                dest,
                                SYSTEMD1_ERR_ACCESS_DENIED,
                                &err.to_string(),
                            )
                        }
                        Err(err) => dbus_error_reply(
                            serial,
                            msg.serial,
                            dest,
                            "org.freedesktop.DBus.Error.Failed",
                            &err.to_string(),
                        ),
                    },
                    None => dbus_error_reply(
                        serial,
                        msg.serial,
                        dest,
                        "org.freedesktop.DBus.Error.InvalidArgs",
                        &format!("unsupported host power action or unit: {requested}"),
                    ),
                }
            }
            _ => dbus_error_reply(
                serial,
                msg.serial,
                dest,
                "org.freedesktop.DBus.Error.UnknownMethod",
                &format!("unknown method {HARDWARE_POWER_IFACE}.{member}"),
            ),
        };
        Ok(Some(vec![reply.encode()]))
    }
}

const MACHINE_ID_STUB: &str = "0123456789abcdef0123456789abcdef";

fn dbus_method_return(
    serial: u32,
    reply_serial: u32,
    destination: Option<&str>,
    signature: Option<&str>,
    body: Vec<u8>,
) -> nm::DbusMessage {
    nm::DbusMessage {
        endian: nm::DbusEndian::Little,
        msg_type: nm::MSG_TYPE_METHOD_RETURN,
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

fn dbus_error_reply(
    serial: u32,
    reply_serial: u32,
    destination: Option<&str>,
    error_name: &str,
    message: &str,
) -> nm::DbusMessage {
    let mut w = nm::DbusWriter::new_le();
    w.put_str(message);
    nm::DbusMessage {
        endian: nm::DbusEndian::Little,
        msg_type: nm::MSG_TYPE_ERROR,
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

const UPOWER_ROOT_INTROSPECT_XML: &str = r#"<!DOCTYPE node PUBLIC "-//freedesktop//DTD D-BUS Object Introspection 1.0//EN"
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
  </interface>
  <interface name="org.freedesktop.UPower">
    <method name="EnumerateDevices">
      <arg type="ao" name="devices" direction="out"/>
    </method>
    <method name="GetDisplayDevice">
      <arg type="o" name="device" direction="out"/>
    </method>
    <method name="GetCriticalAction">
      <arg type="s" name="action" direction="out"/>
    </method>
    <property type="s" name="DaemonVersion" access="read"/>
    <property type="b" name="OnBattery" access="read"/>
    <property type="b" name="LidIsClosed" access="read"/>
    <property type="b" name="LidIsPresent" access="read"/>
  </interface>
  <node name="devices"/>
</node>
"#;

const UPOWER_ROOT_INTROSPECT_WITH_KBD_XML: &str = r#"<!DOCTYPE node PUBLIC "-//freedesktop//DTD D-BUS Object Introspection 1.0//EN"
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
  </interface>
  <interface name="org.freedesktop.UPower">
    <method name="EnumerateDevices">
      <arg type="ao" name="devices" direction="out"/>
    </method>
    <method name="GetDisplayDevice">
      <arg type="o" name="device" direction="out"/>
    </method>
    <method name="GetCriticalAction">
      <arg type="s" name="action" direction="out"/>
    </method>
    <property type="s" name="DaemonVersion" access="read"/>
    <property type="b" name="OnBattery" access="read"/>
    <property type="b" name="LidIsClosed" access="read"/>
    <property type="b" name="LidIsPresent" access="read"/>
  </interface>
  <node name="devices"/>
  <node name="KbdBacklight"/>
</node>
"#;

const UPOWER_KBD_BACKLIGHT_INTROSPECT_XML: &str = r#"<!DOCTYPE node PUBLIC "-//freedesktop//DTD D-BUS Object Introspection 1.0//EN"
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
  <interface name="org.freedesktop.UPower.KbdBacklight">
    <method name="GetMaxBrightness">
      <arg type="i" name="value" direction="out"/>
    </method>
    <method name="GetBrightness">
      <arg type="i" name="value" direction="out"/>
    </method>
    <method name="SetBrightness">
      <arg type="i" name="value" direction="in"/>
    </method>
    <signal name="BrightnessChanged">
      <arg type="i" name="value"/>
    </signal>
    <signal name="BrightnessChangedWithSource">
      <arg type="i" name="value"/>
      <arg type="s" name="source"/>
    </signal>
  </interface>
</node>
"#;

const UPOWER_DEVICE_INTROSPECT_XML: &str = r#"<!DOCTYPE node PUBLIC "-//freedesktop//DTD D-BUS Object Introspection 1.0//EN"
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
  </interface>
  <interface name="org.freedesktop.UPower.Device">
    <method name="Refresh"/>
    <property type="s" name="NativePath" access="read"/>
    <property type="s" name="Vendor" access="read"/>
    <property type="s" name="Model" access="read"/>
    <property type="s" name="Serial" access="read"/>
    <property type="t" name="UpdateTime" access="read"/>
    <property type="u" name="Type" access="read"/>
    <property type="b" name="PowerSupply" access="read"/>
    <property type="b" name="HasHistory" access="read"/>
    <property type="b" name="HasStatistics" access="read"/>
    <property type="b" name="Online" access="read"/>
    <property type="d" name="Energy" access="read"/>
    <property type="d" name="EnergyEmpty" access="read"/>
    <property type="d" name="EnergyFull" access="read"/>
    <property type="d" name="EnergyFullDesign" access="read"/>
    <property type="d" name="EnergyRate" access="read"/>
    <property type="d" name="Voltage" access="read"/>
    <property type="i" name="ChargeCycles" access="read"/>
    <property type="d" name="Luminosity" access="read"/>
    <property type="x" name="TimeToEmpty" access="read"/>
    <property type="x" name="TimeToFull" access="read"/>
    <property type="d" name="Percentage" access="read"/>
    <property type="d" name="Temperature" access="read"/>
    <property type="b" name="IsPresent" access="read"/>
    <property type="u" name="State" access="read"/>
    <property type="b" name="IsRechargeable" access="read"/>
    <property type="d" name="Capacity" access="read"/>
    <property type="u" name="Technology" access="read"/>
    <property type="u" name="WarningLevel" access="read"/>
    <property type="u" name="BatteryLevel" access="read"/>
    <property type="s" name="IconName" access="read"/>
  </interface>
</node>
"#;

struct UpowerStubService<H: br::AppleHardwareBackend> {
    hardware: Arc<H>,
    next_serial: u32,
}

impl<H: br::AppleHardwareBackend> UpowerStubService<H> {
    fn new(hardware: Arc<H>) -> Self {
        Self {
            hardware,
            next_serial: 1,
        }
    }

    fn alloc_serial(&mut self) -> u32 {
        let s = self.next_serial;
        self.next_serial = self.next_serial.wrapping_add(1).max(1);
        s
    }

    fn kbd_backlight_signal(&mut self, member: &str, signature: &str, body: Vec<u8>) -> nm::DbusMessage {
        nm::DbusMessage {
            endian: nm::DbusEndian::Little,
            msg_type: nm::MSG_TYPE_SIGNAL,
            flags: 0,
            serial: self.alloc_serial(),
            path: Some(UPOWER_KBD_BACKLIGHT_PATH.to_string()),
            interface: Some(UPOWER_KBD_BACKLIGHT_IFACE.to_string()),
            member: Some(member.to_string()),
            error_name: None,
            reply_serial: None,
            destination: None,
            sender: None,
            signature: Some(signature.to_string()),
            body,
        }
    }

    fn put_manager_prop(w: &mut nm::DbusWriter, prop: &str) -> bool {
        match prop {
            "DaemonVersion" => {
                w.put_variant_str("1.90.0");
                true
            }
            "OnBattery" | "LidIsClosed" | "LidIsPresent" => {
                w.put_variant_bool(false);
                true
            }
            _ => false,
        }
    }

    fn put_device_prop(w: &mut nm::DbusWriter, prop: &str) -> bool {
        match prop {
            "NativePath" | "Vendor" | "Model" | "Serial" | "IconName" => {
                w.put_variant_str("");
                true
            }
            "UpdateTime" => {
                w.put_variant_u64(0);
                true
            }
            "Type" | "State" | "Technology" => {
                w.put_variant_u32(0);
                true
            }
            "WarningLevel" | "BatteryLevel" => {
                w.put_variant_u32(1);
                true
            }
            "PowerSupply" | "HasHistory" | "HasStatistics" | "IsPresent" | "IsRechargeable" => {
                w.put_variant_bool(false);
                true
            }
            "Online" => {
                w.put_variant_bool(true);
                true
            }
            "Energy" | "EnergyEmpty" | "EnergyFull" | "EnergyFullDesign" | "EnergyRate"
            | "Voltage" | "Luminosity" | "Percentage" | "Temperature" | "Capacity" => {
                w.put_variant_f64(0.0);
                true
            }
            "ChargeCycles" => {
                w.put_variant_i32(-1);
                true
            }
            "TimeToEmpty" | "TimeToFull" => {
                w.put_variant_i64(0);
                true
            }
            _ => false,
        }
    }

    fn handle_raw(&mut self, raw: &[u8]) -> io::Result<Vec<Vec<u8>>> {
        let msg = nm::DbusMessage::decode(raw)?;
        if msg.msg_type != nm::MSG_TYPE_METHOD_CALL {
            return Ok(Vec::new());
        }
        let path = msg.path.as_deref().unwrap_or("");
        let iface = msg.interface.as_deref().unwrap_or("");
        let member = msg.member.as_deref().unwrap_or("");
        let serial = self.alloc_serial();
        let dest = msg.sender.as_deref();

        let reply = match (iface, member) {
            (nm::DBUS_PEER_IFACE, "Ping") => {
                dbus_method_return(serial, msg.serial, dest, None, Vec::new())
            }
            (nm::DBUS_PEER_IFACE, "GetMachineId") => {
                let mut w = nm::DbusWriter::new_le();
                w.put_str(MACHINE_ID_STUB);
                dbus_method_return(serial, msg.serial, dest, Some("s"), w.finish())
            }
            (nm::DBUS_INTROSPECT_IFACE, "Introspect") => {
                let kbd_supported = self.hardware.capabilities().kbd_backlight_supported;
                let xml = match path {
                    UPOWER_PATH => {
                        if kbd_supported {
                            UPOWER_ROOT_INTROSPECT_WITH_KBD_XML
                        } else {
                            UPOWER_ROOT_INTROSPECT_XML
                        }
                    }
                    UPOWER_DISPLAY_DEVICE_PATH => UPOWER_DEVICE_INTROSPECT_XML,
                    UPOWER_KBD_BACKLIGHT_PATH if kbd_supported => {
                        UPOWER_KBD_BACKLIGHT_INTROSPECT_XML
                    }
                    "/" => "<node><node name=\"org\"/></node>\n",
                    "/org" => "<node><node name=\"freedesktop\"/></node>\n",
                    "/org/freedesktop" => "<node><node name=\"UPower\"/></node>\n",
                    "/org/freedesktop/UPower/devices" => {
                        "<node><node name=\"DisplayDevice\"/></node>\n"
                    }
                    _ => "<node/>\n",
                };
                let mut w = nm::DbusWriter::new_le();
                w.put_str(xml);
                dbus_method_return(serial, msg.serial, dest, Some("s"), w.finish())
            }
            (UPOWER_KBD_BACKLIGHT_IFACE | "", "GetMaxBrightness")
                if path == UPOWER_KBD_BACKLIGHT_PATH =>
            {
                if !self.hardware.capabilities().kbd_backlight_supported {
                    dbus_error_reply(
                        serial,
                        msg.serial,
                        dest,
                        "org.freedesktop.DBus.Error.NotSupported",
                        "Keyboard backlight is not available on this host",
                    )
                } else {
                    let mut w = nm::DbusWriter::new_le();
                    w.put_u32(br::KBD_BACKLIGHT_MAX_STEPS as u32);
                    dbus_method_return(serial, msg.serial, dest, Some("i"), w.finish())
                }
            }
            (UPOWER_KBD_BACKLIGHT_IFACE | "", "GetBrightness")
                if path == UPOWER_KBD_BACKLIGHT_PATH =>
            {
                match self.hardware.get_keyboard_backlight() {
                    Ok(Some(level)) => {
                        let steps = br::kbd_float_to_steps(level, br::KBD_BACKLIGHT_MAX_STEPS);
                        let mut w = nm::DbusWriter::new_le();
                        w.put_u32(steps as u32);
                        dbus_method_return(serial, msg.serial, dest, Some("i"), w.finish())
                    }
                    Ok(None) => dbus_error_reply(
                        serial,
                        msg.serial,
                        dest,
                        "org.freedesktop.DBus.Error.NotSupported",
                        "Keyboard backlight is not available on this host",
                    ),
                    Err(err) => dbus_error_reply(
                        serial,
                        msg.serial,
                        dest,
                        "org.freedesktop.DBus.Error.Failed",
                        &err.to_string(),
                    ),
                }
            }
            (UPOWER_KBD_BACKLIGHT_IFACE | "", "SetBrightness")
                if path == UPOWER_KBD_BACKLIGHT_PATH =>
            {
                let mut r = nm::DbusReader::new(&msg.body, msg.endian);
                let requested = r.get_u32()? as i32;
                let level = br::kbd_steps_to_float(requested, br::KBD_BACKLIGHT_MAX_STEPS);
                match self.hardware.set_keyboard_backlight(level) {
                    Ok(effective) => {
                        let steps = br::kbd_float_to_steps(effective, br::KBD_BACKLIGHT_MAX_STEPS);
                        let ret = dbus_method_return(serial, msg.serial, dest, None, Vec::new());
                        let mut sig1_w = nm::DbusWriter::new_le();
                        sig1_w.put_u32(steps as u32);
                        let sig1 = self.kbd_backlight_signal(
                            "BrightnessChanged",
                            "i",
                            sig1_w.finish(),
                        );
                        let mut sig2_w = nm::DbusWriter::new_le();
                        sig2_w.put_u32(steps as u32);
                        sig2_w.put_str("external");
                        let sig2 = self.kbd_backlight_signal(
                            "BrightnessChangedWithSource",
                            "is",
                            sig2_w.finish(),
                        );
                        return Ok(vec![ret.encode(), sig1.encode(), sig2.encode()]);
                    }
                    Err(err) => {
                        let code = if err.kind() == io::ErrorKind::Unsupported {
                            "org.freedesktop.DBus.Error.NotSupported"
                        } else {
                            "org.freedesktop.DBus.Error.Failed"
                        };
                        dbus_error_reply(serial, msg.serial, dest, code, &err.to_string())
                    }
                }
            }
            (UPOWER_IFACE, "EnumerateDevices") if path == UPOWER_PATH => {
                let mut w = nm::DbusWriter::new_le();
                w.put_array(4, |_| {});
                dbus_method_return(serial, msg.serial, dest, Some("ao"), w.finish())
            }
            (UPOWER_IFACE, "GetDisplayDevice") if path == UPOWER_PATH => {
                let mut w = nm::DbusWriter::new_le();
                w.put_obj_path(UPOWER_DISPLAY_DEVICE_PATH);
                dbus_method_return(serial, msg.serial, dest, Some("o"), w.finish())
            }
            (UPOWER_IFACE, "GetCriticalAction") if path == UPOWER_PATH => {
                let mut w = nm::DbusWriter::new_le();
                w.put_str("Ignore");
                dbus_method_return(serial, msg.serial, dest, Some("s"), w.finish())
            }
            (UPOWER_DEVICE_IFACE, "Refresh") if path == UPOWER_DISPLAY_DEVICE_PATH => {
                dbus_method_return(serial, msg.serial, dest, None, Vec::new())
            }
            (nm::DBUS_PROPS_IFACE, "Get") => {
                let mut r = nm::DbusReader::new(&msg.body, msg.endian);
                let prop_iface = r.get_str()?;
                let prop_name = r.get_str()?;
                let mut w = nm::DbusWriter::new_le();
                let found = match (path, prop_iface.as_str()) {
                    (UPOWER_PATH, UPOWER_IFACE | "") => Self::put_manager_prop(&mut w, &prop_name),
                    (UPOWER_DISPLAY_DEVICE_PATH, UPOWER_DEVICE_IFACE | "") => {
                        Self::put_device_prop(&mut w, &prop_name)
                    }
                    _ => false,
                };
                if found {
                    dbus_method_return(serial, msg.serial, dest, Some("v"), w.finish())
                } else {
                    dbus_error_reply(
                        serial,
                        msg.serial,
                        dest,
                        "org.freedesktop.DBus.Error.UnknownProperty",
                        &format!("unknown property {prop_iface}.{prop_name} on {path}"),
                    )
                }
            }
            (nm::DBUS_PROPS_IFACE, "GetAll") => {
                let mut r = nm::DbusReader::new(&msg.body, msg.endian);
                let prop_iface = r.get_str()?;
                let mut w = nm::DbusWriter::new_le();
                w.put_array(8, |w| match (path, prop_iface.as_str()) {
                    (UPOWER_PATH, UPOWER_IFACE | "") => {
                        for key in ["DaemonVersion", "OnBattery", "LidIsClosed", "LidIsPresent"] {
                            w.put_dict_entry_sv(key, |w| {
                                let _ = Self::put_manager_prop(w, key);
                            });
                        }
                    }
                    (UPOWER_DISPLAY_DEVICE_PATH, UPOWER_DEVICE_IFACE | "") => {
                        for key in [
                            "NativePath",
                            "Vendor",
                            "Model",
                            "Serial",
                            "UpdateTime",
                            "Type",
                            "PowerSupply",
                            "HasHistory",
                            "HasStatistics",
                            "Online",
                            "Energy",
                            "EnergyEmpty",
                            "EnergyFull",
                            "EnergyFullDesign",
                            "EnergyRate",
                            "Voltage",
                            "ChargeCycles",
                            "Luminosity",
                            "TimeToEmpty",
                            "TimeToFull",
                            "Percentage",
                            "Temperature",
                            "IsPresent",
                            "State",
                            "IsRechargeable",
                            "Capacity",
                            "Technology",
                            "WarningLevel",
                            "BatteryLevel",
                            "IconName",
                        ] {
                            w.put_dict_entry_sv(key, |w| {
                                let _ = Self::put_device_prop(w, key);
                            });
                        }
                    }
                    _ => {}
                });
                dbus_method_return(serial, msg.serial, dest, Some("a{sv}"), w.finish())
            }
            _ => dbus_error_reply(
                serial,
                msg.serial,
                dest,
                "org.freedesktop.DBus.Error.UnknownMethod",
                &format!("unknown method {iface}.{member} on {path}"),
            ),
        };
        Ok(vec![reply.encode()])
    }
}

#[cfg(any(target_os = "macos", test))]
fn should_skip_macos_app_bundle(bundle_id: &str) -> bool {
    let lower = bundle_id.trim().to_ascii_lowercase();
    lower.is_empty()
        || lower.starts_with("org.waycompose.")
        || lower.starts_with("com.waycompose.")
}

#[cfg(any(target_os = "macos", test))]
fn ensure_user_app_slice(client: &mut ContainerClient, uid: u32) -> String {
    let user_slice = "/user.slice".to_string();
    let uid_slice = format!("{user_slice}/user-{uid}.slice");
    let user_svc = format!("{uid_slice}/user@{uid}.service");
    let app_slice = format!("{user_svc}/app.slice");
    for dir in [&user_slice, &uid_slice, &user_svc, &app_slice] {
        let _ = client.cgroup_mkdir(dir);
    }
    app_slice
}

#[cfg(any(target_os = "macos", test))]
fn sync_macos_app_cgroup_add(
    client: &mut ContainerClient,
    uid: u32,
    host_pid: i32,
    bundle_id: &str,
    tracked: &mut BTreeMap<i32, String>,
) {
    if host_pid <= 0 || should_skip_macos_app_bundle(bundle_id) {
        return;
    }
    let Some(vpid) = ns::MACOS_PROC_VPID_BASE.checked_add(host_pid) else {
        return;
    };
    let app_slice = ensure_user_app_slice(client, uid);
    let sanitized = macos_apps::sanitize_bundle_id(bundle_id);
    let scope = ns::macos_app_scope_name(&sanitized, host_pid);
    let scope_path = format!("{app_slice}/{scope}");
    if tracked.get(&host_pid).map(String::as_str) == Some(scope_path.as_str()) {
        return;
    }
    let _ = client.cgroup_mkdir(&scope_path);
    let procs_file = format!("{scope_path}/cgroup.procs");
    let payload = format!("{vpid}\n");
    if client.cgroup_write(1, &procs_file, payload.as_bytes()).is_ok() {
        tracked.insert(host_pid, scope_path);
    }
}

#[cfg(any(target_os = "macos", test))]
fn sync_macos_app_cgroup_remove(
    client: &mut ContainerClient,
    host_pid: i32,
    tracked: &mut BTreeMap<i32, String>,
) {
    let Some(scope_path) = tracked.remove(&host_pid) else {
        return;
    };
    if let Some(vpid) = ns::MACOS_PROC_VPID_BASE.checked_add(host_pid) {
        let payload = format!("{vpid}\n");
        let _ = client.cgroup_write(1, "/cgroup.procs", payload.as_bytes());
    }
    let _ = client.cgroup_rmdir(&scope_path);
}

#[cfg(target_os = "macos")]
fn spawn_macos_apps_cgroup_sync(
    container_socket: PathBuf,
    sidecar_client: Arc<sidecar::HwSidecarClient>,
) {
    let _ = thread::Builder::new()
        .name("wc-macos-apps-cgroup-sync".to_string())
        .spawn(move || {
            // SAFETY: `getuid()` has no preconditions.
            let uid = unsafe { libc::getuid() };
            let mut client = None;
            for _ in 0..100 {
                if let Ok(c) = ContainerClient::connect(&container_socket) {
                    client = Some(c);
                    break;
                }
                thread::sleep(Duration::from_millis(50));
            }
            let Some(mut client) = client else {
                return;
            };
            let mut tracked: BTreeMap<i32, String> = BTreeMap::new();
            let _ = ensure_user_app_slice(&mut client, uid);

            // Wait briefly for the TCC/AppKit sidecar to become ready, then
            // subscribe purely event-driven (0% idle CPU on rx.recv()).
            let (tx, rx) = mpsc::channel::<sidecar::AxStreamEvent>();
            let mut _guard = None;
            for _ in 0..30 {
                if let Ok(g) = sidecar_client.subscribe_ax(tx.clone()) {
                    _guard = Some(g);
                    break;
                }
                thread::sleep(Duration::from_millis(500));
            }

            if let Ok(apps) = sidecar_client.ax_list_running_apps() {
                for app in apps {
                    sync_macos_app_cgroup_add(
                        &mut client,
                        uid,
                        app.pid,
                        &app.bundle_id,
                        &mut tracked,
                    );
                }
            }

            if _guard.is_none() {
                return;
            }
            while let Ok(ev) = rx.recv() {
                match ev {
                    sidecar::AxStreamEvent::AppLaunched {
                        host_pid,
                        bundle_id,
                    }
                    | sidecar::AxStreamEvent::AppActivated {
                        host_pid,
                        bundle_id,
                    } => {
                        sync_macos_app_cgroup_add(
                            &mut client,
                            uid,
                            host_pid,
                            &bundle_id,
                            &mut tracked,
                        );
                    }
                    sidecar::AxStreamEvent::AppTerminated { host_pid, .. } => {
                        sync_macos_app_cgroup_remove(&mut client, host_pid, &mut tracked);
                    }
                    _ => {}
                }
            }
        });
}

fn frame(mut socket: &UnixStream) -> io::Result<Vec<u8>> {
    let mut header = [0; 16];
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
    let len = 16 + fields.next_multiple_of(8) + body;
    if len > 128 * 1024 * 1024 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut raw = header.to_vec();
    raw.resize(len, 0);
    socket.read_exact(&mut raw[16..])?;
    Ok(raw)
}

fn auth_line(socket: &mut UnixStream) -> io::Result<Vec<u8>> {
    let mut line = Vec::new();
    for _ in 0..4096 {
        let mut b = [0];
        socket.read_exact(&mut b)?;
        line.push(b[0]);
        if line.ends_with(b"\r\n") {
            return Ok(line);
        }
    }
    Err(io::ErrorKind::InvalidData.into())
}

fn connect_and_auth(path: &Path, negotiate_unix_fd: bool) -> io::Result<UnixStream> {
    let mut socket = UnixStream::connect(path)?;
    // Empty authorization identity selects the UID from SO_PEERCRED.
    // Hyper Linux maps a native peer to virtual root on the system bus.
    socket.write_all(b"\0AUTH EXTERNAL\r\n")?;
    let mut response = auth_line(&mut socket)?;
    if response.starts_with(b"DATA") {
        socket.write_all(b"DATA\r\n")?;
        response = auth_line(&mut socket)?;
    }
    if !response.starts_with(b"OK ") {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    if negotiate_unix_fd {
        socket.write_all(b"NEGOTIATE_UNIX_FD\r\n")?;
        let _ = auth_line(&mut socket)?;
    }
    socket.write_all(b"BEGIN\r\n")?;
    Ok(socket)
}

#[allow(clippy::too_many_arguments)]
fn dbus_call_sync(
    socket: &mut UnixStream,
    serial: u32,
    destination: &str,
    path: &str,
    interface: &str,
    member: &str,
    signature: Option<&str>,
    body: Vec<u8>,
) -> io::Result<nm::DbusMessage> {
    let mut call = nm::DbusMessage::method_call(serial, path, interface, member, signature, body);
    call.sender = None;
    call.destination = Some(destination.to_string());
    socket.write_all(&call.encode())?;
    loop {
        let reply = nm::DbusMessage::decode(&frame(socket)?)?;
        if reply.reply_serial != Some(serial) {
            continue;
        }
        return Ok(reply);
    }
}

fn register_with_options(
    path: &Path,
    name: &str,
    match_rule: Option<&str>,
    negotiate_unix_fd: bool,
) -> io::Result<UnixStream> {
    let mut socket = connect_and_auth(path, negotiate_unix_fd)?;
    let mut req_name_args = nm::DbusWriter::new_le();
    req_name_args.put_str(name);
    req_name_args.put_u32(4); // DO_NOT_QUEUE

    let mut calls: Vec<(u32, &str, Option<&str>, Vec<u8>)> = vec![
        (1, "Hello", None, vec![]),
        (2, "RequestName", Some("su"), req_name_args.finish()),
    ];
    if let Some(rule) = match_rule {
        let mut match_args = nm::DbusWriter::new_le();
        match_args.put_str(rule);
        calls.push((3, "AddMatch", Some("s"), match_args.finish()));
    }

    for (serial, member, signature, body) in calls {
        const BUS: &str = "org.freedesktop.DBus";
        let reply = dbus_call_sync(
            &mut socket,
            serial,
            BUS,
            "/org/freedesktop/DBus",
            BUS,
            member,
            signature,
            body,
        )?;
        if reply.msg_type != nm::MSG_TYPE_METHOD_RETURN {
            return Err(io::Error::other(format!(
                "{member} for {name}: {:?}",
                reply.error_name
            )));
        }
        if member == "RequestName"
            && nm::DbusReader::new(&reply.body, reply.endian).get_u32()? != 1
        {
            return Err(io::Error::other(format!("{name} already owned")));
        }
    }
    Ok(socket)
}

fn register_with_match(
    path: &Path,
    name: &str,
    match_rule: Option<&str>,
) -> io::Result<UnixStream> {
    register_with_options(path, name, match_rule, false)
}

fn register(path: &Path, name: &str) -> io::Result<UnixStream> {
    register_with_options(path, name, None, false)
}

fn register_login1(path: &Path) -> io::Result<UnixStream> {
    register_with_options(path, br::LOGIN1_SERVICE, None, true)
}

fn register_login1_mirror(path: &Path) -> io::Result<(UnixStream, String)> {
    const BUS: &str = "org.freedesktop.DBus";
    let mut socket = connect_and_auth(path, false)?;

    let hello = dbus_call_sync(
        &mut socket,
        1,
        BUS,
        "/org/freedesktop/DBus",
        BUS,
        "Hello",
        None,
        vec![],
    )?;
    if hello.msg_type != nm::MSG_TYPE_METHOD_RETURN {
        return Err(io::Error::other(format!(
            "Hello for login1 mirror: {:?}",
            hello.error_name
        )));
    }

    let mut match_args = nm::DbusWriter::new_le();
    match_args.put_str(br::sleep::LOGIN1_PROPERTIES_CHANGED_MATCH);
    let add_match = dbus_call_sync(
        &mut socket,
        2,
        BUS,
        "/org/freedesktop/DBus",
        BUS,
        "AddMatch",
        Some("s"),
        match_args.finish(),
    )?;
    if add_match.msg_type != nm::MSG_TYPE_METHOD_RETURN {
        return Err(io::Error::other(format!(
            "AddMatch for login1 mirror: {:?}",
            add_match.error_name
        )));
    }

    let mut prop_args = nm::DbusWriter::new_le();
    prop_args.put_str(br::LOGIN1_MANAGER_IFACE);
    prop_args.put_str("BlockInhibited");
    let initial = match dbus_call_sync(
        &mut socket,
        3,
        br::LOGIN1_SERVICE,
        br::LOGIN1_MANAGER_PATH,
        br::DBUS_PROPS_IFACE,
        "Get",
        Some("ss"),
        prop_args.finish(),
    ) {
        Ok(reply) if reply.msg_type == nm::MSG_TYPE_METHOD_RETURN => {
            let mut r = nm::DbusReader::new(&reply.body, reply.endian);
            if r.get_sig().ok().as_deref() == Some("s") {
                r.get_str().unwrap_or_default()
            } else {
                String::new()
            }
        }
        Ok(_) | Err(_) => String::new(),
    };
    Ok((socket, initial))
}

fn spawn_event_bridge<T: Send + 'static>(
    rx: mpsc::Receiver<T>,
    queue: Arc<Mutex<VecDeque<T>>>,
    mut wake_tx: UnixStream,
    name: &str,
) {
    let _ = thread::Builder::new().name(name.to_string()).spawn(move || {
        while let Ok(evt) = rx.recv() {
            queue.lock().unwrap_or_else(|e| e.into_inner()).push_back(evt);
            match wake_tx.write(&[1u8]) {
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(_) => break,
            }
        }
    });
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ServiceSlot {
    Wifi,
    Bluetooth,
    Fingerprint,
    Location,
    Login1,
    Login1Mirror,
    Upower,
    Udisks2,
    Hardware,
    Locale1,
    Timedate1,
}

/// Maximum synchronous wait for initial Wi-Fi / Bluetooth backend snapshots at
/// startup before entering `poll_fds()`. Fast in-memory backends complete in
/// microseconds; slow macOS sidecar helpers finish asynchronously on a worker
/// thread and emit `PropertiesChanged` / `InterfacesAdded` the millisecond they
/// arrive so system D-Bus never freezes during desktop startup.
const INITIAL_SNAPSHOT_GRACE: Duration = Duration::from_millis(2);

enum InitSnapSlot<T> {
    Pending(mpsc::Sender<T>),
    Delivered,
    Deferred,
}

fn finish_init_snapshot<T, E>(
    slot: &Mutex<InitSnapSlot<T>>,
    value: T,
    deferred_tx: &mpsc::Sender<E>,
    into_event: impl FnOnce(T) -> E,
) {
    let pending_tx = {
        let mut guard = slot.lock().unwrap_or_else(|e| e.into_inner());
        match std::mem::replace(&mut *guard, InitSnapSlot::Delivered) {
            InitSnapSlot::Pending(tx) => Some(tx),
            InitSnapSlot::Deferred => {
                *guard = InitSnapSlot::Deferred;
                None
            }
            InitSnapSlot::Delivered => None,
        }
    };
    if let Some(tx) = pending_tx {
        if let Err(mpsc::SendError(val)) = tx.send(value) {
            let _ = deferred_tx.send(into_event(val));
        }
    } else {
        let _ = deferred_tx.send(into_event(value));
    }
}

fn await_init_snapshot<T>(
    rx: mpsc::Receiver<T>,
    slot: &Mutex<InitSnapSlot<T>>,
    deadline: Instant,
) -> Option<T> {
    let rem = deadline.saturating_duration_since(Instant::now());
    match rx.recv_timeout(rem) {
        Ok(val) => Some(val),
        Err(mpsc::RecvTimeoutError::Timeout) => {
            let delivered = {
                let mut guard = slot.lock().unwrap_or_else(|e| e.into_inner());
                match *guard {
                    InitSnapSlot::Pending(_) => {
                        *guard = InitSnapSlot::Deferred;
                        false
                    }
                    InitSnapSlot::Delivered => true,
                    InitSnapSlot::Deferred => false,
                }
            };
            if delivered { rx.recv().ok() } else { None }
        }
        Err(mpsc::RecvTimeoutError::Disconnected) => None,
    }
}

/// [`nm::WifiBackend`] adapter that supplies a pre-fetched or default initial
/// [`nm::WifiState`] on the first `snapshot()` call (inside
/// `NetworkManagerService::new`) so startup never blocks on a slow sidecar.
struct DeferredInitWifiBackend<W: nm::WifiBackend> {
    inner: Arc<W>,
    initial_state: Mutex<Option<nm::WifiState>>,
}

impl<W: nm::WifiBackend> DeferredInitWifiBackend<W> {
    fn new(inner: Arc<W>, initial_state: nm::WifiState) -> Self {
        Self {
            inner,
            initial_state: Mutex::new(Some(initial_state)),
        }
    }
}

impl<W: nm::WifiBackend> nm::WifiBackend for DeferredInitWifiBackend<W> {
    fn snapshot(&self) -> nm::WifiState {
        if let Some(initial) = self
            .initial_state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            return initial;
        }
        self.inner.snapshot()
    }

    fn request_scan(&self) -> Result<Vec<nm::AccessPointInfo>, nm::WifiError> {
        self.inner.request_scan()
    }

    fn request_scan_async(&self) -> Result<Option<Vec<nm::AccessPointInfo>>, nm::WifiError> {
        self.inner.request_scan_async()
    }

    fn set_wireless_enabled(&self, enabled: bool) -> Result<bool, nm::WifiError> {
        self.inner.set_wireless_enabled(enabled)
    }

    fn set_wifi_power(&self, enabled: bool) -> io::Result<()> {
        self.inner.set_wifi_power(enabled)
    }

    fn associate(&self, ssid: &str, password: Option<&str>) -> Result<nm::WifiState, nm::WifiError> {
        self.inner.associate(ssid, password)
    }

    fn disassociate(&self) -> Result<nm::WifiState, nm::WifiError> {
        self.inner.disassociate()
    }

    fn saved_profiles(&self) -> Vec<nm::SavedProfile> {
        self.inner.saved_profiles()
    }

    fn check_connectivity(&self) -> nm::NetworkConnectivity {
        self.inner.check_connectivity()
    }

    fn start_observing(
        &self,
        tx: mpsc::Sender<nm::WifiEvent>,
    ) -> Result<nm::WifiObserverGuard, nm::WifiError> {
        self.inner.start_observing(tx)
    }
}

/// [`bt::BluetoothBackend`] adapter that supplies a pre-fetched or default
/// initial [`bt::BtSnapshot`] on the first `snapshot()` call (inside
/// `BluezService::new`) so startup never blocks on a slow sidecar.
struct DeferredInitBluetoothBackend<B: bt::BluetoothBackend> {
    inner: Arc<B>,
    initial_snapshot: Mutex<Option<bt::BtSnapshot>>,
}

impl<B: bt::BluetoothBackend> DeferredInitBluetoothBackend<B> {
    fn new(inner: Arc<B>, initial_snapshot: bt::BtSnapshot) -> Self {
        Self {
            inner,
            initial_snapshot: Mutex::new(Some(initial_snapshot)),
        }
    }
}

impl<B: bt::BluetoothBackend> bt::BluetoothBackend for DeferredInitBluetoothBackend<B> {
    fn snapshot(&self) -> bt::BtSnapshot {
        if let Some(initial) = self
            .initial_snapshot
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            return initial;
        }
        self.inner.snapshot()
    }

    fn set_powered(&self, powered: bool) -> Result<bool, bt::BtError> {
        self.inner.set_powered(powered)
    }

    fn start_discovery(&self) -> Result<(), bt::BtError> {
        self.inner.start_discovery()
    }

    fn stop_discovery(&self) -> Result<(), bt::BtError> {
        self.inner.stop_discovery()
    }

    fn pair_device(&self, address: &str) -> Result<bt::BtDeviceInfo, bt::BtError> {
        self.inner.pair_device(address)
    }

    fn remove_device(&self, address: &str) -> Result<(), bt::BtError> {
        self.inner.remove_device(address)
    }

    fn connect_device(&self, address: &str) -> Result<bt::BtDeviceInfo, bt::BtError> {
        self.inner.connect_device(address)
    }

    fn disconnect_device(&self, address: &str) -> Result<bt::BtDeviceInfo, bt::BtError> {
        self.inner.disconnect_device(address)
    }

    fn set_trusted(&self, address: &str, trusted: bool) -> Result<bt::BtDeviceInfo, bt::BtError> {
        self.inner.set_trusted(address, trusted)
    }

    fn set_alias(&self, address: &str, alias: &str) -> Result<bt::BtDeviceInfo, bt::BtError> {
        self.inner.set_alias(address, alias)
    }

    fn start_observing(
        &self,
        tx: mpsc::Sender<bt::BtEvent>,
    ) -> Result<bt::BtObserverGuard, bt::BtError> {
        self.inner.start_observing(tx)
    }
}

#[allow(clippy::too_many_arguments, dead_code)]
fn serve<
    W: nm::WifiBackend + 'static,
    B: bt::BluetoothBackend + 'static,
    F: fp::FingerprintBackend,
    L: loc::LocationBackend,
    D: br::BrightnessBackend,
    S: br::sleep::SleepInhibitBackend,
    H: br::AppleHardwareBackend,
>(
    wifi_sock: Option<UnixStream>,
    bt_sock: Option<UnixStream>,
    fp_sock: Option<UnixStream>,
    loc_sock: Option<UnixStream>,
    login1_sock: Option<UnixStream>,
    login1_mirror_sock: Option<(UnixStream, String)>,
    upower_sock: Option<UnixStream>,
    udisks2_sock: Option<UnixStream>,
    hw_sock: Option<UnixStream>,
    wifi: Arc<W>,
    bluetooth: Arc<B>,
    fingerprint: Arc<F>,
    location: Arc<L>,
    brightness: Arc<D>,
    sleep: Arc<S>,
    hardware: Arc<H>,
) -> io::Result<()> {
    serve_with_locale_timedate(
        wifi_sock,
        bt_sock,
        fp_sock,
        loc_sock,
        login1_sock,
        login1_mirror_sock,
        upower_sock,
        udisks2_sock,
        hw_sock,
        None,
        None,
        wifi,
        bluetooth,
        fingerprint,
        location,
        brightness,
        sleep,
        hardware,
    )
}

#[allow(clippy::too_many_arguments)]
fn serve_with_locale_timedate<
    W: nm::WifiBackend + 'static,
    B: bt::BluetoothBackend + 'static,
    F: fp::FingerprintBackend,
    L: loc::LocationBackend,
    D: br::BrightnessBackend,
    S: br::sleep::SleepInhibitBackend,
    H: br::AppleHardwareBackend,
>(
    wifi_sock: Option<UnixStream>,
    bt_sock: Option<UnixStream>,
    fp_sock: Option<UnixStream>,
    loc_sock: Option<UnixStream>,
    login1_sock: Option<UnixStream>,
    login1_mirror_sock: Option<(UnixStream, String)>,
    upower_sock: Option<UnixStream>,
    udisks2_sock: Option<UnixStream>,
    hw_sock: Option<UnixStream>,
    locale1_sock: Option<UnixStream>,
    timedate1_sock: Option<UnixStream>,
    wifi: Arc<W>,
    bluetooth: Arc<B>,
    fingerprint: Arc<F>,
    location: Arc<L>,
    brightness: Arc<D>,
    sleep: Arc<S>,
    hardware: Arc<H>,
) -> io::Result<()> {
    let (wake_rx, wake_tx_base) = UnixStream::pair()?;
    wake_rx.set_nonblocking(true)?;
    wake_tx_base.set_nonblocking(true)?;

    let wifi_events: Arc<Mutex<VecDeque<nm::WifiEvent>>> = Arc::new(Mutex::new(VecDeque::new()));
    let bt_events: Arc<Mutex<VecDeque<bt::BtEvent>>> = Arc::new(Mutex::new(VecDeque::new()));
    let fp_events: Arc<Mutex<VecDeque<fp::FingerprintEvent>>> =
        Arc::new(Mutex::new(VecDeque::new()));
    let loc_events: Arc<Mutex<VecDeque<loc::LocationEvent>>> =
        Arc::new(Mutex::new(VecDeque::new()));

    let mut active_sockets: Vec<(ServiceSlot, UnixStream)> = Vec::with_capacity(11);
    let mut network: Option<nm::NetworkManagerService<DeferredInitWifiBackend<W>>> = None;
    let mut bluez: Option<bt::BluezService<DeferredInitBluetoothBackend<B>>> = None;
    let mut fprintd: Option<fp::FprintdService<F>> = None;
    let mut geoclue: Option<loc::GeoClue2Service<L>> = None;
    let mut login1: Option<br::BrightnessService<D, S>> = None;
    let mut login1_mirror: Option<br::sleep::Login1InhibitMirror<S>> = None;
    let mut upower: Option<UpowerStubService<H>> = None;
    let mut udisks2: Option<udisks::Udisks2Service<udisks::HostUdisks2Backend>> = None;
    let mut udisks2_aug: Option<Udisks2DbusAugment<udisks::HostUdisks2Backend>> = None;
    let mut hardware_svc: Option<br::HardwareDisplayService<H>> = None;
    let mut host_power_svc =
        HostPowerDbusHandler::new(br::sleep::HostPowerDispatcher::from_env_with_default_backend());
    let mut locale1: Option<lt::Locale1Service> = None;
    let mut timedate1: Option<lt::Timedate1Service> = None;
    let mut mirror_next_serial: u32 = 100;
    let mut mirror_pending_refresh_serial: Option<u32> = None;

    let mut _wifi_guard = None;
    let mut _bt_guard = None;

    // Kick off initial Wi-Fi and Bluetooth snapshots concurrently on background
    // threads so a slow macOS TCC sidecar never blocks entering `poll_fds()`.
    let wifi_init_pending = wifi_sock.as_ref().map(|_| {
        let (wifi_tx, wifi_rx) = mpsc::channel();
        let (init_tx, init_rx) = mpsc::channel();
        let slot = Arc::new(Mutex::new(InitSnapSlot::Pending(init_tx)));
        let wifi_bg = Arc::clone(&wifi);
        let slot_bg = Arc::clone(&slot);
        let wifi_tx_bg = wifi_tx.clone();
        let _ = thread::Builder::new()
            .name("wc-wifi-init-snap".to_string())
            .spawn(move || {
                #[cfg(target_os = "macos")]
                let snap = objc2::rc::autoreleasepool(|_| wifi_bg.snapshot());
                #[cfg(not(target_os = "macos"))]
                let snap = wifi_bg.snapshot();
                finish_init_snapshot(&slot_bg, snap, &wifi_tx_bg, |s| {
                    nm::WifiEvent::StateChanged(Box::new(s))
                });
            });
        (wifi_tx, wifi_rx, init_rx, slot)
    });

    let bt_init_pending = bt_sock.as_ref().map(|_| {
        let (bt_tx, bt_rx) = mpsc::channel();
        let (init_tx, init_rx) = mpsc::channel();
        let slot = Arc::new(Mutex::new(InitSnapSlot::Pending(init_tx)));
        let bt_bg = Arc::clone(&bluetooth);
        let slot_bg = Arc::clone(&slot);
        let bt_tx_bg = bt_tx.clone();
        let _ = thread::Builder::new()
            .name("wc-bt-init-snap".to_string())
            .spawn(move || {
                #[cfg(target_os = "macos")]
                let snap = objc2::rc::autoreleasepool(|_| bt_bg.snapshot());
                #[cfg(not(target_os = "macos"))]
                let snap = bt_bg.snapshot();
                finish_init_snapshot(&slot_bg, snap, &bt_tx_bg, |s| {
                    bt::BtEvent::SnapshotRefreshed(Box::new(s))
                });
            });
        (bt_tx, bt_rx, init_rx, slot)
    });

    let init_deadline = Instant::now() + INITIAL_SNAPSHOT_GRACE;

    if let (Some(sock), Some((wifi_tx, wifi_rx, init_rx, slot))) = (wifi_sock, wifi_init_pending) {
        let initial_state = await_init_snapshot(init_rx, &slot, init_deadline).unwrap_or_default();
        let deferred_wifi = Arc::new(DeferredInitWifiBackend::new(
            Arc::clone(&wifi),
            initial_state,
        ));
        let init_nm = || nm::NetworkManagerService::new(deferred_wifi);
        #[cfg(target_os = "macos")]
        let mut svc = objc2::rc::autoreleasepool(|_| init_nm());
        #[cfg(not(target_os = "macos"))]
        let mut svc = init_nm();
        let bt_for_rfkill = Arc::clone(&bluetooth);
        svc.set_bluetooth_power_hook(Arc::new(move |enabled| {
            bt_for_rfkill
                .set_powered(enabled)
                .map(|_| ())
                .map_err(|e| io::Error::other(e.to_string()))
        }));
        network = Some(svc);

        _wifi_guard = wifi.start_observing(wifi_tx).ok();
        spawn_event_bridge(
            wifi_rx,
            Arc::clone(&wifi_events),
            wake_tx_base.try_clone()?,
            "wc-wifi-ev-bridge",
        );
        active_sockets.push((ServiceSlot::Wifi, sock));
    }

    if let (Some(sock), Some((bt_tx, bt_rx, init_rx, slot))) = (bt_sock, bt_init_pending) {
        let initial_snapshot = await_init_snapshot(init_rx, &slot, init_deadline)
            .unwrap_or_else(|| bt::BtSnapshot {
                adapter: bt::BtAdapterInfo::default(),
                devices: Vec::new(),
            });
        let deferred_bt = Arc::new(DeferredInitBluetoothBackend::new(
            Arc::clone(&bluetooth),
            initial_snapshot,
        ));
        let init_bt = || bt::BluezService::new(deferred_bt);
        #[cfg(target_os = "macos")]
        let svc = objc2::rc::autoreleasepool(|_| init_bt());
        #[cfg(not(target_os = "macos"))]
        let svc = init_bt();
        bluez = Some(svc);

        _bt_guard = bluetooth.start_observing(bt_tx).ok();
        spawn_event_bridge(
            bt_rx,
            Arc::clone(&bt_events),
            wake_tx_base.try_clone()?,
            "wc-bt-ev-bridge",
        );
        active_sockets.push((ServiceSlot::Bluetooth, sock));
    }

    if let Some(sock) = fp_sock {
        let (fp_tx, fp_rx) = mpsc::channel();
        let init_fp = || fp::FprintdService::with_event_sender(fingerprint.clone(), fp_tx);
        #[cfg(target_os = "macos")]
        let svc = objc2::rc::autoreleasepool(|_| init_fp());
        #[cfg(not(target_os = "macos"))]
        let svc = init_fp();
        fprintd = Some(svc);

        spawn_event_bridge(
            fp_rx,
            Arc::clone(&fp_events),
            wake_tx_base.try_clone()?,
            "wc-fprint-ev-bridge",
        );
        active_sockets.push((ServiceSlot::Fingerprint, sock));
    }

    if let Some(sock) = loc_sock {
        let (loc_tx, loc_rx) = mpsc::channel();
        let init_loc = || loc::GeoClue2Service::with_event_sender(location.clone(), loc_tx);
        #[cfg(target_os = "macos")]
        let svc = objc2::rc::autoreleasepool(|_| init_loc());
        #[cfg(not(target_os = "macos"))]
        let svc = init_loc();
        geoclue = Some(svc);

        spawn_event_bridge(
            loc_rx,
            Arc::clone(&loc_events),
            wake_tx_base.try_clone()?,
            "wc-loc-ev-bridge",
        );
        active_sockets.push((ServiceSlot::Location, sock));
    }

    if let Some(sock) = login1_sock {
        login1 = Some(br::BrightnessService::with_sleep_backend(
            brightness,
            Arc::clone(&sleep),
        ));
        active_sockets.push((ServiceSlot::Login1, sock));
    }

    if let Some((sock, initial_block_inhibited)) = login1_mirror_sock {
        let mut mirror = br::sleep::Login1InhibitMirror::new(sleep);
        if let Err(err) = mirror.update_block_inhibited(&initial_block_inhibited) {
            eprintln!(
                "wc-macos-hw-dbus: warning: failed to apply initial login1 BlockInhibited '{initial_block_inhibited}': {err}"
            );
        }
        login1_mirror = Some(mirror);
        active_sockets.push((ServiceSlot::Login1Mirror, sock));
    }

    if let Some(sock) = upower_sock {
        upower = Some(UpowerStubService::new(Arc::clone(&hardware)));
        active_sockets.push((ServiceSlot::Upower, sock));
    }

    if let Some(sock) = udisks2_sock {
        let backend = Arc::new(udisks::HostUdisks2Backend::new());
        udisks2 = Some(udisks::Udisks2Service::new(Arc::clone(&backend)));
        udisks2_aug = Some(Udisks2DbusAugment::new(backend));
        active_sockets.push((ServiceSlot::Udisks2, sock));
    }

    if let Some(sock) = hw_sock {
        hardware_svc = Some(br::HardwareDisplayService::new(hardware));
        active_sockets.push((ServiceSlot::Hardware, sock));
    }

    if let Some(sock) = locale1_sock {
        locale1 = Some(lt::Locale1Service::new());
        active_sockets.push((ServiceSlot::Locale1, sock));
    }

    if let Some(sock) = timedate1_sock {
        timedate1 = Some(lt::Timedate1Service::new());
        active_sockets.push((ServiceSlot::Timedate1, sock));
    }

    drop(wake_tx_base);

    if active_sockets.is_empty() {
        return Ok(());
    }

    let wake_idx = active_sockets.len();
    loop {
        let (sock_revents, wake_revents, ready_inhibitors) = {
            let inhibitor_fds = login1
                .as_ref()
                .map(|svc| svc.inhibitor_poll_fds())
                .unwrap_or_default();
            let mut entries: Vec<PollEntry<'_>> =
                Vec::with_capacity(active_sockets.len() + 1 + inhibitor_fds.len());
            for (_, sock) in &active_sockets {
                entries.push(PollEntry::new(sock.as_fd(), libc::POLLIN));
            }
            entries.push(PollEntry::new(wake_rx.as_fd(), libc::POLLIN));
            for &(_, fd) in &inhibitor_fds {
                entries.push(PollEntry::new(fd, libc::POLLIN | libc::POLLHUP));
            }

            poll_fds(&mut entries, -1)?;

            let sock_revents: Vec<i16> = entries[..wake_idx].iter().map(|e| e.revents).collect();
            let wake_revents = entries[wake_idx].revents;
            let ready_inhibitors: Vec<(u64, i16)> = inhibitor_fds
                .iter()
                .zip(entries[wake_idx + 1..].iter())
                .filter(|(_, e)| e.revents != 0)
                .map(|(&(lock_id, _), e)| (lock_id, e.revents))
                .collect();
            (sock_revents, wake_revents, ready_inhibitors)
        };

        if !ready_inhibitors.is_empty()
            && let Some(ref mut login1_svc) = login1
            && let Some((_, mut sock)) = active_sockets
                .iter()
                .find(|(slot, _)| *slot == ServiceSlot::Login1)
                .map(|(slot, s)| (*slot, s))
        {
            for (lock_id, revents) in ready_inhibitors {
                let signals = login1_svc.handle_inhibitor_poll_event(lock_id, revents);
                for sig in signals {
                    sock.write_all(&sig.encode())?;
                }
            }
        }

        if wake_revents & libc::POLLIN != 0 {
            drain_wake_pipe(&wake_rx);

            if let Some(ref mut net_svc) = network
                && let Some((_, mut sock)) = active_sockets
                    .iter()
                    .find(|(slot, _)| *slot == ServiceSlot::Wifi)
                    .map(|(slot, s)| (*slot, s))
            {
                loop {
                    let next_wifi = wifi_events
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .pop_front();
                    let Some(evt) = next_wifi else {
                        break;
                    };
                    let emit_wifi = || net_svc.handle_backend_event(evt);
                    #[cfg(target_os = "macos")]
                    let signals = objc2::rc::autoreleasepool(|_| emit_wifi());
                    #[cfg(not(target_os = "macos"))]
                    let signals = emit_wifi();
                    for sig in signals {
                        sock.write_all(&sig.encode())?;
                    }
                }
            }

            if let Some(ref mut bt_svc) = bluez
                && let Some((_, mut sock)) = active_sockets
                    .iter()
                    .find(|(slot, _)| *slot == ServiceSlot::Bluetooth)
                    .map(|(slot, s)| (*slot, s))
            {
                loop {
                    let next_bt = bt_events
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .pop_front();
                    let Some(evt) = next_bt else {
                        break;
                    };
                    let emit_bt = || bt_svc.handle_backend_event(evt);
                    #[cfg(target_os = "macos")]
                    let signals = objc2::rc::autoreleasepool(|_| emit_bt());
                    #[cfg(not(target_os = "macos"))]
                    let signals = emit_bt();
                    for sig in signals {
                        sock.write_all(&sig.encode())?;
                    }
                }
            }

            if let Some(ref mut fp_svc) = fprintd
                && let Some((_, mut sock)) = active_sockets
                    .iter()
                    .find(|(slot, _)| *slot == ServiceSlot::Fingerprint)
                    .map(|(slot, s)| (*slot, s))
            {
                loop {
                    let next_fp = fp_events
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .pop_front();
                    let Some(evt) = next_fp else {
                        break;
                    };
                    let mut emit_fp = || fp_svc.handle_backend_event(evt);
                    #[cfg(target_os = "macos")]
                    let signals = objc2::rc::autoreleasepool(|_| emit_fp());
                    #[cfg(not(target_os = "macos"))]
                    let signals = emit_fp();
                    for sig in signals {
                        sock.write_all(&sig.encode())?;
                    }
                }
            }

            if let Some(ref mut loc_svc) = geoclue
                && let Some((_, mut sock)) = active_sockets
                    .iter()
                    .find(|(slot, _)| *slot == ServiceSlot::Location)
                    .map(|(slot, s)| (*slot, s))
            {
                loop {
                    let next_loc = loc_events
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .pop_front();
                    let Some(evt) = next_loc else {
                        break;
                    };
                    let emit_loc = || loc_svc.handle_backend_event(evt);
                    #[cfg(target_os = "macos")]
                    let signals = objc2::rc::autoreleasepool(|_| emit_loc());
                    #[cfg(not(target_os = "macos"))]
                    let signals = emit_loc();
                    for sig in signals {
                        sock.write_all(&sig.encode())?;
                    }
                }
            }
        }

        for (i, &revents) in sock_revents.iter().enumerate() {
            if revents == 0 {
                continue;
            }
            if revents & libc::POLLIN == 0 {
                return Ok(());
            }
            let (slot, mut socket) = (active_sockets[i].0, &active_sockets[i].1);
            let raw = match frame(socket) {
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset
                    ) =>
                {
                    return Ok(());
                }
                result => result?,
            };
            if slot == ServiceSlot::Login1Mirror {
                if let Some(ref mut mirror) = login1_mirror
                    && let Ok(msg) = nm::DbusMessage::decode(&raw)
                {
                    if msg.msg_type == nm::MSG_TYPE_SIGNAL {
                        match mirror.handle_properties_changed(&msg) {
                            Ok(br::sleep::MirrorSignalAction::NeedRefresh) => {
                                let serial = mirror_next_serial;
                                mirror_next_serial = mirror_next_serial.wrapping_add(1).max(1);
                                mirror_pending_refresh_serial = Some(serial);
                                let req = br::sleep::build_get_block_inhibited_call(serial);
                                socket.write_all(&req.encode())?;
                            }
                            Ok(_) => {}
                            Err(err) => {
                                eprintln!(
                                    "wc-macos-hw-dbus: warning: login1 mirror PropertiesChanged failed: {err}"
                                );
                            }
                        }
                    } else if msg.msg_type == nm::MSG_TYPE_METHOD_RETURN
                        && mirror_pending_refresh_serial == msg.reply_serial
                    {
                        mirror_pending_refresh_serial = None;
                        let mut r = nm::DbusReader::new(&msg.body, msg.endian);
                        if r.get_sig().ok().as_deref() == Some("s")
                            && let Ok(val) = r.get_str()
                            && let Err(err) = mirror.update_block_inhibited(&val)
                        {
                            eprintln!(
                                "wc-macos-hw-dbus: warning: login1 mirror update failed: {err}"
                            );
                        }
                    }
                }
                continue;
            }

            let is_signal = raw[1] == nm::MSG_TYPE_SIGNAL;
            if raw[1] != nm::MSG_TYPE_METHOD_CALL
                && !(matches!(slot, ServiceSlot::Fingerprint | ServiceSlot::Location) && is_signal)
            {
                continue;
            }
            if slot == ServiceSlot::Login1 {
                let mut dispatch_login1 = || match login1.as_mut() {
                    Some(svc) => svc.handle_raw_with_fds(&raw),
                    None => Ok(Vec::new()),
                };
                #[cfg(target_os = "macos")]
                let dispatch_res = objc2::rc::autoreleasepool(|_| dispatch_login1());
                #[cfg(not(target_os = "macos"))]
                let dispatch_res = dispatch_login1();
                let replies = match dispatch_res {
                    Ok(replies) => replies,
                    Err(err) => nm::error_reply_for_raw_call(
                        &raw,
                        "org.freedesktop.DBus.Error.InvalidArgs",
                        &err.to_string(),
                    )
                    .into_iter()
                    .map(|bytes| (bytes, Vec::new()))
                    .collect(),
                };
                for (reply, fds) in replies {
                    if raw[2] & 1 == 0 || reply[1] == nm::MSG_TYPE_SIGNAL {
                        br::sleep::send_dbus_frame_with_fds(socket, &reply, &fds)?;
                    }
                }
                continue;
            }
            let mut dispatch = || match slot {
                ServiceSlot::Wifi => match network.as_mut() {
                    Some(svc) => svc.handle_raw(&raw),
                    None => Ok(Vec::new()),
                },
                ServiceSlot::Bluetooth => match bluez.as_mut() {
                    Some(svc) => svc.handle_raw(&raw),
                    None => Ok(Vec::new()),
                },
                ServiceSlot::Fingerprint => match fprintd.as_mut() {
                    Some(svc) => svc.handle_raw(&raw),
                    None => Ok(Vec::new()),
                },
                ServiceSlot::Location => match geoclue.as_mut() {
                    Some(svc) => svc.handle_raw(&raw),
                    None => Ok(Vec::new()),
                },
                ServiceSlot::Upower => match upower.as_mut() {
                    Some(svc) => svc.handle_raw(&raw),
                    None => Ok(Vec::new()),
                },
                ServiceSlot::Udisks2 => {
                    if let Some(aug) = udisks2_aug.as_mut()
                        && let Some(replies) = aug.try_handle_raw(&raw)?
                    {
                        Ok(replies)
                    } else {
                        match udisks2.as_mut() {
                            Some(svc) => svc.handle_raw(&raw),
                            None => Ok(Vec::new()),
                        }
                    }
                }
                ServiceSlot::Hardware => match host_power_svc.try_handle_raw(&raw)? {
                    Some(replies) => Ok(replies),
                    None => match hardware_svc.as_mut() {
                        Some(svc) => svc.handle_raw(&raw),
                        None => Ok(Vec::new()),
                    },
                },
                ServiceSlot::Locale1 => match locale1.as_mut() {
                    Some(svc) => svc.handle_raw(&raw),
                    None => Ok(Vec::new()),
                },
                ServiceSlot::Timedate1 => match timedate1.as_mut() {
                    Some(svc) => svc.handle_raw(&raw),
                    None => Ok(Vec::new()),
                },
                ServiceSlot::Login1 | ServiceSlot::Login1Mirror => Ok(Vec::new()),
            };
            #[cfg(target_os = "macos")]
            let dispatch_res = objc2::rc::autoreleasepool(|_| dispatch());
            #[cfg(not(target_os = "macos"))]
            let dispatch_res = dispatch();
            let replies = match dispatch_res {
                Ok(replies) => replies,
                Err(err) => {
                    if is_signal {
                        Vec::new()
                    } else {
                        // Never drop a method call or terminate the system-bus hardware daemon on a
                        // malformed frame; synthesize an immediate D-Bus Error reply if expected.
                        nm::error_reply_for_raw_call(
                            &raw,
                            "org.freedesktop.DBus.Error.InvalidArgs",
                            &err.to_string(),
                        )
                        .into_iter()
                        .collect()
                    }
                }
            };
            for reply in replies {
                if raw[2] & 1 == 0 || reply[1] == nm::MSG_TYPE_SIGNAL {
                    socket.write_all(&reply)?;
                }
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct EnabledServices {
    wifi: bool,
    bluetooth: bool,
    fingerprint: bool,
    location: bool,
    login1: bool,
    upower: bool,
    udisks2: bool,
    hardware: bool,
    locale: bool,
    timedate: bool,
    print: bool,
    dictation: bool,
}

impl EnabledServices {
    const fn all() -> Self {
        Self {
            wifi: true,
            bluetooth: true,
            fingerprint: true,
            location: true,
            login1: true,
            upower: true,
            udisks2: true,
            hardware: true,
            locale: true,
            timedate: true,
            print: true,
            dictation: true,
        }
    }

    const fn none() -> Self {
        Self {
            wifi: false,
            bluetooth: false,
            fingerprint: false,
            location: false,
            login1: false,
            upower: false,
            udisks2: false,
            hardware: false,
            locale: false,
            timedate: false,
            print: false,
            dictation: false,
        }
    }

    fn set_by_name(&mut self, name: &str, enabled: bool) -> io::Result<()> {
        match name.trim().to_ascii_lowercase().as_str() {
            "all" => {
                *self = if enabled { Self::all() } else { Self::none() };
            }
            "wifi" | "nm" | "networkmanager" => self.wifi = enabled,
            "bluetooth" | "bluez" => self.bluetooth = enabled,
            "fingerprint" | "fprint" | "fprintd" => self.fingerprint = enabled,
            "location" | "geoclue" | "geoclue2" => self.location = enabled,
            "login1" | "logind" => self.login1 = enabled,
            "upower" => self.upower = enabled,
            "udisks" | "udisks2" => self.udisks2 = enabled,
            "hardware" | "hw" | "power" | "brightness" => self.hardware = enabled,
            "locale" | "locale1" => self.locale = enabled,
            "timedate" | "timedate1" => self.timedate = enabled,
            "print" | "cups" => self.print = enabled,
            "dictation" => self.dictation = enabled,
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("wc-macos-hw-dbus: unknown service in --services/--disable-services: {other:?}"),
                ));
            }
        }
        Ok(())
    }

    fn apply_list(&mut self, csv: &str, enabled: bool) -> io::Result<()> {
        let mut any = false;
        for token in csv.split(',') {
            let trimmed = token.trim();
            if trimmed.is_empty() {
                continue;
            }
            self.set_by_name(trimmed, enabled)?;
            any = true;
        }
        if !any {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "wc-macos-hw-dbus: --services/--disable-services requires a non-empty comma-separated list",
            ));
        }
        Ok(())
    }
}

#[derive(Debug, PartialEq, Eq)]
enum CliMode {
    Serve {
        system_bus: PathBuf,
        helper_socket: Option<PathBuf>,
        cups_socket: Option<PathBuf>,
        dictation_endpoint: Option<PathBuf>,
        dictation_host_endpoint: Option<PathBuf>,
        dictation_session_bus: Option<PathBuf>,
        dictation_focus_socket: Option<PathBuf>,
        container_socket: Option<PathBuf>,
        no_login1: bool,
        upower_stub: bool,
        services: EnabledServices,
    },
    PrintDialog {
        path: PathBuf,
    },
}

const USAGE: &str = "usage: wc-macos-hw-dbus --system-bus PATH [--hw-helper-socket PATH] [--cups-socket PATH] [--dictation-endpoint DIR] [--dictation-host-endpoint PATH] [--dictation-session-bus PATH] [--dictation-focus-socket PATH] [--container-socket PATH] [--no-login1] [--upower-stub | --no-upower-stub] [--services LIST] [--disable-services LIST]\n       wc-macos-hw-dbus --print-dialog PATH";

fn parse_args_from(args: &[std::ffi::OsString]) -> io::Result<CliMode> {
    let mut system_bus: Option<PathBuf> = None;
    let mut helper_socket: Option<PathBuf> = None;
    let mut cups_socket: Option<PathBuf> = None;
    let mut dictation_endpoint: Option<PathBuf> = None;
    let mut dictation_host_endpoint: Option<PathBuf> = None;
    let mut dictation_session_bus: Option<PathBuf> = None;
    let mut dictation_focus_socket: Option<PathBuf> = None;
    let mut container_socket: Option<PathBuf> = None;
    let mut print_dialog: Option<PathBuf> = None;
    let mut no_login1 = false;
    let mut upower_stub_override: Option<bool> = None;
    let mut services_allow: Option<Vec<String>> = None;
    let mut services_disable: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--system-bus" && i + 1 < args.len() {
            system_bus = Some(PathBuf::from(&args[i + 1]));
            i += 2;
        } else if args[i] == "--hw-helper-socket" && i + 1 < args.len() {
            helper_socket = Some(PathBuf::from(&args[i + 1]));
            i += 2;
        } else if args[i] == "--cups-socket" && i + 1 < args.len() {
            cups_socket = Some(PathBuf::from(&args[i + 1]));
            i += 2;
        } else if args[i] == "--dictation-endpoint" && i + 1 < args.len() {
            dictation_endpoint = Some(PathBuf::from(&args[i + 1]));
            i += 2;
        } else if args[i] == "--dictation-host-endpoint" && i + 1 < args.len() {
            dictation_host_endpoint = Some(PathBuf::from(&args[i + 1]));
            i += 2;
        } else if args[i] == "--dictation-session-bus" && i + 1 < args.len() {
            dictation_session_bus = Some(PathBuf::from(&args[i + 1]));
            i += 2;
        } else if args[i] == "--dictation-focus-socket" && i + 1 < args.len() {
            dictation_focus_socket = Some(PathBuf::from(&args[i + 1]));
            i += 2;
        } else if args[i] == "--container-socket" && i + 1 < args.len() {
            container_socket = Some(PathBuf::from(&args[i + 1]));
            i += 2;
        } else if args[i] == "--no-login1" {
            no_login1 = true;
            i += 1;
        } else if args[i] == "--upower-stub" {
            upower_stub_override = Some(true);
            i += 1;
        } else if args[i] == "--no-upower-stub" {
            upower_stub_override = Some(false);
            i += 1;
        } else if args[i] == "--services" && i + 1 < args.len() {
            let raw = args[i + 1].to_string_lossy().into_owned();
            services_allow.get_or_insert_with(Vec::new).push(raw);
            i += 2;
        } else if args[i] == "--disable-services" && i + 1 < args.len() {
            services_disable.push(args[i + 1].to_string_lossy().into_owned());
            i += 2;
        } else if args[i] == "--print-dialog" && i + 1 < args.len() {
            print_dialog = Some(PathBuf::from(&args[i + 1]));
            i += 2;
        } else {
            return Err(io::Error::other(USAGE));
        }
    }
    if let Some(path) = print_dialog {
        if system_bus.is_some()
            || helper_socket.is_some()
            || cups_socket.is_some()
            || dictation_endpoint.is_some()
            || dictation_host_endpoint.is_some()
            || dictation_session_bus.is_some()
            || dictation_focus_socket.is_some()
            || container_socket.is_some()
            || no_login1
            || upower_stub_override.is_some()
            || services_allow.is_some()
            || !services_disable.is_empty()
        {
            return Err(io::Error::other(USAGE));
        }
        return Ok(CliMode::PrintDialog { path });
    }
    let Some(system_bus) = system_bus else {
        return Err(io::Error::other(USAGE));
    };
    let mut services = if let Some(allow_lists) = services_allow {
        let mut s = EnabledServices::none();
        for csv in allow_lists {
            s.apply_list(&csv, true)?;
        }
        s
    } else {
        EnabledServices::all()
    };
    for csv in services_disable {
        services.apply_list(&csv, false)?;
    }
    let upower_stub = upower_stub_override.unwrap_or(!no_login1);
    Ok(CliMode::Serve {
        system_bus,
        helper_socket,
        cups_socket,
        dictation_endpoint,
        dictation_host_endpoint,
        dictation_session_bus,
        dictation_focus_socket,
        container_socket,
        no_login1,
        upower_stub,
        services,
    })
}

fn parse_args() -> io::Result<CliMode> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    parse_args_from(&args)
}

fn main() -> io::Result<()> {
    let (
        bus_path,
        helper_override,
        cups_socket,
        dictation_endpoint,
        dictation_host_endpoint,
        dictation_session_bus,
        dictation_focus_socket,
        container_socket,
        no_login1,
        upower_stub,
        services,
    ) = match parse_args()? {
        CliMode::PrintDialog { path } => {
            #[cfg(target_os = "macos")]
            {
                return print::run_macos_print_dialog(&path);
            }
            #[cfg(not(target_os = "macos"))]
            {
                let _ = path;
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "wc-macos-hw-dbus: --print-dialog is only supported on macOS",
                ));
            }
        }
        CliMode::Serve {
            system_bus,
            helper_socket,
            cups_socket,
            dictation_endpoint,
            dictation_host_endpoint,
            dictation_session_bus,
            dictation_focus_socket,
            container_socket,
            no_login1,
            upower_stub,
            services,
        } => (
            system_bus,
            helper_socket,
            cups_socket,
            dictation_endpoint,
            dictation_host_endpoint,
            dictation_session_bus,
            dictation_focus_socket,
            container_socket,
            no_login1,
            upower_stub,
            services,
        ),
    };
    // Background jobs can inherit SIG_IGN for SIGINT. Both default actions
    // terminate immediately and close the bus connections even mid-request.
    // SAFETY: restore standard dispositions before starting framework work.
    unsafe {
        libc::signal(libc::SIGINT, libc::SIG_DFL);
        libc::signal(libc::SIGTERM, libc::SIG_DFL);
    }

    let _print_server = if services.print
        && let Some(cups_path) = cups_socket
    {
        let spool_dir = cups_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("/tmp"))
            .join("print-jobs");
        let backend = Arc::new(print::SpoolAndMacOsPrintBackend::new(spool_dir));
        match print::PrintBridgeServer::start(cups_path.clone(), backend) {
            Ok(srv) => Some(srv),
            Err(err) => {
                eprintln!(
                    "wc-macos-hw-dbus: warning: failed to bind CUPS print bridge at {}: {err}",
                    cups_path.display()
                );
                None
            }
        }
    } else {
        None
    };

    let (_dictation_bridge, _dictation_focus_server) = if services.dictation
        && let Some(guest_dir) = dictation_endpoint
    {
        let host_ep = dictation_host_endpoint.unwrap_or_else(dictation::default_host_endpoint_path);
        match dictation::DictationBridgeServer::start(guest_dir.clone(), host_ep, None) {
            Ok(bridge) => {
                let focus_srv = if let Some(focus_path) = dictation_focus_socket {
                    match dictation::DictationFocusServer::start(focus_path.clone(), bridge.router())
                    {
                        Ok(srv) => Some(srv),
                        Err(err) => {
                            eprintln!(
                                "wc-macos-hw-dbus: warning: failed to bind dictation focus socket at {}: {err}",
                                focus_path.display()
                            );
                            None
                        }
                    }
                } else {
                    None
                };

                if let Some(session_bus_path) = dictation_session_bus {
                    let endpoint_path = bridge.endpoint_path().to_path_buf();
                    let _ = thread::Builder::new()
                        .name("wc-dictation-dbus".to_string())
                        .spawn(move || {
                            // Wait asynchronously for the user session bus so system D-Bus
                            // names (NM, BlueZ, login1, UPower, UDisks2) register immediately.
                            let deadline = Instant::now() + Duration::from_secs(15);
                            let session_sock = loop {
                                match register_with_match(
                                    &session_bus_path,
                                    dictation::DICTATION_DBUS_SERVICE,
                                    Some(dictation::DBUS_NAME_OWNER_CHANGED_MATCH),
                                ) {
                                    Ok(sock) => break Ok(sock),
                                    Err(err) if Instant::now() < deadline => {
                                        let _ = err;
                                        thread::sleep(Duration::from_millis(50));
                                    }
                                    Err(err) => break Err(err),
                                }
                            };
                            match session_sock {
                                Ok(sock) => {
                                    let dbus_svc =
                                        Arc::new(dictation::DictationDbusService::new(endpoint_path));
                                    if let Err(err) = dictation::run_dbus_session_loop(sock, dbus_svc) {
                                        eprintln!(
                                            "wc-macos-hw-dbus: warning: dictation session D-Bus loop exited: {err}"
                                        );
                                    }
                                }
                                Err(err) => {
                                    eprintln!(
                                        "wc-macos-hw-dbus: warning: failed to acquire {} on {}: {err}",
                                        dictation::DICTATION_DBUS_SERVICE,
                                        session_bus_path.display()
                                    );
                                }
                            }
                        });
                }

                (Some(bridge), focus_srv)
            }
            Err(err) => {
                eprintln!(
                    "wc-macos-hw-dbus: warning: failed to start dictation bridge in {}: {err}",
                    guest_dir.display()
                );
                (None, None)
            }
        }
    } else {
        (None, None)
    };
    let path = bus_path.as_path();
    let helper_sock =
        helper_override.unwrap_or_else(|| sidecar::default_socket_path_for_bus(path));
    let sidecar_client = Arc::new(sidecar::HwSidecarClient::with_auto_launch(
        helper_sock,
        cfg!(target_os = "macos"),
    ));
    let _helper_supervisor = if cfg!(target_os = "macos") {
        match sidecar::start_helper_supervisor(
            Arc::clone(&sidecar_client),
            Duration::from_millis(400),
            Duration::from_millis(500),
            Duration::from_secs(15),
            sidecar::launch_macos_helper_app,
        ) {
            Ok(guard) => Some(guard),
            Err(err) => {
                eprintln!(
                    "wc-macos-hw-dbus: warning: failed to start hardware helper supervisor: {err}"
                );
                None
            }
        }
    } else {
        None
    };

    #[cfg(target_os = "macos")]
    let (wifi_base, bt_base, fingerprint, loc_base, brightness, sleep, hardware) = (
        Arc::new(
            nm::macos::MacOsWifiBackend::new().map_err(|e| io::Error::other(format!("{e:?}")))?,
        ),
        Arc::new(
            bt::macos::MacOsBluetoothBackend::new()
                .map_err(|e| io::Error::other(format!("{e:?}")))?,
        ),
        Arc::new(fp::macos::MacOsFingerprintBackend::new()),
        Arc::new(loc::macos::MacOsLocationBackend::new()),
        Arc::new(br::macos::MacOsBrightnessBackend::new()),
        Arc::new(br::sleep::macos::MacOsSleepInhibitBackend::new()),
        Arc::new(br::macos::MacOsCoreBrightnessBackend::new()),
    );
    #[cfg(not(target_os = "macos"))]
    let (wifi_base, bt_base, fingerprint, loc_base, brightness, sleep, hardware) = (
        Arc::new(nm::MockWifiBackend::with_sample_environment()),
        Arc::new(bt::MockBluetoothBackend::with_sample_devices()),
        Arc::new(fp::MockFingerprintBackend::new_touch_id()),
        Arc::new(loc::MockLocationBackend::with_sample_fix()),
        Arc::new(br::MockBrightnessBackend::default()),
        Arc::new(br::sleep::MockSleepInhibitBackend::new()),
        Arc::new(br::MockAppleHardwareBackend::new()),
    );

    let wifi = Arc::new(sidecar::SidecarWifiBackend::new(
        wifi_base,
        Arc::clone(&sidecar_client),
    ));
    let bluetooth = Arc::new(sidecar::SidecarBluetoothBackend::new(
        bt_base,
        Arc::clone(&sidecar_client),
    ));
    #[cfg(target_os = "macos")]
    if let Some(container_sock) = container_socket {
        spawn_macos_apps_cgroup_sync(container_sock, Arc::clone(&sidecar_client));
    }
    #[cfg(not(target_os = "macos"))]
    let _ = container_socket;

    let location = Arc::new(sidecar::SidecarLocationBackend::new(
        loc_base,
        sidecar_client,
    ));

    let wifi_sock = if services.wifi {
        match register(path, nm::NM_SERVICE) {
            Ok(s) => Some(s),
            Err(err) => {
                eprintln!(
                    "wc-macos-hw-dbus: warning: failed to acquire {}: {err}",
                    nm::NM_SERVICE
                );
                None
            }
        }
    } else {
        None
    };
    let bt_sock = if services.bluetooth {
        match register(path, bt::BLUEZ_SERVICE) {
            Ok(s) => Some(s),
            Err(err) => {
                eprintln!(
                    "wc-macos-hw-dbus: warning: failed to acquire {}: {err}",
                    bt::BLUEZ_SERVICE
                );
                None
            }
        }
    } else {
        None
    };
    let fp_sock = if services.fingerprint {
        match register_with_match(
            path,
            fp::FPRINT_SERVICE,
            Some(fp::DBUS_NAME_OWNER_CHANGED_MATCH),
        ) {
            Ok(s) => Some(s),
            Err(err) => {
                eprintln!(
                    "wc-macos-hw-dbus: warning: failed to acquire {}: {err}",
                    fp::FPRINT_SERVICE
                );
                None
            }
        }
    } else {
        None
    };
    let loc_sock = if services.location {
        match register_with_match(
            path,
            loc::GEOCLUE_SERVICE,
            Some(loc::DBUS_NAME_OWNER_CHANGED_MATCH),
        ) {
            Ok(s) => Some(s),
            Err(err) => {
                eprintln!(
                    "wc-macos-hw-dbus: warning: failed to acquire {}: {err}",
                    loc::GEOCLUE_SERVICE
                );
                None
            }
        }
    } else {
        None
    };

    let (login1_sock, login1_mirror_sock) = if !services.login1 {
        (None, None)
    } else if no_login1 {
        let mirror = match register_login1_mirror(path) {
            Ok(m) => Some(m),
            Err(err) => {
                eprintln!(
                    "wc-macos-hw-dbus: warning: failed to attach passive login1 inhibitor mirror: {err}"
                );
                None
            }
        };
        (None, mirror)
    } else {
        let owned = match register_login1(path) {
            Ok(s) => Some(s),
            Err(err) => {
                eprintln!(
                    "wc-macos-hw-dbus: warning: failed to acquire {}: {err}",
                    br::LOGIN1_SERVICE
                );
                None
            }
        };
        (owned, None)
    };

    let upower_sock = if services.upower && upower_stub {
        match register(path, UPOWER_SERVICE) {
            Ok(s) => Some(s),
            Err(err) => {
                eprintln!(
                    "wc-macos-hw-dbus: warning: failed to acquire {}: {err}",
                    UPOWER_SERVICE
                );
                None
            }
        }
    } else {
        None
    };
    let udisks2_sock = if services.udisks2 {
        match register(path, udisks::UDISKS2_SERVICE) {
            Ok(s) => Some(s),
            Err(err) => {
                eprintln!(
                    "wc-macos-hw-dbus: warning: failed to acquire {}: {err}",
                    udisks::UDISKS2_SERVICE
                );
                None
            }
        }
    } else {
        None
    };
    let hw_sock = if services.hardware {
        match register(path, br::HARDWARE_DBUS_SERVICE) {
            Ok(s) => Some(s),
            Err(err) => {
                eprintln!(
                    "wc-macos-hw-dbus: warning: failed to acquire {}: {err}",
                    br::HARDWARE_DBUS_SERVICE
                );
                None
            }
        }
    } else {
        None
    };
    let locale1_sock = if services.locale {
        match register(path, lt::LOCALE1_SERVICE) {
            Ok(s) => Some(s),
            Err(err) => {
                eprintln!(
                    "wc-macos-hw-dbus: warning: failed to acquire {}: {err}",
                    lt::LOCALE1_SERVICE
                );
                None
            }
        }
    } else {
        None
    };
    let timedate1_sock = if services.timedate {
        match register(path, lt::TIMEDATE1_SERVICE) {
            Ok(s) => Some(s),
            Err(err) => {
                eprintln!(
                    "wc-macos-hw-dbus: warning: failed to acquire {}: {err}",
                    lt::TIMEDATE1_SERVICE
                );
                None
            }
        }
    } else {
        None
    };

    if wifi_sock.is_none()
        && bt_sock.is_none()
        && fp_sock.is_none()
        && loc_sock.is_none()
        && login1_sock.is_none()
        && login1_mirror_sock.is_none()
        && upower_sock.is_none()
        && udisks2_sock.is_none()
        && hw_sock.is_none()
        && locale1_sock.is_none()
        && timedate1_sock.is_none()
    {
        return Err(io::Error::other(
            "wc-macos-hw-dbus: failed to acquire any system D-Bus name",
        ));
    }

    let _ = std::fs::write(path.with_file_name(".hw-dbus-ready"), b"ready\n");
    println!("ready");
    serve_with_locale_timedate(
        wifi_sock,
        bt_sock,
        fp_sock,
        loc_sock,
        login1_sock,
        login1_mirror_sock,
        upower_sock,
        udisks2_sock,
        hw_sock,
        locale1_sock,
        timedate1_sock,
        wifi,
        bluetooth,
        fingerprint,
        location,
        brightness,
        sleep,
        hardware,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{thread, time::Duration};

    fn fp_call(
        serial: u32,
        sender: &str,
        path: &str,
        iface: &str,
        member: &str,
        signature: Option<&str>,
        body: Vec<u8>,
    ) -> fp::DbusMessage {
        fp::DbusMessage {
            endian: fp::DbusEndian::Little,
            msg_type: fp::MSG_TYPE_METHOD_CALL,
            flags: 0,
            serial,
            path: Some(path.to_string()),
            interface: Some(iface.to_string()),
            member: Some(member.to_string()),
            error_name: None,
            reply_serial: None,
            destination: Some(fp::FPRINT_SERVICE.to_string()),
            sender: Some(sender.to_string()),
            signature: signature.map(str::to_string),
            body,
        }
    }

    fn loc_call(
        serial: u32,
        sender: &str,
        path: &str,
        iface: &str,
        member: &str,
        signature: Option<&str>,
        body: Vec<u8>,
    ) -> loc::DbusMessage {
        loc::DbusMessage {
            endian: loc::DbusEndian::Little,
            msg_type: loc::MSG_TYPE_METHOD_CALL,
            flags: 0,
            serial,
            path: Some(path.to_string()),
            interface: Some(iface.to_string()),
            member: Some(member.to_string()),
            error_name: None,
            reply_serial: None,
            destination: Some(loc::GEOCLUE_SERVICE.to_string()),
            sender: Some(sender.to_string()),
            signature: signature.map(str::to_string),
            body,
        }
    }

    #[test]
    fn all_five_services_sleep_between_requests_and_exit_on_disconnect() -> io::Result<()> {
        let (mut client, network) = UnixStream::pair()?;
        let (mut blue, bluetooth) = UnixStream::pair()?;
        let (mut fprint_client, fprint_server) = UnixStream::pair()?;
        let (mut loc_client, loc_server) = UnixStream::pair()?;
        let (mut login1_client, login1_server) = UnixStream::pair()?;
        for socket in [&client, &blue, &fprint_client, &loc_client, &login1_client] {
            socket.set_read_timeout(Some(Duration::from_secs(3)))?;
        }
        let brightness_backend = Arc::new(br::MockBrightnessBackend::new(750));
        let brightness_bg = Arc::clone(&brightness_backend);
        #[cfg(target_os = "linux")]
        let (tx, rx) = std::sync::mpsc::channel();
        let worker = thread::spawn(move || {
            #[cfg(target_os = "linux")]
            tx.send(std::fs::canonicalize("/proc/thread-self/status")?)
                .unwrap();
            serve(
                Some(network),
                Some(bluetooth),
                Some(fprint_server),
                Some(loc_server),
                Some(login1_server),
                None,
                None,
                None,
                None,
                Arc::new(nm::MockWifiBackend::with_sample_environment()),
                Arc::new(bt::MockBluetoothBackend::with_sample_devices()),
                Arc::new(fp::MockFingerprintBackend::new_touch_id()),
                Arc::new(loc::MockLocationBackend::with_sample_fix()),
                brightness_bg,
                Arc::new(br::sleep::MockSleepInhibitBackend::new()),
                Arc::new(br::MockAppleHardwareBackend::new()),
            )
        });
        for (path, iface, member, expected) in [
            (
                nm::NM_PATH,
                nm::NM_IFACE,
                "GetDevices",
                nm::NM_WIFI_DEVICE_PATH,
            ),
            (
                nm::NM_WIFI_DEVICE_PATH,
                nm::NM_WIRELESS_IFACE,
                "GetAllAccessPoints",
                "/org/freedesktop/NetworkManager/AccessPoint/1",
            ),
        ] {
            let call = nm::DbusMessage::method_call(7, path, iface, member, None, vec![]);
            client.write_all(&call.encode())?;
            let reply = nm::DbusMessage::decode(&frame(&client)?)?;
            assert_eq!(reply.reply_serial, Some(7));
            assert_eq!(reply.signature.as_deref(), Some("ao"));
            let paths =
                nm::DbusReader::new(&reply.body, reply.endian).read_array(4, |r| r.get_str())?;
            assert!(paths.iter().any(|p| p == expected));
        }
        let call = bt::DbusMessage::method_call(
            8,
            "/",
            bt::DBUS_OBJMGR_IFACE,
            "GetManagedObjects",
            None,
            vec![],
        );
        blue.write_all(&call.encode())?;
        let reply = bt::DbusMessage::decode(&frame(&blue)?)?;
        assert_eq!(reply.reply_serial, Some(8));
        assert_eq!(reply.signature.as_deref(), Some("a{oa{sa{sv}}}"));
        for value in [
            bt::BLUEZ_MANAGER_PATH,
            bt::BLUEZ_AGENT_MANAGER_IFACE,
            bt::BLUEZ_PROFILE_MANAGER_IFACE,
            bt::BLUEZ_ADAPTER_PATH,
            bt::BLUEZ_ADAPTER_IFACE,
            bt::BLUEZ_DEVICE_IFACE,
            "AirPods Pro",
            "Magic Mouse",
        ] {
            assert!(
                reply
                    .body
                    .windows(value.len())
                    .any(|bytes| bytes == value.as_bytes())
            );
        }

        // Exercise net.reactivated.Fprint alongside NM and BlueZ.
        let fp_get_devs = fp_call(
            9,
            ":1.99",
            fp::FPRINT_MANAGER_PATH,
            fp::FPRINT_MANAGER_IFACE,
            "GetDevices",
            None,
            vec![],
        );
        fprint_client.write_all(&fp_get_devs.encode())?;
        let fp_reply = fp::DbusMessage::decode(&frame(&fprint_client)?)?;
        assert_eq!(fp_reply.reply_serial, Some(9));
        assert_eq!(fp_reply.signature.as_deref(), Some("ao"));
        let fp_paths =
            fp::DbusReader::new(&fp_reply.body, fp_reply.endian).read_array(4, |r| r.get_str())?;
        assert_eq!(fp_paths, vec![fp::FPRINT_DEVICE_PATH.to_string()]);

        // Exercise org.freedesktop.GeoClue2 alongside NM, BlueZ, and Fprintd.
        let gc_get_client = loc_call(
            10,
            ":1.99",
            loc::GEOCLUE_MANAGER_PATH,
            loc::GEOCLUE_MANAGER_IFACE,
            "GetClient",
            None,
            vec![],
        );
        loc_client.write_all(&gc_get_client.encode())?;
        let gc_reply = loc::DbusMessage::decode(&frame(&loc_client)?)?;
        assert_eq!(gc_reply.reply_serial, Some(10));
        let gc_client_path = loc::DbusReader::new(&gc_reply.body, gc_reply.endian).get_str()?;
        assert_eq!(gc_client_path, "/org/freedesktop/GeoClue2/Client/1");

        // Exercise org.freedesktop.login1 SetBrightness alongside the other services.
        let mut set_br_w = br::DbusWriter::new_le();
        set_br_w.put_str(br::BACKLIGHT_SUBSYSTEM);
        set_br_w.put_str(br::BACKLIGHT_DEVICE_NAME);
        set_br_w.put_u32(620);
        let set_br_call = br::DbusMessage::method_call(
            11,
            br::LOGIN1_SESSION_AUTO_PATH,
            br::LOGIN1_SESSION_IFACE,
            "SetBrightness",
            Some("ssu"),
            set_br_w.finish(),
        );
        login1_client.write_all(&set_br_call.encode())?;
        let br_reply = br::DbusMessage::decode(&frame(&login1_client)?)?;
        assert_eq!(br_reply.reply_serial, Some(11));
        assert_eq!(br_reply.msg_type, br::MSG_TYPE_METHOD_RETURN);
        assert_eq!(brightness_backend.current(), 620);

        #[cfg(target_os = "linux")]
        {
            // An idle poll timeout would cause another voluntary context switch.
            let status = rx.recv().unwrap();
            let switches = || {
                std::fs::read_to_string(&status)
                    .unwrap()
                    .lines()
                    .find(|line| line.starts_with("voluntary_ctxt_switches:"))
                    .unwrap()
                    .to_owned()
            };
            thread::sleep(Duration::from_millis(20));
            let before = switches();
            thread::sleep(Duration::from_millis(250));
            assert_eq!(switches(), before);
        }
        drop(blue);
        worker.join().unwrap()
    }

    #[test]
    fn async_backend_events_wake_serve_and_emit_dbus_signals() -> io::Result<()> {
        let (client, network) = UnixStream::pair()?;
        let (blue, bluetooth) = UnixStream::pair()?;
        let (mut fprint_client, fprint_server) = UnixStream::pair()?;
        let (mut loc_client, loc_server) = UnixStream::pair()?;
        for socket in [&client, &blue, &fprint_client, &loc_client] {
            socket.set_read_timeout(Some(Duration::from_secs(3)))?;
        }
        let wifi_backend = Arc::new(nm::MockWifiBackend::with_sample_environment());
        let bt_backend = Arc::new(bt::MockBluetoothBackend::with_sample_devices());
        let fp_backend = Arc::new(fp::MockFingerprintBackend::new_touch_id());
        let loc_backend = Arc::new(loc::MockLocationBackend::new());
        let wifi_bg = Arc::clone(&wifi_backend);
        let bt_bg = Arc::clone(&bt_backend);
        let fp_bg = Arc::clone(&fp_backend);
        let loc_bg = Arc::clone(&loc_backend);
        let worker = thread::spawn(move || {
            serve(
                Some(network),
                Some(bluetooth),
                Some(fprint_server),
                Some(loc_server),
                None,
                None,
                None,
                None,
                None,
                wifi_bg,
                bt_bg,
                fp_bg,
                loc_bg,
                Arc::new(br::MockBrightnessBackend::default()),
                Arc::new(br::sleep::MockSleepInhibitBackend::new()),
                Arc::new(br::MockAppleHardwareBackend::new()),
            )
        });

        // Allow serve() to register observers before injecting events.
        thread::sleep(Duration::from_millis(30));

        // Async BT battery change should immediately emit PropertiesChanged on the BlueZ socket.
        bt_backend.inject_battery_update("AA:BB:CC:DD:EE:01", Some(77));
        let sig = bt::DbusMessage::decode(&frame(&blue)?)?;
        assert_eq!(sig.msg_type, bt::MSG_TYPE_SIGNAL);
        assert_eq!(sig.member.as_deref(), Some("PropertiesChanged"));

        // Async Wi-Fi connectivity change should immediately emit PropertiesChanged on the NM socket.
        wifi_backend.inject_connectivity(nm::NetworkConnectivity::Full, true, false);
        let nm_sig = nm::DbusMessage::decode(&frame(&client)?)?;
        assert_eq!(nm_sig.msg_type, nm::MSG_TYPE_SIGNAL);

        // Claim + VerifyStart on fprintd, then complete asynchronously and verify VerifyStatus signal.
        let mut user_w = fp::DbusWriter::new_le();
        user_w.put_str("sirati");
        fprint_client.write_all(
            &fp_call(
                10,
                ":1.77",
                fp::FPRINT_DEVICE_PATH,
                fp::FPRINT_DEVICE_IFACE,
                "Claim",
                Some("s"),
                user_w.finish(),
            )
            .encode(),
        )?;
        let claim_reply = fp::DbusMessage::decode(&frame(&fprint_client)?)?;
        assert_eq!(claim_reply.msg_type, fp::MSG_TYPE_METHOD_RETURN);

        let mut finger_w = fp::DbusWriter::new_le();
        finger_w.put_str("any");
        fprint_client.write_all(
            &fp_call(
                11,
                ":1.77",
                fp::FPRINT_DEVICE_PATH,
                fp::FPRINT_DEVICE_IFACE,
                "VerifyStart",
                Some("s"),
                finger_w.finish(),
            )
            .encode(),
        )?;
        let start_reply = fp::DbusMessage::decode(&frame(&fprint_client)?)?;
        assert_eq!(start_reply.msg_type, fp::MSG_TYPE_METHOD_RETURN);
        let selected_sig = fp::DbusMessage::decode(&frame(&fprint_client)?)?;
        assert_eq!(selected_sig.member.as_deref(), Some("VerifyFingerSelected"));
        let needed_sig = fp::DbusMessage::decode(&frame(&fprint_client)?)?;
        assert_eq!(needed_sig.member.as_deref(), Some("PropertiesChanged"));

        assert!(fp_backend.complete_next(fp::VerifyOutcome::Match));
        let status_sig = fp::DbusMessage::decode(&frame(&fprint_client)?)?;
        assert_eq!(status_sig.msg_type, fp::MSG_TYPE_SIGNAL);
        assert_eq!(status_sig.member.as_deref(), Some("VerifyStatus"));
        let mut r = fp::DbusReader::new(&status_sig.body, status_sig.endian);
        assert_eq!(r.get_str()?, "verify-match");
        assert!(r.get_bool()?);
        let done_props = fp::DbusMessage::decode(&frame(&fprint_client)?)?;
        assert_eq!(done_props.member.as_deref(), Some("PropertiesChanged"));

        // Start a second verification and deliver NameOwnerChanged signal to verify disconnect cleanup.
        let mut finger_w2 = fp::DbusWriter::new_le();
        finger_w2.put_str("any");
        fprint_client.write_all(
            &fp_call(
                12,
                ":1.77",
                fp::FPRINT_DEVICE_PATH,
                fp::FPRINT_DEVICE_IFACE,
                "VerifyStart",
                Some("s"),
                finger_w2.finish(),
            )
            .encode(),
        )?;
        let _ = frame(&fprint_client)?; // MethodReturn
        let _ = frame(&fprint_client)?; // VerifyFingerSelected
        let _ = frame(&fprint_client)?; // PropertiesChanged(true)

        let mut noc_w = fp::DbusWriter::new_le();
        noc_w.put_str(":1.77");
        noc_w.put_str(":1.77");
        noc_w.put_str("");
        let noc_sig = fp::DbusMessage {
            endian: fp::DbusEndian::Little,
            msg_type: fp::MSG_TYPE_SIGNAL,
            flags: 0,
            serial: 99,
            path: Some("/org/freedesktop/DBus".to_string()),
            interface: Some(fp::DBUS_IFACE.to_string()),
            member: Some("NameOwnerChanged".to_string()),
            error_name: None,
            reply_serial: None,
            destination: None,
            sender: Some(fp::DBUS_IFACE.to_string()),
            signature: Some("sss".to_string()),
            body: noc_w.finish(),
        };
        fprint_client.write_all(&noc_sig.encode())?;
        let cancel_props = fp::DbusMessage::decode(&frame(&fprint_client)?)?;
        assert_eq!(cancel_props.member.as_deref(), Some("PropertiesChanged"));
        assert_eq!(fp_backend.cancel_count(), 1);

        // Exercise GeoClue2 Start -> async FixUpdated wake -> NameOwnerChanged auto-stop.
        loc_client.write_all(
            &loc_call(
                20,
                ":1.88",
                loc::GEOCLUE_MANAGER_PATH,
                loc::GEOCLUE_MANAGER_IFACE,
                "GetClient",
                None,
                vec![],
            )
            .encode(),
        )?;
        let c_rep = loc::DbusMessage::decode(&frame(&loc_client)?)?;
        let c_path = loc::DbusReader::new(&c_rep.body, c_rep.endian).get_str()?;
        loc_client.write_all(
            &loc_call(
                21,
                ":1.88",
                &c_path,
                loc::GEOCLUE_CLIENT_IFACE,
                "Start",
                None,
                vec![],
            )
            .encode(),
        )?;
        let _ = frame(&loc_client)?; // MethodReturn
        let _ = frame(&loc_client)?; // Client PropertiesChanged(Active=true)
        let _ = frame(&loc_client)?; // Manager PropertiesChanged(InUse=true)
        assert!(loc_backend.is_updating());

        loc_backend.inject_fix(loc::LocationFix {
            latitude: 51.5074,
            longitude: -0.1278,
            accuracy_m: 10.0,
            altitude_m: 11.0,
            speed_mps: 0.0,
            heading_deg: -1.0,
            description: "London".to_string(),
            timestamp_sec: 1_700_003_000,
            timestamp_usec: 0,
        });
        let _ = frame(&loc_client)?; // Client PropertiesChanged(Location)
        let loc_upd = loc::DbusMessage::decode(&frame(&loc_client)?)?;
        assert_eq!(loc_upd.msg_type, loc::MSG_TYPE_SIGNAL);
        assert_eq!(loc_upd.member.as_deref(), Some("LocationUpdated"));

        let mut loc_noc_w = loc::DbusWriter::new_le();
        loc_noc_w.put_str(":1.88");
        loc_noc_w.put_str(":1.88");
        loc_noc_w.put_str("");
        let loc_noc_sig = loc::DbusMessage {
            endian: loc::DbusEndian::Little,
            msg_type: loc::MSG_TYPE_SIGNAL,
            flags: 0,
            serial: 101,
            path: Some("/org/freedesktop/DBus".to_string()),
            interface: Some(loc::DBUS_IFACE.to_string()),
            member: Some("NameOwnerChanged".to_string()),
            error_name: None,
            reply_serial: None,
            destination: None,
            sender: Some(loc::DBUS_IFACE.to_string()),
            signature: Some("sss".to_string()),
            body: loc_noc_w.finish(),
        };
        loc_client.write_all(&loc_noc_sig.encode())?;
        let in_use_off = loc::DbusMessage::decode(&frame(&loc_client)?)?;
        assert_eq!(in_use_off.member.as_deref(), Some("PropertiesChanged"));
        assert!(!loc_backend.is_updating());

        drop(blue);
        worker.join().unwrap()
    }

    #[test]
    fn degraded_mode_continues_serving_remaining_services() -> io::Result<()> {
        let (mut client, network) = UnixStream::pair()?;
        let (blue, bluetooth) = UnixStream::pair()?;
        for socket in [&client, &blue] {
            socket.set_read_timeout(Some(Duration::from_secs(3)))?;
        }
        // fprintd and geoclue sockets omitted (simulating failed name acquisition).
        let worker = thread::spawn(move || {
            serve(
                Some(network),
                Some(bluetooth),
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                Arc::new(nm::MockWifiBackend::with_sample_environment()),
                Arc::new(bt::MockBluetoothBackend::with_sample_devices()),
                Arc::new(fp::MockFingerprintBackend::new_touch_id()),
                Arc::new(loc::MockLocationBackend::with_sample_fix()),
                Arc::new(br::MockBrightnessBackend::default()),
                Arc::new(br::sleep::MockSleepInhibitBackend::new()),
                Arc::new(br::MockAppleHardwareBackend::new()),
            )
        });
        let ping = nm::DbusMessage::method_call(
            1,
            nm::NM_PATH,
            nm::DBUS_PEER_IFACE,
            "Ping",
            None,
            vec![],
        );
        client.write_all(&ping.encode())?;
        let reply = nm::DbusMessage::decode(&frame(&client)?)?;
        assert_eq!(reply.msg_type, nm::MSG_TYPE_METHOD_RETURN);
        drop(blue);
        worker.join().unwrap()
    }

    #[test]
    fn malformed_method_call_replies_with_error_without_killing_serve() -> io::Result<()> {
        let (mut client, network) = UnixStream::pair()?;
        let (blue, bluetooth) = UnixStream::pair()?;
        let (fprint_client, fprint_server) = UnixStream::pair()?;
        for socket in [&client, &blue, &fprint_client] {
            socket.set_read_timeout(Some(Duration::from_secs(3)))?;
        }
        let worker = thread::spawn(move || {
            serve(
                Some(network),
                Some(bluetooth),
                Some(fprint_server),
                None,
                None,
                None,
                None,
                None,
                None,
                Arc::new(nm::MockWifiBackend::with_sample_environment()),
                Arc::new(bt::MockBluetoothBackend::with_sample_devices()),
                Arc::new(fp::MockFingerprintBackend::new_touch_id()),
                Arc::new(loc::MockLocationBackend::with_sample_fix()),
                Arc::new(br::MockBrightnessBackend::default()),
                Arc::new(br::sleep::MockSleepInhibitBackend::new()),
                Arc::new(br::MockAppleHardwareBackend::new()),
            )
        });

        // Build a framed MethodCall with an unsupported header field signature so decode() fails
        // while frame() succeeds, verifying serve() returns an Error reply and stays alive.
        let mut bad_fields = nm::DbusWriter::new_le();
        bad_fields.put_u8(99); // unknown header field code
        bad_fields.put_sig("(yy)"); // unsupported tuple signature for DbusReader::get_typed
        bad_fields.put_u8(1);
        bad_fields.put_u8(2);
        let fields_bytes = bad_fields.finish();
        let padded_fields_len = fields_bytes.len().next_multiple_of(8);
        let mut bad_raw = Vec::new();
        bad_raw.extend_from_slice(&[b'l', nm::MSG_TYPE_METHOD_CALL, 0, 1]);
        bad_raw.extend_from_slice(&0u32.to_le_bytes()); // body len = 0
        bad_raw.extend_from_slice(&42u32.to_le_bytes()); // serial = 42
        bad_raw.extend_from_slice(&(fields_bytes.len() as u32).to_le_bytes());
        bad_raw.extend_from_slice(&fields_bytes);
        bad_raw.resize(16 + padded_fields_len, 0);

        client.write_all(&bad_raw)?;
        let err_reply = nm::DbusMessage::decode(&frame(&client)?)?;
        assert_eq!(err_reply.msg_type, nm::MSG_TYPE_ERROR);
        assert_eq!(err_reply.reply_serial, Some(42));
        assert_eq!(
            err_reply.error_name.as_deref(),
            Some("org.freedesktop.DBus.Error.InvalidArgs")
        );

        // Verify serve() is still alive and serves subsequent normal calls cleanly.
        let ping = nm::DbusMessage::method_call(
            43,
            nm::NM_PATH,
            nm::DBUS_PEER_IFACE,
            "Ping",
            None,
            vec![],
        );
        client.write_all(&ping.encode())?;
        let ok_reply = nm::DbusMessage::decode(&frame(&client)?)?;
        assert_eq!(ok_reply.msg_type, nm::MSG_TYPE_METHOD_RETURN);
        assert_eq!(ok_reply.reply_serial, Some(43));

        drop(blue);
        worker.join().unwrap()
    }

    #[test]
    fn parse_args_supports_cups_socket_and_print_dialog() {
        use std::ffi::OsString;
        let to_os = |s: &[&str]| s.iter().map(OsString::from).collect::<Vec<_>>();

        assert_eq!(
            parse_args_from(&to_os(&[
                "--system-bus",
                "/run/dbus/system_bus_socket",
                "--cups-socket",
                "/run/cups/cups.sock",
                "--container-socket",
                "/run/user/501/wc-hl-desktop.mgr.sock",
            ]))
            .unwrap(),
            CliMode::Serve {
                system_bus: PathBuf::from("/run/dbus/system_bus_socket"),
                helper_socket: None,
                cups_socket: Some(PathBuf::from("/run/cups/cups.sock")),
                dictation_endpoint: None,
                dictation_host_endpoint: None,
                dictation_session_bus: None,
                dictation_focus_socket: None,
                container_socket: Some(PathBuf::from("/run/user/501/wc-hl-desktop.mgr.sock")),
                no_login1: false,
                upower_stub: true,
                services: EnabledServices::all(),
            }
        );

        assert_eq!(
            parse_args_from(&to_os(&[
                "--system-bus",
                "/run/dbus/system_bus_socket",
                "--dictation-endpoint",
                "/run/user/1000/dictation-api",
                "--dictation-host-endpoint",
                "/Users/test/Library/Application Support/org.dictationapi.dictation-api/endpoint.json",
                "--dictation-session-bus",
                "/run/user/1000/bus",
                "--dictation-focus-socket",
                "/run/user/1000/dictation-focus.sock",
            ]))
            .unwrap(),
            CliMode::Serve {
                system_bus: PathBuf::from("/run/dbus/system_bus_socket"),
                helper_socket: None,
                cups_socket: None,
                dictation_endpoint: Some(PathBuf::from("/run/user/1000/dictation-api")),
                dictation_host_endpoint: Some(PathBuf::from(
                    "/Users/test/Library/Application Support/org.dictationapi.dictation-api/endpoint.json"
                )),
                dictation_session_bus: Some(PathBuf::from("/run/user/1000/bus")),
                dictation_focus_socket: Some(PathBuf::from("/run/user/1000/dictation-focus.sock")),
                container_socket: None,
                no_login1: false,
                upower_stub: true,
                services: EnabledServices::all(),
            }
        );

        assert_eq!(
            parse_args_from(&to_os(&[
                "--system-bus",
                "/run/dbus/system_bus_socket",
                "--no-login1",
            ]))
            .unwrap(),
            CliMode::Serve {
                system_bus: PathBuf::from("/run/dbus/system_bus_socket"),
                helper_socket: None,
                cups_socket: None,
                dictation_endpoint: None,
                dictation_host_endpoint: None,
                dictation_session_bus: None,
                dictation_focus_socket: None,
                container_socket: None,
                no_login1: true,
                upower_stub: false,
                services: EnabledServices::all(),
            }
        );

        assert_eq!(
            parse_args_from(&to_os(&[
                "--system-bus",
                "/run/dbus/system_bus_socket",
                "--no-login1",
                "--upower-stub",
            ]))
            .unwrap(),
            CliMode::Serve {
                system_bus: PathBuf::from("/run/dbus/system_bus_socket"),
                helper_socket: None,
                cups_socket: None,
                dictation_endpoint: None,
                dictation_host_endpoint: None,
                dictation_session_bus: None,
                dictation_focus_socket: None,
                container_socket: None,
                no_login1: true,
                upower_stub: true,
                services: EnabledServices::all(),
            }
        );

        assert_eq!(
            parse_args_from(&to_os(&[
                "--system-bus",
                "/run/dbus/system_bus_socket",
                "--no-upower-stub",
            ]))
            .unwrap(),
            CliMode::Serve {
                system_bus: PathBuf::from("/run/dbus/system_bus_socket"),
                helper_socket: None,
                cups_socket: None,
                dictation_endpoint: None,
                dictation_host_endpoint: None,
                dictation_session_bus: None,
                dictation_focus_socket: None,
                container_socket: None,
                no_login1: false,
                upower_stub: false,
                services: EnabledServices::all(),
            }
        );

        // Explicit --services allowlist enables only listed services.
        let mut expected_allow = EnabledServices::none();
        expected_allow.wifi = true;
        expected_allow.locale = true;
        expected_allow.timedate = true;
        assert_eq!(
            parse_args_from(&to_os(&[
                "--system-bus",
                "/run/dbus/system_bus_socket",
                "--services",
                "wifi,locale,timedate",
            ]))
            .unwrap(),
            CliMode::Serve {
                system_bus: PathBuf::from("/run/dbus/system_bus_socket"),
                helper_socket: None,
                cups_socket: None,
                dictation_endpoint: None,
                dictation_host_endpoint: None,
                dictation_session_bus: None,
                dictation_focus_socket: None,
                container_socket: None,
                no_login1: false,
                upower_stub: true,
                services: expected_allow,
            }
        );

        // --disable-services subtracts from all-enabled default.
        let mut expected_disable = EnabledServices::all();
        expected_disable.udisks2 = false;
        expected_disable.location = false;
        assert_eq!(
            parse_args_from(&to_os(&[
                "--system-bus",
                "/run/dbus/system_bus_socket",
                "--disable-services",
                "udisks2,geoclue2",
            ]))
            .unwrap(),
            CliMode::Serve {
                system_bus: PathBuf::from("/run/dbus/system_bus_socket"),
                helper_socket: None,
                cups_socket: None,
                dictation_endpoint: None,
                dictation_host_endpoint: None,
                dictation_session_bus: None,
                dictation_focus_socket: None,
                container_socket: None,
                no_login1: false,
                upower_stub: true,
                services: expected_disable,
            }
        );

        assert!(
            parse_args_from(&to_os(&[
                "--system-bus",
                "/run/dbus/system_bus_socket",
                "--services",
                "bogus_service",
            ]))
            .is_err()
        );
        assert!(
            parse_args_from(&to_os(&[
                "--print-dialog",
                "/tmp/job-1.pdf",
                "--services",
                "wifi",
            ]))
            .is_err()
        );

        assert_eq!(
            parse_args_from(&to_os(&["--print-dialog", "/tmp/job-1.pdf"])).unwrap(),
            CliMode::PrintDialog {
                path: PathBuf::from("/tmp/job-1.pdf"),
            }
        );

        assert!(
            parse_args_from(&to_os(&[
                "--print-dialog",
                "/tmp/job-1.pdf",
                "--upower-stub",
            ]))
            .is_err()
        );

        assert!(
            parse_args_from(&to_os(&[
                "--print-dialog",
                "/tmp/job-1.pdf",
                "--system-bus",
                "/run/dbus/system_bus_socket",
            ]))
            .is_err()
        );
    }

    fn recv_frame_with_fds(
        socket: &UnixStream,
        max_fds: usize,
    ) -> io::Result<(Vec<u8>, Vec<std::os::fd::OwnedFd>)> {
        let mut buf = vec![0u8; 4096];
        let (n, fds) = wc_unix_ipc::recv_with_fds(socket.as_fd(), &mut buf, max_fds)?;
        buf.truncate(n);
        if buf.len() < 16 {
            let mut rest = vec![0u8; 16 - buf.len()];
            (&*socket).read_exact(&mut rest)?;
            buf.extend_from_slice(&rest);
        }
        let word = match buf[0] {
            b'l' => u32::from_le_bytes,
            b'B' => u32::from_be_bytes,
            _ => return Err(io::ErrorKind::InvalidData.into()),
        };
        let body_len = word(buf[4..8].try_into().unwrap()) as usize;
        let fields_len = word(buf[12..16].try_into().unwrap()) as usize;
        let total = 16 + fields_len.next_multiple_of(8) + body_len;
        if buf.len() < total {
            let mut rest = vec![0u8; total - buf.len()];
            (&*socket).read_exact(&mut rest)?;
            buf.extend_from_slice(&rest);
        }
        Ok((buf, fds))
    }

    #[test]
    fn login1_inhibit_passes_scm_rights_fd_and_auto_releases_on_close() -> io::Result<()> {
        let (mut login1_client, login1_server) = UnixStream::pair()?;
        login1_client.set_read_timeout(Some(Duration::from_secs(3)))?;
        let sleep_backend = Arc::new(br::sleep::MockSleepInhibitBackend::new());
        let sleep_bg = Arc::clone(&sleep_backend);

        let worker = thread::spawn(move || {
            serve(
                None,
                None,
                None,
                None,
                Some(login1_server),
                None,
                None,
                None,
                None,
                Arc::new(nm::MockWifiBackend::with_sample_environment()),
                Arc::new(bt::MockBluetoothBackend::with_sample_devices()),
                Arc::new(fp::MockFingerprintBackend::new_touch_id()),
                Arc::new(loc::MockLocationBackend::with_sample_fix()),
                Arc::new(br::MockBrightnessBackend::default()),
                sleep_bg,
                Arc::new(br::MockAppleHardwareBackend::new()),
            )
        });

        let mut inh_w = br::DbusWriter::new_le();
        inh_w.put_str("sleep:idle");
        inh_w.put_str("PowerDevil");
        inh_w.put_str("User toggled keep awake");
        inh_w.put_str("block");
        let inh_call = br::DbusMessage::method_call(
            50,
            br::LOGIN1_MANAGER_PATH,
            br::LOGIN1_MANAGER_IFACE,
            "Inhibit",
            Some("ssss"),
            inh_w.finish(),
        );
        login1_client.write_all(&inh_call.encode())?;

        // Receive MethodReturn with SCM_RIGHTS FD + subsequent PropertiesChanged signal.
        let (raw_reply, mut fds) = recv_frame_with_fds(&login1_client, 4)?;
        let reply = br::DbusMessage::decode(&raw_reply)?;
        assert_eq!(reply.msg_type, br::MSG_TYPE_METHOD_RETURN);
        assert_eq!(reply.reply_serial, Some(50));
        assert_eq!(reply.signature.as_deref(), Some("h"));
        assert_eq!(fds.len(), 1);
        assert_eq!(
            br::DbusReader::new(&reply.body, reply.endian).get_u32()?,
            0
        );

        let total_first = 16
            + (u32::from_le_bytes(raw_reply[12..16].try_into().unwrap()) as usize)
                .next_multiple_of(8)
            + (u32::from_le_bytes(raw_reply[4..8].try_into().unwrap()) as usize);
        let sig_bytes = if raw_reply.len() > total_first {
            raw_reply[total_first..].to_vec()
        } else {
            frame(&login1_client)?
        };
        let props_sig = br::DbusMessage::decode(&sig_bytes)?;
        assert_eq!(props_sig.msg_type, br::MSG_TYPE_SIGNAL);
        assert_eq!(props_sig.member.as_deref(), Some("PropertiesChanged"));
        assert!(sleep_backend.has_active(br::sleep::SleepInhibitKind::SystemSleep));
        assert!(sleep_backend.has_active(br::sleep::SleepInhibitKind::DisplayIdle));

        // Dropping the received write-end FD wakes poll_fds via POLLHUP and releases both assertions.
        drop(fds.pop());
        let release_sig = br::DbusMessage::decode(&frame(&login1_client)?)?;
        assert_eq!(release_sig.msg_type, br::MSG_TYPE_SIGNAL);
        assert_eq!(release_sig.member.as_deref(), Some("PropertiesChanged"));
        assert_eq!(sleep_backend.active_count(), 0);

        drop(login1_client);
        worker.join().unwrap()
    }

    #[test]
    fn gnome_no_login1_mirror_tracks_properties_changed_and_releases_on_exit() -> io::Result<()> {
        let (mut mirror_client, mirror_server) = UnixStream::pair()?;
        mirror_client.set_read_timeout(Some(Duration::from_secs(3)))?;
        let sleep_backend = Arc::new(br::sleep::MockSleepInhibitBackend::new());
        let sleep_bg = Arc::clone(&sleep_backend);

        let worker = thread::spawn(move || {
            serve(
                None,
                None,
                None,
                None,
                None,
                Some((mirror_server, "sleep".to_string())),
                None,
                None,
                None,
                Arc::new(nm::MockWifiBackend::with_sample_environment()),
                Arc::new(bt::MockBluetoothBackend::with_sample_devices()),
                Arc::new(fp::MockFingerprintBackend::new_touch_id()),
                Arc::new(loc::MockLocationBackend::with_sample_fix()),
                Arc::new(br::MockBrightnessBackend::default()),
                sleep_bg,
                Arc::new(br::MockAppleHardwareBackend::new()),
            )
        });

        // Initial "sleep" state should acquire SystemSleep on startup.
        for _ in 0..50 {
            if sleep_backend.has_active(br::sleep::SleepInhibitKind::SystemSleep) {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert!(sleep_backend.has_active(br::sleep::SleepInhibitKind::SystemSleep));
        assert!(!sleep_backend.has_active(br::sleep::SleepInhibitKind::DisplayIdle));

        // Send PropertiesChanged("sleep:idle") -> both assertions active.
        let sig = br::sleep::build_inhibited_properties_changed_signal(
            1,
            Some("sleep:idle"),
            None,
        );
        mirror_client.write_all(&sig.encode())?;
        for _ in 0..50 {
            if sleep_backend.has_active(br::sleep::SleepInhibitKind::DisplayIdle) {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(sleep_backend.active_count(), 2);

        // Disconnect mirror socket -> serve exits and Drop releases all held assertions.
        drop(mirror_client);
        worker.join().unwrap()?;
        assert_eq!(sleep_backend.active_count(), 0);
        Ok(())
    }

    #[test]
    fn upower_and_udisks2_stubs_answer_solid_queries_cleanly() -> io::Result<()> {
        let (mut upower_client, upower_server) = UnixStream::pair()?;
        let (mut udisks2_client, udisks2_server) = UnixStream::pair()?;
        for socket in [&upower_client, &udisks2_client] {
            socket.set_read_timeout(Some(Duration::from_secs(3)))?;
        }
        let worker = thread::spawn(move || {
            serve(
                None,
                None,
                None,
                None,
                None,
                None,
                Some(upower_server),
                Some(udisks2_server),
                None,
                Arc::new(nm::MockWifiBackend::with_sample_environment()),
                Arc::new(bt::MockBluetoothBackend::with_sample_devices()),
                Arc::new(fp::MockFingerprintBackend::new_touch_id()),
                Arc::new(loc::MockLocationBackend::with_sample_fix()),
                Arc::new(br::MockBrightnessBackend::default()),
                Arc::new(br::sleep::MockSleepInhibitBackend::new()),
                Arc::new(br::MockAppleHardwareBackend::new()),
            )
        });

        let enum_call = nm::DbusMessage::method_call(
            1,
            UPOWER_PATH,
            UPOWER_IFACE,
            "EnumerateDevices",
            None,
            vec![],
        );
        upower_client.write_all(&enum_call.encode())?;
        let enum_reply = nm::DbusMessage::decode(&frame(&upower_client)?)?;
        assert_eq!(enum_reply.msg_type, nm::MSG_TYPE_METHOD_RETURN);
        assert_eq!(enum_reply.signature.as_deref(), Some("ao"));
        let devs = nm::DbusReader::new(&enum_reply.body, enum_reply.endian)
            .read_array(4, |r| r.get_str())?;
        assert!(devs.is_empty());

        let disp_call = nm::DbusMessage::method_call(
            2,
            UPOWER_PATH,
            UPOWER_IFACE,
            "GetDisplayDevice",
            None,
            vec![],
        );
        upower_client.write_all(&disp_call.encode())?;
        let disp_reply = nm::DbusMessage::decode(&frame(&upower_client)?)?;
        assert_eq!(disp_reply.msg_type, nm::MSG_TYPE_METHOD_RETURN);
        assert_eq!(disp_reply.signature.as_deref(), Some("o"));
        let disp_path = nm::DbusReader::new(&disp_reply.body, disp_reply.endian).get_str()?;
        assert_eq!(disp_path, UPOWER_DISPLAY_DEVICE_PATH);

        let mut get_prop = nm::DbusWriter::new_le();
        get_prop.put_str(UPOWER_IFACE);
        get_prop.put_str("OnBattery");
        let prop_call = nm::DbusMessage::method_call(
            3,
            UPOWER_PATH,
            nm::DBUS_PROPS_IFACE,
            "Get",
            Some("ss"),
            get_prop.finish(),
        );
        upower_client.write_all(&prop_call.encode())?;
        let prop_reply = nm::DbusMessage::decode(&frame(&upower_client)?)?;
        assert_eq!(prop_reply.msg_type, nm::MSG_TYPE_METHOD_RETURN);
        let mut pr = nm::DbusReader::new(&prop_reply.body, prop_reply.endian);
        assert_eq!(pr.get_sig()?, "b");
        assert!(!pr.get_bool()?);

        let udisks_call = nm::DbusMessage::method_call(
            4,
            udisks::UDISKS2_PATH,
            bt::DBUS_OBJMGR_IFACE,
            "GetManagedObjects",
            None,
            vec![],
        );
        udisks2_client.write_all(&udisks_call.encode())?;
        let udisks_reply = nm::DbusMessage::decode(&frame(&udisks2_client)?)?;
        assert_eq!(udisks_reply.msg_type, nm::MSG_TYPE_METHOD_RETURN);
        assert_eq!(udisks_reply.signature.as_deref(), Some("a{oa{sa{sv}}}"));
        assert!(
            nm::DbusReader::new(&udisks_reply.body, udisks_reply.endian).get_u32()? > 0
        );

        drop(udisks2_client);
        worker.join().unwrap()
    }

    #[test]
    fn hardware_display_and_upower_kbd_backlight_roundtrip() -> io::Result<()> {
        let (mut upower_client, upower_server) = UnixStream::pair()?;
        let (mut hw_client, hw_server) = UnixStream::pair()?;
        for socket in [&upower_client, &hw_client] {
            socket.set_read_timeout(Some(Duration::from_secs(3)))?;
        }
        let hw_backend = Arc::new(br::MockAppleHardwareBackend::new().with_sole_wm(true));
        let hw_bg = Arc::clone(&hw_backend);
        let worker = thread::spawn(move || {
            serve(
                None,
                None,
                None,
                None,
                None,
                None,
                Some(upower_server),
                None,
                Some(hw_server),
                Arc::new(nm::MockWifiBackend::with_sample_environment()),
                Arc::new(bt::MockBluetoothBackend::with_sample_devices()),
                Arc::new(fp::MockFingerprintBackend::new_touch_id()),
                Arc::new(loc::MockLocationBackend::with_sample_fix()),
                Arc::new(br::MockBrightnessBackend::default()),
                Arc::new(br::sleep::MockSleepInhibitBackend::new()),
                hw_bg,
            )
        });

        // 1. UPower.KbdBacklight GetMaxBrightness() -> 100 and GetBrightness() -> 40
        let max_call = nm::DbusMessage::method_call(
            1,
            UPOWER_KBD_BACKLIGHT_PATH,
            UPOWER_KBD_BACKLIGHT_IFACE,
            "GetMaxBrightness",
            None,
            vec![],
        );
        upower_client.write_all(&max_call.encode())?;
        let max_reply = nm::DbusMessage::decode(&frame(&upower_client)?)?;
        assert_eq!(max_reply.msg_type, nm::MSG_TYPE_METHOD_RETURN);
        assert_eq!(max_reply.signature.as_deref(), Some("i"));
        assert_eq!(
            nm::DbusReader::new(&max_reply.body, max_reply.endian).get_u32()? as i32,
            br::KBD_BACKLIGHT_MAX_STEPS
        );

        let get_call = nm::DbusMessage::method_call(
            2,
            UPOWER_KBD_BACKLIGHT_PATH,
            UPOWER_KBD_BACKLIGHT_IFACE,
            "GetBrightness",
            None,
            vec![],
        );
        upower_client.write_all(&get_call.encode())?;
        let get_reply = nm::DbusMessage::decode(&frame(&upower_client)?)?;
        assert_eq!(
            nm::DbusReader::new(&get_reply.body, get_reply.endian).get_u32()? as i32,
            40
        );

        // 2. UPower.KbdBacklight SetBrightness(85) updates shared backend and emits signals
        let mut set_w = nm::DbusWriter::new_le();
        set_w.put_u32(85u32);
        let set_call = nm::DbusMessage::method_call(
            3,
            UPOWER_KBD_BACKLIGHT_PATH,
            UPOWER_KBD_BACKLIGHT_IFACE,
            "SetBrightness",
            Some("i"),
            set_w.finish(),
        );
        upower_client.write_all(&set_call.encode())?;
        let set_reply = nm::DbusMessage::decode(&frame(&upower_client)?)?;
        assert_eq!(set_reply.msg_type, nm::MSG_TYPE_METHOD_RETURN);
        let sig1 = nm::DbusMessage::decode(&frame(&upower_client)?)?;
        assert_eq!(sig1.msg_type, nm::MSG_TYPE_SIGNAL);
        assert_eq!(sig1.member.as_deref(), Some("BrightnessChanged"));
        assert_eq!(
            nm::DbusReader::new(&sig1.body, sig1.endian).get_u32()? as i32,
            85
        );
        let sig2 = nm::DbusMessage::decode(&frame(&upower_client)?)?;
        assert_eq!(sig2.msg_type, nm::MSG_TYPE_SIGNAL);
        assert_eq!(sig2.member.as_deref(), Some("BrightnessChangedWithSource"));

        // 3. org.waycompose.Hardware.Display reflects updated 0.85 keyboard backlight
        let caps_call = nm::DbusMessage::method_call(
            4,
            br::HARDWARE_DBUS_PATH,
            br::HARDWARE_DISPLAY_IFACE,
            "GetHardwareCapabilities",
            None,
            vec![],
        );
        hw_client.write_all(&caps_call.encode())?;
        let caps_reply = nm::DbusMessage::decode(&frame(&hw_client)?)?;
        let caps_json = nm::DbusReader::new(&caps_reply.body, caps_reply.endian).get_str()?;
        assert!(
            caps_json.contains("\"kbd_backlight_level\":0.8500"),
            "unexpected caps json: {caps_json}"
        );
        assert!(caps_json.contains("\"display_config_scope\":\"permanent\""));

        // 4. SetNightShift via org.waycompose.Hardware.Display
        let mut ns_w = nm::DbusWriter::new_le();
        ns_w.put_bool(true);
        ns_w.put_f64(0.65);
        let ns_call = nm::DbusMessage::method_call(
            5,
            br::HARDWARE_DBUS_PATH,
            br::HARDWARE_DISPLAY_IFACE,
            "SetNightShift",
            Some("bd"),
            ns_w.finish(),
        );
        hw_client.write_all(&ns_call.encode())?;
        let ns_reply = nm::DbusMessage::decode(&frame(&hw_client)?)?;
        assert_eq!(ns_reply.msg_type, nm::MSG_TYPE_METHOD_RETURN);
        assert!(nm::DbusReader::new(&ns_reply.body, ns_reply.endian).get_bool()?);
        let ns_sig = nm::DbusMessage::decode(&frame(&hw_client)?)?;
        assert_eq!(ns_sig.member.as_deref(), Some("PropertiesChanged"));

        drop(hw_client);
        worker.join().unwrap()
    }

    #[test]
    fn upower_kbd_backlight_unavailable_returns_not_supported() -> io::Result<()> {
        let (mut upower_client, upower_server) = UnixStream::pair()?;
        upower_client.set_read_timeout(Some(Duration::from_secs(3)))?;
        let worker = thread::spawn(move || {
            serve(
                None,
                None,
                None,
                None,
                None,
                None,
                Some(upower_server),
                None,
                None,
                Arc::new(nm::MockWifiBackend::with_sample_environment()),
                Arc::new(bt::MockBluetoothBackend::with_sample_devices()),
                Arc::new(fp::MockFingerprintBackend::new_touch_id()),
                Arc::new(loc::MockLocationBackend::with_sample_fix()),
                Arc::new(br::MockBrightnessBackend::default()),
                Arc::new(br::sleep::MockSleepInhibitBackend::new()),
                Arc::new(br::MockAppleHardwareBackend::unavailable()),
            )
        });

        let intro_call = nm::DbusMessage::method_call(
            1,
            UPOWER_PATH,
            nm::DBUS_INTROSPECT_IFACE,
            "Introspect",
            None,
            vec![],
        );
        upower_client.write_all(&intro_call.encode())?;
        let intro_reply = nm::DbusMessage::decode(&frame(&upower_client)?)?;
        let xml = nm::DbusReader::new(&intro_reply.body, intro_reply.endian).get_str()?;
        assert!(!xml.contains("KbdBacklight"));

        let get_call = nm::DbusMessage::method_call(
            2,
            UPOWER_KBD_BACKLIGHT_PATH,
            UPOWER_KBD_BACKLIGHT_IFACE,
            "GetBrightness",
            None,
            vec![],
        );
        upower_client.write_all(&get_call.encode())?;
        let get_reply = nm::DbusMessage::decode(&frame(&upower_client)?)?;
        assert_eq!(get_reply.msg_type, nm::MSG_TYPE_ERROR);
        assert_eq!(
            get_reply.error_name.as_deref(),
            Some("org.freedesktop.DBus.Error.NotSupported")
        );

        drop(upower_client);
        worker.join().unwrap()
    }

    #[test]
    fn serve_dispatches_locale1_and_timedate1_on_separate_bus_sockets() -> io::Result<()> {
        let (mut locale_client, locale_server) = UnixStream::pair()?;
        let (mut td_client, td_server) = UnixStream::pair()?;
        locale_client.set_read_timeout(Some(Duration::from_secs(3)))?;
        td_client.set_read_timeout(Some(Duration::from_secs(3)))?;

        let worker = thread::spawn(move || {
            serve_with_locale_timedate(
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                Some(locale_server),
                Some(td_server),
                Arc::new(nm::MockWifiBackend::with_sample_environment()),
                Arc::new(bt::MockBluetoothBackend::with_sample_devices()),
                Arc::new(fp::MockFingerprintBackend::new_touch_id()),
                Arc::new(loc::MockLocationBackend::with_sample_fix()),
                Arc::new(br::MockBrightnessBackend::default()),
                Arc::new(br::sleep::MockSleepInhibitBackend::new()),
                Arc::new(br::MockAppleHardwareBackend::new()),
            )
        });

        let mut loc_w = nm::DbusWriter::new_le();
        loc_w.put_str(lt::LOCALE1_IFACE);
        loc_w.put_str("X11Layout");
        let loc_call = nm::DbusMessage::method_call(
            1,
            lt::LOCALE1_PATH,
            nm::DBUS_PROPS_IFACE,
            "Get",
            Some("ss"),
            loc_w.finish(),
        );
        locale_client.write_all(&loc_call.encode())?;
        let loc_reply = nm::DbusMessage::decode(&frame(&locale_client)?)?;
        assert_eq!(loc_reply.msg_type, nm::MSG_TYPE_METHOD_RETURN);
        assert_eq!(
            nm::DbusReader::new(&loc_reply.body, loc_reply.endian).get_variant()?,
            nm::DbusVal::Str("us".to_string())
        );

        let mut td_w = nm::DbusWriter::new_le();
        td_w.put_str(lt::TIMEDATE1_IFACE);
        td_w.put_str("NTP");
        let td_call = nm::DbusMessage::method_call(
            2,
            lt::TIMEDATE1_PATH,
            nm::DBUS_PROPS_IFACE,
            "Get",
            Some("ss"),
            td_w.finish(),
        );
        td_client.write_all(&td_call.encode())?;
        let td_reply = nm::DbusMessage::decode(&frame(&td_client)?)?;
        assert_eq!(td_reply.msg_type, nm::MSG_TYPE_METHOD_RETURN);
        assert_eq!(
            nm::DbusReader::new(&td_reply.body, td_reply.endian).get_variant()?,
            nm::DbusVal::Bool(true)
        );

        drop(locale_client);
        drop(td_client);
        worker.join().unwrap()
    }

    #[test]
    fn serve_dispatches_udisks2_managed_objects_and_properties() -> io::Result<()> {
        let (mut udisks_client, udisks_server) = UnixStream::pair()?;
        udisks_client.set_read_timeout(Some(Duration::from_secs(3)))?;

        let worker = thread::spawn(move || {
            serve(
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                Some(udisks_server),
                None,
                Arc::new(nm::MockWifiBackend::with_sample_environment()),
                Arc::new(bt::MockBluetoothBackend::with_sample_devices()),
                Arc::new(fp::MockFingerprintBackend::new_touch_id()),
                Arc::new(loc::MockLocationBackend::with_sample_fix()),
                Arc::new(br::MockBrightnessBackend::default()),
                Arc::new(br::sleep::MockSleepInhibitBackend::new()),
                Arc::new(br::MockAppleHardwareBackend::new()),
            )
        });

        let call = nm::DbusMessage::method_call(
            1,
            udisks::UDISKS2_PATH,
            bt::DBUS_OBJMGR_IFACE,
            "GetManagedObjects",
            None,
            Vec::new(),
        );
        udisks_client.write_all(&call.encode())?;
        let reply = nm::DbusMessage::decode(&frame(&udisks_client)?)?;
        assert_eq!(reply.msg_type, nm::MSG_TYPE_METHOD_RETURN);
        assert_eq!(reply.signature.as_deref(), Some("a{oa{sa{sv}}}"));
        for needle in [
            udisks::DEFAULT_DRIVE_PATH,
            udisks::DEFAULT_BLOCK_PATH,
            "Apple Fabric SSD",
            "Macintosh HD",
            "/dev/disk0s1\0",
        ] {
            assert!(
                reply
                    .body
                    .windows(needle.len())
                    .any(|w| w == needle.as_bytes()),
                "UDisks2 GetManagedObjects missing {needle:?}"
            );
        }

        // Manager.ResolveDevice resolves `/dev/disk0s1` cleanly instead of UnknownMethod.
        let mut rd_w = nm::DbusWriter::new_le();
        rd_w.put_array(8, |w| {
            w.put_dict_entry_sv("path", |w| w.put_variant_str("/dev/disk0s1"));
        });
        rd_w.put_array(8, |_| {});
        let rd_call = nm::DbusMessage::method_call(
            2,
            udisks::UDISKS2_MANAGER_PATH,
            udisks::UDISKS2_MANAGER_IFACE,
            "ResolveDevice",
            Some("a{sv}a{sv}"),
            rd_w.finish(),
        );
        udisks_client.write_all(&rd_call.encode())?;
        let rd_reply = nm::DbusMessage::decode(&frame(&udisks_client)?)?;
        assert_eq!(rd_reply.msg_type, nm::MSG_TYPE_METHOD_RETURN);
        assert_eq!(rd_reply.signature.as_deref(), Some("ao"));
        assert!(
            rd_reply
                .body
                .windows(udisks::DEFAULT_BLOCK_PATH.len())
                .any(|w| w == udisks::DEFAULT_BLOCK_PATH.as_bytes()),
            "ResolveDevice did not return default block path"
        );

        // Manager.SupportedEncryptionTypes returns empty string array variant.
        let mut prop_w = nm::DbusWriter::new_le();
        prop_w.put_str(udisks::UDISKS2_MANAGER_IFACE);
        prop_w.put_str("SupportedEncryptionTypes");
        let prop_call = nm::DbusMessage::method_call(
            3,
            udisks::UDISKS2_MANAGER_PATH,
            nm::DBUS_PROPS_IFACE,
            "Get",
            Some("ss"),
            prop_w.finish(),
        );
        udisks_client.write_all(&prop_call.encode())?;
        let prop_reply = nm::DbusMessage::decode(&frame(&udisks_client)?)?;
        assert_eq!(prop_reply.msg_type, nm::MSG_TYPE_METHOD_RETURN);
        assert_eq!(prop_reply.signature.as_deref(), Some("v"));

        drop(udisks_client);
        worker.join().unwrap()
    }

    #[test]
    fn macos_app_cgroup_sync_creates_and_removes_app_slice_scopes() {
        let tmp = std::env::temp_dir().join(format!(
            "wc-hw-dbus-macapps-cg-{}.sock",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&tmp);
        let daemon = wc_hl_container::daemon::ContainerDaemon::spawn(
            "macapps-sync".to_string(),
            tmp.clone(),
        )
        .unwrap();
        // SAFETY: `getuid()` has no preconditions.
        let uid = unsafe { libc::getuid() };

        let mut client = ContainerClient::connect(&tmp).unwrap();
        let mut tracked = BTreeMap::new();

        // Waycompose helper bundles are filtered out.
        sync_macos_app_cgroup_add(&mut client, uid, 111, "org.waycompose.hardware-helper", &mut tracked);
        assert!(tracked.is_empty());

        // Regular macOS app creates scope under app.slice and populates /proc/<900000+pid>.
        sync_macos_app_cgroup_add(&mut client, uid, 4242, "com.apple.Safari", &mut tracked);
        assert_eq!(tracked.len(), 1);
        let vpid = ns::MACOS_PROC_VPID_BASE + 4242;
        let cg = String::from_utf8(client.proc_read(1, &format!("/proc/{vpid}/cgroup")).unwrap())
            .unwrap();
        assert!(cg.contains("app-macos-macos\\x2dcom.apple.Safari-4242.scope"));

        sync_macos_app_cgroup_remove(&mut client, 4242, &mut tracked);
        assert!(tracked.is_empty());
        assert!(client.proc_read(1, &format!("/proc/{vpid}/cgroup")).is_err());

        drop(client);
        drop(daemon);
        let _ = std::fs::remove_file(&tmp);
    }

    #[test]
    fn hardware_power_dbus_interface_enforces_policy_and_delegates_to_backend() {
        let mock_power = Arc::new(br::sleep::MockHostPowerBackend::new());
        let mut disabled = HostPowerDbusHandler::new(br::sleep::HostPowerDispatcher::new(
            br::sleep::HostPowerPolicy::disabled(),
            mock_power.clone(),
        ));

        let get_policy = nm::DbusMessage::method_call(
            1,
            br::HARDWARE_DBUS_PATH,
            HARDWARE_POWER_IFACE,
            "GetPolicy",
            None,
            Vec::new(),
        );
        let raw_reply = disabled
            .try_handle_raw(&get_policy.encode())
            .unwrap()
            .expect("handled by power handler");
        let reply = nm::DbusMessage::decode(&raw_reply[0]).unwrap();
        assert_eq!(reply.msg_type, nm::MSG_TYPE_METHOD_RETURN);
        assert!(
            !nm::DbusReader::new(&reply.body, reply.endian)
                .get_bool()
                .unwrap()
        );

        let mut exec_w = nm::DbusWriter::new_le();
        exec_w.put_str("poweroff.target");
        let exec_call = nm::DbusMessage::method_call(
            2,
            br::HARDWARE_DBUS_PATH,
            HARDWARE_POWER_IFACE,
            "Execute",
            Some("s"),
            exec_w.finish(),
        );
        let raw_err = disabled
            .try_handle_raw(&exec_call.encode())
            .unwrap()
            .expect("handled by power handler");
        let err_reply = nm::DbusMessage::decode(&raw_err[0]).unwrap();
        assert_eq!(err_reply.msg_type, nm::MSG_TYPE_ERROR);
        assert_eq!(
            err_reply.error_name.as_deref(),
            Some(SYSTEMD1_ERR_ACCESS_DENIED)
        );
        assert!(mock_power.executed_actions().is_empty());

        let mut enabled = HostPowerDbusHandler::new(br::sleep::HostPowerDispatcher::new(
            br::sleep::HostPowerPolicy::enabled(),
            mock_power.clone(),
        ));
        let raw_ok = enabled
            .try_handle_raw(&exec_call.encode())
            .unwrap()
            .expect("handled by power handler");
        let ok_reply = nm::DbusMessage::decode(&raw_ok[0]).unwrap();
        assert_eq!(ok_reply.msg_type, nm::MSG_TYPE_METHOD_RETURN);
        assert_eq!(
            mock_power.executed_actions(),
            vec![br::sleep::HostPowerAction::PowerOff]
        );

        // Non-Power interface calls fall through cleanly to HardwareDisplayService.
        let display_call = nm::DbusMessage::method_call(
            3,
            br::HARDWARE_DBUS_PATH,
            br::HARDWARE_DISPLAY_IFACE,
            "GetState",
            None,
            Vec::new(),
        );
        assert!(
            enabled
                .try_handle_raw(&display_call.encode())
                .unwrap()
                .is_none()
        );
    }

    struct SlowGateWifiBackend {
        inner: nm::MockWifiBackend,
        gate: Mutex<Option<mpsc::Receiver<()>>>,
    }

    impl nm::WifiBackend for SlowGateWifiBackend {
        fn snapshot(&self) -> nm::WifiState {
            if let Some(rx) = self.gate.lock().unwrap().take() {
                let _ = rx.recv_timeout(Duration::from_secs(5));
            }
            self.inner.snapshot()
        }

        fn request_scan(&self) -> Result<Vec<nm::AccessPointInfo>, nm::WifiError> {
            self.inner.request_scan()
        }

        fn set_wireless_enabled(&self, enabled: bool) -> Result<bool, nm::WifiError> {
            self.inner.set_wireless_enabled(enabled)
        }

        fn associate(
            &self,
            ssid: &str,
            password: Option<&str>,
        ) -> Result<nm::WifiState, nm::WifiError> {
            self.inner.associate(ssid, password)
        }

        fn disassociate(&self) -> Result<nm::WifiState, nm::WifiError> {
            self.inner.disassociate()
        }

        fn saved_profiles(&self) -> Vec<nm::SavedProfile> {
            self.inner.saved_profiles()
        }

        fn check_connectivity(&self) -> nm::NetworkConnectivity {
            self.inner.check_connectivity()
        }

        fn start_observing(
            &self,
            tx: mpsc::Sender<nm::WifiEvent>,
        ) -> Result<nm::WifiObserverGuard, nm::WifiError> {
            self.inner.start_observing(tx)
        }
    }

    struct SlowGateBtBackend {
        inner: bt::MockBluetoothBackend,
        gate: Mutex<Option<mpsc::Receiver<()>>>,
    }

    impl bt::BluetoothBackend for SlowGateBtBackend {
        fn snapshot(&self) -> bt::BtSnapshot {
            if let Some(rx) = self.gate.lock().unwrap().take() {
                let _ = rx.recv_timeout(Duration::from_secs(5));
            }
            self.inner.snapshot()
        }

        fn set_powered(&self, powered: bool) -> Result<bool, bt::BtError> {
            self.inner.set_powered(powered)
        }

        fn start_discovery(&self) -> Result<(), bt::BtError> {
            self.inner.start_discovery()
        }

        fn stop_discovery(&self) -> Result<(), bt::BtError> {
            self.inner.stop_discovery()
        }

        fn pair_device(&self, address: &str) -> Result<bt::BtDeviceInfo, bt::BtError> {
            self.inner.pair_device(address)
        }

        fn remove_device(&self, address: &str) -> Result<(), bt::BtError> {
            self.inner.remove_device(address)
        }

        fn connect_device(&self, address: &str) -> Result<bt::BtDeviceInfo, bt::BtError> {
            self.inner.connect_device(address)
        }

        fn disconnect_device(&self, address: &str) -> Result<bt::BtDeviceInfo, bt::BtError> {
            self.inner.disconnect_device(address)
        }

        fn set_trusted(
            &self,
            address: &str,
            trusted: bool,
        ) -> Result<bt::BtDeviceInfo, bt::BtError> {
            self.inner.set_trusted(address, trusted)
        }

        fn set_alias(&self, address: &str, alias: &str) -> Result<bt::BtDeviceInfo, bt::BtError> {
            self.inner.set_alias(address, alias)
        }

        fn start_observing(
            &self,
            tx: mpsc::Sender<bt::BtEvent>,
        ) -> Result<bt::BtObserverGuard, bt::BtError> {
            self.inner.start_observing(tx)
        }
    }

    #[test]
    fn slow_wifi_and_bt_sidecar_snapshots_do_not_block_dbus_startup() -> io::Result<()> {
        let (mut wifi_client, wifi_server) = UnixStream::pair()?;
        let (mut bt_client, bt_server) = UnixStream::pair()?;
        wifi_client.set_read_timeout(Some(Duration::from_secs(3)))?;
        bt_client.set_read_timeout(Some(Duration::from_secs(3)))?;

        let (wifi_release_tx, wifi_release_rx) = mpsc::channel();
        let (bt_release_tx, bt_release_rx) = mpsc::channel();

        let slow_wifi = Arc::new(SlowGateWifiBackend {
            inner: nm::MockWifiBackend::with_sample_environment(),
            gate: Mutex::new(Some(wifi_release_rx)),
        });
        let slow_bt = Arc::new(SlowGateBtBackend {
            inner: bt::MockBluetoothBackend::with_sample_devices(),
            gate: Mutex::new(Some(bt_release_rx)),
        });

        let started = Instant::now();
        let worker = thread::spawn(move || {
            serve_with_locale_timedate(
                Some(wifi_server),
                Some(bt_server),
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                None,
                slow_wifi,
                slow_bt,
                Arc::new(fp::MockFingerprintBackend::new_touch_id()),
                Arc::new(loc::MockLocationBackend::with_sample_fix()),
                Arc::new(br::MockBrightnessBackend::default()),
                Arc::new(br::sleep::MockSleepInhibitBackend::new()),
                Arc::new(br::MockAppleHardwareBackend::new()),
            )
        });

        // While BOTH sidecar backends are completely blocked on their gates,
        // NetworkManager Properties.GetAll + Introspect and BlueZ
        // GetManagedObjects must answer immediately without stalling!
        let mut get_all_args = nm::DbusWriter::new_le();
        get_all_args.put_str(nm::NM_IFACE);
        let nm_get_all = nm::DbusMessage::method_call(
            101,
            nm::NM_PATH,
            nm::DBUS_PROPS_IFACE,
            "GetAll",
            Some("s"),
            get_all_args.finish(),
        );
        wifi_client.write_all(&nm_get_all.encode())?;
        let nm_reply = nm::DbusMessage::decode(&frame(&wifi_client)?)?;
        assert_eq!(nm_reply.msg_type, nm::MSG_TYPE_METHOD_RETURN);
        assert_eq!(nm_reply.reply_serial, Some(101));

        let bt_get_objs = bt::DbusMessage::method_call(
            102,
            "/",
            bt::DBUS_OBJMGR_IFACE,
            "GetManagedObjects",
            None,
            Vec::new(),
        );
        bt_client.write_all(&bt_get_objs.encode())?;
        let bt_reply = bt::DbusMessage::decode(&frame(&bt_client)?)?;
        assert_eq!(bt_reply.msg_type, bt::MSG_TYPE_METHOD_RETURN);
        assert_eq!(bt_reply.reply_serial, Some(102));

        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_millis(250),
            "serve_with_locale_timedate blocked on slow sidecar snapshots: elapsed={elapsed:?}"
        );

        // Now release both slow snapshots and verify async signals + updated state arrive.
        wifi_release_tx.send(()).unwrap();
        bt_release_tx.send(()).unwrap();

        let mut saw_wifi_signal = false;
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            let msg = nm::DbusMessage::decode(&frame(&wifi_client)?)?;
            if msg.msg_type == nm::MSG_TYPE_SIGNAL {
                saw_wifi_signal = true;
                break;
            }
        }
        assert!(
            saw_wifi_signal,
            "releasing slow Wi-Fi snapshot should emit async D-Bus signal"
        );

        let mut saw_bt_interfaces_added = false;
        while Instant::now() < deadline {
            let msg = bt::DbusMessage::decode(&frame(&bt_client)?)?;
            if msg.msg_type == bt::MSG_TYPE_SIGNAL
                && msg.member.as_deref() == Some("InterfacesAdded")
            {
                saw_bt_interfaces_added = true;
                break;
            }
        }
        assert!(
            saw_bt_interfaces_added,
            "releasing slow BT snapshot should emit InterfacesAdded signal"
        );

        drop(wifi_client);
        drop(bt_client);
        worker.join().unwrap()
    }
}
