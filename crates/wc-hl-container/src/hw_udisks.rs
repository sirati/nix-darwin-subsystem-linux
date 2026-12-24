//! Read-only `org.freedesktop.UDisks2` D-Bus service for Linux guest desktop
//! environments (KDE Solid, `ksystemstats_plugin_disk.so`, GNOME Disks/Files).
//!
//! Strictly on-demand with zero background threads or polling timers (0% idle CPU).
//! Mutating methods (`Mount`, `Unmount`, `PowerOff`, `Eject`, `Format`, etc.)
//! are rejected with `org.freedesktop.UDisks2.Error.NotAuthorized`.

#[cfg(target_os = "macos")]
use std::collections::BTreeSet;
use std::io;
use std::sync::Arc;

use crate::hw_bluetooth::DBUS_OBJMGR_IFACE;
use crate::hw_wifi::{
    DBUS_INTROSPECT_IFACE, DBUS_PEER_IFACE, DBUS_PROPS_IFACE, DbusEndian, DbusMessage, DbusReader,
    DbusWriter, MSG_TYPE_ERROR, MSG_TYPE_METHOD_CALL, MSG_TYPE_METHOD_RETURN,
};

const FLAG_NO_REPLY_EXPECTED: u8 = 0x01;

pub const UDISKS2_SERVICE: &str = "org.freedesktop.UDisks2";
pub const UDISKS2_PATH: &str = "/org/freedesktop/UDisks2";
pub const UDISKS2_MANAGER_PATH: &str = "/org/freedesktop/UDisks2/Manager";
pub const UDISKS2_DRIVES_DIR: &str = "/org/freedesktop/UDisks2/drives";
pub const UDISKS2_BLOCKS_DIR: &str = "/org/freedesktop/UDisks2/block_devices";

pub const UDISKS2_MANAGER_IFACE: &str = "org.freedesktop.UDisks2.Manager";
pub const UDISKS2_DRIVE_IFACE: &str = "org.freedesktop.UDisks2.Drive";
pub const UDISKS2_BLOCK_IFACE: &str = "org.freedesktop.UDisks2.Block";
pub const UDISKS2_FILESYSTEM_IFACE: &str = "org.freedesktop.UDisks2.Filesystem";

pub const DEFAULT_DRIVE_ID: &str = "apple_apfs_0";
pub const DEFAULT_DRIVE_PATH: &str = "/org/freedesktop/UDisks2/drives/apple_apfs_0";
pub const DEFAULT_BLOCK_ID: &str = "disk0s1";
pub const DEFAULT_BLOCK_PATH: &str = "/org/freedesktop/UDisks2/block_devices/disk0s1";

const UDISKS2_VERSION: &str = "2.10.1";
const MACHINE_ID_STUB: &str = "0123456789abcdef0123456789abcdef";
const ERR_UNKNOWN_METHOD: &str = "org.freedesktop.DBus.Error.UnknownMethod";
const ERR_UNKNOWN_PROPERTY: &str = "org.freedesktop.DBus.Error.UnknownProperty";
const ERR_PROPERTY_READ_ONLY: &str = "org.freedesktop.DBus.Error.PropertyReadOnly";
const ERR_NOT_AUTHORIZED: &str = "org.freedesktop.UDisks2.Error.NotAuthorized";

/// Linux `makedev(major, minor)` encoding (matching `sys/sysmacros.h`).
pub const fn linux_makedev(major: u32, minor: u32) -> u64 {
    let maj = major as u64;
    let min = minor as u64;
    ((maj & 0x0000_0fff) << 8)
        | ((maj & 0xffff_f000) << 32)
        | (min & 0x0000_00ff)
        | ((min & 0xffff_ff00) << 12)
}

/// Sanitize a device or volume name into a valid D-Bus object path component.
pub fn sanitize_object_segment(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    let trimmed = out.trim_matches('_');
    if trimmed.is_empty() {
        "disk0".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Deterministic UUID-v4-formatted string derived from an identifier.
fn deterministic_uuid(seed: &str) -> String {
    let mut h1: u64 = 0xcbf2_9ce4_8422_2325;
    let mut h2: u64 = 0x1000_0000_01b3_cafe;
    for &b in seed.as_bytes() {
        h1 ^= u64::from(b);
        h1 = h1.wrapping_mul(0x0000_0100_0000_01b3);
        h2 ^= u64::from(b).wrapping_mul(31);
        h2 = h2.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    }
    let a = (h1 >> 32) as u32;
    let b = (h1 >> 16) as u16;
    let c = ((h1 as u16) & 0x0fff) | 0x4000;
    let d = (((h2 >> 48) as u16) & 0x3fff) | 0x8000;
    let e = h2 & 0x0000_ffff_ffff_ffff;
    format!("{a:08x}-{b:04x}-{c:04x}-{d:04x}-{e:012x}")
}

/// Snapshot of a physical or virtual storage drive exposed by UDisks2.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UdisksDriveInfo {
    pub object_id: String,
    pub id: String,
    pub vendor: String,
    pub model: String,
    pub serial: String,
    pub size: u64,
    pub removable: bool,
    pub media_available: bool,
    pub connection_bus: String,
    pub sort_key: String,
}

impl UdisksDriveInfo {
    pub fn object_path(&self) -> String {
        format!("{UDISKS2_DRIVES_DIR}/{}", self.object_id)
    }
}

/// Snapshot of a mounted filesystem block device exposed by UDisks2.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UdisksBlockInfo {
    pub object_id: String,
    /// Linux-style device path (e.g. `"/dev/disk0s1"`).
    pub device: String,
    pub major: u32,
    pub minor: u32,
    pub id_uuid: String,
    pub id_type: String,
    pub id_usage: String,
    pub id_label: String,
    pub drive_object_path: String,
    pub size: u64,
    pub hint_ignore: bool,
    pub hint_system: bool,
    pub read_only: bool,
    /// Guest mount points (e.g. `["/"]` or `["/Volumes/Data"]`).
    pub mount_points: Vec<String>,
}

impl UdisksBlockInfo {
    pub fn object_path(&self) -> String {
        format!("{UDISKS2_BLOCKS_DIR}/{}", self.object_id)
    }

    pub fn device_nul_bytes(&self) -> Vec<u8> {
        let mut bytes = self.device.as_bytes().to_vec();
        bytes.push(0);
        bytes
    }

    pub fn mount_points_nul_bytes(&self) -> Vec<Vec<u8>> {
        self.mount_points
            .iter()
            .map(|mp| {
                let mut b = mp.as_bytes().to_vec();
                b.push(0);
                b
            })
            .collect()
    }
}

/// Full on-demand snapshot of UDisks2 drives and mounted block devices.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Udisks2Snapshot {
    pub drives: Vec<UdisksDriveInfo>,
    pub blocks: Vec<UdisksBlockInfo>,
}

/// Backend trait queried strictly on-demand when UDisks2 D-Bus calls arrive.
pub trait Udisks2Backend: Send + Sync {
    fn snapshot(&self) -> Udisks2Snapshot;
}

/// Live host backend reading mounted filesystems on demand (0% idle CPU).
#[derive(Clone, Debug, Default)]
pub struct HostUdisks2Backend;

impl HostUdisks2Backend {
    pub fn new() -> Self {
        Self
    }
}

fn statvfs_total_bytes(path: &str) -> u64 {
    let Ok(cpath) = std::ffi::CString::new(path) else {
        return 0;
    };
    // SAFETY: `cpath` is NUL-terminated and `buf` is zero-initialized.
    unsafe {
        let mut buf: libc::statvfs = std::mem::zeroed();
        if libc::statvfs(cpath.as_ptr(), &mut buf) == 0 {
            let frsize = if buf.f_frsize > 0 {
                buf.f_frsize as u64
            } else {
                buf.f_bsize as u64
            };
            (buf.f_blocks as u64).saturating_mul(frsize)
        } else {
            0
        }
    }
}

fn default_root_drive(root_size: u64) -> UdisksDriveInfo {
    UdisksDriveInfo {
        object_id: DEFAULT_DRIVE_ID.to_string(),
        id: "apple-fabric-ssd-0".to_string(),
        vendor: "Apple".to_string(),
        model: "Apple Fabric SSD".to_string(),
        serial: "APPLE-FABRIC-SSD-0".to_string(),
        size: root_size,
        removable: false,
        media_available: true,
        connection_bus: "pci".to_string(),
        sort_key: "00coldplug/00fixed/nvme0".to_string(),
    }
}

fn default_root_block(root_size: u64, read_only: bool) -> UdisksBlockInfo {
    UdisksBlockInfo {
        object_id: DEFAULT_BLOCK_ID.to_string(),
        device: "/dev/disk0s1".to_string(),
        major: 8,
        minor: 1,
        id_uuid: deterministic_uuid("waycompose:disk0s1:/"),
        id_type: "apfs".to_string(),
        id_usage: "filesystem".to_string(),
        id_label: "Macintosh HD".to_string(),
        drive_object_path: DEFAULT_DRIVE_PATH.to_string(),
        size: root_size,
        hint_ignore: false,
        hint_system: true,
        read_only,
        mount_points: vec!["/".to_string()],
    }
}

#[cfg(target_os = "macos")]
fn cstr_from_c_char_slice(buf: &[libc::c_char]) -> String {
    let bytes: Vec<u8> = buf
        .iter()
        .take_while(|&&c| c != 0)
        .map(|&c| c as u8)
        .collect();
    String::from_utf8_lossy(&bytes).into_owned()
}

#[cfg(target_os = "macos")]
fn fsid_bytes(fsid: &libc::fsid_t) -> Vec<u8> {
    // SAFETY: `libc::fsid_t` is a plain-old-data C struct (`int32_t[2]`) with no padding.
    unsafe {
        std::slice::from_raw_parts(
            (fsid as *const libc::fsid_t).cast::<u8>(),
            std::mem::size_of::<libc::fsid_t>(),
        )
        .to_vec()
    }
}

#[cfg(target_os = "macos")]
fn snapshot_macos_host() -> Udisks2Snapshot {
    let fallback_root_size = statvfs_total_bytes("/");
    let mut root_size = fallback_root_size;
    let mut root_read_only = false;
    let mut root_fsid: Option<Vec<u8>> = None;
    let mut extra_drives: Vec<UdisksDriveInfo> = Vec::new();
    let mut extra_blocks: Vec<UdisksBlockInfo> = Vec::new();
    let mut seen_ids: BTreeSet<String> = BTreeSet::new();
    seen_ids.insert(DEFAULT_BLOCK_ID.to_string());

    // SAFETY: `getfsstat(NULL, 0, MNT_NOWAIT)` returns mount count; then we
    // allocate a Vec of `libc::statfs` and query the current mounted table.
    let mounts: Vec<libc::statfs> = unsafe {
        let count = libc::getfsstat(std::ptr::null_mut(), 0, libc::MNT_NOWAIT);
        if count > 0 {
            let cap = (count as usize).saturating_add(8);
            let mut list: Vec<libc::statfs> = vec![std::mem::zeroed(); cap];
            let bufsize = (cap * std::mem::size_of::<libc::statfs>()) as libc::c_int;
            let got = libc::getfsstat(list.as_mut_ptr(), bufsize, libc::MNT_NOWAIT);
            if got > 0 {
                list.truncate(got as usize);
                list
            } else {
                Vec::new()
            }
        } else {
            Vec::new()
        }
    };

    // First pass: capture `/` metadata and fsid so `/Volumes/Macintosh HD`
    // pointing to the same root volume is not duplicated.
    for st in &mounts {
        let mnt = cstr_from_c_char_slice(&st.f_mntonname);
        if mnt == "/" {
            let sz = (st.f_blocks).saturating_mul(u64::from(st.f_bsize));
            if sz > 0 {
                root_size = sz;
            }
            root_read_only = (st.f_flags & (libc::MNT_RDONLY as u32)) != 0;
            root_fsid = Some(fsid_bytes(&st.f_fsid));
            break;
        }
    }

    // Second pass: discover mounted `/Volumes/*` filesystems.
    let mut next_minor: u32 = 2;
    for st in &mounts {
        let mnt = cstr_from_c_char_slice(&st.f_mntonname);
        let Some(vol_name) = mnt.strip_prefix("/Volumes/") else {
            continue;
        };
        if vol_name.is_empty() || vol_name.contains('/') {
            continue;
        }
        if let Some(ref root_id) = root_fsid
            && &fsid_bytes(&st.f_fsid) == root_id
        {
            continue;
        }
        let fstype = cstr_from_c_char_slice(&st.f_fstypename);
        if matches!(
            fstype.as_str(),
            "devfs" | "autofs" | "mtmfs" | "nullfs" | "vmhgfs"
        ) {
            continue;
        }
        let from = cstr_from_c_char_slice(&st.f_mntfromname);
        let raw_dev = from.strip_prefix("/dev/").unwrap_or(vol_name);
        let mut obj_id = sanitize_object_segment(raw_dev);
        if !seen_ids.insert(obj_id.clone()) {
            obj_id = format!("{obj_id}_{next_minor}");
            seen_ids.insert(obj_id.clone());
        }
        let sz = (st.f_blocks).saturating_mul(u64::from(st.f_bsize));
        let is_local = (st.f_flags & (libc::MNT_LOCAL as u32)) != 0;
        let read_only = (st.f_flags & (libc::MNT_RDONLY as u32)) != 0;
        let drive_id = format!("apple_vol_{obj_id}");
        let drive_path = format!("{UDISKS2_DRIVES_DIR}/{drive_id}");
        extra_drives.push(UdisksDriveInfo {
            object_id: drive_id,
            id: format!("apple-volume-{obj_id}"),
            vendor: "Apple".to_string(),
            model: vol_name.to_string(),
            serial: format!("VOLUME-{obj_id}"),
            size: sz,
            removable: !is_local || from.starts_with("/dev/disk"),
            media_available: true,
            connection_bus: if is_local {
                "usb".to_string()
            } else {
                String::new()
            },
            sort_key: format!("01hotplug/{next_minor:02}_{obj_id}"),
        });
        let dev_path = if from.starts_with("/dev/") {
            from
        } else {
            format!("/dev/{obj_id}")
        };
        extra_blocks.push(UdisksBlockInfo {
            object_id: obj_id.clone(),
            device: dev_path,
            major: 8,
            minor: next_minor,
            id_uuid: deterministic_uuid(&format!("waycompose:{obj_id}:{mnt}")),
            id_type: if fstype.is_empty() {
                "apfs".to_string()
            } else {
                fstype
            },
            id_usage: "filesystem".to_string(),
            id_label: vol_name.to_string(),
            drive_object_path: drive_path,
            size: sz,
            hint_ignore: false,
            hint_system: false,
            read_only,
            mount_points: vec![mnt],
        });
        next_minor = next_minor.saturating_add(1);
    }

    let mut drives = vec![default_root_drive(root_size)];
    drives.extend(extra_drives);
    let mut blocks = vec![default_root_block(root_size, root_read_only)];
    blocks.extend(extra_blocks);
    Udisks2Snapshot { drives, blocks }
}

impl Udisks2Backend for HostUdisks2Backend {
    fn snapshot(&self) -> Udisks2Snapshot {
        #[cfg(target_os = "macos")]
        {
            snapshot_macos_host()
        }
        #[cfg(not(target_os = "macos"))]
        {
            let root_size = statvfs_total_bytes("/");
            Udisks2Snapshot {
                drives: vec![default_root_drive(root_size)],
                blocks: vec![default_root_block(root_size, false)],
            }
        }
    }
}

/// Deterministic mock backend for unit and D-Bus integration tests.
#[derive(Clone, Debug)]
pub struct MockUdisks2Backend {
    snapshot: Udisks2Snapshot,
}

impl MockUdisks2Backend {
    pub fn with_sample_apple_disk() -> Self {
        let size = 512u64 * 1024 * 1024 * 1024;
        Self {
            snapshot: Udisks2Snapshot {
                drives: vec![default_root_drive(size)],
                blocks: vec![default_root_block(size, false)],
            },
        }
    }

    pub fn with_snapshot(snapshot: Udisks2Snapshot) -> Self {
        Self { snapshot }
    }
}

impl Udisks2Backend for MockUdisks2Backend {
    fn snapshot(&self) -> Udisks2Snapshot {
        self.snapshot.clone()
    }
}

fn put_variant_bytes_array(w: &mut DbusWriter, items: &[Vec<u8>]) {
    w.put_sig("aay");
    w.put_array(4, |w| {
        for item in items {
            w.put_bytes(item);
        }
    });
}

fn put_variant_empty_config(w: &mut DbusWriter) {
    w.put_sig("a(sa{sv})");
    w.put_array(8, |_| {});
}

fn put_manager_prop(w: &mut DbusWriter, prop: &str) -> bool {
    match prop {
        "Version" => {
            w.put_variant_str(UDISKS2_VERSION);
            true
        }
        "SupportedFilesystems" => {
            let fs = vec![
                "apfs".to_string(),
                "ext4".to_string(),
                "exfat".to_string(),
                "vfat".to_string(),
            ];
            w.put_variant_str_array(&fs);
            true
        }
        "DefaultEncryptionType" => {
            w.put_variant_str("");
            true
        }
        _ => false,
    }
}

fn put_manager_all_props(w: &mut DbusWriter) {
    for key in ["Version", "SupportedFilesystems", "DefaultEncryptionType"] {
        w.put_dict_entry_sv(key, |w| {
            let _ = put_manager_prop(w, key);
        });
    }
}

fn put_drive_prop(w: &mut DbusWriter, drive: &UdisksDriveInfo, prop: &str) -> bool {
    match prop {
        "Id" => {
            w.put_variant_str(&drive.id);
            true
        }
        "Vendor" => {
            w.put_variant_str(&drive.vendor);
            true
        }
        "Model" => {
            w.put_variant_str(&drive.model);
            true
        }
        "Revision" => {
            w.put_variant_str("1.0");
            true
        }
        "Serial" => {
            w.put_variant_str(&drive.serial);
            true
        }
        "WWN" | "Media" | "SiblingId" => {
            w.put_variant_str("");
            true
        }
        "SortKey" => {
            w.put_variant_str(&drive.sort_key);
            true
        }
        "Seat" => {
            w.put_variant_str("seat0");
            true
        }
        "ConnectionBus" => {
            w.put_variant_str(&drive.connection_bus);
            true
        }
        "Size" => {
            w.put_variant_u64(drive.size);
            true
        }
        "TimeDetected" | "TimeMediaDetected" => {
            w.put_variant_u64(0);
            true
        }
        "Removable" | "MediaRemovable" => {
            w.put_variant_bool(drive.removable);
            true
        }
        "MediaAvailable" | "MediaChangeDetected" => {
            w.put_variant_bool(drive.media_available);
            true
        }
        "Optical" | "OpticalBlank" | "Ejectable" | "CanPowerOff" => {
            w.put_variant_bool(false);
            true
        }
        "OpticalNumTracks"
        | "OpticalNumAudioTracks"
        | "OpticalNumDataTracks"
        | "OpticalNumSessions" => {
            w.put_variant_u32(0);
            true
        }
        "RotationRate" => {
            w.put_variant_i32(0);
            true
        }
        "MediaCompatibility" => {
            w.put_variant_str_array(&[]);
            true
        }
        "Configuration" => {
            w.put_variant_empty_dict();
            true
        }
        _ => false,
    }
}

const DRIVE_PROP_KEYS: &[&str] = &[
    "Id",
    "Vendor",
    "Model",
    "Revision",
    "Serial",
    "WWN",
    "SortKey",
    "Seat",
    "ConnectionBus",
    "Size",
    "TimeDetected",
    "TimeMediaDetected",
    "Removable",
    "MediaRemovable",
    "MediaAvailable",
    "MediaChangeDetected",
    "Media",
    "MediaCompatibility",
    "Optical",
    "OpticalBlank",
    "OpticalNumTracks",
    "OpticalNumAudioTracks",
    "OpticalNumDataTracks",
    "OpticalNumSessions",
    "RotationRate",
    "Ejectable",
    "CanPowerOff",
    "SiblingId",
    "Configuration",
];

fn put_drive_all_props(w: &mut DbusWriter, drive: &UdisksDriveInfo) {
    for &key in DRIVE_PROP_KEYS {
        w.put_dict_entry_sv(key, |w| {
            let _ = put_drive_prop(w, drive, key);
        });
    }
}

fn put_block_prop(w: &mut DbusWriter, block: &UdisksBlockInfo, prop: &str) -> bool {
    match prop {
        "Device" | "PreferredDevice" => {
            w.put_variant_bytes(&block.device_nul_bytes());
            true
        }
        "Symlinks" => {
            put_variant_bytes_array(w, &[]);
            true
        }
        "DeviceNumber" => {
            w.put_variant_u64(linux_makedev(block.major, block.minor));
            true
        }
        "Id" => {
            w.put_variant_str(&format!("by-uuid-{}", block.id_uuid));
            true
        }
        "Size" => {
            w.put_variant_u64(block.size);
            true
        }
        "ReadOnly" => {
            w.put_variant_bool(block.read_only);
            true
        }
        "Drive" => {
            w.put_variant_obj_path(&block.drive_object_path);
            true
        }
        "MDRaid" | "MDRaidMember" | "CryptoBackingDevice" => {
            w.put_variant_obj_path("/");
            true
        }
        "IdUsage" => {
            w.put_variant_str(&block.id_usage);
            true
        }
        "IdType" => {
            w.put_variant_str(&block.id_type);
            true
        }
        "IdVersion" | "HintIconName" | "HintSymbolicIconName" => {
            w.put_variant_str("");
            true
        }
        "IdLabel" | "HintName" => {
            w.put_variant_str(&block.id_label);
            true
        }
        "IdUUID" => {
            w.put_variant_str(&block.id_uuid);
            true
        }
        "Configuration" => {
            put_variant_empty_config(w);
            true
        }
        "HintPartitionable" => {
            w.put_variant_bool(false);
            true
        }
        "HintSystem" => {
            w.put_variant_bool(block.hint_system);
            true
        }
        "HintIgnore" => {
            w.put_variant_bool(block.hint_ignore);
            true
        }
        "HintAuto" => {
            w.put_variant_bool(true);
            true
        }
        "UserspaceMountOptions" => {
            w.put_variant_str_array(&[]);
            true
        }
        _ => false,
    }
}

const BLOCK_PROP_KEYS: &[&str] = &[
    "Device",
    "PreferredDevice",
    "Symlinks",
    "DeviceNumber",
    "Id",
    "Size",
    "ReadOnly",
    "Drive",
    "MDRaid",
    "MDRaidMember",
    "IdUsage",
    "IdType",
    "IdVersion",
    "IdLabel",
    "IdUUID",
    "Configuration",
    "CryptoBackingDevice",
    "HintPartitionable",
    "HintSystem",
    "HintIgnore",
    "HintAuto",
    "HintName",
    "HintIconName",
    "HintSymbolicIconName",
    "UserspaceMountOptions",
];

fn put_block_all_props(w: &mut DbusWriter, block: &UdisksBlockInfo) {
    for &key in BLOCK_PROP_KEYS {
        w.put_dict_entry_sv(key, |w| {
            let _ = put_block_prop(w, block, key);
        });
    }
}

fn put_filesystem_prop(w: &mut DbusWriter, block: &UdisksBlockInfo, prop: &str) -> bool {
    match prop {
        "MountPoints" => {
            let mps = block.mount_points_nul_bytes();
            put_variant_bytes_array(w, &mps);
            true
        }
        "Size" => {
            w.put_variant_u64(block.size);
            true
        }
        _ => false,
    }
}

fn put_filesystem_all_props(w: &mut DbusWriter, block: &UdisksBlockInfo) {
    for key in ["MountPoints", "Size"] {
        w.put_dict_entry_sv(key, |w| {
            let _ = put_filesystem_prop(w, block, key);
        });
    }
}

const PEER_AND_PROPS_XML: &str = r#"  <interface name="org.freedesktop.DBus.Peer">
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
  </interface>
"#;

const UDISKS2_ROOT_INTROSPECT_XML: &str = r#"<!DOCTYPE node PUBLIC "-//freedesktop//DTD D-BUS Object Introspection 1.0//EN"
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
  <interface name="org.freedesktop.DBus.ObjectManager">
    <method name="GetManagedObjects">
      <arg type="a{oa{sa{sv}}}" name="object_paths_interfaces_and_properties" direction="out"/>
    </method>
  </interface>
  <node name="Manager"/>
  <node name="drives"/>
  <node name="block_devices"/>
</node>
"#;

const UDISKS2_MANAGER_INTROSPECT_XML: &str = r#"<!DOCTYPE node PUBLIC "-//freedesktop//DTD D-BUS Object Introspection 1.0//EN"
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
  <interface name="org.freedesktop.UDisks2.Manager">
    <method name="GetBlockDevices">
      <arg type="a{sv}" name="options" direction="in"/>
      <arg type="ao" name="block_objects_list" direction="out"/>
    </method>
    <property type="s" name="Version" access="read"/>
    <property type="as" name="SupportedFilesystems" access="read"/>
    <property type="s" name="DefaultEncryptionType" access="read"/>
  </interface>
</node>
"#;

const UDISKS2_DRIVE_INTROSPECT_XML: &str = r#"<!DOCTYPE node PUBLIC "-//freedesktop//DTD D-BUS Object Introspection 1.0//EN"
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
  <interface name="org.freedesktop.UDisks2.Drive">
    <property type="s" name="Id" access="read"/>
    <property type="s" name="Vendor" access="read"/>
    <property type="s" name="Model" access="read"/>
    <property type="s" name="Revision" access="read"/>
    <property type="s" name="Serial" access="read"/>
    <property type="s" name="SortKey" access="read"/>
    <property type="s" name="ConnectionBus" access="read"/>
    <property type="t" name="Size" access="read"/>
    <property type="b" name="Removable" access="read"/>
    <property type="b" name="MediaRemovable" access="read"/>
    <property type="b" name="MediaAvailable" access="read"/>
    <property type="b" name="Optical" access="read"/>
    <property type="i" name="RotationRate" access="read"/>
    <property type="b" name="Ejectable" access="read"/>
    <property type="b" name="CanPowerOff" access="read"/>
  </interface>
</node>
"#;

const UDISKS2_BLOCK_INTROSPECT_XML: &str = r#"<!DOCTYPE node PUBLIC "-//freedesktop//DTD D-BUS Object Introspection 1.0//EN"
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
  <interface name="org.freedesktop.UDisks2.Block">
    <property type="ay" name="Device" access="read"/>
    <property type="ay" name="PreferredDevice" access="read"/>
    <property type="aay" name="Symlinks" access="read"/>
    <property type="t" name="DeviceNumber" access="read"/>
    <property type="s" name="Id" access="read"/>
    <property type="t" name="Size" access="read"/>
    <property type="b" name="ReadOnly" access="read"/>
    <property type="o" name="Drive" access="read"/>
    <property type="s" name="IdUsage" access="read"/>
    <property type="s" name="IdType" access="read"/>
    <property type="s" name="IdLabel" access="read"/>
    <property type="s" name="IdUUID" access="read"/>
    <property type="b" name="HintSystem" access="read"/>
    <property type="b" name="HintIgnore" access="read"/>
    <property type="b" name="HintAuto" access="read"/>
    <property type="s" name="HintName" access="read"/>
  </interface>
  <interface name="org.freedesktop.UDisks2.Filesystem">
    <property type="aay" name="MountPoints" access="read"/>
    <property type="t" name="Size" access="read"/>
  </interface>
</node>
"#;

/// Pure-Rust, read-only, zero-idle-CPU `org.freedesktop.UDisks2` D-Bus service.
pub struct Udisks2Service<B: Udisks2Backend> {
    backend: Arc<B>,
    next_serial: u32,
}

impl<B: Udisks2Backend> Udisks2Service<B> {
    pub fn new(backend: Arc<B>) -> Self {
        Self {
            backend,
            next_serial: 1,
        }
    }

    fn alloc_serial(&mut self) -> u32 {
        let s = self.next_serial;
        self.next_serial = self.next_serial.wrapping_add(1).max(1);
        s
    }

    fn method_return(
        &mut self,
        req: &DbusMessage,
        signature: Option<&str>,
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
            signature: signature.map(str::to_string),
            body,
        })
    }

    fn error_reply(
        &mut self,
        req: &DbusMessage,
        error_name: &str,
        message: &str,
    ) -> Option<DbusMessage> {
        if (req.flags & FLAG_NO_REPLY_EXPECTED) != 0 {
            return None;
        }
        let mut w = DbusWriter::new_le();
        w.put_str(message);
        Some(DbusMessage {
            endian: DbusEndian::Little,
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

    fn build_managed_objects(&self, snap: &Udisks2Snapshot) -> Vec<u8> {
        let mut w = DbusWriter::new_le();
        // a{oa{sa{sv}}}: D-Bus OBJECT_PATH (`o`) shares identical wire encoding
        // with STRING (`s`), so `put_dict_entry_sv` handles 8-byte dict-entry alignment.
        w.put_array(8, |w| {
            // /org/freedesktop/UDisks2/Manager
            w.put_dict_entry_sv(UDISKS2_MANAGER_PATH, |w| {
                w.put_array(8, |w| {
                    w.put_dict_entry_sv(UDISKS2_MANAGER_IFACE, |w| {
                        w.put_array(8, put_manager_all_props);
                    });
                });
            });

            // /org/freedesktop/UDisks2/drives/*
            for drive in &snap.drives {
                let path = drive.object_path();
                w.put_dict_entry_sv(&path, |w| {
                    w.put_array(8, |w| {
                        w.put_dict_entry_sv(UDISKS2_DRIVE_IFACE, |w| {
                            w.put_array(8, |w| put_drive_all_props(w, drive));
                        });
                    });
                });
            }

            // /org/freedesktop/UDisks2/block_devices/*
            for block in &snap.blocks {
                let path = block.object_path();
                w.put_dict_entry_sv(&path, |w| {
                    w.put_array(8, |w| {
                        w.put_dict_entry_sv(UDISKS2_BLOCK_IFACE, |w| {
                            w.put_array(8, |w| put_block_all_props(w, block));
                        });
                        w.put_dict_entry_sv(UDISKS2_FILESYSTEM_IFACE, |w| {
                            w.put_array(8, |w| put_filesystem_all_props(w, block));
                        });
                    });
                });
            }
        });
        w.finish()
    }

    fn introspect_xml(&self, path: &str) -> String {
        match path {
            "/" => "<node><node name=\"org\"/></node>\n".to_string(),
            "/org" => "<node><node name=\"freedesktop\"/></node>\n".to_string(),
            "/org/freedesktop" => "<node><node name=\"UDisks2\"/></node>\n".to_string(),
            UDISKS2_PATH => UDISKS2_ROOT_INTROSPECT_XML.to_string(),
            UDISKS2_MANAGER_PATH => UDISKS2_MANAGER_INTROSPECT_XML.to_string(),
            UDISKS2_DRIVES_DIR => {
                let snap = self.backend.snapshot();
                let mut xml = String::from("<node>\n");
                xml.push_str(PEER_AND_PROPS_XML);
                for drive in &snap.drives {
                    xml.push_str(&format!("  <node name=\"{}\"/>\n", drive.object_id));
                }
                xml.push_str("</node>\n");
                xml
            }
            UDISKS2_BLOCKS_DIR => {
                let snap = self.backend.snapshot();
                let mut xml = String::from("<node>\n");
                xml.push_str(PEER_AND_PROPS_XML);
                for block in &snap.blocks {
                    xml.push_str(&format!("  <node name=\"{}\"/>\n", block.object_id));
                }
                xml.push_str("</node>\n");
                xml
            }
            p if p.starts_with(&format!("{UDISKS2_DRIVES_DIR}/")) => {
                UDISKS2_DRIVE_INTROSPECT_XML.to_string()
            }
            p if p.starts_with(&format!("{UDISKS2_BLOCKS_DIR}/")) => {
                UDISKS2_BLOCK_INTROSPECT_XML.to_string()
            }
            _ => "<node/>\n".to_string(),
        }
    }

    pub fn handle_message(&mut self, msg: &DbusMessage) -> io::Result<Vec<DbusMessage>> {
        if msg.msg_type != MSG_TYPE_METHOD_CALL {
            return Ok(Vec::new());
        }
        let path = msg.path.as_deref().unwrap_or("");
        let iface = msg.interface.as_deref().unwrap_or("");
        let member = msg.member.as_deref().unwrap_or("");

        let reply = match (iface, member) {
            (DBUS_PEER_IFACE, "Ping") => self.method_return(msg, None, Vec::new()),
            (DBUS_PEER_IFACE, "GetMachineId") => {
                let mut w = DbusWriter::new_le();
                w.put_str(MACHINE_ID_STUB);
                self.method_return(msg, Some("s"), w.finish())
            }
            (DBUS_INTROSPECT_IFACE, "Introspect") => {
                let xml = self.introspect_xml(path);
                let mut w = DbusWriter::new_le();
                w.put_str(&xml);
                self.method_return(msg, Some("s"), w.finish())
            }
            (DBUS_OBJMGR_IFACE | "", "GetManagedObjects")
                if path == UDISKS2_PATH || path == "/" =>
            {
                let snap = self.backend.snapshot();
                let body = self.build_managed_objects(&snap);
                self.method_return(msg, Some("a{oa{sa{sv}}}"), body)
            }
            (UDISKS2_MANAGER_IFACE | "", "GetBlockDevices") if path == UDISKS2_MANAGER_PATH => {
                let snap = self.backend.snapshot();
                let mut w = DbusWriter::new_le();
                w.put_array(4, |w| {
                    for block in &snap.blocks {
                        w.put_obj_path(&block.object_path());
                    }
                });
                self.method_return(msg, Some("ao"), w.finish())
            }
            (DBUS_PROPS_IFACE, "Set") => self.error_reply(
                msg,
                ERR_PROPERTY_READ_ONLY,
                "UDisks2 properties are read-only",
            ),
            (DBUS_PROPS_IFACE, "Get") => {
                let mut r = DbusReader::new(&msg.body, msg.endian);
                let prop_iface = r.get_str()?;
                let prop_name = r.get_str()?;
                let snap = self.backend.snapshot();
                let mut w = DbusWriter::new_le();
                let found = if path == UDISKS2_MANAGER_PATH
                    && matches!(prop_iface.as_str(), UDISKS2_MANAGER_IFACE | "")
                {
                    put_manager_prop(&mut w, &prop_name)
                } else if let Some(drive) = snap.drives.iter().find(|d| d.object_path() == path)
                    && matches!(prop_iface.as_str(), UDISKS2_DRIVE_IFACE | "")
                {
                    put_drive_prop(&mut w, drive, &prop_name)
                } else if let Some(block) = snap.blocks.iter().find(|b| b.object_path() == path) {
                    match prop_iface.as_str() {
                        UDISKS2_BLOCK_IFACE => put_block_prop(&mut w, block, &prop_name),
                        UDISKS2_FILESYSTEM_IFACE => put_filesystem_prop(&mut w, block, &prop_name),
                        "" => {
                            put_block_prop(&mut w, block, &prop_name)
                                || put_filesystem_prop(&mut w, block, &prop_name)
                        }
                        _ => false,
                    }
                } else {
                    false
                };
                if found {
                    self.method_return(msg, Some("v"), w.finish())
                } else {
                    self.error_reply(
                        msg,
                        ERR_UNKNOWN_PROPERTY,
                        &format!("unknown property {prop_iface}.{prop_name} on {path}"),
                    )
                }
            }
            (DBUS_PROPS_IFACE, "GetAll") => {
                let mut r = DbusReader::new(&msg.body, msg.endian);
                let prop_iface = r.get_str()?;
                let snap = self.backend.snapshot();
                let mut w = DbusWriter::new_le();
                w.put_array(8, |w| {
                    if path == UDISKS2_MANAGER_PATH
                        && matches!(prop_iface.as_str(), UDISKS2_MANAGER_IFACE | "")
                    {
                        put_manager_all_props(w);
                    } else if let Some(drive) =
                        snap.drives.iter().find(|d| d.object_path() == path)
                        && matches!(prop_iface.as_str(), UDISKS2_DRIVE_IFACE | "")
                    {
                        put_drive_all_props(w, drive);
                    } else if let Some(block) =
                        snap.blocks.iter().find(|b| b.object_path() == path)
                    {
                        match prop_iface.as_str() {
                            UDISKS2_BLOCK_IFACE => put_block_all_props(w, block),
                            UDISKS2_FILESYSTEM_IFACE => put_filesystem_all_props(w, block),
                            "" => {
                                put_block_all_props(w, block);
                                put_filesystem_all_props(w, block);
                            }
                            _ => {}
                        }
                    }
                });
                self.method_return(msg, Some("a{sv}"), w.finish())
            }
            (
                UDISKS2_FILESYSTEM_IFACE | UDISKS2_BLOCK_IFACE | UDISKS2_DRIVE_IFACE,
                "Mount" | "Unmount" | "SetLabel" | "Resize" | "Check" | "Repair" | "Format"
                | "OpenForBackup" | "OpenForRestore" | "OpenDevice" | "Rescan" | "Eject"
                | "PowerOff",
            ) => self.error_reply(
                msg,
                ERR_NOT_AUTHORIZED,
                &format!("read-only UDisks2 bridge denies {iface}.{member}"),
            ),
            _ => self.error_reply(
                msg,
                ERR_UNKNOWN_METHOD,
                &format!("unknown method {iface}.{member} on {path}"),
            ),
        };
        Ok(reply.into_iter().collect())
    }

    pub fn handle_raw(&mut self, raw: &[u8]) -> io::Result<Vec<Vec<u8>>> {
        let msg = DbusMessage::decode(raw)?;
        let replies = self.handle_message(&msg)?;
        Ok(replies.into_iter().map(|m| m.encode()).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_call(
        serial: u32,
        path: &str,
        iface: &str,
        member: &str,
        sig: Option<&str>,
        body: Vec<u8>,
    ) -> DbusMessage {
        let mut msg = DbusMessage::method_call(serial, path, iface, member, sig, body);
        msg.sender = Some(":1.42".to_string());
        msg.destination = Some(UDISKS2_SERVICE.to_string());
        msg
    }

    fn prop_get(
        svc: &mut Udisks2Service<MockUdisks2Backend>,
        path: &str,
        iface: &str,
        prop: &str,
    ) -> DbusMessage {
        let mut w = DbusWriter::new_le();
        w.put_str(iface);
        w.put_str(prop);
        let req = make_call(1, path, DBUS_PROPS_IFACE, "Get", Some("ss"), w.finish());
        svc.handle_message(&req).unwrap().pop().unwrap()
    }

    #[test]
    fn get_managed_objects_exposes_manager_drive_block_and_filesystem() {
        let mut svc = Udisks2Service::new(Arc::new(MockUdisks2Backend::with_sample_apple_disk()));
        let req = make_call(
            1,
            UDISKS2_PATH,
            DBUS_OBJMGR_IFACE,
            "GetManagedObjects",
            None,
            Vec::new(),
        );
        let reply = svc.handle_message(&req).unwrap().pop().unwrap();
        assert_eq!(reply.msg_type, MSG_TYPE_METHOD_RETURN);
        assert_eq!(reply.signature.as_deref(), Some("a{oa{sa{sv}}}"));

        // Verify all expected object paths, interfaces, and key strings appear in the payload.
        for needle in [
            UDISKS2_MANAGER_PATH,
            UDISKS2_MANAGER_IFACE,
            DEFAULT_DRIVE_PATH,
            UDISKS2_DRIVE_IFACE,
            "Apple Fabric SSD",
            DEFAULT_BLOCK_PATH,
            UDISKS2_BLOCK_IFACE,
            UDISKS2_FILESYSTEM_IFACE,
            "/dev/disk0s1\0",
            "Macintosh HD",
            "filesystem",
            "apfs",
            "MountPoints",
        ] {
            assert!(
                reply
                    .body
                    .windows(needle.len())
                    .any(|w| w == needle.as_bytes()),
                "GetManagedObjects payload missing {needle:?}"
            );
        }
    }

    #[test]
    fn properties_get_and_get_all_cover_manager_drive_block_and_filesystem() {
        let mut svc = Udisks2Service::new(Arc::new(MockUdisks2Backend::with_sample_apple_disk()));

        // Drive properties
        let model = prop_get(&mut svc, DEFAULT_DRIVE_PATH, UDISKS2_DRIVE_IFACE, "Model");
        assert_eq!(model.msg_type, MSG_TYPE_METHOD_RETURN);
        let mut r = DbusReader::new(&model.body, model.endian);
        assert_eq!(r.get_sig().unwrap(), "s");
        assert_eq!(r.get_str().unwrap(), "Apple Fabric SSD");

        let bus = prop_get(
            &mut svc,
            DEFAULT_DRIVE_PATH,
            UDISKS2_DRIVE_IFACE,
            "ConnectionBus",
        );
        let mut r = DbusReader::new(&bus.body, bus.endian);
        assert_eq!(r.get_sig().unwrap(), "s");
        assert_eq!(r.get_str().unwrap(), "pci");

        let removable = prop_get(
            &mut svc,
            DEFAULT_DRIVE_PATH,
            UDISKS2_DRIVE_IFACE,
            "Removable",
        );
        let mut r = DbusReader::new(&removable.body, removable.endian);
        assert_eq!(r.get_sig().unwrap(), "b");
        assert!(!r.get_bool().unwrap());

        // Block properties
        let dev = prop_get(&mut svc, DEFAULT_BLOCK_PATH, UDISKS2_BLOCK_IFACE, "Device");
        let mut r = DbusReader::new(&dev.body, dev.endian);
        assert_eq!(r.get_sig().unwrap(), "ay");
        assert_eq!(r.get_bytes().unwrap(), b"/dev/disk0s1\0");

        let devnum = prop_get(
            &mut svc,
            DEFAULT_BLOCK_PATH,
            UDISKS2_BLOCK_IFACE,
            "DeviceNumber",
        );
        let mut r = DbusReader::new(&devnum.body, devnum.endian);
        assert_eq!(r.get_sig().unwrap(), "t");
        assert_eq!(r.get_u64().unwrap(), linux_makedev(8, 1));

        let drive_ref = prop_get(&mut svc, DEFAULT_BLOCK_PATH, UDISKS2_BLOCK_IFACE, "Drive");
        let mut r = DbusReader::new(&drive_ref.body, drive_ref.endian);
        assert_eq!(r.get_sig().unwrap(), "o");
        assert_eq!(r.get_str().unwrap(), DEFAULT_DRIVE_PATH);

        let ignore = prop_get(
            &mut svc,
            DEFAULT_BLOCK_PATH,
            UDISKS2_BLOCK_IFACE,
            "HintIgnore",
        );
        let mut r = DbusReader::new(&ignore.body, ignore.endian);
        assert_eq!(r.get_sig().unwrap(), "b");
        assert!(!r.get_bool().unwrap());

        // Filesystem.MountPoints: aay containing [b"/\0"]
        let mps = prop_get(
            &mut svc,
            DEFAULT_BLOCK_PATH,
            UDISKS2_FILESYSTEM_IFACE,
            "MountPoints",
        );
        let mut r = DbusReader::new(&mps.body, mps.endian);
        assert_eq!(r.get_sig().unwrap(), "aay");
        let parsed = r.read_array(4, |r| r.get_bytes()).unwrap();
        assert_eq!(parsed, vec![b"/\0".to_vec()]);

        // GetAll on Filesystem
        let mut w = DbusWriter::new_le();
        w.put_str(UDISKS2_FILESYSTEM_IFACE);
        let all_req = make_call(
            2,
            DEFAULT_BLOCK_PATH,
            DBUS_PROPS_IFACE,
            "GetAll",
            Some("s"),
            w.finish(),
        );
        let all_reply = svc.handle_message(&all_req).unwrap().pop().unwrap();
        assert_eq!(all_reply.msg_type, MSG_TYPE_METHOD_RETURN);
        assert_eq!(all_reply.signature.as_deref(), Some("a{sv}"));
        assert!(
            all_reply
                .body
                .windows(b"MountPoints".len())
                .any(|w| w == b"MountPoints")
        );
    }

    #[test]
    fn manager_get_block_devices_and_multi_volume_discovery() {
        let ext_drive = UdisksDriveInfo {
            object_id: "apple_vol_disk4s1".to_string(),
            id: "apple-volume-disk4s1".to_string(),
            vendor: "Apple".to_string(),
            model: "External SSD".to_string(),
            serial: "EXT-1".to_string(),
            size: 1_000_000_000_000,
            removable: true,
            media_available: true,
            connection_bus: "usb".to_string(),
            sort_key: "01hotplug/02_disk4s1".to_string(),
        };
        let ext_block = UdisksBlockInfo {
            object_id: "disk4s1".to_string(),
            device: "/dev/disk4s1".to_string(),
            major: 8,
            minor: 2,
            id_uuid: deterministic_uuid("ext"),
            id_type: "exfat".to_string(),
            id_usage: "filesystem".to_string(),
            id_label: "External SSD".to_string(),
            drive_object_path: ext_drive.object_path(),
            size: 1_000_000_000_000,
            hint_ignore: false,
            hint_system: false,
            read_only: false,
            mount_points: vec!["/Volumes/External SSD".to_string()],
        };
        let mut snap = MockUdisks2Backend::with_sample_apple_disk().snapshot();
        snap.drives.push(ext_drive);
        snap.blocks.push(ext_block);

        let mut svc = Udisks2Service::new(Arc::new(MockUdisks2Backend::with_snapshot(snap)));
        let mut w = DbusWriter::new_le();
        w.put_array(8, |_| {});
        let req = make_call(
            3,
            UDISKS2_MANAGER_PATH,
            UDISKS2_MANAGER_IFACE,
            "GetBlockDevices",
            Some("a{sv}"),
            w.finish(),
        );
        let reply = svc.handle_message(&req).unwrap().pop().unwrap();
        assert_eq!(reply.msg_type, MSG_TYPE_METHOD_RETURN);
        assert_eq!(reply.signature.as_deref(), Some("ao"));
        let paths = DbusReader::new(&reply.body, reply.endian)
            .read_array(4, |r| r.get_str())
            .unwrap();
        assert_eq!(
            paths,
            vec![
                DEFAULT_BLOCK_PATH.to_string(),
                format!("{UDISKS2_BLOCKS_DIR}/disk4s1"),
            ]
        );

        let ext_mp = prop_get(
            &mut svc,
            &format!("{UDISKS2_BLOCKS_DIR}/disk4s1"),
            UDISKS2_FILESYSTEM_IFACE,
            "MountPoints",
        );
        let mut r = DbusReader::new(&ext_mp.body, ext_mp.endian);
        assert_eq!(r.get_sig().unwrap(), "aay");
        assert_eq!(
            r.read_array(4, |r| r.get_bytes()).unwrap(),
            vec![b"/Volumes/External SSD\0".to_vec()]
        );
    }

    #[test]
    fn read_only_enforcement_introspection_and_host_backend_smoke() {
        let mut svc = Udisks2Service::new(Arc::new(MockUdisks2Backend::with_sample_apple_disk()));

        // Mutating calls return NotAuthorized.
        let unmount = make_call(
            4,
            DEFAULT_BLOCK_PATH,
            UDISKS2_FILESYSTEM_IFACE,
            "Unmount",
            None,
            Vec::new(),
        );
        let err = svc.handle_message(&unmount).unwrap().pop().unwrap();
        assert_eq!(err.msg_type, MSG_TYPE_ERROR);
        assert_eq!(err.error_name.as_deref(), Some(ERR_NOT_AUTHORIZED));

        // Properties.Set returns PropertyReadOnly.
        let set_req = make_call(5, DEFAULT_BLOCK_PATH, DBUS_PROPS_IFACE, "Set", None, Vec::new());
        let set_err = svc.handle_message(&set_req).unwrap().pop().unwrap();
        assert_eq!(set_err.msg_type, MSG_TYPE_ERROR);
        assert_eq!(set_err.error_name.as_deref(), Some(ERR_PROPERTY_READ_ONLY));

        // Introspect at root & subdirs lists dynamic children.
        for (path, expected) in [
            (UDISKS2_PATH, "ObjectManager"),
            (UDISKS2_DRIVES_DIR, DEFAULT_DRIVE_ID),
            (UDISKS2_BLOCKS_DIR, DEFAULT_BLOCK_ID),
            (DEFAULT_BLOCK_PATH, UDISKS2_FILESYSTEM_IFACE),
        ] {
            let intro = make_call(6, path, DBUS_INTROSPECT_IFACE, "Introspect", None, Vec::new());
            let reply = svc.handle_message(&intro).unwrap().pop().unwrap();
            let xml = DbusReader::new(&reply.body, reply.endian).get_str().unwrap();
            assert!(xml.contains(expected), "introspect({path}) missing {expected}: {xml}");
        }

        // Live host backend smoke test (works on Linux & macOS).
        let host_snap = HostUdisks2Backend::new().snapshot();
        assert!(!host_snap.drives.is_empty());
        assert_eq!(host_snap.blocks[0].object_id, DEFAULT_BLOCK_ID);
        assert_eq!(host_snap.blocks[0].mount_points, vec!["/".to_string()]);
        assert!(host_snap.blocks[0].size > 0);
    }
}
