//! Pure-safe (`#![forbid(unsafe_code)]`) Rust-synthesized virtual `/proc`, `/sys`,
//! and `/dev` overlay plus pluggable character-device registration (e.g. `/dev/fuse`).

use std::any::Any;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hypercage_abi::errno::{EACCES, EINVAL, ENOTTY, EPERM, ERANGE};
use hypercage_abi::structs::LinuxStat;
use hypercage_abi::syscall::{CAP_SETGID, CAP_SETUID, CAP_SYS_ADMIN, CAP_SYS_RESOURCE};
use hypercage_container::namespaces::ProcIdMapFile;
use hypercage_container::ProcPidNamespaceMap;

use crate::net::VirtNetContext;

/// Overflow UID/GID (`nobody`) returned before `/proc/self/{uid,gid}_map` is populated
/// inside a newly unshared user namespace (`user_namespaces(7)`).
pub const OVERFLOW_UID_GID: u32 = 65534;

/// A single `<inside_id> <outside_id> <length>` extent in `/proc/self/{uid,gid}_map`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdMapExtent {
    pub inside_id: u32,
    pub outside_id: u32,
    pub length: u32,
}

/// `/proc/self/setgroups` policy inside a user namespace.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SetgroupsState {
    #[default]
    Allow,
    Deny,
}

/// Per-process virtual user-namespace credential and ID-mapping state.
///
/// Always stays strictly virtual inside the guest kernel; outer host VMM credentials
/// and co-permission drops are never escalated.
#[derive(Debug, Clone)]
pub struct UserNsState {
    pub active: bool,
    pub outer_uid: u32,
    pub outer_gid: u32,
    pub ruid: u32,
    pub euid: u32,
    pub suid: u32,
    pub fsuid: u32,
    pub rgid: u32,
    pub egid: u32,
    pub sgid: u32,
    pub fsgid: u32,
    pub uid_map: Option<Vec<IdMapExtent>>,
    pub gid_map: Option<Vec<IdMapExtent>>,
    pub setgroups: SetgroupsState,
    /// Capabilities held in the parent user namespace when `enter_user_ns` was called
    /// (Linux `user_namespaces(7)` checks `CAP_SETUID`/`CAP_SETGID` in the parent userns).
    pub parent_caps: u64,
}

impl Default for UserNsState {
    fn default() -> Self {
        Self::new(1000, 1000)
    }
}

impl UserNsState {
    pub fn new(uid: u32, gid: u32) -> Self {
        Self {
            active: false,
            outer_uid: uid,
            outer_gid: gid,
            ruid: uid,
            euid: uid,
            suid: uid,
            fsuid: uid,
            rgid: gid,
            egid: gid,
            sgid: gid,
            fsgid: gid,
            uid_map: None,
            gid_map: None,
            setgroups: SetgroupsState::Allow,
            parent_caps: 0,
        }
    }

    /// Transition into a fresh child user namespace (`unshare(CLONE_NEWUSER)`),
    /// assuming an unprivileged parent user namespace (`parent_caps = 0`).
    pub fn enter_user_ns(&mut self) {
        self.enter_user_ns_with_parent_caps(0);
    }

    /// Transition into a fresh child user namespace (`unshare(CLONE_NEWUSER)`),
    /// recording the caller's pre-transition parent-namespace effective capabilities.
    pub fn enter_user_ns_with_parent_caps(&mut self, parent_cap_effective: u64) {
        self.outer_uid = self.euid;
        self.outer_gid = self.egid;
        self.active = true;
        self.parent_caps = parent_cap_effective;
        self.uid_map = None;
        self.gid_map = None;
        self.setgroups = SetgroupsState::Allow;
        self.ruid = OVERFLOW_UID_GID;
        self.euid = OVERFLOW_UID_GID;
        self.suid = OVERFLOW_UID_GID;
        self.fsuid = OVERFLOW_UID_GID;
        self.rgid = OVERFLOW_UID_GID;
        self.egid = OVERFLOW_UID_GID;
        self.sgid = OVERFLOW_UID_GID;
        self.fsgid = OVERFLOW_UID_GID;
    }

    fn format_map(active: bool, map: &Option<Vec<IdMapExtent>>) -> Vec<u8> {
        if !active {
            return format!("{:10} {:10} {:10}\n", 0u32, 0u32, u32::MAX).into_bytes();
        }
        let Some(extents) = map else {
            return Vec::new();
        };
        let mut out = String::new();
        for e in extents {
            out.push_str(&format!("{:10} {:10} {:10}\n", e.inside_id, e.outside_id, e.length));
        }
        out.into_bytes()
    }

    fn parse_id_map(data: &[u8]) -> Result<Vec<IdMapExtent>, i32> {
        let text = std::str::from_utf8(data).map_err(|_| EINVAL)?;
        let mut extents: Vec<IdMapExtent> = Vec::new();
        for raw_line in text.lines() {
            let line = raw_line.trim();
            if line.is_empty() {
                continue;
            }
            if extents.len() >= 340 {
                return Err(EINVAL);
            }
            let mut parts = line.split_whitespace();
            let inside_id: u32 = parts.next().ok_or(EINVAL)?.parse().map_err(|_| EINVAL)?;
            let outside_id: u32 = parts.next().ok_or(EINVAL)?.parse().map_err(|_| EINVAL)?;
            let length: u32 = parts.next().ok_or(EINVAL)?.parse().map_err(|_| EINVAL)?;
            if parts.next().is_some() || length == 0 {
                return Err(EINVAL);
            }
            let in_end = u64::from(inside_id) + u64::from(length);
            let out_end = u64::from(outside_id) + u64::from(length);
            if in_end > u64::from(u32::MAX) || out_end > u64::from(u32::MAX) {
                return Err(EINVAL);
            }
            for prev in &extents {
                let prev_in_end = u64::from(prev.inside_id) + u64::from(prev.length);
                let prev_out_end = u64::from(prev.outside_id) + u64::from(prev.length);
                if u64::from(inside_id) < prev_in_end && u64::from(prev.inside_id) < in_end {
                    return Err(EINVAL);
                }
                if u64::from(outside_id) < prev_out_end && u64::from(prev.outside_id) < out_end {
                    return Err(EINVAL);
                }
            }
            extents.push(IdMapExtent {
                inside_id,
                outside_id,
                length,
            });
        }
        if extents.is_empty() {
            return Err(EINVAL);
        }
        Ok(extents)
    }

    fn map_outside_to_inside(extents: &[IdMapExtent], outside_id: u32) -> Option<u32> {
        for e in extents {
            if outside_id >= e.outside_id && (outside_id - e.outside_id) < e.length {
                return Some(e.inside_id + (outside_id - e.outside_id));
            }
        }
        None
    }

    pub fn read_uid_map_bytes(&self) -> Vec<u8> {
        Self::format_map(self.active, &self.uid_map)
    }

    pub fn read_gid_map_bytes(&self) -> Vec<u8> {
        Self::format_map(self.active, &self.gid_map)
    }

    pub fn read_setgroups_bytes(&self) -> Vec<u8> {
        match self.setgroups {
            SetgroupsState::Allow => b"allow\n".to_vec(),
            SetgroupsState::Deny => b"deny\n".to_vec(),
        }
    }

    pub fn write_setgroups(&mut self, data: &[u8]) -> Result<usize, i32> {
        if !self.active || self.gid_map.is_some() {
            return Err(EPERM);
        }
        let text = std::str::from_utf8(data).map_err(|_| EINVAL)?.trim();
        match text {
            "deny" => {
                self.setgroups = SetgroupsState::Deny;
                Ok(data.len())
            }
            "allow" => {
                if self.setgroups == SetgroupsState::Deny {
                    Err(EPERM)
                } else {
                    Ok(data.len())
                }
            }
            _ => Err(EINVAL),
        }
    }

    pub fn write_uid_map(&mut self, data: &[u8], _cap_effective: u64) -> Result<usize, i32> {
        if !self.active || self.uid_map.is_some() {
            return Err(EPERM);
        }
        let extents = Self::parse_id_map(data)?;
        let has_cap_setuid = (self.parent_caps & (1u64 << CAP_SETUID)) != 0;
        if !has_cap_setuid {
            if extents.len() != 1 || extents[0].length != 1 || extents[0].outside_id != self.outer_uid {
                return Err(EPERM);
            }
        }
        let mapped = Self::map_outside_to_inside(&extents, self.outer_uid).unwrap_or(OVERFLOW_UID_GID);
        self.uid_map = Some(extents);
        self.ruid = mapped;
        self.euid = mapped;
        self.suid = mapped;
        self.fsuid = mapped;
        Ok(data.len())
    }

    pub fn write_gid_map(&mut self, data: &[u8], _cap_effective: u64) -> Result<usize, i32> {
        if !self.active || self.gid_map.is_some() {
            return Err(EPERM);
        }
        let has_cap_setgid = (self.parent_caps & (1u64 << CAP_SETGID)) != 0;
        if !has_cap_setgid && self.setgroups != SetgroupsState::Deny {
            return Err(EPERM);
        }
        let extents = Self::parse_id_map(data)?;
        if !has_cap_setgid {
            if extents.len() != 1 || extents[0].length != 1 || extents[0].outside_id != self.outer_gid {
                return Err(EPERM);
            }
        }
        let mapped = Self::map_outside_to_inside(&extents, self.outer_gid).unwrap_or(OVERFLOW_UID_GID);
        self.gid_map = Some(extents);
        self.rgid = mapped;
        self.egid = mapped;
        self.sgid = mapped;
        self.fsgid = mapped;
        Ok(data.len())
    }

    pub fn is_uid_mapped(&self, id: u32) -> bool {
        if !self.active {
            return true;
        }
        self.uid_map
            .as_ref()
            .is_some_and(|m| m.iter().any(|e| id >= e.inside_id && (id - e.inside_id) < e.length))
    }

    pub fn is_gid_mapped(&self, id: u32) -> bool {
        if !self.active {
            return true;
        }
        self.gid_map
            .as_ref()
            .is_some_and(|m| m.iter().any(|e| id >= e.inside_id && (id - e.inside_id) < e.length))
    }

    fn has_virtual_cap(&self) -> bool {
        self.active && self.euid == 0
    }

    pub fn setuid(&mut self, uid: u32) -> Result<(), i32> {
        if !self.active {
            if self.euid == 0 {
                self.ruid = uid;
                self.euid = uid;
                self.suid = uid;
                self.fsuid = uid;
                return Ok(());
            }
            return if uid == self.ruid || uid == self.euid || uid == self.suid {
                self.euid = uid;
                self.fsuid = uid;
                Ok(())
            } else {
                Err(EPERM)
            };
        }
        if !self.is_uid_mapped(uid) {
            return Err(EINVAL);
        }
        if self.has_virtual_cap() {
            self.ruid = uid;
            self.euid = uid;
            self.suid = uid;
            self.fsuid = uid;
            Ok(())
        } else if uid == self.ruid || uid == self.euid || uid == self.suid {
            self.euid = uid;
            self.fsuid = uid;
            Ok(())
        } else {
            Err(EPERM)
        }
    }

    pub fn setgid(&mut self, gid: u32) -> Result<(), i32> {
        if !self.active {
            if self.euid == 0 {
                self.rgid = gid;
                self.egid = gid;
                self.sgid = gid;
                self.fsgid = gid;
                return Ok(());
            }
            return if gid == self.rgid || gid == self.egid || gid == self.sgid {
                self.egid = gid;
                self.fsgid = gid;
                Ok(())
            } else {
                Err(EPERM)
            };
        }
        if !self.is_gid_mapped(gid) {
            return Err(EINVAL);
        }
        if self.has_virtual_cap() {
            self.rgid = gid;
            self.egid = gid;
            self.sgid = gid;
            self.fsgid = gid;
            Ok(())
        } else if gid == self.rgid || gid == self.egid || gid == self.sgid {
            self.egid = gid;
            self.fsgid = gid;
            Ok(())
        } else {
            Err(EPERM)
        }
    }

    pub fn setreuid(&mut self, ruid: u32, euid: u32) -> Result<(), i32> {
        if !self.active {
            if self.euid == 0 {
                let old_ruid = self.ruid;
                if ruid != u32::MAX {
                    self.ruid = ruid;
                }
                if euid != u32::MAX {
                    self.euid = euid;
                    self.fsuid = euid;
                }
                if ruid != u32::MAX || (euid != u32::MAX && euid != old_ruid) {
                    self.suid = self.euid;
                }
                return Ok(());
            }
            let r_ok = ruid == u32::MAX || ruid == self.ruid || ruid == self.euid;
            let e_ok = euid == u32::MAX || euid == self.ruid || euid == self.euid || euid == self.suid;
            if r_ok && e_ok {
                let old_ruid = self.ruid;
                if ruid != u32::MAX {
                    self.ruid = ruid;
                }
                if euid != u32::MAX {
                    self.euid = euid;
                    self.fsuid = euid;
                }
                if ruid != u32::MAX || (euid != u32::MAX && euid != old_ruid) {
                    self.suid = self.euid;
                }
                return Ok(());
            }
            return Err(EPERM);
        }
        if (ruid != u32::MAX && !self.is_uid_mapped(ruid))
            || (euid != u32::MAX && !self.is_uid_mapped(euid))
        {
            return Err(EINVAL);
        }
        let priv_ns = self.has_virtual_cap();
        if !priv_ns {
            if ruid != u32::MAX && ruid != self.ruid && ruid != self.euid {
                return Err(EPERM);
            }
            if euid != u32::MAX && euid != self.ruid && euid != self.euid && euid != self.suid {
                return Err(EPERM);
            }
        }
        let old_ruid = self.ruid;
        if ruid != u32::MAX {
            self.ruid = ruid;
        }
        if euid != u32::MAX {
            self.euid = euid;
            self.fsuid = euid;
        }
        if ruid != u32::MAX || (euid != u32::MAX && euid != old_ruid) {
            self.suid = self.euid;
        }
        Ok(())
    }

    pub fn setregid(&mut self, rgid: u32, egid: u32) -> Result<(), i32> {
        if !self.active {
            if self.euid == 0 {
                let old_rgid = self.rgid;
                if rgid != u32::MAX {
                    self.rgid = rgid;
                }
                if egid != u32::MAX {
                    self.egid = egid;
                    self.fsgid = egid;
                }
                if rgid != u32::MAX || (egid != u32::MAX && egid != old_rgid) {
                    self.sgid = self.egid;
                }
                return Ok(());
            }
            let r_ok = rgid == u32::MAX || rgid == self.rgid || rgid == self.egid;
            let e_ok = egid == u32::MAX || egid == self.rgid || egid == self.egid || egid == self.sgid;
            if r_ok && e_ok {
                if rgid != u32::MAX {
                    self.rgid = rgid;
                }
                if egid != u32::MAX {
                    self.egid = egid;
                    self.fsgid = egid;
                }
                return Ok(());
            }
            return Err(EPERM);
        }
        if (rgid != u32::MAX && !self.is_gid_mapped(rgid))
            || (egid != u32::MAX && !self.is_gid_mapped(egid))
        {
            return Err(EINVAL);
        }
        let priv_ns = self.has_virtual_cap();
        if !priv_ns {
            if rgid != u32::MAX && rgid != self.rgid && rgid != self.egid {
                return Err(EPERM);
            }
            if egid != u32::MAX && egid != self.rgid && egid != self.egid && egid != self.sgid {
                return Err(EPERM);
            }
        }
        let old_rgid = self.rgid;
        if rgid != u32::MAX {
            self.rgid = rgid;
        }
        if egid != u32::MAX {
            self.egid = egid;
            self.fsgid = egid;
        }
        if rgid != u32::MAX || (egid != u32::MAX && egid != old_rgid) {
            self.sgid = self.egid;
        }
        Ok(())
    }

    pub fn setresuid(&mut self, ruid: u32, euid: u32, suid: u32) -> Result<(), i32> {
        if !self.active {
            if self.euid == 0 {
                if ruid != u32::MAX {
                    self.ruid = ruid;
                }
                if euid != u32::MAX {
                    self.euid = euid;
                    self.fsuid = euid;
                }
                if suid != u32::MAX {
                    self.suid = suid;
                }
                return Ok(());
            }
            let ok = (ruid == u32::MAX || ruid == self.ruid || ruid == self.euid || ruid == self.suid)
                && (euid == u32::MAX || euid == self.ruid || euid == self.euid || euid == self.suid)
                && (suid == u32::MAX || suid == self.ruid || suid == self.euid || suid == self.suid);
            if ok {
                if ruid != u32::MAX {
                    self.ruid = ruid;
                }
                if euid != u32::MAX {
                    self.euid = euid;
                    self.fsuid = euid;
                }
                if suid != u32::MAX {
                    self.suid = suid;
                }
                return Ok(());
            }
            return Err(EPERM);
        }
        for &id in &[ruid, euid, suid] {
            if id != u32::MAX && !self.is_uid_mapped(id) {
                return Err(EINVAL);
            }
        }
        if !self.has_virtual_cap() {
            for &id in &[ruid, euid, suid] {
                if id != u32::MAX && id != self.ruid && id != self.euid && id != self.suid {
                    return Err(EPERM);
                }
            }
        }
        if ruid != u32::MAX {
            self.ruid = ruid;
        }
        if euid != u32::MAX {
            self.euid = euid;
            self.fsuid = euid;
        }
        if suid != u32::MAX {
            self.suid = suid;
        }
        Ok(())
    }

    pub fn setresgid(&mut self, rgid: u32, egid: u32, sgid: u32) -> Result<(), i32> {
        if !self.active {
            if self.euid == 0 {
                if rgid != u32::MAX {
                    self.rgid = rgid;
                }
                if egid != u32::MAX {
                    self.egid = egid;
                    self.fsgid = egid;
                }
                if sgid != u32::MAX {
                    self.sgid = sgid;
                }
                return Ok(());
            }
            let ok = (rgid == u32::MAX || rgid == self.rgid || rgid == self.egid || rgid == self.sgid)
                && (egid == u32::MAX || egid == self.rgid || egid == self.egid || egid == self.sgid)
                && (sgid == u32::MAX || sgid == self.rgid || sgid == self.egid || sgid == self.sgid);
            if ok {
                if rgid != u32::MAX {
                    self.rgid = rgid;
                }
                if egid != u32::MAX {
                    self.egid = egid;
                    self.fsgid = egid;
                }
                if sgid != u32::MAX {
                    self.sgid = sgid;
                }
                return Ok(());
            }
            return Err(EPERM);
        }
        for &id in &[rgid, egid, sgid] {
            if id != u32::MAX && !self.is_gid_mapped(id) {
                return Err(EINVAL);
            }
        }
        if !self.has_virtual_cap() {
            for &id in &[rgid, egid, sgid] {
                if id != u32::MAX && id != self.rgid && id != self.egid && id != self.sgid {
                    return Err(EPERM);
                }
            }
        }
        if rgid != u32::MAX {
            self.rgid = rgid;
        }
        if egid != u32::MAX {
            self.egid = egid;
            self.fsgid = egid;
        }
        if sgid != u32::MAX {
            self.sgid = sgid;
        }
        Ok(())
    }

    pub fn setfsuid(&mut self, fsuid: u32) -> u32 {
        let old = self.fsuid;
        let is_priv = self.euid == 0 || self.has_virtual_cap();
        if fsuid != u32::MAX
            && self.is_uid_mapped(fsuid)
            && (is_priv
                || fsuid == self.ruid
                || fsuid == self.euid
                || fsuid == self.suid
                || fsuid == self.fsuid)
        {
            self.fsuid = fsuid;
        }
        old
    }

    pub fn setfsgid(&mut self, fsgid: u32) -> u32 {
        let old = self.fsgid;
        let is_priv = self.euid == 0 || self.has_virtual_cap();
        if fsgid != u32::MAX
            && self.is_gid_mapped(fsgid)
            && (is_priv
                || fsgid == self.rgid
                || fsgid == self.egid
                || fsgid == self.sgid
                || fsgid == self.fsgid)
        {
            self.fsgid = fsgid;
        }
        old
    }
}

/// Writable `/proc/self/*` and `/proc/<pid>/*` virtual file kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcWritableKind {
    OomScoreAdj,
    UidMap,
    GidMap,
    Setgroups,
    PidUidMap(u32),
    PidGidMap(u32),
    PidSetgroups(u32),
    IoUringDisabled,
    PipeMaxSize,
    NrOpen,
    PidMax,
    DomainName,
    InotifyMaxUserInstances,
    CoredumpFilter,
    CorePattern,
    NetIpv4ConfLoTag,
    NetIpv4ConfDefaultTag,
    VmDropCaches,
    LeaseBreakTime,
    Msgmni,
    MqueueQueuesMax,
    MsgNextId,
    ShmNextId,
    ShmMax,
    NsLastPid,
    TimensOffsets,
    EtcHostid,
    EtcLocaltime,
    VmMaxMapCount,
    VmNrHugepages,
    VmCompactMemory,
    KeysGcDelay,
    KeysRootMaxkeys,
    KeysMaxkeys,
    KeysRootMaxbytes,
    KeysMaxbytes,
}

/// Pure-safe per-VM / per-timens guest-virtualized clock offsets and NTP/adjtimex state.
/// Never reads or modifies any host kernel clock.
#[derive(Debug, Clone)]
pub struct VirtualTimeState {
    /// Guest `CLOCK_REALTIME` delta relative to host `SystemTime::now()` in nanoseconds.
    pub realtime_offset_ns: i64,
    /// Active time-namespace offsets for `CLOCK_MONOTONIC` and `CLOCK_BOOTTIME` in nanoseconds.
    pub mono_offset_ns: i64,
    pub boottime_offset_ns: i64,
    /// Pending `time_for_children` offsets configured via `/proc/self/timens_offsets`.
    pub child_mono_offset_ns: i64,
    pub child_boottime_offset_ns: i64,
    /// True after `unshare(CLONE_NEWTIME)` creates a new child time namespace.
    pub child_timens_pending: bool,
    /// True once a child has entered the pending time namespace (locking offset writes).
    pub child_timens_locked: bool,
    /// Virtual namespace inode IDs for `/proc/self/ns/time` and `/proc/self/ns/time_for_children`.
    pub time_ns_ino: u64,
    pub time_for_children_ns_ino: u64,
    /// Virtual NTP/adjtimex state (`adjtimex` / `clock_adjtime` / `leapsec01`).
    pub timex_offset: i64,
    pub timex_freq: i64,
    pub timex_maxerror: i64,
    pub timex_esterror: i64,
    pub timex_status: i32,
    pub timex_constant: i64,
    pub timex_precision: i64,
    pub timex_tolerance: i64,
    pub timex_tick: i64,
    pub timex_tai: i32,
    /// Monotonic generation bumped on every `clock_settime`/`settimeofday`/`ADJ_SETOFFSET`.
    pub realtime_set_gen: u64,
}

impl Default for VirtualTimeState {
    fn default() -> Self {
        Self {
            realtime_offset_ns: 0,
            mono_offset_ns: 0,
            boottime_offset_ns: 0,
            child_mono_offset_ns: 0,
            child_boottime_offset_ns: 0,
            child_timens_pending: false,
            child_timens_locked: false,
            time_ns_ino: 4026531834,
            time_for_children_ns_ino: 4026531834,
            timex_offset: 0,
            timex_freq: 0,
            timex_maxerror: 500_000,
            timex_esterror: 500_000,
            timex_status: 0,
            timex_constant: 0,
            timex_precision: 1,
            timex_tolerance: 32_768_000,
            timex_tick: 10_000,
            timex_tai: 37,
            realtime_set_gen: 0,
        }
    }
}

impl VirtualTimeState {
    pub fn has_any_offset(&self) -> bool {
        self.realtime_offset_ns != 0 || self.mono_offset_ns != 0 || self.boottime_offset_ns != 0
    }

    pub fn host_realtime_ns() -> i128 {
        let d = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        (d.as_secs() as i128) * 1_000_000_000 + (d.subsec_nanos() as i128)
    }

    pub fn realtime_now_sec_nsec(&self) -> (i64, i64) {
        let total = (Self::host_realtime_ns() + i128::from(self.realtime_offset_ns)).max(0);
        ((total / 1_000_000_000) as i64, (total % 1_000_000_000) as i64)
    }

    pub fn realtime_now_dur(&self) -> Duration {
        let (sec, nsec) = self.realtime_now_sec_nsec();
        Duration::new(sec.max(0) as u64, nsec.clamp(0, 999_999_999) as u32)
    }

    pub fn set_realtime_sec_nsec(&mut self, sec: i64, nsec: i64) {
        let target = i128::from(sec) * 1_000_000_000 + i128::from(nsec);
        let delta = target - Self::host_realtime_ns();
        self.realtime_offset_ns = delta.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64;
        self.realtime_set_gen = self.realtime_set_gen.wrapping_add(1);
    }

    pub fn add_realtime_offset_ns(&mut self, delta_ns: i64) {
        self.realtime_offset_ns = self.realtime_offset_ns.saturating_add(delta_ns);
        self.realtime_set_gen = self.realtime_set_gen.wrapping_add(1);
    }

    pub fn apply_mono(&self, base_mono: Duration) -> (i64, i64) {
        let base_ns = (base_mono.as_secs() as i128) * 1_000_000_000 + (base_mono.subsec_nanos() as i128);
        let total = (base_ns + i128::from(self.mono_offset_ns)).max(0);
        ((total / 1_000_000_000) as i64, (total % 1_000_000_000) as i64)
    }

    pub fn apply_boottime(&self, base_mono: Duration) -> (i64, i64) {
        let base_ns = (base_mono.as_secs() as i128) * 1_000_000_000 + (base_mono.subsec_nanos() as i128);
        let total = (base_ns + i128::from(self.boottime_offset_ns)).max(0);
        ((total / 1_000_000_000) as i64, (total % 1_000_000_000) as i64)
    }

    pub fn unshare_newtime(&mut self) {
        self.child_mono_offset_ns = 0;
        self.child_boottime_offset_ns = 0;
        self.child_timens_pending = true;
        self.child_timens_locked = false;
        self.time_for_children_ns_ino = self.time_for_children_ns_ino.wrapping_add(1);
    }

    pub fn enter_time_for_children(&mut self) {
        self.mono_offset_ns = self.child_mono_offset_ns;
        self.boottime_offset_ns = self.child_boottime_offset_ns;
        self.time_ns_ino = self.time_for_children_ns_ino;
        self.child_timens_locked = true;
    }

    pub fn child_fork_copy(&mut self) -> Self {
        let mut child = self.clone();
        if self.child_timens_pending {
            self.child_timens_locked = true;
            child.mono_offset_ns = self.child_mono_offset_ns;
            child.boottime_offset_ns = self.child_boottime_offset_ns;
            child.time_ns_ino = self.time_for_children_ns_ino;
            child.child_timens_pending = true;
            child.child_timens_locked = true;
        }
        child
    }

    pub fn read_timens_offsets(&self) -> Vec<u8> {
        let (m_ns, b_ns) = if self.child_timens_pending {
            (self.child_mono_offset_ns, self.child_boottime_offset_ns)
        } else {
            (self.mono_offset_ns, self.boottime_offset_ns)
        };
        let m_sec = m_ns.div_euclid(1_000_000_000);
        let m_rem = m_ns.rem_euclid(1_000_000_000);
        let b_sec = b_ns.div_euclid(1_000_000_000);
        let b_rem = b_ns.rem_euclid(1_000_000_000);
        format!("monotonic {m_sec} {m_rem}\nboottime {b_sec} {b_rem}\n").into_bytes()
    }

    pub fn write_timens_offsets(&mut self, data: &[u8]) -> Result<usize, i32> {
        if !self.child_timens_pending || self.child_timens_locked {
            return Err(EACCES);
        }
        let text = std::str::from_utf8(data).map_err(|_| EINVAL)?;
        let mut new_mono = self.child_mono_offset_ns;
        let mut new_boot = self.child_boottime_offset_ns;
        let mut parsed_any = false;
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let parts: Vec<&str> = trimmed.split_whitespace().collect();
            if parts.len() != 3 {
                return Err(EINVAL);
            }
            let sec: i64 = parts[1].parse().map_err(|_| EINVAL)?;
            let nsec: i64 = parts[2].parse().map_err(|_| EINVAL)?;
            if !(0..1_000_000_000).contains(&nsec) {
                return Err(EINVAL);
            }
            // Prevent overflow (Linux rejects offsets exceeding ~ktime_t/2 range with ERANGE).
            const KTIME_SEC_HALF_MAX: i64 = 4_611_686_018;
            if sec.abs() > KTIME_SEC_HALF_MAX {
                return Err(ERANGE);
            }
            let total_ns = sec
                .checked_mul(1_000_000_000)
                .and_then(|s| s.checked_add(nsec))
                .ok_or(ERANGE)?;
            match parts[0] {
                "monotonic" | "1" => new_mono = total_ns,
                "boottime" | "7" => new_boot = total_ns,
                _ => return Err(EINVAL),
            }
            parsed_any = true;
        }
        if !parsed_any {
            return Err(EINVAL);
        }
        self.child_mono_offset_ns = new_mono;
        self.child_boottime_offset_ns = new_boot;
        Ok(data.len())
    }
}

/// Pure-Rust in-VMM virtual loopback block device state (`/dev/loop0..7`).
/// Never opens or touches any host block or loop device.
#[derive(Debug, Clone)]
pub struct LoopDeviceSlot {
    pub attached: bool,
    pub backing_size: u64,
    pub lo_offset: u64,
    pub lo_sizelimit: u64,
    pub lo_flags: u32,
    pub lo_name: [u8; 64],
}

impl Default for LoopDeviceSlot {
    fn default() -> Self {
        Self {
            attached: false,
            backing_size: 0,
            lo_offset: 0,
            lo_sizelimit: 0,
            lo_flags: 0,
            lo_name: [0u8; 64],
        }
    }
}

/// Pluggable virtual character device instance (e.g. `/dev/fuse`).
pub trait VirtualCharDevice: Send {
    fn name(&self) -> &str;
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, i32>;
    fn write(&mut self, data: &[u8]) -> Result<usize, i32>;
    fn ioctl(&mut self, _req: u64, _arg: u64) -> Result<i64, i32> {
        Err(ENOTTY)
    }
    /// Optional downcast hook for kernel-integrated virtual devices (e.g. `/dev/fuse`).
    fn as_any(&self) -> Option<&dyn Any> {
        None
    }
    /// Optional clone hook for `dup`/`dup2`/`fcntl(F_DUPFD)`.
    fn try_clone_device(&self) -> Option<Box<dyn VirtualCharDevice>> {
        None
    }
}

/// Factory registered at a virtual path (e.g. `/dev/fuse`) to instantiate
/// per-FD `VirtualCharDevice` handles when opened by the guest.
pub trait VirtualDeviceFactory: Send + Sync {
    fn open(&self, flags: i32) -> Result<Box<dyn VirtualCharDevice>, i32>;
}

/// Snapshot of process state used to synthesize `/proc/self/*` dynamically.
#[derive(Debug, Clone)]
pub struct ProcSnapshot {
    pub pid: u32,
    pub tid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub euid: u32,
    pub suid: u32,
    pub fsuid: u32,
    pub gid: u32,
    pub egid: u32,
    pub sgid: u32,
    pub fsgid: u32,
    pub groups: Vec<u32>,
    pub umask: u32,
    pub exe_path: String,
    pub cwd: String,
    pub comm: String,
    pub cmdline: Vec<String>,
    pub cap_effective: u64,
    pub cap_permitted: u64,
    pub cap_inheritable: u64,
    pub cap_bounding: u64,
    pub cap_ambient: u64,
    pub no_new_privs: bool,
    pub seccomp_mode: u32,
    pub seccomp_filters: usize,
    pub fd_count: usize,
    pub open_fds: Vec<(i32, String)>,
    pub fdinfo_extra: Vec<(i32, String)>,
    pub maps_text: String,
    pub smaps_text: String,
    pub vm_size_kb: u64,
    pub vm_lck_kb: u64,
    pub timer_slack_ns: u64,
    pub total_ram_kb: u64,
    pub uptime_secs: u64,
    pub utime_ticks: u64,
    pub pgid: u32,
    pub sid: u32,
    pub known_child_pids: Vec<i32>,
    pub known_child_host_pids: Vec<(i32, i32)>,
    pub child_proc_states: Vec<(i32, char)>,
    pub live_tids: Vec<u32>,
    pub sleeping_tids: Vec<u32>,
    pub host_ppid: Option<u32>,
    pub limits_text: String,
    pub uts_nodename: String,
    pub uts_domainname: String,
}

impl Default for ProcSnapshot {
    fn default() -> Self {
        Self {
            pid: 1000,
            tid: 1000,
            ppid: 1,
            uid: 1000,
            euid: 1000,
            suid: 1000,
            fsuid: 1000,
            gid: 1000,
            egid: 1000,
            sgid: 1000,
            fsgid: 1000,
            groups: vec![1000],
            umask: 0o022,
            exe_path: "/bin/guest".to_string(),
            cwd: "/".to_string(),
            comm: "guest".to_string(),
            cmdline: vec!["guest".to_string()],
            cap_effective: 0,
            cap_permitted: 0,
            cap_inheritable: 0,
            cap_bounding: (1u64 << 41) - 1,
            cap_ambient: 0,
            no_new_privs: false,
            seccomp_mode: 0,
            seccomp_filters: 0,
            fd_count: 3,
            open_fds: vec![
                (0, "/dev/stdin".to_string()),
                (1, "/dev/stdout".to_string()),
                (2, "/dev/stderr".to_string()),
            ],
            fdinfo_extra: Vec::new(),
            maps_text: String::new(),
            smaps_text: String::new(),
            vm_size_kb: 4096,
            vm_lck_kb: 0,
            timer_slack_ns: 50_000,
            total_ram_kb: 65536,
            uptime_secs: 1,
            utime_ticks: 1,
            pgid: 1000,
            sid: 1000,
            known_child_pids: Vec::new(),
            known_child_host_pids: Vec::new(),
            child_proc_states: Vec::new(),
            live_tids: vec![1000],
            sleeping_tids: Vec::new(),
            host_ppid: None,
            limits_text: String::new(),
            uts_nodename: "hypercage".to_string(),
            uts_domainname: "(none)".to_string(),
        }
    }
}

impl ProcSnapshot {
    /// Zero-allocation placeholder snapshot for paths that cannot reference `/proc`
    /// or `/dev/fd` (avoids all mutex locks, string formatting, and host `/proc` reads).
    #[inline]
    pub fn empty_fast() -> Self {
        Self::empty_fast_for(0, 0)
    }

    #[inline]
    pub fn empty_fast_for(uid: u32, gid: u32) -> Self {
        Self {
            pid: 0,
            tid: 0,
            ppid: 0,
            uid,
            euid: uid,
            suid: uid,
            fsuid: uid,
            gid,
            egid: gid,
            sgid: gid,
            fsgid: gid,
            groups: Vec::new(),
            umask: 0,
            exe_path: String::new(),
            cwd: String::new(),
            comm: String::new(),
            cmdline: Vec::new(),
            cap_effective: 0,
            cap_permitted: 0,
            cap_inheritable: 0,
            cap_bounding: 0,
            cap_ambient: 0,
            no_new_privs: false,
            seccomp_mode: 0,
            seccomp_filters: 0,
            fd_count: 0,
            open_fds: Vec::new(),
            fdinfo_extra: Vec::new(),
            maps_text: String::new(),
            smaps_text: String::new(),
            vm_size_kb: 0,
            vm_lck_kb: 0,
            timer_slack_ns: 0,
            total_ram_kb: 0,
            uptime_secs: 0,
            utime_ticks: 0,
            pgid: 0,
            sid: 0,
            known_child_pids: Vec::new(),
            known_child_host_pids: Vec::new(),
            child_proc_states: Vec::new(),
            live_tids: Vec::new(),
            sleeping_tids: Vec::new(),
            host_ppid: None,
            limits_text: String::new(),
            uts_nodename: String::new(),
            uts_domainname: String::new(),
        }
    }
}

/// Pure-safe bridge for cross-process `HL_CONTAINER_SOCKET` (`wc-hl-manager`)
/// `/proc/<vpid>` queries and virtual PID resolution.
pub trait ContainerProcBridge: Send + Sync {
    /// Query `OP_PROC_READ(caller_vpid, rel_path)` (e.g. `"2/status"`, `"2/cmdline"`).
    fn proc_read(&self, caller_vpid: i32, rel_path: &str) -> Result<Vec<u8>, i32>;
    /// Query `OP_PROC_READLINK(caller_vpid, rel_path)` (e.g. `"2/exe"`).
    fn proc_readlink(&self, caller_vpid: i32, rel_path: &str) -> Result<String, i32>;
    /// Query `OP_PROC_READDIR(rel_path)` returning `(name, ino, is_dir)`.
    fn proc_readdir(&self, rel_path: &str) -> Result<Vec<(String, u64, bool)>, i32>;
    /// Query `OP_RESOLVE_PID(vpid)` returning the host OS PID.
    fn resolve_host_pid(&self, vpid: i32) -> Result<i32, i32>;
}

/// Per-process mutable virtual `/proc` state (such as `oom_score_adj`) and
/// registered character-device factories.
#[derive(Default)]
pub struct VirtualFsState {
    pub oom_score_adj: i32,
    pub oom_score_adj_min: i32,
    pub io_uring_disabled: u8,
    pub pipe_max_size: u64,
    pub nr_open: u64,
    pub pid_max: u64,
    pub domainname: String,
    pub inotify_max_user_instances: u64,
    pub coredump_filter: u32,
    pub core_pattern: String,
    pub net_ipv4_conf_lo_tag: i32,
    pub net_ipv4_conf_default_tag: i32,
    pub lease_break_time: u32,
    pub msgmni: u32,
    pub mqueue_queues_max: u32,
    pub loop_devices: Arc<Mutex<[LoopDeviceSlot; 8]>>,
    pub user_ns: Arc<Mutex<UserNsState>>,
    pub proc_pid_maps: Arc<Mutex<ProcPidNamespaceMap>>,
    pub custom_devices: BTreeMap<PathBuf, Arc<dyn VirtualDeviceFactory>>,
    pub virt_net: Option<VirtNetContext>,
    pub sysvipc: Option<Arc<crate::sysvipc::SysvIpcState>>,
    pub container_proc_bridge: Option<Arc<dyn ContainerProcBridge>>,
    pub vtime: Arc<Mutex<VirtualTimeState>>,
    pub next_child_pid: Arc<AtomicI32>,
    pub guest_hostid: Arc<Mutex<Vec<u8>>>,
    pub guest_localtime: Arc<Mutex<Option<Vec<u8>>>>,
    pub known_children: Arc<Mutex<BTreeMap<i32, Arc<AtomicBool>>>>,
    pub vm_max_map_count: Arc<AtomicU32>,
    pub keys_gc_delay: Arc<AtomicU32>,
    pub keys_root_maxkeys: Arc<AtomicU32>,
    pub keys_maxkeys: Arc<AtomicU32>,
    pub keys_root_maxbytes: Arc<AtomicU32>,
    pub keys_maxbytes: Arc<AtomicU32>,
}

impl Clone for VirtualFsState {
    fn clone(&self) -> Self {
        Self {
            oom_score_adj: self.oom_score_adj,
            oom_score_adj_min: self.oom_score_adj_min,
            io_uring_disabled: self.io_uring_disabled,
            pipe_max_size: self.pipe_max_size,
            nr_open: self.nr_open,
            pid_max: self.pid_max,
            domainname: self.domainname.clone(),
            inotify_max_user_instances: self.inotify_max_user_instances,
            coredump_filter: self.coredump_filter,
            core_pattern: self.core_pattern.clone(),
            net_ipv4_conf_lo_tag: self.net_ipv4_conf_lo_tag,
            net_ipv4_conf_default_tag: self.net_ipv4_conf_default_tag,
            lease_break_time: self.lease_break_time,
            msgmni: self.msgmni,
            mqueue_queues_max: self.mqueue_queues_max,
            loop_devices: Arc::clone(&self.loop_devices),
            user_ns: Arc::clone(&self.user_ns),
            proc_pid_maps: Arc::clone(&self.proc_pid_maps),
            custom_devices: self.custom_devices.clone(),
            virt_net: self.virt_net.clone(),
            sysvipc: self.sysvipc.clone(),
            container_proc_bridge: self.container_proc_bridge.clone(),
            vtime: Arc::clone(&self.vtime),
            next_child_pid: Arc::clone(&self.next_child_pid),
            guest_hostid: Arc::clone(&self.guest_hostid),
            guest_localtime: Arc::clone(&self.guest_localtime),
            known_children: Arc::clone(&self.known_children),
            vm_max_map_count: Arc::clone(&self.vm_max_map_count),
            keys_gc_delay: Arc::clone(&self.keys_gc_delay),
            keys_root_maxkeys: Arc::clone(&self.keys_root_maxkeys),
            keys_maxkeys: Arc::clone(&self.keys_maxkeys),
            keys_root_maxbytes: Arc::clone(&self.keys_root_maxbytes),
            keys_maxbytes: Arc::clone(&self.keys_maxbytes),
        }
    }
}

impl VirtualFsState {
    pub fn register_char_device(
        &mut self,
        guest_path: impl Into<PathBuf>,
        factory: Arc<dyn VirtualDeviceFactory>,
    ) {
        self.custom_devices.insert(guest_path.into(), factory);
    }

    /// Write `/proc/self/oom_score_adj` enforcing real Linux `EACCES` on unprivileged
    /// lowering below `oom_score_adj_min` (requires `CAP_SYS_RESOURCE`) and persistence.
    pub fn write_oom_score_adj(&mut self, data: &[u8], cap_effective: u64) -> Result<usize, i32> {
        let text = std::str::from_utf8(data).map_err(|_| EINVAL)?.trim();
        if text.is_empty() {
            return Err(EINVAL);
        }
        let val: i32 = text.parse().map_err(|_| EINVAL)?;
        if !(-1000..=1000).contains(&val) {
            return Err(EINVAL);
        }
        let has_sys_resource = (cap_effective & (1u64 << CAP_SYS_RESOURCE)) != 0;
        if val < self.oom_score_adj_min && !has_sys_resource {
            return Err(EACCES);
        }
        self.oom_score_adj = val;
        if has_sys_resource || val > self.oom_score_adj_min {
            self.oom_score_adj_min = val;
        }
        Ok(data.len())
    }

    pub fn read_oom_score_adj_bytes(&self) -> Vec<u8> {
        format!("{}\n", self.oom_score_adj).into_bytes()
    }

    pub fn read_writable_proc_bytes(&self, kind: ProcWritableKind) -> Vec<u8> {
        match kind {
            ProcWritableKind::OomScoreAdj => self.read_oom_score_adj_bytes(),
            ProcWritableKind::UidMap => self.user_ns.lock().unwrap().read_uid_map_bytes(),
            ProcWritableKind::GidMap => self.user_ns.lock().unwrap().read_gid_map_bytes(),
            ProcWritableKind::Setgroups => self.user_ns.lock().unwrap().read_setgroups_bytes(),
            ProcWritableKind::PidUidMap(pid) => self
                .proc_pid_maps
                .lock()
                .unwrap()
                .read_file(pid, ProcIdMapFile::UidMap)
                .unwrap_or_default(),
            ProcWritableKind::PidGidMap(pid) => self
                .proc_pid_maps
                .lock()
                .unwrap()
                .read_file(pid, ProcIdMapFile::GidMap)
                .unwrap_or_default(),
            ProcWritableKind::PidSetgroups(pid) => self
                .proc_pid_maps
                .lock()
                .unwrap()
                .read_file(pid, ProcIdMapFile::Setgroups)
                .unwrap_or_else(|_| b"allow\n".to_vec()),
            ProcWritableKind::IoUringDisabled => {
                format!("{}\n", self.io_uring_disabled).into_bytes()
            }
            ProcWritableKind::PipeMaxSize => {
                let v = if self.pipe_max_size == 0 {
                    1_048_576
                } else {
                    self.pipe_max_size
                };
                format!("{v}\n").into_bytes()
            }
            ProcWritableKind::NrOpen => {
                let v = if self.nr_open == 0 {
                    1_048_576
                } else {
                    self.nr_open
                };
                format!("{v}\n").into_bytes()
            }
            ProcWritableKind::PidMax => {
                let v = if self.pid_max == 0 {
                    4_194_304
                } else {
                    self.pid_max
                };
                format!("{v}\n").into_bytes()
            }
            ProcWritableKind::DomainName => {
                let s = if self.domainname.is_empty() {
                    "(none)"
                } else {
                    &self.domainname
                };
                format!("{s}\n").into_bytes()
            }
            ProcWritableKind::InotifyMaxUserInstances => {
                let v = if self.inotify_max_user_instances == 0 {
                    128
                } else {
                    self.inotify_max_user_instances
                };
                format!("{v}\n").into_bytes()
            }
            ProcWritableKind::CoredumpFilter => {
                let v = if self.coredump_filter == 0 {
                    0x33
                } else {
                    self.coredump_filter
                };
                format!("{v:08x}\n").into_bytes()
            }
            ProcWritableKind::CorePattern => {
                let s = if self.core_pattern.is_empty() {
                    "core"
                } else {
                    &self.core_pattern
                };
                format!("{s}\n").into_bytes()
            }
            ProcWritableKind::NetIpv4ConfLoTag => {
                format!("{}\n", self.net_ipv4_conf_lo_tag).into_bytes()
            }
            ProcWritableKind::NetIpv4ConfDefaultTag => {
                format!("{}\n", self.net_ipv4_conf_default_tag).into_bytes()
            }
            ProcWritableKind::VmDropCaches => b"0\n".to_vec(),
            ProcWritableKind::LeaseBreakTime => {
                let v = if self.lease_break_time == 0 {
                    45
                } else {
                    self.lease_break_time
                };
                format!("{v}\n").into_bytes()
            }
            ProcWritableKind::Msgmni => {
                let v = if self.msgmni == 0 { 32000 } else { self.msgmni };
                format!("{v}\n").into_bytes()
            }
            ProcWritableKind::MqueueQueuesMax => {
                let v = if self.mqueue_queues_max == 0 {
                    256
                } else {
                    self.mqueue_queues_max
                };
                format!("{v}\n").into_bytes()
            }
            ProcWritableKind::MsgNextId => {
                let v = self
                    .sysvipc
                    .as_ref()
                    .map(|s| s.get_msg_next_id())
                    .unwrap_or(-1);
                format!("{v}\n").into_bytes()
            }
            ProcWritableKind::ShmNextId => {
                let v = self
                    .sysvipc
                    .as_ref()
                    .map(|s| s.get_shm_next_id())
                    .unwrap_or(-1);
                format!("{v}\n").into_bytes()
            }
            ProcWritableKind::ShmMax => {
                let v = self
                    .sysvipc
                    .as_ref()
                    .map(|s| s.get_shmmax())
                    .unwrap_or(crate::sysvipc::SHMMAX);
                format!("{v}\n").into_bytes()
            }
            ProcWritableKind::NsLastPid => {
                let next = self.next_child_pid.load(Ordering::Acquire);
                let last = if next > 1 { next - 1 } else { 1 };
                format!("{last}\n").into_bytes()
            }
            ProcWritableKind::TimensOffsets => self.vtime.lock().unwrap().read_timens_offsets(),
            ProcWritableKind::EtcHostid => {
                let g = self.guest_hostid.lock().unwrap();
                if g.is_empty() {
                    vec![0u8; 4]
                } else {
                    g.clone()
                }
            }
            ProcWritableKind::EtcLocaltime => {
                let mut g = self.guest_localtime.lock().unwrap();
                if g.is_none() {
                    *g = Some(std::fs::read("/etc/localtime").unwrap_or_default());
                }
                g.clone().unwrap_or_default()
            }
            ProcWritableKind::VmMaxMapCount => {
                let v = self.vm_max_map_count.load(Ordering::Acquire);
                let eff = if v == 0 { 65530 } else { v };
                format!("{eff}\n").into_bytes()
            }
            // HyperCage does not allocate host hugetlb pools: honestly report 0 hugepages.
            ProcWritableKind::VmNrHugepages | ProcWritableKind::VmCompactMemory => b"0\n".to_vec(),
            ProcWritableKind::KeysGcDelay => {
                let v = self.keys_gc_delay.load(Ordering::Acquire);
                // 0 is valid; encode unset as u32::MAX or default 300 if uninitialized (we init on demand via u32::MAX? Wait: Default is 0, so store `val + 1` or init!).
                let eff = if v == 0 { 300 } else { v - 1 };
                format!("{eff}\n").into_bytes()
            }
            ProcWritableKind::KeysRootMaxkeys => {
                let v = self.keys_root_maxkeys.load(Ordering::Acquire);
                let eff = if v == 0 { 1_000_000 } else { v };
                format!("{eff}\n").into_bytes()
            }
            ProcWritableKind::KeysMaxkeys => {
                let v = self.keys_maxkeys.load(Ordering::Acquire);
                let eff = if v == 0 { 200 } else { v };
                format!("{eff}\n").into_bytes()
            }
            ProcWritableKind::KeysRootMaxbytes => {
                let v = self.keys_root_maxbytes.load(Ordering::Acquire);
                let eff = if v == 0 { 25_000_000 } else { v };
                format!("{eff}\n").into_bytes()
            }
            ProcWritableKind::KeysMaxbytes => {
                let v = self.keys_maxbytes.load(Ordering::Acquire);
                let eff = if v == 0 { 20_000 } else { v };
                format!("{eff}\n").into_bytes()
            }
        }
    }

    pub fn write_writable_proc(
        &mut self,
        kind: ProcWritableKind,
        data: &[u8],
        cap_effective: u64,
    ) -> Result<usize, i32> {
        match kind {
            ProcWritableKind::OomScoreAdj => self.write_oom_score_adj(data, cap_effective),
            ProcWritableKind::UidMap => self.user_ns.lock().unwrap().write_uid_map(data, cap_effective),
            ProcWritableKind::GidMap => self.user_ns.lock().unwrap().write_gid_map(data, cap_effective),
            ProcWritableKind::Setgroups => self.user_ns.lock().unwrap().write_setgroups(data),
            ProcWritableKind::PidUidMap(pid) => {
                self.proc_pid_maps.lock().unwrap().write_uid_map(pid, data)
            }
            ProcWritableKind::PidGidMap(pid) => {
                let privileged = (cap_effective & (1u64 << CAP_SETGID)) != 0;
                self.proc_pid_maps
                    .lock()
                    .unwrap()
                    .write_gid_map(pid, data, privileged)
            }
            ProcWritableKind::PidSetgroups(pid) => {
                self.proc_pid_maps.lock().unwrap().write_setgroups(pid, data)
            }
            ProcWritableKind::IoUringDisabled => {
                let text = std::str::from_utf8(data).map_err(|_| EINVAL)?.trim();
                let val: u8 = text.parse().map_err(|_| EINVAL)?;
                if val > 2 {
                    return Err(EINVAL);
                }
                self.io_uring_disabled = val;
                Ok(data.len())
            }
            ProcWritableKind::PipeMaxSize => {
                let text = std::str::from_utf8(data).map_err(|_| EINVAL)?.trim();
                let val: u64 = text.parse().map_err(|_| EINVAL)?;
                if val < 4096 {
                    return Err(EINVAL);
                }
                self.pipe_max_size = val;
                Ok(data.len())
            }
            ProcWritableKind::NrOpen => {
                let text = std::str::from_utf8(data).map_err(|_| EINVAL)?.trim();
                let val: u64 = text.parse().map_err(|_| EINVAL)?;
                if val < 8 {
                    return Err(EINVAL);
                }
                self.nr_open = val;
                Ok(data.len())
            }
            ProcWritableKind::PidMax => {
                let text = std::str::from_utf8(data).map_err(|_| EINVAL)?.trim();
                let val: u64 = text.parse().map_err(|_| EINVAL)?;
                if val < 301 || val > 4_194_304 {
                    return Err(EINVAL);
                }
                self.pid_max = val;
                Ok(data.len())
            }
            ProcWritableKind::DomainName => {
                let text = std::str::from_utf8(data).map_err(|_| EINVAL)?.trim_end_matches('\n');
                self.domainname = text.to_string();
                Ok(data.len())
            }
            ProcWritableKind::InotifyMaxUserInstances => {
                let text = std::str::from_utf8(data).map_err(|_| EINVAL)?.trim();
                let val: u64 = text.parse().map_err(|_| EINVAL)?;
                if val == 0 {
                    return Err(EINVAL);
                }
                self.inotify_max_user_instances = val;
                Ok(data.len())
            }
            ProcWritableKind::CoredumpFilter => {
                let text = std::str::from_utf8(data).map_err(|_| EINVAL)?.trim();
                let clean = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")).unwrap_or(text);
                let val = u32::from_str_radix(clean, 16)
                    .or_else(|_| text.parse::<u32>())
                    .map_err(|_| EINVAL)?;
                self.coredump_filter = val;
                Ok(data.len())
            }
            ProcWritableKind::CorePattern => {
                let text = std::str::from_utf8(data).map_err(|_| EINVAL)?.trim_end_matches('\n');
                self.core_pattern = text.to_string();
                Ok(data.len())
            }
            ProcWritableKind::NetIpv4ConfLoTag => {
                let text = std::str::from_utf8(data).map_err(|_| EINVAL)?.trim();
                let val: i32 = text.parse().map_err(|_| EINVAL)?;
                self.net_ipv4_conf_lo_tag = val;
                Ok(data.len())
            }
            ProcWritableKind::NetIpv4ConfDefaultTag => {
                let text = std::str::from_utf8(data).map_err(|_| EINVAL)?.trim();
                let val: i32 = text.parse().map_err(|_| EINVAL)?;
                self.net_ipv4_conf_default_tag = val;
                Ok(data.len())
            }
            ProcWritableKind::VmDropCaches => {
                let text = std::str::from_utf8(data).map_err(|_| EINVAL)?.trim();
                let val: u32 = text.parse().map_err(|_| EINVAL)?;
                if val > 4 {
                    return Err(EINVAL);
                }
                Ok(data.len())
            }
            ProcWritableKind::LeaseBreakTime => {
                let text = std::str::from_utf8(data).map_err(|_| EINVAL)?.trim();
                let val: u32 = text.parse().map_err(|_| EINVAL)?;
                self.lease_break_time = val.max(1);
                Ok(data.len())
            }
            ProcWritableKind::Msgmni => {
                let text = std::str::from_utf8(data).map_err(|_| EINVAL)?.trim();
                let val: u32 = text.parse().map_err(|_| EINVAL)?;
                if val > 32768 {
                    return Err(EINVAL);
                }
                self.msgmni = val.max(1);
                Ok(data.len())
            }
            ProcWritableKind::MqueueQueuesMax => {
                let text = std::str::from_utf8(data).map_err(|_| EINVAL)?.trim();
                let val: u32 = text.parse().map_err(|_| EINVAL)?;
                if val == 0 {
                    return Err(EINVAL);
                }
                self.mqueue_queues_max = val;
                Ok(data.len())
            }
            ProcWritableKind::MsgNextId => {
                let text = std::str::from_utf8(data).map_err(|_| EINVAL)?.trim();
                let val: i32 = text.parse().map_err(|_| EINVAL)?;
                if val < -1 {
                    return Err(EINVAL);
                }
                if let Some(ref sysv) = self.sysvipc {
                    sysv.set_msg_next_id(val);
                }
                Ok(data.len())
            }
            ProcWritableKind::ShmNextId => {
                let text = std::str::from_utf8(data).map_err(|_| EINVAL)?.trim();
                let val: i32 = text.parse().map_err(|_| EINVAL)?;
                if val < -1 {
                    return Err(EINVAL);
                }
                if let Some(ref sysv) = self.sysvipc {
                    sysv.set_shm_next_id(val);
                }
                Ok(data.len())
            }
            ProcWritableKind::ShmMax => {
                let text = std::str::from_utf8(data).map_err(|_| EINVAL)?.trim();
                let val: u64 = text.parse().map_err(|_| EINVAL)?;
                let capped = (val as usize).min(crate::sysvipc::SHMMAX);
                if let Some(ref sysv) = self.sysvipc {
                    sysv.set_shmmax(capped);
                }
                Ok(data.len())
            }
            ProcWritableKind::NsLastPid => {
                if (cap_effective & (1u64 << CAP_SYS_ADMIN)) == 0 {
                    return Err(EPERM);
                }
                let text = std::str::from_utf8(data).map_err(|_| EINVAL)?.trim();
                let val: i32 = text.parse().map_err(|_| EINVAL)?;
                let pid_max = if self.pid_max == 0 {
                    4_194_304
                } else {
                    self.pid_max
                };
                if val < 0 || (val as u64) >= pid_max {
                    return Err(EINVAL);
                }
                self.next_child_pid
                    .store(val.saturating_add(1).max(1), Ordering::Release);
                Ok(data.len())
            }
            ProcWritableKind::TimensOffsets => {
                if (cap_effective & (1u64 << CAP_SYS_ADMIN)) == 0 {
                    return Err(EPERM);
                }
                self.vtime.lock().unwrap().write_timens_offsets(data)
            }
            ProcWritableKind::EtcHostid => {
                // CAP_DAC_OVERRIDE = 1
                if (cap_effective & (1u64 << 1)) == 0 {
                    return Err(EACCES);
                }
                *self.guest_hostid.lock().unwrap() = data.to_vec();
                Ok(data.len())
            }
            ProcWritableKind::EtcLocaltime => {
                // CAP_DAC_OVERRIDE = 1
                if (cap_effective & (1u64 << 1)) == 0 {
                    return Err(EACCES);
                }
                *self.guest_localtime.lock().unwrap() = Some(data.to_vec());
                Ok(data.len())
            }
            ProcWritableKind::VmMaxMapCount => {
                if (cap_effective & (1u64 << CAP_SYS_ADMIN)) == 0
                    && (cap_effective & (1u64 << 1)) == 0
                {
                    return Err(EACCES);
                }
                let text = std::str::from_utf8(data).map_err(|_| EINVAL)?.trim();
                let val: u32 = text.parse().map_err(|_| EINVAL)?;
                if val == 0 {
                    return Err(EINVAL);
                }
                self.vm_max_map_count.store(val, Ordering::Release);
                Ok(data.len())
            }
            ProcWritableKind::VmNrHugepages | ProcWritableKind::VmCompactMemory => {
                let text = std::str::from_utf8(data).map_err(|_| EINVAL)?.trim();
                let _val: u64 = text.parse().map_err(|_| EINVAL)?;
                // Real Linux `mm/hugetlb.c` (`nr_hugepages_store_common`) accepts valid counts
                // and leaves `nr_hugepages` at the actually allocated count (0 here).
                Ok(data.len())
            }
            ProcWritableKind::KeysGcDelay => {
                if (cap_effective & (1u64 << CAP_SYS_ADMIN)) == 0
                    && (cap_effective & (1u64 << 1)) == 0
                {
                    return Err(EACCES);
                }
                let text = std::str::from_utf8(data).map_err(|_| EINVAL)?.trim();
                let val: u32 = text.parse().map_err(|_| EINVAL)?;
                self.keys_gc_delay
                    .store(val.saturating_add(1), Ordering::Release);
                Ok(data.len())
            }
            ProcWritableKind::KeysRootMaxkeys => {
                if (cap_effective & (1u64 << CAP_SYS_ADMIN)) == 0
                    && (cap_effective & (1u64 << 1)) == 0
                {
                    return Err(EACCES);
                }
                let text = std::str::from_utf8(data).map_err(|_| EINVAL)?.trim();
                let val: u32 = text.parse().map_err(|_| EINVAL)?;
                if val == 0 {
                    return Err(EINVAL);
                }
                self.keys_root_maxkeys.store(val, Ordering::Release);
                Ok(data.len())
            }
            ProcWritableKind::KeysMaxkeys => {
                if (cap_effective & (1u64 << CAP_SYS_ADMIN)) == 0
                    && (cap_effective & (1u64 << 1)) == 0
                {
                    return Err(EACCES);
                }
                let text = std::str::from_utf8(data).map_err(|_| EINVAL)?.trim();
                let val: u32 = text.parse().map_err(|_| EINVAL)?;
                if val == 0 {
                    return Err(EINVAL);
                }
                self.keys_maxkeys.store(val, Ordering::Release);
                Ok(data.len())
            }
            ProcWritableKind::KeysRootMaxbytes => {
                if (cap_effective & (1u64 << CAP_SYS_ADMIN)) == 0
                    && (cap_effective & (1u64 << 1)) == 0
                {
                    return Err(EACCES);
                }
                let text = std::str::from_utf8(data).map_err(|_| EINVAL)?.trim();
                let val: u32 = text.parse().map_err(|_| EINVAL)?;
                if val == 0 {
                    return Err(EINVAL);
                }
                self.keys_root_maxbytes.store(val, Ordering::Release);
                Ok(data.len())
            }
            ProcWritableKind::KeysMaxbytes => {
                if (cap_effective & (1u64 << CAP_SYS_ADMIN)) == 0
                    && (cap_effective & (1u64 << 1)) == 0
                {
                    return Err(EACCES);
                }
                let text = std::str::from_utf8(data).map_err(|_| EINVAL)?.trim();
                let val: u32 = text.parse().map_err(|_| EINVAL)?;
                if val == 0 {
                    return Err(EINVAL);
                }
                self.keys_maxbytes.store(val, Ordering::Release);
                Ok(data.len())
            }
        }
    }
}

/// Classification of a virtual `/proc`, `/sys`, or `/dev` path.
pub enum VirtualTarget {
    /// Static or dynamically synthesized read-only file content.
    ReadOnlyFile(Vec<u8>),
    /// Writable `/proc/self/{oom_score_adj,uid_map,gid_map,setgroups}`.
    WritableProc(ProcWritableKind),
    /// Symlink with target string (e.g. `/proc/self` -> `<pid>`, `/proc/self/exe` -> exe).
    Symlink(String),
    /// Symlink referencing an open file descriptor (`/proc/self/fd/<n>`, `/dev/stdin`, etc.).
    FdLink { fd: i32, target: String },
    /// Virtual directory with listing `(ino, d_type, name)`.
    Directory(Vec<(u64, u8, String)>),
    /// Built-in character devices.
    DevNull,
    DevZero,
    DevUrandom,
    DevFull,
    /// Pure-Rust in-VMM `/dev/loop-control` and `/dev/loop0..7` virtual block devices.
    DevLoopControl,
    DevLoop(u8),
    /// Pure-Rust in-VMM `/dev/userfaultfd` factory device (`USERFAULTFD_IOC_NEW`).
    DevUserfaultFd,
    /// Pure-Rust in-VMM `/dev/ptmx` and `/dev/pts/<0..15>` virtual pseudoterminals.
    DevPtmx,
    DevPts(u8),
    /// Pluggable character device (e.g. `/dev/fuse`).
    CustomCharDevice(Arc<dyn VirtualDeviceFactory>),
    /// Explicitly denied virtual path (e.g. `/proc/self/mem`, `/proc/<pid>/mem`,
    /// `/proc/kcore`, `/proc/kmem`) that must never fall through to host procfs.
    Denied(i32),
}

fn read_host_proc_state(host_pid: Option<u32>) -> Option<char> {
    let pid = host_pid?;
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let rparen = stat.rfind(')')?;
    stat[rparen + 1..].trim_start().chars().next()
}

fn is_denied_proc_mem_path(path: &str) -> bool {
    if matches!(
        path,
        "/proc/self/mem" | "/proc/thread-self/mem" | "/proc/kcore" | "/proc/kmem"
    ) {
        return true;
    }
    if let Some(rest) = path.strip_prefix("/proc/") {
        let mut parts = rest.split('/');
        let first = parts.next().unwrap_or("");
        let first_ok = first == "self"
            || first == "thread-self"
            || (!first.is_empty() && first.bytes().all(|b| b.is_ascii_digit()));
        if first_ok {
            match (parts.next(), parts.next(), parts.next(), parts.next()) {
                (Some("mem"), None, _, _) => return true,
                (Some("task"), Some(tid), Some("mem"), None)
                    if !tid.is_empty() && tid.bytes().all(|b| b.is_ascii_digit()) =>
                {
                    return true;
                }
                _ => {}
            }
        }
    }
    false
}

/// Resolve a normalized virtual path against the built-in `/proc`, `/sys`, and `/dev`
/// overlay. Returns `None` if the path is not intercepted by the virtual overlay.
pub fn lookup_virtual_path(
    vpath: &Path,
    proc_snap: &ProcSnapshot,
    vstate: &VirtualFsState,
) -> Option<VirtualTarget> {
    if let Some(factory) = vstate.custom_devices.get(vpath) {
        return Some(VirtualTarget::CustomCharDevice(Arc::clone(factory)));
    }

    let s = vpath.to_str()?;
    if is_denied_proc_mem_path(s) {
        return Some(VirtualTarget::Denied(EACCES));
    }
    let pid_str = proc_snap.pid.to_string();

    // Normalize `/proc/<own_pid>` and `/proc/thread-self/...` to `/proc/self...`
    let is_thread_self_status = s == "/proc/thread-self/status";
    let normalized_proc: Option<String> = if s == format!("/proc/{pid_str}") {
        Some("/proc/self_dir".to_string())
    } else if s == "/proc/thread-self" {
        return Some(VirtualTarget::Symlink(format!(
            "{}/task/{}",
            proc_snap.pid, proc_snap.tid
        )));
    } else if let Some(rest) = s.strip_prefix("/proc/thread-self/") {
        Some(format!("/proc/self/{rest}"))
    } else {
        s.strip_prefix(&format!("/proc/{pid_str}/"))
            .map(|rest| format!("/proc/self/{rest}"))
    };
    let key = normalized_proc.as_deref().unwrap_or(s);

    match key {
        "/proc" => {
            let mut entries = vec![
                (100, 4, ".".to_string()),
                (1, 4, "..".to_string()),
                (101, 10, "self".to_string()),
                (106, 10, "thread-self".to_string()),
                (102, 4, pid_str),
                (103, 4, "sys".to_string()),
                (104, 8, "cpuinfo".to_string()),
                (107, 8, "meminfo".to_string()),
                (108, 8, "uptime".to_string()),
                (109, 8, "loadavg".to_string()),
                (124, 8, "version".to_string()),
                (125, 8, "stat".to_string()),
                (126, 8, "mounts".to_string()),
                (127, 8, "filesystems".to_string()),
            ];
            if vstate.virt_net.is_some() {
                entries.push((105, 4, "net".to_string()));
            }
            if let Some(ref bridge) = vstate.container_proc_bridge {
                if let Ok(remote) = bridge.proc_readdir("") {
                    for (name, ino, is_dir) in remote {
                        if !entries.iter().any(|(_, _, existing)| existing == &name) {
                            entries.push((ino.max(40_000), if is_dir { 4 } else { 8 }, name));
                        }
                    }
                }
            }
            entries.sort_by(|a, b| a.2.cmp(&b.2));
            Some(VirtualTarget::Directory(entries))
        }
        "/boot/config-6.18.0-hypercage" | "/boot/config-6.8.0-hypercage" => {
            Some(VirtualTarget::ReadOnlyFile(
                b"# HyperCage kernel config\nCONFIG_EVENTFD=y\nCONFIG_EPOLL=y\nCONFIG_TIMERFD=y\nCONFIG_SIGNALFD=y\nCONFIG_INOTIFY_USER=y\nCONFIG_FUTEX=y\nCONFIG_POSIX_TIMERS=y\nCONFIG_IO_URING=y\nCONFIG_USER_NS=y\nCONFIG_PID_NS=y\nCONFIG_NET_NS=y\nCONFIG_IPC_NS=y\nCONFIG_UTS_NS=y\nCONFIG_CGROUPS=y\nCONFIG_SECCOMP=y\nCONFIG_BPF_SYSCALL=y\nCONFIG_OVERLAY_FS=y\nCONFIG_TMPFS=y\nCONFIG_SHMEM=y\nCONFIG_KEYS=y\nCONFIG_MEMFD_CREATE=y\n"
                    .to_vec(),
            ))
        }
        "/proc/meminfo" => Some(VirtualTarget::ReadOnlyFile(
            render_meminfo(proc_snap).into_bytes(),
        )),
        "/proc/uptime" => {
            let up = proc_snap.uptime_secs.max(1);
            Some(VirtualTarget::ReadOnlyFile(
                format!("{up}.00 {up}.00\n").into_bytes(),
            ))
        }
        "/proc/loadavg" => Some(VirtualTarget::ReadOnlyFile(
            format!(
                "0.00 0.00 0.00 1/{} {}\n",
                proc_snap.live_tids.len().max(1),
                proc_snap.pid
            )
            .into_bytes(),
        )),
        "/proc/version" => Some(VirtualTarget::ReadOnlyFile(
            b"Linux version 6.8.0-hypercage (hypercage@rust) (rustc) #1 SMP PREEMPT_DYNAMIC\n"
                .to_vec(),
        )),
        "/proc/stat" => Some(VirtualTarget::ReadOnlyFile(
            b"cpu  2 0 2 200 0 0 0 0 0 0\ncpu0 1 0 1 100 0 0 0 0 0 0\ncpu1 1 0 1 100 0 0 0 0 0 0\nintr 0\nctxt 1\nbtime 1700000000\nprocesses 1\nprocs_running 1\nprocs_blocked 0\n"
                .to_vec(),
        )),
        "/proc/mounts" | "/proc/self/mounts" => Some(VirtualTarget::ReadOnlyFile(
            b"rootfs / rootfs rw 0 0\nproc /proc proc rw,nosuid,nodev,noexec,relatime 0 0\nsysfs /sys sysfs ro,nosuid,nodev,noexec 0 0\ntmpfs /tmp tmpfs rw,nosuid,nodev 0 0\ntmpfs /dev/shm tmpfs rw,nosuid,nodev 0 0\n"
                .to_vec(),
        )),
        "/proc/filesystems" => Some(VirtualTarget::ReadOnlyFile(
            b"nodev\tsysfs\nnodev\ttmpfs\nnodev\tbdev\nnodev\tproc\nnodev\tcgroup\nnodev\tcgroup2\nnodev\tdevtmpfs\nnodev\tsockfs\nnodev\tpipefs\nnodev\tanon_inodefs\nnodev\tdevpts\nnodev\tmqueue\nnodev\tfuse\nnodev\toverlay\nnodev\tbpf\n"
                .to_vec(),
        )),
        "/proc/self/mountinfo" => Some(VirtualTarget::ReadOnlyFile(
            b"1 1 0:1 / / rw - rootfs rootfs rw\n2 1 0:2 / /proc rw,nosuid,nodev,noexec - proc proc rw\n3 1 0:3 / /tmp rw,nosuid,nodev - tmpfs tmpfs rw\n4 1 0:4 / /dev/shm rw,nosuid,nodev - tmpfs tmpfs rw\n"
                .to_vec(),
        )),
        "/proc/net" => {
            vstate.virt_net.as_ref()?;
            Some(VirtualTarget::Directory(vec![
                (105, 4, ".".to_string()),
                (100, 4, "..".to_string()),
                (150, 8, "dev".to_string()),
                (151, 8, "route".to_string()),
                (152, 8, "tcp".to_string()),
                (153, 8, "udp".to_string()),
                (154, 8, "ipv6_route".to_string()),
                (155, 8, "if_inet6".to_string()),
                (156, 8, "tcp6".to_string()),
                (157, 8, "udp6".to_string()),
            ]))
        }
        "/proc/net/dev"
        | "/proc/net/route"
        | "/proc/net/tcp"
        | "/proc/net/udp"
        | "/proc/net/tcp6"
        | "/proc/net/udp6"
        | "/proc/net/ipv6_route"
        | "/proc/net/if_inet6" => {
            let net = vstate.virt_net.as_ref()?;
            let text = net.read_proc_or_sys(key).ok()?;
            Some(VirtualTarget::ReadOnlyFile(text.into_bytes()))
        }
        "/proc/self" => Some(VirtualTarget::Symlink(pid_str)),
        "/proc/self_dir" => Some(VirtualTarget::Directory(vec![
            (102, 4, ".".to_string()),
            (100, 4, "..".to_string()),
            (110, 10, "exe".to_string()),
            (111, 8, "cmdline".to_string()),
            (112, 8, "status".to_string()),
            (113, 8, "maps".to_string()),
            (141, 8, "smaps".to_string()),
            (144, 8, "pagemap".to_string()),
            (143, 8, "timerslack_ns".to_string()),
            (150, 4, "ns".to_string()),
            (114, 8, "oom_score_adj".to_string()),
            (115, 4, "fd".to_string()),
            (126, 4, "fdinfo".to_string()),
            (116, 8, "comm".to_string()),
            (117, 8, "stat".to_string()),
            (118, 8, "statm".to_string()),
            (119, 10, "cwd".to_string()),
            (122, 10, "root".to_string()),
            (123, 4, "task".to_string()),
            (127, 8, "limits".to_string()),
            (130, 8, "uid_map".to_string()),
            (131, 8, "gid_map".to_string()),
            (132, 8, "setgroups".to_string()),
            (149, 8, "timens_offsets".to_string()),
        ])),
        "/proc/self/fdinfo" => {
            let mut entries = vec![
                (126, 4, ".".to_string()),
                (102, 4, "..".to_string()),
            ];
            for (fd, _) in &proc_snap.open_fds {
                entries.push((15_000 + *fd as u64, 8, fd.to_string()));
            }
            Some(VirtualTarget::Directory(entries))
        }
        "/proc/self/limits" => Some(VirtualTarget::ReadOnlyFile(
            proc_snap.limits_text.as_bytes().to_vec(),
        )),
        "/proc/self/task" => {
            let mut entries = vec![
                (123, 4, ".".to_string()),
                (102, 4, "..".to_string()),
            ];
            for &t in &proc_snap.live_tids {
                entries.push((20_000 + u64::from(t), 4, t.to_string()));
            }
            Some(VirtualTarget::Directory(entries))
        }
        "/proc/self/fd" | "/dev/fd" => {
            let mut entries = vec![
                (115, 4, ".".to_string()),
                (102, 4, "..".to_string()),
            ];
            for (fd, _) in &proc_snap.open_fds {
                entries.push((10_000 + *fd as u64, 10, fd.to_string()));
            }
            Some(VirtualTarget::Directory(entries))
        }
        "/proc/self/exe" => Some(VirtualTarget::Symlink(proc_snap.exe_path.clone())),
        "/proc/self/cwd" => Some(VirtualTarget::Symlink(proc_snap.cwd.clone())),
        "/proc/self/root" => Some(VirtualTarget::Symlink("/".to_string())),
        "/proc/self/comm" => Some(VirtualTarget::ReadOnlyFile(
            format!("{}\n", proc_snap.comm).into_bytes(),
        )),
        "/proc/self/stat" => {
            let state_ch = if proc_snap.sleeping_tids.contains(&proc_snap.pid) {
                'S'
            } else {
                'R'
            };
            Some(VirtualTarget::ReadOnlyFile(
                render_proc_stat(
                    proc_snap.pid,
                    &proc_snap.comm,
                    state_ch,
                    proc_snap.ppid,
                    proc_snap.pgid,
                    proc_snap.sid,
                    proc_snap.vm_size_kb,
                    proc_snap.utime_ticks,
                )
                .into_bytes(),
            ))
        }
        "/proc/self/statm" => {
            let pages = proc_snap.vm_size_kb / 4;
            Some(VirtualTarget::ReadOnlyFile(
                format!("{pages} {pages} 0 1 0 {pages} 0\n").into_bytes(),
            ))
        }
        "/proc/self/cmdline" => {
            let mut out = Vec::new();
            for arg in &proc_snap.cmdline {
                out.extend_from_slice(arg.as_bytes());
                out.push(0);
            }
            Some(VirtualTarget::ReadOnlyFile(out))
        }
        "/proc/self/status" => {
            let tid_override = if is_thread_self_status {
                Some(proc_snap.tid)
            } else {
                None
            };
            Some(VirtualTarget::ReadOnlyFile(
                render_proc_status_for_tid(proc_snap, tid_override).into_bytes(),
            ))
        }
        "/proc/self/maps" => Some(VirtualTarget::ReadOnlyFile(
            proc_snap.maps_text.as_bytes().to_vec(),
        )),
        "/proc/self/smaps" => Some(VirtualTarget::ReadOnlyFile(
            proc_snap.smaps_text.as_bytes().to_vec(),
        )),
        "/proc/self/pagemap" => Some(VirtualTarget::ReadOnlyFile(Vec::new())),
        "/proc/self/timerslack_ns" => Some(VirtualTarget::ReadOnlyFile(
            format!("{}\n", proc_snap.timer_slack_ns).into_bytes(),
        )),
        "/proc/self/oom_score_adj" => Some(VirtualTarget::WritableProc(ProcWritableKind::OomScoreAdj)),
        "/proc/self/coredump_filter" => {
            Some(VirtualTarget::WritableProc(ProcWritableKind::CoredumpFilter))
        }
        "/proc/self/timens_offsets" => {
            Some(VirtualTarget::WritableProc(ProcWritableKind::TimensOffsets))
        }
        "/proc/self/ns" => Some(VirtualTarget::Directory(vec![
            (150, 4, ".".to_string()),
            (101, 4, "..".to_string()),
            (151, 10, "pid".to_string()),
            (152, 10, "uts".to_string()),
            (153, 10, "user".to_string()),
            (154, 10, "mnt".to_string()),
            (155, 10, "net".to_string()),
            (156, 10, "ipc".to_string()),
            (157, 10, "cgroup".to_string()),
            (158, 10, "time".to_string()),
            (159, 10, "time_for_children".to_string()),
        ])),
        "/proc/self/ns/pid" => Some(VirtualTarget::ReadOnlyFile(b"pid:[4026531836]\n".to_vec())),
        "/proc/self/ns/uts" => Some(VirtualTarget::ReadOnlyFile(
            format!(
                "uts:[4026531838]:{}\0{}\n",
                proc_snap.uts_nodename, proc_snap.uts_domainname
            )
            .into_bytes(),
        )),
        "/proc/self/ns/user" => Some(VirtualTarget::ReadOnlyFile(b"user:[4026531837]\n".to_vec())),
        "/proc/self/ns/mnt" => Some(VirtualTarget::ReadOnlyFile(b"mnt:[4026531840]\n".to_vec())),
        "/proc/self/ns/net" => Some(VirtualTarget::ReadOnlyFile(b"net:[4026531992]\n".to_vec())),
        "/proc/self/ns/ipc" => Some(VirtualTarget::ReadOnlyFile(b"ipc:[4026531839]\n".to_vec())),
        "/proc/self/ns/cgroup" => {
            Some(VirtualTarget::ReadOnlyFile(b"cgroup:[4026531835]\n".to_vec()))
        }
        "/proc/self/ns/time" => {
            let vt = vstate.vtime.lock().unwrap();
            Some(VirtualTarget::ReadOnlyFile(
                format!(
                    "time:[{}]:{}:{}\n",
                    vt.time_ns_ino, vt.mono_offset_ns, vt.boottime_offset_ns
                )
                .into_bytes(),
            ))
        }
        "/proc/self/ns/time_for_children" => {
            let vt = vstate.vtime.lock().unwrap();
            let (m, b) = if vt.child_timens_pending {
                (vt.child_mono_offset_ns, vt.child_boottime_offset_ns)
            } else {
                (vt.mono_offset_ns, vt.boottime_offset_ns)
            };
            Some(VirtualTarget::ReadOnlyFile(
                format!("time:[{}]:{m}:{b}\n", vt.time_for_children_ns_ino).into_bytes(),
            ))
        }
        "/proc/self/uid_map" => Some(VirtualTarget::WritableProc(ProcWritableKind::UidMap)),
        "/proc/self/gid_map" => Some(VirtualTarget::WritableProc(ProcWritableKind::GidMap)),
        "/proc/self/setgroups" => Some(VirtualTarget::WritableProc(ProcWritableKind::Setgroups)),
        "/proc/sys" => Some(VirtualTarget::Directory(vec![
            (103, 4, ".".to_string()),
            (100, 4, "..".to_string()),
            (120, 4, "kernel".to_string()),
            (133, 4, "fs".to_string()),
            (146, 4, "vm".to_string()),
            (160, 4, "net".to_string()),
        ])),
        "/proc/sys/net" => Some(VirtualTarget::Directory(vec![
            (160, 4, ".".to_string()),
            (103, 4, "..".to_string()),
            (161, 4, "ipv4".to_string()),
        ])),
        "/proc/sys/net/ipv4" => Some(VirtualTarget::Directory(vec![
            (161, 4, ".".to_string()),
            (160, 4, "..".to_string()),
            (162, 4, "conf".to_string()),
        ])),
        "/proc/sys/net/ipv4/conf" => Some(VirtualTarget::Directory(vec![
            (162, 4, ".".to_string()),
            (161, 4, "..".to_string()),
            (163, 4, "lo".to_string()),
            (164, 4, "default".to_string()),
        ])),
        "/proc/sys/net/ipv4/conf/lo" => Some(VirtualTarget::Directory(vec![
            (163, 4, ".".to_string()),
            (162, 4, "..".to_string()),
            (165, 8, "tag".to_string()),
        ])),
        "/proc/sys/net/ipv4/conf/default" => Some(VirtualTarget::Directory(vec![
            (164, 4, ".".to_string()),
            (162, 4, "..".to_string()),
            (166, 8, "tag".to_string()),
        ])),
        "/proc/sys/net/ipv4/conf/lo/tag" => Some(VirtualTarget::WritableProc(
            ProcWritableKind::NetIpv4ConfLoTag,
        )),
        "/proc/sys/net/ipv4/conf/default/tag" => Some(VirtualTarget::WritableProc(
            ProcWritableKind::NetIpv4ConfDefaultTag,
        )),
        "/proc/sys/fs" => Some(VirtualTarget::Directory(vec![
            (133, 4, ".".to_string()),
            (103, 4, "..".to_string()),
            (134, 4, "inotify".to_string()),
            (143, 8, "pipe-max-size".to_string()),
            (144, 8, "nr_open".to_string()),
            (171, 8, "lease-break-time".to_string()),
            (172, 8, "pipe-user-pages-soft".to_string()),
            (173, 8, "pipe-user-pages-hard".to_string()),
            (178, 4, "mqueue".to_string()),
        ])),
        "/proc/sys/fs/mqueue" => Some(VirtualTarget::Directory(vec![
            (178, 4, ".".to_string()),
            (133, 4, "..".to_string()),
            (179, 8, "queues_max".to_string()),
            (180, 8, "msg_max".to_string()),
            (181, 8, "msgsize_max".to_string()),
        ])),
        "/proc/sys/fs/mqueue/queues_max" => {
            Some(VirtualTarget::WritableProc(ProcWritableKind::MqueueQueuesMax))
        }
        "/proc/sys/fs/mqueue/msg_max" => Some(VirtualTarget::ReadOnlyFile(b"10\n".to_vec())),
        "/proc/sys/fs/mqueue/msgsize_max" => Some(VirtualTarget::ReadOnlyFile(b"8192\n".to_vec())),
        "/proc/sys/fs/pipe-max-size" => {
            Some(VirtualTarget::WritableProc(ProcWritableKind::PipeMaxSize))
        }
        "/proc/sys/fs/pipe-user-pages-soft" => Some(VirtualTarget::ReadOnlyFile(b"16384\n".to_vec())),
        "/proc/sys/fs/pipe-user-pages-hard" => Some(VirtualTarget::ReadOnlyFile(b"0\n".to_vec())),
        "/proc/sys/fs/nr_open" => Some(VirtualTarget::WritableProc(ProcWritableKind::NrOpen)),
        "/proc/sys/fs/lease-break-time" => {
            Some(VirtualTarget::WritableProc(ProcWritableKind::LeaseBreakTime))
        }
        "/proc/sys/fs/aio-max-nr" => {
            Some(VirtualTarget::ReadOnlyFile(b"65536\n".to_vec()))
        }
        "/proc/sys/vm" => Some(VirtualTarget::Directory(vec![
            (146, 4, ".".to_string()),
            (103, 4, "..".to_string()),
            (147, 8, "min_free_kbytes".to_string()),
            (170, 8, "drop_caches".to_string()),
            (188, 8, "max_map_count".to_string()),
        ])),
        "/proc/sys/vm/min_free_kbytes" => Some(VirtualTarget::ReadOnlyFile(b"67584\n".to_vec())),
        "/proc/sys/vm/drop_caches" => {
            Some(VirtualTarget::WritableProc(ProcWritableKind::VmDropCaches))
        }
        "/proc/sys/vm/max_map_count" => {
            Some(VirtualTarget::WritableProc(ProcWritableKind::VmMaxMapCount))
        }
        // HyperCage has 0 hugetlb pool pages: expose standard root-writable `/proc/sys/vm/*`
        // sysctls that honestly always read back `0` (matching Linux `mm/hugetlb.c` when 0
        // hugepages can be reserved, with strict `0644` root-only write DAC).
        "/proc/sys/vm/nr_hugepages" | "/proc/sys/vm/nr_overcommit_hugepages" => {
            Some(VirtualTarget::WritableProc(ProcWritableKind::VmNrHugepages))
        }
        "/proc/sys/vm/compact_memory" => {
            Some(VirtualTarget::WritableProc(ProcWritableKind::VmCompactMemory))
        }
        "/proc/sys/vm/hugetlb_shm_group" => Some(VirtualTarget::ReadOnlyFile(b"0\n".to_vec())),
        "/proc/sys/fs/inotify" => Some(VirtualTarget::Directory(vec![
            (134, 4, ".".to_string()),
            (133, 4, "..".to_string()),
            (135, 8, "max_queued_events".to_string()),
            (136, 8, "max_user_instances".to_string()),
            (137, 8, "max_user_watches".to_string()),
        ])),
        "/proc/sys/fs/inotify/max_queued_events" => {
            Some(VirtualTarget::ReadOnlyFile(b"16384\n".to_vec()))
        }
        "/proc/sys/fs/inotify/max_user_instances" => Some(VirtualTarget::WritableProc(
            ProcWritableKind::InotifyMaxUserInstances,
        )),
        "/proc/sys/fs/inotify/max_user_watches" => {
            Some(VirtualTarget::ReadOnlyFile(b"65536\n".to_vec()))
        }
        "/proc/sys/kernel" => Some(VirtualTarget::Directory(vec![
            (120, 4, ".".to_string()),
            (103, 4, "..".to_string()),
            (121, 8, "tainted".to_string()),
            (128, 8, "hostname".to_string()),
            (129, 8, "domainname".to_string()),
            (138, 8, "ostype".to_string()),
            (139, 8, "osrelease".to_string()),
            (140, 8, "version".to_string()),
            (142, 8, "io_uring_disabled".to_string()),
            (145, 8, "pid_max".to_string()),
            (148, 8, "core_pattern".to_string()),
            (167, 4, "random".to_string()),
            (178, 8, "shmmax".to_string()),
            (179, 8, "shmmni".to_string()),
            (180, 8, "shmall".to_string()),
            (181, 8, "msgmax".to_string()),
            (182, 8, "msgmnb".to_string()),
            (183, 8, "msgmni".to_string()),
            (184, 8, "sem".to_string()),
            (185, 8, "msg_next_id".to_string()),
            (186, 8, "shm_next_id".to_string()),
            (187, 8, "ns_last_pid".to_string()),
            (189, 4, "keys".to_string()),
        ])),
        "/proc/sys/kernel/keys" => Some(VirtualTarget::Directory(vec![
            (189, 4, ".".to_string()),
            (120, 4, "..".to_string()),
            (190, 8, "gc_delay".to_string()),
            (191, 8, "root_maxkeys".to_string()),
            (192, 8, "maxkeys".to_string()),
            (193, 8, "root_maxbytes".to_string()),
            (194, 8, "maxbytes".to_string()),
        ])),
        "/proc/sys/kernel/keys/gc_delay" => {
            Some(VirtualTarget::WritableProc(ProcWritableKind::KeysGcDelay))
        }
        "/proc/sys/kernel/keys/root_maxkeys" => Some(VirtualTarget::WritableProc(
            ProcWritableKind::KeysRootMaxkeys,
        )),
        "/proc/sys/kernel/keys/maxkeys" => {
            Some(VirtualTarget::WritableProc(ProcWritableKind::KeysMaxkeys))
        }
        "/proc/sys/kernel/keys/root_maxbytes" => Some(VirtualTarget::WritableProc(
            ProcWritableKind::KeysRootMaxbytes,
        )),
        "/proc/sys/kernel/keys/maxbytes" => {
            Some(VirtualTarget::WritableProc(ProcWritableKind::KeysMaxbytes))
        }
        "/proc/sys/kernel/random" => Some(VirtualTarget::Directory(vec![
            (167, 4, ".".to_string()),
            (120, 4, "..".to_string()),
            (168, 8, "entropy_avail".to_string()),
            (169, 8, "poolsize".to_string()),
        ])),
        "/proc/sys/kernel/random/entropy_avail" => {
            Some(VirtualTarget::ReadOnlyFile(b"256\n".to_vec()))
        }
        "/proc/sys/kernel/random/poolsize" => {
            Some(VirtualTarget::ReadOnlyFile(b"256\n".to_vec()))
        }
        "/proc/sys/kernel/tainted" => Some(VirtualTarget::ReadOnlyFile(b"0\n".to_vec())),
        "/proc/sys/kernel/pid_max" => {
            Some(VirtualTarget::WritableProc(ProcWritableKind::PidMax))
        }
        "/proc/sys/kernel/core_pattern" => {
            Some(VirtualTarget::WritableProc(ProcWritableKind::CorePattern))
        }
        "/proc/sys/kernel/io_uring_disabled" => {
            Some(VirtualTarget::WritableProc(ProcWritableKind::IoUringDisabled))
        }
        "/proc/sys/kernel/ostype" => Some(VirtualTarget::ReadOnlyFile(b"Linux\n".to_vec())),
        "/proc/sys/kernel/osrelease" => {
            Some(VirtualTarget::ReadOnlyFile(b"6.18.0-hypercage\n".to_vec()))
        }
        "/proc/sys/kernel/version" => Some(VirtualTarget::ReadOnlyFile(
            b"#1 HyperCage Rust Sandbox\n".to_vec(),
        )),
        "/proc/sys/kernel/shmmax" => {
            Some(VirtualTarget::WritableProc(ProcWritableKind::ShmMax))
        }
        "/proc/sys/kernel/shmmni" => Some(VirtualTarget::ReadOnlyFile(b"4096\n".to_vec())),
        "/proc/sys/kernel/shmall" => Some(VirtualTarget::ReadOnlyFile(b"2097152\n".to_vec())),
        "/proc/sys/kernel/msgmax" => Some(VirtualTarget::ReadOnlyFile(b"8192\n".to_vec())),
        "/proc/sys/kernel/msgmnb" => Some(VirtualTarget::ReadOnlyFile(b"16384\n".to_vec())),
        "/proc/sys/kernel/msgmni" => Some(VirtualTarget::WritableProc(ProcWritableKind::Msgmni)),
        "/proc/sys/kernel/msg_next_id" => {
            Some(VirtualTarget::WritableProc(ProcWritableKind::MsgNextId))
        }
        "/proc/sys/kernel/shm_next_id" => {
            Some(VirtualTarget::WritableProc(ProcWritableKind::ShmNextId))
        }
        "/proc/sys/kernel/ns_last_pid" => {
            Some(VirtualTarget::WritableProc(ProcWritableKind::NsLastPid))
        }
        "/etc/hostid" => Some(VirtualTarget::WritableProc(ProcWritableKind::EtcHostid)),
        "/etc/localtime" => Some(VirtualTarget::WritableProc(ProcWritableKind::EtcLocaltime)),
        "/proc/sys/kernel/sem" => {
            Some(VirtualTarget::ReadOnlyFile(b"32000\t1024000000\t500\t32000\n".to_vec()))
        }
        "/proc/sysvipc" => Some(VirtualTarget::Directory(vec![
            (174, 4, ".".to_string()),
            (100, 4, "..".to_string()),
            (175, 8, "shm".to_string()),
            (176, 8, "sem".to_string()),
            (177, 8, "msg".to_string()),
        ])),
        "/proc/sysvipc/shm" => Some(VirtualTarget::ReadOnlyFile(
            vstate
                .sysvipc
                .as_ref()
                .map(|s| s.render_proc_shm())
                .unwrap_or_else(|| {
                    b"       key      shmid perms                  size  cpid  lpid nattch   uid   gid  cuid  cgid      atime      dtime      ctime                   rss                  swap\n".to_vec()
                }),
        )),
        "/proc/sysvipc/sem" => Some(VirtualTarget::ReadOnlyFile(
            vstate
                .sysvipc
                .as_ref()
                .map(|s| s.render_proc_sem())
                .unwrap_or_else(|| {
                    b"       key      semid perms      nsems   uid   gid  cuid  cgid      otime      ctime\n".to_vec()
                }),
        )),
        "/proc/sysvipc/msg" => Some(VirtualTarget::ReadOnlyFile(
            vstate
                .sysvipc
                .as_ref()
                .map(|s| s.render_proc_msg())
                .unwrap_or_else(|| {
                    b"       key      msqid perms      cbytes       qnum lspid lrpid   uid   gid  cuid  cgid      stime      rtime      ctime\n".to_vec()
                }),
        )),
        "/proc/sys/kernel/hostname" => Some(VirtualTarget::ReadOnlyFile(
            format!("{}\n", proc_snap.uts_nodename).into_bytes(),
        )),
        "/proc/sys/kernel/domainname" => {
            Some(VirtualTarget::WritableProc(ProcWritableKind::DomainName))
        }
        "/proc/cpuinfo" => Some(VirtualTarget::ReadOnlyFile(
            render_cpuinfo().into_bytes(),
        )),
        "/sys" => {
            let mut entries = vec![
                (200, 4, ".".to_string()),
                (1, 4, "..".to_string()),
                (201, 4, "devices".to_string()),
                (206, 4, "kernel".to_string()),
            ];
            if vstate.virt_net.is_some() {
                entries.push((210, 4, "class".to_string()));
            }
            Some(VirtualTarget::Directory(entries))
        }
        "/sys/kernel" => Some(VirtualTarget::Directory(vec![
            (206, 4, ".".to_string()),
            (200, 4, "..".to_string()),
            (207, 4, "security".to_string()),
        ])),
        "/sys/kernel/security" => Some(VirtualTarget::Directory(vec![
            (207, 4, ".".to_string()),
            (206, 4, "..".to_string()),
            (208, 8, "lsm".to_string()),
        ])),
        "/sys/kernel/security/lsm" => {
            Some(VirtualTarget::ReadOnlyFile(b"capability,landlock".to_vec()))
        }
        "/sys/class" => {
            vstate.virt_net.as_ref()?;
            Some(VirtualTarget::Directory(vec![
                (210, 4, ".".to_string()),
                (200, 4, "..".to_string()),
                (211, 4, "net".to_string()),
            ]))
        }
        "/sys/class/net" => {
            let net = vstate.virt_net.as_ref()?;
            let mut entries = vec![(211, 4, ".".to_string()), (210, 4, "..".to_string())];
            for (idx, ifname) in net.list_interfaces().into_iter().enumerate() {
                entries.push((220 + idx as u64, 4, ifname));
            }
            Some(VirtualTarget::Directory(entries))
        }
        "/sys/devices" => Some(VirtualTarget::Directory(vec![
            (201, 4, ".".to_string()),
            (200, 4, "..".to_string()),
            (202, 4, "system".to_string()),
        ])),
        "/sys/devices/system" => Some(VirtualTarget::Directory(vec![
            (202, 4, ".".to_string()),
            (201, 4, "..".to_string()),
            (203, 4, "cpu".to_string()),
        ])),
        "/sys/devices/system/cpu" => Some(VirtualTarget::Directory(vec![
            (203, 4, ".".to_string()),
            (202, 4, "..".to_string()),
            (204, 8, "online".to_string()),
            (205, 8, "present".to_string()),
            (209, 8, "possible".to_string()),
        ])),
        "/sys/devices/system/cpu/online"
        | "/sys/devices/system/cpu/present"
        | "/sys/devices/system/cpu/possible" => {
            Some(VirtualTarget::ReadOnlyFile(b"0-1\n".to_vec()))
        }
        "/dev" => {
            let mut entries = vec![
                (300, 4, ".".to_string()),
                (1, 4, "..".to_string()),
                (301, 2, "null".to_string()),
                (302, 2, "zero".to_string()),
                (303, 2, "urandom".to_string()),
                (309, 2, "random".to_string()),
                (304, 2, "full".to_string()),
                (305, 10, "fd".to_string()),
                (306, 10, "stdin".to_string()),
                (307, 10, "stdout".to_string()),
                (308, 10, "stderr".to_string()),
                (358, 2, "ptmx".to_string()),
                (359, 4, "pts".to_string()),
                (360, 2, "loop-control".to_string()),
                (361, 6, "loop0".to_string()),
                (362, 6, "loop1".to_string()),
                (363, 6, "loop2".to_string()),
                (364, 6, "loop3".to_string()),
                (365, 6, "loop4".to_string()),
                (366, 6, "loop5".to_string()),
                (367, 6, "loop6".to_string()),
                (368, 6, "loop7".to_string()),
            ];
            let mut ino = 310u64;
            let mut has_dri = false;
            for path in vstate.custom_devices.keys() {
                if path.parent() == Some(Path::new("/dev")) {
                    if let Some(name) = path.file_name() {
                        entries.push((ino, 2, name.to_string_lossy().into_owned()));
                        ino += 1;
                    }
                } else if path.parent() == Some(Path::new("/dev/dri")) {
                    has_dri = true;
                }
            }
            if has_dri {
                entries.push((350, 4, "dri".to_string()));
            }
            Some(VirtualTarget::Directory(entries))
        }
        "/dev/dri" => {
            let mut entries = vec![(350, 4, ".".to_string()), (300, 4, "..".to_string())];
            let mut ino = 351u64;
            for path in vstate.custom_devices.keys() {
                if path.parent() == Some(Path::new("/dev/dri")) {
                    if let Some(name) = path.file_name() {
                        entries.push((ino, 2, name.to_string_lossy().into_owned()));
                        ino += 1;
                    }
                }
            }
            if entries.len() > 2 {
                Some(VirtualTarget::Directory(entries))
            } else {
                None
            }
        }
        "/dev/null" => Some(VirtualTarget::DevNull),
        "/dev/zero" => Some(VirtualTarget::DevZero),
        "/dev/urandom" | "/dev/random" => Some(VirtualTarget::DevUrandom),
        "/dev/full" => Some(VirtualTarget::DevFull),
        "/dev/ptmx" => Some(VirtualTarget::DevPtmx),
        "/dev/pts" => {
            let mut entries = vec![
                (359, 4, ".".to_string()),
                (300, 4, "..".to_string()),
            ];
            for i in 0u8..16 {
                entries.push((370 + u64::from(i), 2, i.to_string()));
            }
            Some(VirtualTarget::Directory(entries))
        }
        "/dev/loop-control" => Some(VirtualTarget::DevLoopControl),
        "/dev/userfaultfd" => Some(VirtualTarget::DevUserfaultFd),
        "/dev/loop0" => Some(VirtualTarget::DevLoop(0)),
        "/dev/loop1" => Some(VirtualTarget::DevLoop(1)),
        "/dev/loop2" => Some(VirtualTarget::DevLoop(2)),
        "/dev/loop3" => Some(VirtualTarget::DevLoop(3)),
        "/dev/loop4" => Some(VirtualTarget::DevLoop(4)),
        "/dev/loop5" => Some(VirtualTarget::DevLoop(5)),
        "/dev/loop6" => Some(VirtualTarget::DevLoop(6)),
        "/dev/loop7" => Some(VirtualTarget::DevLoop(7)),
        "/dev/stdin" => Some(VirtualTarget::FdLink {
            fd: 0,
            target: "/proc/self/fd/0".to_string(),
        }),
        "/dev/stdout" => Some(VirtualTarget::FdLink {
            fd: 1,
            target: "/proc/self/fd/1".to_string(),
        }),
        "/dev/stderr" => Some(VirtualTarget::FdLink {
            fd: 2,
            target: "/proc/self/fd/2".to_string(),
        }),
        _ => {
            if let Some(pts_rest) = key.strip_prefix("/dev/pts/") {
                if let Ok(idx) = pts_rest.parse::<u8>() {
                    if idx < 16 {
                        return Some(VirtualTarget::DevPts(idx));
                    }
                }
            }
            if let Some(task_rest) = key.strip_prefix("/proc/self/task/") {
                let (tid_part, sub_opt) = match task_rest.split_once('/') {
                    Some((t, s)) => (t, Some(s)),
                    None => (task_rest, None),
                };
                if let Ok(t) = tid_part.parse::<u32>() {
                    if t == proc_snap.pid || proc_snap.live_tids.contains(&t) {
                        match sub_opt {
                            None => {
                                return Some(VirtualTarget::Directory(vec![
                                    (20_000 + u64::from(t), 4, ".".to_string()),
                                    (123, 4, "..".to_string()),
                                    (116, 8, "comm".to_string()),
                                    (117, 8, "stat".to_string()),
                                    (112, 8, "status".to_string()),
                                ]));
                            }
                            Some("comm") => {
                                return Some(VirtualTarget::ReadOnlyFile(
                                    format!("{}\n", proc_snap.comm).into_bytes(),
                                ));
                            }
                            Some("stat") => {
                                let state_ch = if proc_snap.sleeping_tids.contains(&t) {
                                    'S'
                                } else {
                                    'R'
                                };
                                return Some(VirtualTarget::ReadOnlyFile(
                                    render_proc_stat(
                                        t,
                                        &proc_snap.comm,
                                        state_ch,
                                        proc_snap.ppid,
                                        proc_snap.pgid,
                                        proc_snap.sid,
                                        proc_snap.vm_size_kb,
                                        proc_snap.utime_ticks,
                                    )
                                    .into_bytes(),
                                ));
                            }
                            Some("status") => {
                                return Some(VirtualTarget::ReadOnlyFile(
                                    render_proc_status_for_tid(proc_snap, Some(t)).into_bytes(),
                                ));
                            }
                            _ => {}
                        }
                    }
                }
            }
            if let Some(rest) = key.strip_prefix("/proc/") {
                let (pid_part, sub_opt) = match rest.split_once('/') {
                    Some((p, s)) => (p, Some(s)),
                    None => (rest, None),
                };
                if let Ok(cpid) = pid_part.parse::<i32>() {
                    if let Some(ref bridge) = vstate.container_proc_bridge {
                        if cpid > 0 && cpid as u32 != proc_snap.pid {
                            match sub_opt {
                                None => {
                                    if let Ok(list) = bridge.proc_readdir(rest) {
                                        let mut entries = vec![
                                            (40_000 + cpid as u64, 4, ".".to_string()),
                                            (100, 4, "..".to_string()),
                                        ];
                                        for (name, ino, is_dir) in list {
                                            entries.push((
                                                ino.max(41_000),
                                                if is_dir { 4 } else { 8 },
                                                name,
                                            ));
                                        }
                                        return Some(VirtualTarget::Directory(entries));
                                    }
                                }
                                Some("exe" | "cwd" | "root") => {
                                    if let Ok(target) =
                                        bridge.proc_readlink(proc_snap.pid as i32, rest)
                                    {
                                        return Some(VirtualTarget::Symlink(target));
                                    }
                                }
                                Some(_) => {
                                    if let Ok(bytes) =
                                        bridge.proc_read(proc_snap.pid as i32, rest)
                                    {
                                        return Some(VirtualTarget::ReadOnlyFile(bytes));
                                    }
                                }
                            }
                        }
                    }
                    let is_child = proc_snap.known_child_pids.contains(&cpid);
                    let is_parent = cpid > 0 && cpid as u32 == proc_snap.ppid;
                    let is_init = cpid == 1;
                    let is_live_tid = cpid > 0 && proc_snap.live_tids.contains(&(cpid as u32));
                    let is_tracked_pid_ns = cpid > 0
                        && vstate
                            .proc_pid_maps
                            .lock()
                            .unwrap()
                            .read_file(cpid as u32, ProcIdMapFile::Setgroups)
                            .is_ok();
                    if is_child || is_parent || is_init || is_live_tid || is_tracked_pid_ns {
                        match sub_opt {
                            None => {
                                return Some(VirtualTarget::Directory(vec![
                                    (30_000 + cpid as u64, 4, ".".to_string()),
                                    (100, 4, "..".to_string()),
                                    (116, 8, "comm".to_string()),
                                    (117, 8, "stat".to_string()),
                                    (112, 8, "status".to_string()),
                                    (114, 8, "oom_score_adj".to_string()),
                                    (123, 4, "task".to_string()),
                                    (150, 4, "ns".to_string()),
                                    (130, 8, "uid_map".to_string()),
                                    (131, 8, "gid_map".to_string()),
                                    (132, 8, "setgroups".to_string()),
                                ]));
                            }
                            Some("oom_score_adj") => {
                                return Some(VirtualTarget::WritableProc(
                                    ProcWritableKind::OomScoreAdj,
                                ));
                            }
                            Some("uid_map") => {
                                return Some(VirtualTarget::WritableProc(
                                    ProcWritableKind::PidUidMap(cpid as u32),
                                ));
                            }
                            Some("gid_map") => {
                                return Some(VirtualTarget::WritableProc(
                                    ProcWritableKind::PidGidMap(cpid as u32),
                                ));
                            }
                            Some("setgroups") => {
                                return Some(VirtualTarget::WritableProc(
                                    ProcWritableKind::PidSetgroups(cpid as u32),
                                ));
                            }
                            Some("task") => {
                                return Some(VirtualTarget::Directory(vec![
                                    (123, 4, ".".to_string()),
                                    (30_000 + cpid as u64, 4, "..".to_string()),
                                    (20_000 + cpid as u64, 4, cpid.to_string()),
                                ]));
                            }
                            Some("ns") => {
                                return Some(VirtualTarget::Directory(vec![
                                    (150, 4, ".".to_string()),
                                    (30_000 + cpid as u64, 4, "..".to_string()),
                                    (151, 10, "pid".to_string()),
                                    (152, 10, "uts".to_string()),
                                    (153, 10, "user".to_string()),
                                    (154, 10, "mnt".to_string()),
                                    (155, 10, "net".to_string()),
                                    (156, 10, "ipc".to_string()),
                                    (157, 10, "cgroup".to_string()),
                                ]));
                            }
                            Some(
                                ns_sub @ ("ns/pid" | "ns/uts" | "ns/user" | "ns/mnt" | "ns/net"
                                | "ns/ipc" | "ns/cgroup"),
                            ) => {
                                let ns_kind = ns_sub.strip_prefix("ns/").unwrap_or("pid");
                                let ns_ino = 4_026_532_000u64 + (cpid as u64) * 16;
                                return Some(VirtualTarget::ReadOnlyFile(
                                    format!("{ns_kind}:[{ns_ino}]\n").into_bytes(),
                                ));
                            }
                            Some("stat") => {
                                let state_ch = if is_parent {
                                    read_host_proc_state(proc_snap.host_ppid).unwrap_or('S')
                                } else if is_child {
                                    if let Some(&(_, ch)) = proc_snap
                                        .child_proc_states
                                        .iter()
                                        .find(|&&(gp, _)| gp == cpid)
                                    {
                                        ch
                                    } else {
                                        let child_hpid = proc_snap
                                            .known_child_host_pids
                                            .iter()
                                            .find(|&&(gp, _)| gp == cpid)
                                            .map(|&(_, hp)| hp as u32);
                                        read_host_proc_state(child_hpid).unwrap_or('S')
                                    }
                                } else if is_live_tid {
                                    if proc_snap.sleeping_tids.contains(&(cpid as u32)) {
                                        'S'
                                    } else {
                                        'R'
                                    }
                                } else {
                                    'S'
                                };
                                let parent_of = if is_init {
                                    0
                                } else if is_child {
                                    proc_snap.pid
                                } else {
                                    1
                                };
                                let pgid_of = if is_init { 1 } else { proc_snap.pgid };
                                let sid_of = if is_init { 1 } else { proc_snap.sid };
                                return Some(VirtualTarget::ReadOnlyFile(
                                    render_proc_stat(
                                        cpid as u32,
                                        &proc_snap.comm,
                                        state_ch,
                                        parent_of,
                                        pgid_of,
                                        sid_of,
                                        proc_snap.vm_size_kb,
                                        1,
                                    )
                                    .into_bytes(),
                                ));
                            }
                            Some("comm") => {
                                return Some(VirtualTarget::ReadOnlyFile(
                                    format!("{}\n", proc_snap.comm).into_bytes(),
                                ));
                            }
                            Some("status") => {
                                let mut other_snap = proc_snap.clone();
                                other_snap.pid = cpid as u32;
                                other_snap.ppid = if is_child { proc_snap.pid } else { 1 };
                                return Some(VirtualTarget::ReadOnlyFile(
                                    render_proc_status(&other_snap).into_bytes(),
                                ));
                            }
                            _ => {}
                        }
                    } else if cpid >= 1000 && sub_opt == Some("oom_score_adj") {
                        // Grandchild guest processes (e.g. Chromium renderers forked by Zygote)
                        // must hit HyperCage's virtual oom_score_adj instead of leaking host `/proc/<pid>`.
                        return Some(VirtualTarget::WritableProc(
                            ProcWritableKind::OomScoreAdj,
                        ));
                    } else if cpid >= 1000 && sub_opt == Some("task") {
                        return Some(VirtualTarget::Directory(vec![
                            (123, 4, ".".to_string()),
                            (30_000 + cpid as u64, 4, "..".to_string()),
                            (20_000 + cpid as u64, 4, cpid.to_string()),
                        ]));
                    }
                }
            }
            if let Some(fd_str) = key.strip_prefix("/proc/self/fdinfo/") {
                if let Ok(fd_num) = fd_str.parse::<i32>() {
                    if proc_snap.open_fds.iter().any(|(f, _)| *f == fd_num) {
                        let mut text = String::from("pos:\t0\nflags:\t0100002\nmnt_id:\t1\n");
                        if let Some((_, extra)) =
                            proc_snap.fdinfo_extra.iter().find(|(f, _)| *f == fd_num)
                        {
                            text.push_str(extra);
                        }
                        return Some(VirtualTarget::ReadOnlyFile(text.into_bytes()));
                    }
                }
                return Some(VirtualTarget::Denied(hypercage_abi::errno::ENOENT));
            }
            if let Some(fd_str) = key
                .strip_prefix("/proc/self/fd/")
                .or_else(|| key.strip_prefix("/dev/fd/"))
            {
                if let Ok(fd_num) = fd_str.parse::<i32>() {
                    if let Some((_, target)) = proc_snap.open_fds.iter().find(|(f, _)| *f == fd_num)
                    {
                        return Some(VirtualTarget::FdLink {
                            fd: fd_num,
                            target: target.clone(),
                        });
                    }
                }
                return Some(VirtualTarget::Denied(hypercage_abi::errno::ENOENT));
            }
            if let Some(rest) = key.strip_prefix("/sys/class/net/") {
                let net = vstate.virt_net.as_ref()?;
                if !rest.contains('/') {
                    // `/sys/class/net/<iface>` directory
                    if net.list_interfaces().iter().any(|name| name == rest) {
                        return Some(VirtualTarget::Directory(vec![
                            (230, 4, ".".to_string()),
                            (211, 4, "..".to_string()),
                            (231, 8, "address".to_string()),
                            (232, 8, "mtu".to_string()),
                            (233, 8, "operstate".to_string()),
                            (234, 8, "flags".to_string()),
                            (235, 8, "type".to_string()),
                            (236, 8, "ifindex".to_string()),
                            (237, 8, "iflink".to_string()),
                            (238, 8, "carrier".to_string()),
                            (239, 8, "addr_len".to_string()),
                            (240, 8, "broadcast".to_string()),
                            (241, 4, "statistics".to_string()),
                        ]));
                    }
                    return None;
                }
                if let Some((ifname, "statistics")) = rest.split_once('/') {
                    if net.list_interfaces().iter().any(|name| name == ifname) {
                        return Some(VirtualTarget::Directory(vec![
                            (241, 4, ".".to_string()),
                            (230, 4, "..".to_string()),
                            (242, 8, "rx_bytes".to_string()),
                            (243, 8, "rx_packets".to_string()),
                            (244, 8, "rx_errors".to_string()),
                            (245, 8, "rx_dropped".to_string()),
                            (246, 8, "tx_bytes".to_string()),
                            (247, 8, "tx_packets".to_string()),
                            (248, 8, "tx_errors".to_string()),
                            (249, 8, "tx_dropped".to_string()),
                        ]));
                    }
                    return None;
                }
                if let Ok(text) = net.read_proc_or_sys(key) {
                    return Some(VirtualTarget::ReadOnlyFile(text.into_bytes()));
                }
            }
            None
        }
    }
}

/// Build a synthetic `LinuxStat` for a virtual node.
pub fn stat_for_virtual_target(target: &VirtualTarget, vstate: &VirtualFsState) -> LinuxStat {
    match target {
        VirtualTarget::ReadOnlyFile(data) => LinuxStat {
            st_dev: 4,
            st_ino: 1000,
            st_nlink: 1,
            st_mode: 0o100444, // S_IFREG | 0444
            st_size: data.len() as i64,
            st_blksize: 4096,
            ..Default::default()
        },
        VirtualTarget::WritableProc(kind) => {
            let len = vstate.read_writable_proc_bytes(*kind).len() as i64;
            let ino = match kind {
                ProcWritableKind::OomScoreAdj => 114,
                ProcWritableKind::UidMap | ProcWritableKind::PidUidMap(_) => 130,
                ProcWritableKind::GidMap | ProcWritableKind::PidGidMap(_) => 131,
                ProcWritableKind::Setgroups | ProcWritableKind::PidSetgroups(_) => 132,
                ProcWritableKind::IoUringDisabled => 142,
                ProcWritableKind::PipeMaxSize => 143,
                ProcWritableKind::NrOpen => 144,
                ProcWritableKind::PidMax => 145,
                ProcWritableKind::DomainName => 129,
                ProcWritableKind::InotifyMaxUserInstances => 136,
                ProcWritableKind::CoredumpFilter => 149,
                ProcWritableKind::CorePattern => 148,
                ProcWritableKind::NetIpv4ConfLoTag => 165,
                ProcWritableKind::NetIpv4ConfDefaultTag => 166,
                ProcWritableKind::VmDropCaches => 170,
                ProcWritableKind::LeaseBreakTime => 171,
                ProcWritableKind::Msgmni => 183,
                ProcWritableKind::MqueueQueuesMax => 179,
                ProcWritableKind::MsgNextId => 184,
                ProcWritableKind::ShmNextId => 185,
                ProcWritableKind::ShmMax => 178,
                ProcWritableKind::NsLastPid => 186,
                ProcWritableKind::TimensOffsets => 187,
                ProcWritableKind::EtcHostid => 188,
                ProcWritableKind::EtcLocaltime => 189,
                ProcWritableKind::VmMaxMapCount => 190,
                ProcWritableKind::VmNrHugepages => 196,
                ProcWritableKind::VmCompactMemory => 197,
                ProcWritableKind::KeysGcDelay => 191,
                ProcWritableKind::KeysRootMaxkeys => 192,
                ProcWritableKind::KeysMaxkeys => 193,
                ProcWritableKind::KeysRootMaxbytes => 194,
                ProcWritableKind::KeysMaxbytes => 195,
            };
            LinuxStat {
                st_dev: 4,
                st_ino: ino,
                st_nlink: 1,
                st_mode: 0o100644, // S_IFREG | 0644
                st_size: len,
                st_blksize: 4096,
                ..Default::default()
            }
        }
        VirtualTarget::Symlink(target_str) | VirtualTarget::FdLink { target: target_str, .. } => {
            LinuxStat {
                st_dev: 4,
                st_ino: 110,
                st_nlink: 1,
                st_mode: 0o120777, // S_IFLNK | 0777
                st_size: target_str.len() as i64,
                st_blksize: 4096,
                ..Default::default()
            }
        }
        VirtualTarget::Directory(entries) => {
            // POSIX / Linux procfs convention (relied upon by Chromium's
            // `ThreadHelpers::IsSingleThreaded` checking `stat("/proc/self/task").st_nlink == 3`):
            // directory `st_nlink` equals `2 + number_of_subdirectories` (`d_type == DT_DIR (4)`).
            let subdirs = entries
                .iter()
                .filter(|(_, d_type, name)| *d_type == 4 && name != "." && name != "..")
                .count() as u64;
            LinuxStat {
                st_dev: 4,
                st_ino: 100,
                st_nlink: 2 + subdirs,
                st_mode: 0o040555, // S_IFDIR | 0555
                st_size: 0,
                st_blksize: 4096,
                ..Default::default()
            }
        }
        VirtualTarget::DevNull => char_dev_stat(301, 1, 3),
        VirtualTarget::DevZero => char_dev_stat(302, 1, 5),
        VirtualTarget::DevFull => char_dev_stat(304, 1, 7),
        VirtualTarget::DevUrandom => char_dev_stat(303, 1, 9),
        VirtualTarget::DevLoopControl => char_dev_stat(360, 10, 237),
        VirtualTarget::DevUserfaultFd => char_dev_stat(369, 10, 126),
        VirtualTarget::DevPtmx => char_dev_stat(358, 5, 2),
        VirtualTarget::DevPts(idx) => char_dev_stat(370 + u64::from(*idx), 136, u64::from(*idx)),
        VirtualTarget::DevLoop(idx) => LinuxStat {
            st_dev: 5,
            st_ino: 361 + u64::from(*idx),
            st_nlink: 1,
            st_mode: 0o060660, // S_IFBLK | 0660
            st_rdev: (7 << 8) | u64::from(*idx),
            st_blksize: 4096,
            ..Default::default()
        },
        VirtualTarget::CustomCharDevice(_) => char_dev_stat(310, 10, 229), // misc/fuse minor
        VirtualTarget::Denied(_) => LinuxStat::default(),
    }
}

fn char_dev_stat(ino: u64, major: u64, minor: u64) -> LinuxStat {
    LinuxStat {
        st_dev: 5,
        st_ino: ino,
        st_nlink: 1,
        st_mode: 0o020666, // S_IFCHR | 0666
        st_rdev: (major << 8) | (minor & 0xFF),
        st_blksize: 4096,
        ..Default::default()
    }
}

fn render_proc_stat(
    pid: u32,
    comm: &str,
    state: char,
    ppid: u32,
    pgid: u32,
    sid: u32,
    vm_size_kb: u64,
    utime_ticks: u64,
) -> String {
    let vsize_bytes = vm_size_kb.saturating_mul(1024);
    let rss_pages = vm_size_kb / 4;
    let utime = utime_ticks.max(1);
    format!(
        "{pid} ({comm}) {state} {ppid} {pgid} {sid} 0 -1 4194304 0 0 0 0 {utime} 1 0 0 20 0 1 0 1 {vsize_bytes} {rss_pages} 18446744073709551615 0 0 0 0 0 0 0 0 0 0 0 0 17 0 0 0 0 0 0\n"
    )
}

fn render_proc_status(p: &ProcSnapshot) -> String {
    render_proc_status_for_tid(p, None)
}

fn render_proc_status_for_tid(p: &ProcSnapshot, tid_override: Option<u32>) -> String {
    let report_pid = tid_override.unwrap_or(p.pid);
    let state_line = if p.sleeping_tids.contains(&report_pid) {
        "S (sleeping)"
    } else {
        "R (running)"
    };
    let threads = p.live_tids.len().max(1);
    let groups_str = if p.groups.is_empty() {
        String::new()
    } else {
        p.groups
            .iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join(" ")
    };
    format!(
        "Name:\t{comm}\n\
         Umask:\t{umask:04o}\n\
         State:\t{state_line}\n\
         Tgid:\t{tgid}\n\
         Ngid:\t0\n\
         Pid:\t{pid}\n\
         PPid:\t{ppid}\n\
         TracerPid:\t0\n\
         Uid:\t{ruid}\t{euid}\t{suid}\t{fsuid}\n\
         Gid:\t{rgid}\t{egid}\t{sgid}\t{fsgid}\n\
         FDSize:\t{fdsize}\n\
         Groups:\t{groups}\n\
         VmSize:\t{vmsize} kB\n\
         VmLck:\t{vmlck:8} kB\n\
         VmRSS:\t{vmsize} kB\n\
         Threads:\t{threads}\n\
         CapInh:\t{cap_inh:016x}\n\
         CapPrm:\t{cap_prm:016x}\n\
         CapEff:\t{cap_eff:016x}\n\
         CapBnd:\t{cap_bnd:016x}\n\
         CapAmb:\t{cap_amb:016x}\n\
         NoNewPrivs:\t{nnp}\n\
         Seccomp:\t{seccomp}\n\
         Seccomp_filters:\t{seccomp_filters}\n",
        comm = p.comm,
        umask = p.umask,
        tgid = p.pid,
        pid = report_pid,
        ppid = p.ppid,
        ruid = p.uid,
        euid = p.euid,
        suid = p.suid,
        fsuid = p.fsuid,
        rgid = p.gid,
        egid = p.egid,
        sgid = p.sgid,
        fsgid = p.fsgid,
        fdsize = p.fd_count.max(64),
        groups = groups_str,
        vmsize = p.vm_size_kb,
        vmlck = p.vm_lck_kb,
        threads = threads,
        cap_inh = p.cap_inheritable,
        cap_prm = p.cap_permitted,
        cap_eff = p.cap_effective,
        cap_bnd = p.cap_bounding,
        cap_amb = p.cap_ambient,
        nnp = if p.no_new_privs { 1 } else { 0 },
        seccomp = p.seccomp_mode,
        seccomp_filters = p.seccomp_filters,
    )
}

fn render_meminfo(p: &ProcSnapshot) -> String {
    let total = p.total_ram_kb.max(p.vm_size_kb.saturating_add(4096));
    let avail = total.saturating_sub(p.vm_size_kb);
    format!(
        "MemTotal:       {total:8} kB\n\
         MemFree:        {avail:8} kB\n\
         MemAvailable:   {avail:8} kB\n\
         Buffers:               0 kB\n\
         Cached:                0 kB\n\
         SwapTotal:             0 kB\n\
         SwapFree:              0 kB\n\
         HugePages_Total:       0\n\
         HugePages_Free:        0\n\
         HugePages_Rsvd:        0\n\
         HugePages_Surp:        0\n\
         Hugepagesize:       2048 kB\n"
    )
}

fn render_cpuinfo() -> String {
    let mut out = String::new();
    for cpu in 0..2 {
        out.push_str(&format!(
            "processor\t: {cpu}\n\
             vendor_id\t: HyperCage\n\
             cpu family\t: 6\n\
             model\t\t: 1\n\
             model name\t: QEMU Virtual CPU (HyperCage x86_64)\n\
             stepping\t: 0\n\
             cpu MHz\t\t: 3000.000\n\
             cache size\t: 16384 KB\n\
             physical id\t: 0\n\
             siblings\t: 2\n\
             core id\t\t: {cpu}\n\
             cpu cores\t: 2\n\
             fpu\t\t: yes\n\
             fpu_exception\t: yes\n\
             cpuid level\t: 13\n\
             wp\t\t: yes\n\
             flags\t\t: fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush mmx fxsr sse sse2 syscall nx lm constant_tsc rep_good nopl cpuid pni pclmulqdq ssse3 cx16 sse4_1 sse4_2 popcnt aes hypervisor\n\
             address sizes\t: 48 bits physical, 48 bits virtual\n\n"
        ));
    }
    out
}
