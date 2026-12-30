//! Pure-safe (`#![forbid(unsafe_code)]`) cross-process namespace registry,
//! `/proc/<numeric_pid>/{uid_map,gid_map,setgroups}` parser/router, and
//! `/run/netns/*` `NSFS_MAGIC` (`0x6e736673`) bind-mount table.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use hypercage_abi::errno::{EACCES, EINVAL, ENOENT, EPERM};
use hypercage_safety::ValidatedPath;

/// Linux `nsfs` magic number returned by `statfs("/run/netns/<name>")`.
pub const NSFS_MAGIC: i64 = 0x6E73_6673;

/// Linux `CLONE_NEW*` flags.
pub const CLONE_NEWNS: u64 = 0x0002_0000;
pub const CLONE_NEWCGROUP: u64 = 0x0200_0000;
pub const CLONE_NEWUTS: u64 = 0x0400_0000;
pub const CLONE_NEWIPC: u64 = 0x0800_0000;
pub const CLONE_NEWUSER: u64 = 0x1000_0000;
pub const CLONE_NEWPID: u64 = 0x2000_0000;
pub const CLONE_NEWNET: u64 = 0x4000_0000;

static NEXT_NS_INO: AtomicU64 = AtomicU64::new(0xF000_0100);

fn alloc_ns_ino() -> u64 {
    NEXT_NS_INO.fetch_add(1, Ordering::Relaxed)
}

/// Namespace kind corresponding to `/proc/<pid>/ns/<name>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NamespaceKind {
    User,
    Pid,
    Mnt,
    Uts,
    Ipc,
    Net,
    Cgroup,
}

impl NamespaceKind {
    pub const fn proc_name(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Pid => "pid",
            Self::Mnt => "mnt",
            Self::Uts => "uts",
            Self::Ipc => "ipc",
            Self::Net => "net",
            Self::Cgroup => "cgroup",
        }
    }

    pub fn from_proc_name(name: &str) -> Option<Self> {
        match name {
            "user" => Some(Self::User),
            "pid" | "pid_for_children" => Some(Self::Pid),
            "mnt" => Some(Self::Mnt),
            "uts" => Some(Self::Uts),
            "ipc" => Some(Self::Ipc),
            "net" => Some(Self::Net),
            "cgroup" => Some(Self::Cgroup),
            _ => None,
        }
    }
}

/// Per-process namespace inode set (matching `/proc/<pid>/ns/*` readlink targets).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NamespaceSet {
    pub user: u64,
    pub pid: u64,
    pub mnt: u64,
    pub uts: u64,
    pub ipc: u64,
    pub net: u64,
    pub cgroup: u64,
}

impl Default for NamespaceSet {
    fn default() -> Self {
        Self::initial()
    }
}

impl NamespaceSet {
    pub fn initial() -> Self {
        Self {
            user: 0xF000_0001,
            pid: 0xF000_0002,
            mnt: 0xF000_0003,
            uts: 0xF000_0004,
            ipc: 0xF000_0005,
            net: 0xF000_0006,
            cgroup: 0xF000_0007,
        }
    }

    /// Unshare every namespace requested in `clone_flags`, minting fresh inode IDs.
    pub fn unshare(&mut self, clone_flags: u64) {
        if (clone_flags & CLONE_NEWUSER) != 0 {
            self.user = alloc_ns_ino();
        }
        if (clone_flags & CLONE_NEWPID) != 0 {
            self.pid = alloc_ns_ino();
        }
        if (clone_flags & CLONE_NEWNS) != 0 {
            self.mnt = alloc_ns_ino();
        }
        if (clone_flags & CLONE_NEWUTS) != 0 {
            self.uts = alloc_ns_ino();
        }
        if (clone_flags & CLONE_NEWIPC) != 0 {
            self.ipc = alloc_ns_ino();
        }
        if (clone_flags & CLONE_NEWNET) != 0 {
            self.net = alloc_ns_ino();
        }
        if (clone_flags & CLONE_NEWCGROUP) != 0 {
            self.cgroup = alloc_ns_ino();
        }
    }

    pub fn ino(&self, kind: NamespaceKind) -> u64 {
        match kind {
            NamespaceKind::User => self.user,
            NamespaceKind::Pid => self.pid,
            NamespaceKind::Mnt => self.mnt,
            NamespaceKind::Uts => self.uts,
            NamespaceKind::Ipc => self.ipc,
            NamespaceKind::Net => self.net,
            NamespaceKind::Cgroup => self.cgroup,
        }
    }

    /// Format `/proc/<pid>/ns/<kind>` symlink text (`"net:[4026532096]"`).
    pub fn readlink_target(&self, kind: NamespaceKind) -> String {
        format!("{}:[{}]", kind.proc_name(), self.ino(kind))
    }
}

/// One `inside_id outside_id length` extent in `/proc/<pid>/{uid_map,gid_map}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcIdExtent {
    pub inside_id: u32,
    pub outside_id: u32,
    pub length: u32,
}

/// Per-PID user-namespace map state supporting BOTH `/proc/self/{uid_map,gid_map,setgroups}`
/// AND `/proc/<numeric_pid>/{uid_map,gid_map,setgroups}` (required by Nix `sandbox=true`!).
#[derive(Debug, Default, Clone)]
pub struct PidUserNsEntry {
    pub setgroups_denied: bool,
    pub uid_map: Option<Vec<ProcIdExtent>>,
    pub gid_map: Option<Vec<ProcIdExtent>>,
}

/// Target file inside `/proc/<pid>/...` parsed by [`ProcPidNamespaceMap::parse_proc_map_path`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcIdMapFile {
    UidMap,
    GidMap,
    Setgroups,
}

/// Cross-process table tracking `/proc/<numeric_pid>/{uid_map,gid_map,setgroups}`.
#[derive(Debug, Default, Clone)]
pub struct ProcPidNamespaceMap {
    entries: BTreeMap<u32, PidUserNsEntry>,
}

impl ProcPidNamespaceMap {
    pub fn new() -> Self {
        Self::default()
    }

    /// Parse `/proc/self/{uid_map,gid_map,setgroups}` or `/proc/<numeric_pid>/{...}`.
    /// Returns `Some((pid, file_kind))` if matched.
    pub fn parse_proc_map_path(path: &str, self_pid: u32) -> Option<(u32, ProcIdMapFile)> {
        let canon = ValidatedPath::canonicalize(path).ok()?;
        let rest = canon.as_str().strip_prefix("/proc/")?;
        let (pid_str, leaf) = rest.split_once('/')?;
        let pid = if pid_str == "self" || pid_str == "thread-self" {
            self_pid
        } else {
            pid_str.parse::<u32>().ok()?
        };
        let kind = match leaf {
            "uid_map" => ProcIdMapFile::UidMap,
            "gid_map" => ProcIdMapFile::GidMap,
            "setgroups" => ProcIdMapFile::Setgroups,
            _ => return None,
        };
        Some((pid, kind))
    }

    pub fn register_user_ns(&mut self, pid: u32) {
        const MAX_PID_MAP_ENTRIES: usize = 65_536;
        if self.entries.len() < MAX_PID_MAP_ENTRIES || self.entries.contains_key(&pid) {
            self.entries.insert(pid, PidUserNsEntry::default());
        }
    }

    pub fn write_setgroups(&mut self, pid: u32, data: &[u8]) -> Result<usize, i32> {
        let entry = self.entries.entry(pid).or_default();
        if entry.gid_map.is_some() {
            return Err(EPERM);
        }
        let s = std::str::from_utf8(data).map_err(|_| EINVAL)?.trim();
        match s {
            "deny" => {
                entry.setgroups_denied = true;
                Ok(data.len())
            }
            "allow" => {
                if entry.setgroups_denied {
                    return Err(EPERM);
                }
                Ok(data.len())
            }
            _ => Err(EINVAL),
        }
    }

    fn parse_id_map(data: &[u8]) -> Result<Vec<ProcIdExtent>, i32> {
        let text = std::str::from_utf8(data).map_err(|_| EINVAL)?;
        let mut out = Vec::new();
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let parts: Vec<&str> = trimmed.split_whitespace().collect();
            if parts.len() != 3 {
                return Err(EINVAL);
            }
            let inside_id: u32 = parts[0].parse().map_err(|_| EINVAL)?;
            let outside_id: u32 = parts[1].parse().map_err(|_| EINVAL)?;
            let length: u32 = parts[2].parse().map_err(|_| EINVAL)?;
            if length == 0 {
                return Err(EINVAL);
            }
            out.push(ProcIdExtent {
                inside_id,
                outside_id,
                length,
            });
        }
        if out.is_empty() || out.len() > 340 {
            return Err(EINVAL);
        }
        Ok(out)
    }

    pub fn write_uid_map(&mut self, pid: u32, data: &[u8]) -> Result<usize, i32> {
        let entry = self.entries.entry(pid).or_default();
        if entry.uid_map.is_some() {
            return Err(EPERM);
        }
        let extents = Self::parse_id_map(data)?;
        entry.uid_map = Some(extents);
        Ok(data.len())
    }

    pub fn write_gid_map(&mut self, pid: u32, data: &[u8], privileged: bool) -> Result<usize, i32> {
        let entry = self.entries.entry(pid).or_default();
        if entry.gid_map.is_some() {
            return Err(EPERM);
        }
        if !privileged && !entry.setgroups_denied {
            return Err(EPERM);
        }
        let extents = Self::parse_id_map(data)?;
        entry.gid_map = Some(extents);
        Ok(data.len())
    }

    pub fn read_file(&self, pid: u32, kind: ProcIdMapFile) -> Result<Vec<u8>, i32> {
        let entry = self.entries.get(&pid).ok_or(ENOENT)?;
        match kind {
            ProcIdMapFile::Setgroups => Ok(if entry.setgroups_denied {
                b"deny\n".to_vec()
            } else {
                b"allow\n".to_vec()
            }),
            ProcIdMapFile::UidMap => Ok(format_extents(entry.uid_map.as_deref())),
            ProcIdMapFile::GidMap => Ok(format_extents(entry.gid_map.as_deref())),
        }
    }
}

fn format_extents(extents: Option<&[ProcIdExtent]>) -> Vec<u8> {
    let Some(list) = extents else {
        return Vec::new();
    };
    let mut out = String::new();
    for e in list {
        out.push_str(&format!("{:>10} {:>10} {:>10}\n", e.inside_id, e.outside_id, e.length));
    }
    out.into_bytes()
}

/// Registry of `/run/netns/<name>` bind-mounts returning `NSFS_MAGIC` (`0x6e736673`)
/// on `statfs(2)` (used by `ip netns`, Podman/netavark, and CNI plugins).
#[derive(Debug, Default, Clone)]
pub struct NetnsRegistry {
    mounts: BTreeMap<PathBuf, u64>,
}

impl NetnsRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Bind-mount a network namespace inode onto `/run/netns/<name>` (or custom target).
    pub fn bind_netns(&mut self, target: &str, netns_ino: u64) -> Result<(), i32> {
        const MAX_NETNS_MOUNTS: usize = 4096;
        let canon = ValidatedPath::canonicalize(target).map_err(|_| EINVAL)?;
        if !canon.as_str().starts_with("/run/netns/") && !canon.as_str().starts_with("/var/run/netns/")
        {
            return Err(EACCES);
        }
        let pb = PathBuf::from(canon.as_str());
        if !self.mounts.contains_key(&pb) && self.mounts.len() >= MAX_NETNS_MOUNTS {
            return Err(hypercage_abi::errno::ENOMEM);
        }
        self.mounts.insert(pb, netns_ino);
        Ok(())
    }

    pub fn unbind_netns(&mut self, target: &str) -> Result<(), i32> {
        let canon = ValidatedPath::canonicalize(target).map_err(|_| EINVAL)?;
        self.mounts
            .remove(Path::new(canon.as_str()))
            .map(|_| ())
            .ok_or(ENOENT)
    }

    /// Return `Some(NSFS_MAGIC)` if `path` is a registered `/run/netns/*` bind-mount.
    pub fn statfs_magic(&self, path: &str) -> Option<i64> {
        let canon = ValidatedPath::canonicalize(path).ok()?;
        if self.mounts.contains_key(Path::new(canon.as_str())) {
            Some(NSFS_MAGIC)
        } else {
            None
        }
    }

    pub fn lookup_ino(&self, path: &str) -> Option<u64> {
        let canon = ValidatedPath::canonicalize(path).ok()?;
        self.mounts.get(Path::new(canon.as_str())).copied()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numeric_pid_proc_id_maps_and_run_netns_nsfs_magic() {
        let mut ns = NamespaceSet::initial();
        let orig_net = ns.net;
        ns.unshare(CLONE_NEWUSER | CLONE_NEWNET | CLONE_NEWPID);
        assert_ne!(ns.net, orig_net);
        assert!(ns.readlink_target(NamespaceKind::Net).starts_with("net:["));

        // Nix sandbox=true writes `/proc/<numeric_child_pid>/{setgroups,uid_map,gid_map}`.
        let mut proc_maps = ProcPidNamespaceMap::new();
        proc_maps.register_user_ns(2048);

        assert_eq!(
            ProcPidNamespaceMap::parse_proc_map_path("/proc/2048/setgroups", 1000),
            Some((2048, ProcIdMapFile::Setgroups))
        );
        assert_eq!(
            ProcPidNamespaceMap::parse_proc_map_path("/proc/2048/uid_map", 1000),
            Some((2048, ProcIdMapFile::UidMap))
        );
        assert_eq!(
            ProcPidNamespaceMap::parse_proc_map_path("/proc/2048/gid_map", 1000),
            Some((2048, ProcIdMapFile::GidMap))
        );

        // Unprivileged gid_map write fails before setgroups="deny", succeeds after.
        assert_eq!(proc_maps.write_gid_map(2048, b"0 1000 1\n", false), Err(EPERM));
        proc_maps.write_setgroups(2048, b"deny\n").unwrap();
        proc_maps.write_uid_map(2048, b"0 1000 1\n").unwrap();
        proc_maps.write_gid_map(2048, b"0 1000 1\n", false).unwrap();
        assert_eq!(
            proc_maps.read_file(2048, ProcIdMapFile::Setgroups).unwrap(),
            b"deny\n"
        );
        let uid_txt =
            String::from_utf8(proc_maps.read_file(2048, ProcIdMapFile::UidMap).unwrap()).unwrap();
        assert!(uid_txt.contains("0") && uid_txt.contains("1000"));

        // `/run/netns/cni-0` reports NSFS_MAGIC (0x6e736673).
        let mut netns = NetnsRegistry::new();
        netns.bind_netns("/run/netns/cni-0", ns.net).unwrap();
        assert_eq!(netns.statfs_magic("/run/netns/cni-0"), Some(NSFS_MAGIC));
        assert_eq!(netns.lookup_ino("/run/netns/cni-0"), Some(ns.net));
        netns.unbind_netns("/run/netns/cni-0").unwrap();
        assert_eq!(netns.statfs_magic("/run/netns/cni-0"), None);
    }
}
