//! Pure-safe (`#![forbid(unsafe_code)]`) virtual container credentials (`vcred`)
//! and internal `com.waycompose.hl.*` xattr ownership/rdev store.
//!
//! Emulates full Linux root / multi-UID container credentials (`uid/euid/suid/fsuid`,
//! `gid/egid/sgid/fsgid`, supplementary groups) while the outer host VMM remains
//! unprivileged. Virtual ownership (`com.waycompose.hl.owner`, 8 bytes LE) and
//! virtual device numbers (`com.waycompose.hl.rdev`, 8 bytes LE) are isolated
//! behind `hypercage_safety::XattrName::validate_guest` so guests can never read,
//! list, or forge internal host metadata xattrs.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use hypercage_abi::errno::{EINVAL, ENODATA, EPERM};
use hypercage_safety::XattrName;

/// Internal xattr storing virtual `(uid: u32 LE, gid: u32 LE)` ownership.
pub const XATTR_HL_OWNER: &str = "com.waycompose.hl.owner";
/// Internal xattr storing virtual device number (`rdev: u64 LE`).
pub const XATTR_HL_RDEV: &str = "com.waycompose.hl.rdev";

/// Virtual POSIX process credentials tracked inside a container while the host
/// process stays unprivileged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VirtualCreds {
    pub uid: u32,
    pub euid: u32,
    pub suid: u32,
    pub fsuid: u32,
    pub gid: u32,
    pub egid: u32,
    pub sgid: u32,
    pub fsgid: u32,
    pub groups: Vec<u32>,
    pub virtual_root: bool,
}

impl Default for VirtualCreds {
    fn default() -> Self {
        Self::unprivileged(1000, 1000)
    }
}

impl VirtualCreds {
    /// Virtual root container credentials (`HL_VIRTUAL_ROOT=1`).
    pub fn virtual_root() -> Self {
        Self {
            uid: 0,
            euid: 0,
            suid: 0,
            fsuid: 0,
            gid: 0,
            egid: 0,
            sgid: 0,
            fsgid: 0,
            groups: vec![0],
            virtual_root: true,
        }
    }

    /// Standard non-root credentials.
    pub fn unprivileged(uid: u32, gid: u32) -> Self {
        Self {
            uid,
            euid: uid,
            suid: uid,
            fsuid: uid,
            gid,
            egid: gid,
            sgid: gid,
            fsgid: gid,
            groups: vec![gid],
            virtual_root: false,
        }
    }

    pub const fn is_privileged(&self) -> bool {
        self.euid == 0 || self.virtual_root
    }

    /// POSIX `setresuid(ruid, euid, suid)` (`u32::MAX` leaves field unchanged).
    pub fn setresuid(&mut self, ruid: u32, euid: u32, suid: u32) -> Result<(), i32> {
        let allowed = |target: u32| -> bool {
            target == u32::MAX
                || self.is_privileged()
                || target == self.uid
                || target == self.euid
                || target == self.suid
        };
        if !allowed(ruid) || !allowed(euid) || !allowed(suid) {
            return Err(EPERM);
        }
        if ruid != u32::MAX {
            self.uid = ruid;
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

    /// POSIX `setresgid(rgid, egid, sgid)` (`u32::MAX` leaves field unchanged).
    pub fn setresgid(&mut self, rgid: u32, egid: u32, sgid: u32) -> Result<(), i32> {
        let allowed = |target: u32| -> bool {
            target == u32::MAX
                || self.is_privileged()
                || target == self.gid
                || target == self.egid
                || target == self.sgid
        };
        if !allowed(rgid) || !allowed(egid) || !allowed(sgid) {
            return Err(EPERM);
        }
        if rgid != u32::MAX {
            self.gid = rgid;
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

    pub fn setgroups(&mut self, groups: &[u32]) -> Result<(), i32> {
        if !self.is_privileged() {
            return Err(EPERM);
        }
        if groups.len() > 65536 {
            return Err(EINVAL);
        }
        self.groups = groups.to_vec();
        Ok(())
    }
}

/// Virtual file ownership persisted as 8-byte `com.waycompose.hl.owner`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VirtualOwnership {
    pub uid: u32,
    pub gid: u32,
}

impl VirtualOwnership {
    pub fn to_xattr_bytes(self) -> [u8; 8] {
        let mut out = [0u8; 8];
        out[0..4].copy_from_slice(&self.uid.to_le_bytes());
        out[4..8].copy_from_slice(&self.gid.to_le_bytes());
        out
    }

    pub fn from_xattr_bytes(b: &[u8]) -> Option<Self> {
        if b.len() != 8 {
            return None;
        }
        Some(Self {
            uid: u32::from_le_bytes(b[0..4].try_into().ok()?),
            gid: u32::from_le_bytes(b[4..8].try_into().ok()?),
        })
    }
}

/// Pure-safe per-path extended-attribute store enforcing strict isolation of
/// internal `com.waycompose.hl.*` xattrs from untrusted guest syscalls.
#[derive(Debug, Default, Clone)]
pub struct VcredXattrStore {
    internal: BTreeMap<PathBuf, BTreeMap<String, Vec<u8>>>,
    guest: BTreeMap<PathBuf, BTreeMap<String, Vec<u8>>>,
}

impl VcredXattrStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record virtual `(uid, gid)` ownership under `com.waycompose.hl.owner`.
    pub fn set_owner(&mut self, path: &Path, owner: VirtualOwnership) {
        self.internal
            .entry(path.to_path_buf())
            .or_default()
            .insert(XATTR_HL_OWNER.to_string(), owner.to_xattr_bytes().to_vec());
    }

    /// Retrieve virtual `(uid, gid)` ownership if recorded.
    pub fn get_owner(&self, path: &Path) -> Option<VirtualOwnership> {
        let raw = self.internal.get(path)?.get(XATTR_HL_OWNER)?;
        VirtualOwnership::from_xattr_bytes(raw)
    }

    /// Record a virtual char/block device number under `com.waycompose.hl.rdev`.
    pub fn set_rdev(&mut self, path: &Path, rdev: u64) {
        self.internal
            .entry(path.to_path_buf())
            .or_default()
            .insert(XATTR_HL_RDEV.to_string(), rdev.to_le_bytes().to_vec());
    }

    /// Retrieve a virtual device number if recorded.
    pub fn get_rdev(&self, path: &Path) -> Option<u64> {
        let raw = self.internal.get(path)?.get(XATTR_HL_RDEV)?;
        if raw.len() != 8 {
            return None;
        }
        Some(u64::from_le_bytes(raw[0..8].try_into().ok()?))
    }

    /// Guest `setxattr`: rejects reserved `com.waycompose.hl.*` keys via `XattrName`.
    pub fn guest_setxattr(&mut self, path: &Path, name: &str, value: &[u8]) -> Result<(), i32> {
        const MAX_XATTR_VALUE: usize = 65_536;
        const MAX_XATTRS_PER_PATH: usize = 256;
        if value.len() > MAX_XATTR_VALUE {
            return Err(hypercage_abi::errno::E2BIG);
        }
        let valid = XattrName::validate_guest(name).map_err(|e| match e {
            hypercage_safety::SafetyError::ReservedXattr => EPERM,
            _ => EINVAL,
        })?;
        let map = self.guest.entry(path.to_path_buf()).or_default();
        if !map.contains_key(valid.as_str()) && map.len() >= MAX_XATTRS_PER_PATH {
            return Err(hypercage_abi::errno::ENOSPC);
        }
        map.insert(valid.as_str().to_string(), value.to_vec());
        Ok(())
    }

    /// Guest `getxattr`: rejects reserved `com.waycompose.hl.*` keys.
    pub fn guest_getxattr(&self, path: &Path, name: &str) -> Result<Vec<u8>, i32> {
        let valid = XattrName::validate_guest(name).map_err(|e| match e {
            hypercage_safety::SafetyError::ReservedXattr => EPERM,
            _ => EINVAL,
        })?;
        self.guest
            .get(path)
            .and_then(|m| m.get(valid.as_str()))
            .cloned()
            .ok_or(ENODATA)
    }

    /// Guest `listxattr`: NEVER includes internal `com.waycompose.hl.*` attributes!
    pub fn guest_listxattr(&self, path: &Path) -> Vec<String> {
        self.guest
            .get(path)
            .map(|m| {
                m.keys()
                    .filter(|k| !XattrName::is_reserved_host_xattr(k))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vcred_ownership_and_reserved_xattr_isolation() {
        let mut creds = VirtualCreds::virtual_root();
        assert!(creds.is_privileged());
        creds.setresuid(1000, 1000, 0).unwrap();
        assert_eq!(creds.euid, 1000);
        // Saved UID 0 lets it restore euid=0, and virtual_root permits setgroups.
        creds.setresuid(u32::MAX, 0, u32::MAX).unwrap();
        assert_eq!(creds.euid, 0);
        creds.setgroups(&[0, 100, 1000]).unwrap();
        assert_eq!(creds.groups, vec![0, 100, 1000]);

        let mut store = VcredXattrStore::new();
        let p = Path::new("/etc/shadow");
        store.set_owner(p, VirtualOwnership { uid: 0, gid: 42 });
        store.set_rdev(p, 0x0103);
        assert_eq!(store.get_owner(p), Some(VirtualOwnership { uid: 0, gid: 42 }));
        assert_eq!(store.get_rdev(p), Some(0x0103));

        // Guest xattr syscalls cannot read, write, or list com.waycompose.hl.*!
        assert_eq!(store.guest_getxattr(p, XATTR_HL_OWNER), Err(EPERM));
        assert_eq!(store.guest_setxattr(p, XATTR_HL_OWNER, &[0; 8]), Err(EPERM));
        assert_eq!(store.guest_setxattr(p, XATTR_HL_RDEV, &[0; 8]), Err(EPERM));
        store.guest_setxattr(p, "user.pkg", b"nix").unwrap();
        assert_eq!(store.guest_getxattr(p, "user.pkg").unwrap(), b"nix");
        assert_eq!(store.guest_listxattr(p), vec!["user.pkg".to_string()]);
    }
}
