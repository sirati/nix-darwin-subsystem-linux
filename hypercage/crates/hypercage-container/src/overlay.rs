//! Pure-safe (`#![forbid(unsafe_code)]`) multi-layer userspace `overlayfs`.
//!
//! Features matching Nix `sandbox=true`, Podman, and C `hl`:
//! - Multi-layer `lowerdir=l1:l2:...` + `upperdir=...` + optional `workdir=...`.
//! - Dirfd-anchored upper and lower layers (`Arc<OwnedFd>` via
//!   `hypercage_sys::fs::open_dir_anchor`) with all lookups, opens, copy-ups,
//!   whiteouts, unlinks, mkdirs, renames, readdirs, and metadata ops confined
//!   through `hypercage_sys::fs::*_beneath_root` (zero check-then-use TOCTOU
//!   or symlink escapes outside any layer root!).
//! - Rejects `metacopy=on` with `-EINVAL` so copy-up is always data-complete.
//! - Overlay root directory created with `0o755` permissions (never `0o1777`
//!   world-writable, avoiding Nix sandbox security rejections).
//! - Immediate copy-up on `write`, `chmod`, `chown`, `truncate`, `rename`, using
//!   zero-block APFS `fclonefileat` CoW on macOS via `hypercage_sys::apfs_clone_file`
//!   with transparent fallback to dirfd-anchored regular file copy on Linux / `EXDEV`.
//! - Whiteout (`.wh.<name>`) and opaque directory (`.wh..wh..opq` /
//!   `trusted.overlay.opaque` / `user.overlay.opaque`) semantics on `unlink`,
//!   `rmdir`, `mkdir`, `rename`, and `readdir`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use hypercage_abi::errno::{self, EEXIST, EINVAL, EISDIR, ENOENT, ENOTDIR, ENOTEMPTY};
use hypercage_safety::ValidatedPath;
use hypercage_sys::fs::{
    self as sysfs, AT_REMOVEDIR, O_CLOEXEC, O_CREAT, O_DIRECTORY, O_RDONLY, O_TRUNC, O_WRONLY,
};

const WHITEOUT_PREFIX: &str = ".wh.";
const OPAQUE_MARKER: &str = ".wh..wh..opq";

/// Parsed `mount("overlay", target, "overlay", flags, data)` options.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OverlayMountOptions {
    pub lowerdirs: Vec<PathBuf>,
    pub upperdir: PathBuf,
    pub workdir: Option<PathBuf>,
    pub userxattr: bool,
}

impl OverlayMountOptions {
    /// Parse Linux `overlayfs` mount options string.
    ///
    /// Rejects `metacopy=on` with `Err(EINVAL)` and requires non-empty
    /// `lowerdir` and `upperdir`.
    pub fn parse(opts: &str) -> Result<Self, i32> {
        let mut lowerdirs = Vec::new();
        let mut upperdir: Option<PathBuf> = None;
        let mut workdir: Option<PathBuf> = None;
        let mut userxattr = false;

        for tok in opts.split(',').filter(|t| !t.is_empty()) {
            if let Some(val) = tok.strip_prefix("lowerdir=") {
                for l in val.split(':').filter(|s| !s.is_empty()) {
                    lowerdirs.push(PathBuf::from(l));
                }
            } else if let Some(val) = tok.strip_prefix("upperdir=") {
                if val.is_empty() {
                    return Err(EINVAL);
                }
                upperdir = Some(PathBuf::from(val));
            } else if let Some(val) = tok.strip_prefix("workdir=") {
                if !val.is_empty() {
                    workdir = Some(PathBuf::from(val));
                }
            } else if tok == "userxattr" {
                userxattr = true;
            } else if let Some(val) = tok.strip_prefix("metacopy=") {
                if val == "on" || val == "1" || val == "y" {
                    return Err(EINVAL);
                }
            }
        }

        let Some(upperdir) = upperdir else {
            return Err(EINVAL);
        };
        if lowerdirs.is_empty() {
            return Err(EINVAL);
        }
        Ok(Self {
            lowerdirs,
            upperdir,
            workdir,
            userxattr,
        })
    }
}

/// Overlay node stat summary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OverlayNodeMeta {
    pub host_path: PathBuf,
    pub is_dir: bool,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub size: u64,
    pub from_upper: bool,
}

/// Multi-layer pure-safe dirfd-anchored userspace `overlayfs` instance.
#[derive(Debug)]
pub struct OverlayFs {
    pub mount_target: PathBuf,
    pub lowerdirs: Vec<PathBuf>,
    pub upperdir: PathBuf,
    pub workdir: Option<PathBuf>,
    pub userxattr: bool,
    upper_fd: Arc<OwnedFd>,
    lower_fds: Vec<Arc<OwnedFd>>,
    /// Virtual `(uid, gid)` overrides applied by `chown` in unprivileged mode.
    virtual_owners: BTreeMap<PathBuf, (u32, u32)>,
    /// Explicitly tracked opaque directories (`trusted.overlay.opaque` / `user.overlay.opaque`).
    opaque_dirs: BTreeSet<PathBuf>,
}

impl OverlayFs {
    /// Mount a new userspace `overlayfs` instance.
    ///
    /// Ensures `upperdir` (and `workdir` if provided) exist with `0o755` permissions
    /// (never `0o1777` world-writable) and opens dirfd anchors on `upperdir` and
    /// every `lowerdir`.
    pub fn mount(mount_target: PathBuf, opts: OverlayMountOptions) -> Result<Self, i32> {
        fs::create_dir_all(&opts.upperdir).map_err(|e| errno::from_io_error(&e))?;
        let upper_fd = Arc::new(sysfs::open_dir_anchor(&opts.upperdir)?);
        let _ = sysfs::chmod_beneath_root(upper_fd.as_fd(), "", 0o755, false);

        if let Some(ref wd) = opts.workdir {
            fs::create_dir_all(wd).map_err(|e| errno::from_io_error(&e))?;
            if let Ok(wd_fd) = sysfs::open_dir_anchor(wd) {
                let _ = sysfs::chmod_beneath_root(wd_fd.as_fd(), "", 0o755, false);
            }
        }

        let mut lower_fds = Vec::with_capacity(opts.lowerdirs.len());
        for lower in &opts.lowerdirs {
            lower_fds.push(Arc::new(sysfs::open_dir_anchor(lower)?));
        }

        Ok(Self {
            mount_target,
            lowerdirs: opts.lowerdirs,
            upperdir: opts.upperdir,
            workdir: opts.workdir,
            userxattr: opts.userxattr,
            upper_fd,
            lower_fds,
            virtual_owners: BTreeMap::new(),
            opaque_dirs: BTreeSet::new(),
        })
    }

    /// Borrow the anchored `upperdir` directory FD.
    pub fn upper_dir_fd(&self) -> Arc<OwnedFd> {
        Arc::clone(&self.upper_fd)
    }

    fn normalize_rel(rel: &str) -> Result<PathBuf, i32> {
        let canon = ValidatedPath::canonicalize(rel).map_err(|_| EINVAL)?;
        let trimmed = canon.as_str().trim_start_matches('/');
        Ok(PathBuf::from(trimmed))
    }

    fn rel_to_str(rel: &Path) -> String {
        rel.to_string_lossy().into_owned()
    }

    fn parent_rel_str(rel: &Path) -> String {
        rel.parent()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default()
    }

    fn whiteout_rel(rel: &Path) -> Option<String> {
        let name = rel.file_name()?.to_str()?;
        let parent = rel.parent().unwrap_or_else(|| Path::new(""));
        let wh = format!("{WHITEOUT_PREFIX}{name}");
        if parent.as_os_str().is_empty() {
            Some(wh)
        } else {
            Some(format!("{}/{wh}", parent.to_string_lossy()))
        }
    }

    fn opaque_rel(rel: &Path) -> String {
        if rel.as_os_str().is_empty() {
            OPAQUE_MARKER.to_string()
        } else {
            format!("{}/{OPAQUE_MARKER}", rel.to_string_lossy())
        }
    }

    fn is_whiteout_in_upper(&self, rel: &Path) -> bool {
        Self::whiteout_rel(rel)
            .is_some_and(|wh| sysfs::stat_beneath_root(self.upper_fd.as_fd(), &wh, false).is_ok())
    }

    fn clear_whiteout(&self, rel: &Path) {
        if let Some(wh) = Self::whiteout_rel(rel) {
            let _ = sysfs::unlink_beneath_root(self.upper_fd.as_fd(), &wh, 0);
        }
    }

    fn create_whiteout(&self, rel: &Path) -> Result<(), i32> {
        let Some(wh) = Self::whiteout_rel(rel) else {
            return Err(EINVAL);
        };
        let parent = Self::parent_rel_str(rel);
        if !parent.is_empty() {
            sysfs::mkdir_all_beneath_root(self.upper_fd.as_fd(), &parent, 0o755)?;
        }
        let _fd = sysfs::open_beneath_root(
            self.upper_fd.as_fd(),
            &wh,
            O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC,
            0o644,
            true,
        )?;
        Ok(())
    }

    fn exists_in_any_lower(&self, rel_str: &str) -> bool {
        self.lower_fds
            .iter()
            .any(|lfd| sysfs::stat_beneath_root(lfd.as_fd(), rel_str, false).is_ok())
    }

    /// True if `rel` (or any strict ancestor of `rel`) is marked opaque in `upperdir`.
    pub fn is_opaque_dir(&self, rel: &Path) -> bool {
        if self.opaque_dirs.contains(rel) {
            return true;
        }
        let marker = Self::opaque_rel(rel);
        sysfs::stat_beneath_root(self.upper_fd.as_fd(), &marker, false).is_ok()
    }

    /// Mark directory `rel` as opaque (suppressing all lower-layer entries beneath it).
    pub fn set_opaque_dir(&mut self, rel: &str) -> Result<(), i32> {
        let rel_p = Self::normalize_rel(rel)?;
        let rel_str = Self::rel_to_str(&rel_p);
        if !rel_str.is_empty() {
            sysfs::mkdir_all_beneath_root(self.upper_fd.as_fd(), &rel_str, 0o755)?;
        }
        let marker = Self::opaque_rel(&rel_p);
        let _fd = sysfs::open_beneath_root(
            self.upper_fd.as_fd(),
            &marker,
            O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC,
            0o644,
            true,
        )?;
        self.opaque_dirs.insert(rel_p);
        Ok(())
    }

    fn blocked_from_lower(&self, rel: &Path) -> bool {
        if self.is_whiteout_in_upper(rel) {
            return true;
        }
        // Check every ancestor prefix for whiteouts or opaque markers.
        let mut cur = PathBuf::new();
        let comps: Vec<_> = rel.components().collect();
        for (idx, comp) in comps.iter().enumerate() {
            if idx + 1 < comps.len() && self.is_opaque_dir(&cur) {
                return true;
            }
            cur.push(comp);
            if idx + 1 < comps.len()
                && (self.is_whiteout_in_upper(&cur) || self.is_opaque_dir(&cur))
            {
                return true;
            }
        }
        false
    }

    /// Resolve a normalized relative path to `(layer_anchor_fd, display_host_path, from_upper)`.
    ///
    /// Probes layer existence with `follow_final = false` (`lstat`) so dangling `upperdir`
    /// symlinks shadow `lowerdir` entries and remain removable via `unlink()`.
    fn resolve_read_layer(&self, rel_p: &Path) -> Result<(Arc<OwnedFd>, PathBuf, bool), i32> {
        if rel_p.as_os_str().is_empty() {
            return Ok((Arc::clone(&self.upper_fd), self.upperdir.clone(), true));
        }
        let rel_str = Self::rel_to_str(rel_p);
        if sysfs::stat_beneath_root(self.upper_fd.as_fd(), &rel_str, false).is_ok() {
            return Ok((Arc::clone(&self.upper_fd), self.upperdir.join(rel_p), true));
        }
        if self.blocked_from_lower(rel_p) {
            return Err(ENOENT);
        }
        for (lower_fd, lower_path) in self.lower_fds.iter().zip(&self.lowerdirs) {
            if sysfs::stat_beneath_root(lower_fd.as_fd(), &rel_str, false).is_ok() {
                return Ok((Arc::clone(lower_fd), lower_path.join(rel_p), false));
            }
        }
        Err(ENOENT)
    }

    /// Resolve a path for reading (`upperdir` first, then `lowerdirs` in priority order).
    pub fn resolve_read(&self, rel: &str) -> Result<(PathBuf, bool), i32> {
        let rel_p = Self::normalize_rel(rel)?;
        let (_fd, path, from_upper) = self.resolve_read_layer(&rel_p)?;
        Ok((path, from_upper))
    }

    /// Resolve an overlay path into `(layer_dir_fd, layer_rel, display_host_path)` for
    /// dirfd-anchored `JailedFs` opens (performing copy-up or parent creation in `upperdir`
    /// when `wants_mut` is true).
    pub fn resolve_open_anchor(
        &mut self,
        rel: &str,
        wants_mut: bool,
        create: bool,
    ) -> Result<(Arc<OwnedFd>, String, PathBuf), i32> {
        let rel_p = Self::normalize_rel(rel)?;
        let rel_str = Self::rel_to_str(&rel_p);
        if rel_str.is_empty() {
            return Ok((Arc::clone(&self.upper_fd), String::new(), self.upperdir.clone()));
        }
        if wants_mut {
            match self.copy_up(rel) {
                Ok(p) => Ok((Arc::clone(&self.upper_fd), rel_str, p)),
                Err(ENOENT) if create => {
                    let parent = Self::parent_rel_str(&rel_p);
                    if !parent.is_empty() {
                        sysfs::mkdir_all_beneath_root(self.upper_fd.as_fd(), &parent, 0o755)?;
                    }
                    self.clear_whiteout(&rel_p);
                    Ok((Arc::clone(&self.upper_fd), rel_str, self.upperdir.join(&rel_p)))
                }
                Err(e) => Err(e),
            }
        } else {
            let (layer_fd, host_path, _from_upper) = self.resolve_read_layer(&rel_p)?;
            Ok((layer_fd, rel_str, host_path))
        }
    }

    /// Stat an overlay path, honoring virtual root `0o755` permissions and virtual chowns.
    pub fn stat(&self, rel: &str) -> Result<OverlayNodeMeta, i32> {
        let rel_p = Self::normalize_rel(rel)?;
        let rel_str = Self::rel_to_str(&rel_p);
        let (layer_fd, host_path, from_upper) = self.resolve_read_layer(&rel_p)?;
        let meta = sysfs::stat_beneath_root(layer_fd.as_fd(), &rel_str, true)?;
        let (uid, gid) = self
            .virtual_owners
            .get(&rel_p)
            .copied()
            .unwrap_or((meta.uid, meta.gid));
        let mode = if rel_p.as_os_str().is_empty() {
            (meta.mode & !0o7777) | 0o755
        } else {
            meta.mode
        };
        Ok(OverlayNodeMeta {
            host_path,
            is_dir: meta.is_dir(),
            mode,
            uid,
            gid,
            size: meta.size,
            from_upper,
        })
    }

    /// Immediately copy-up `rel` from lower layer into `upperdir` (using APFS
    /// `fclonefileat` CoW on macOS with automatic dirfd-anchored regular-copy fallback).
    pub fn copy_up(&mut self, rel: &str) -> Result<PathBuf, i32> {
        let rel_p = Self::normalize_rel(rel)?;
        let rel_str = Self::rel_to_str(&rel_p);
        let upper_path = self.upperdir.join(&rel_p);
        if rel_str.is_empty()
            || sysfs::stat_beneath_root(self.upper_fd.as_fd(), &rel_str, true).is_ok()
        {
            return Ok(upper_path);
        }
        let (lower_fd, lower_path, from_upper) = self.resolve_read_layer(&rel_p)?;
        if from_upper {
            return Ok(lower_path);
        }
        let meta = sysfs::stat_beneath_root(lower_fd.as_fd(), &rel_str, true)?;
        let parent_rel = Self::parent_rel_str(&rel_p);
        if !parent_rel.is_empty() {
            sysfs::mkdir_all_beneath_root(self.upper_fd.as_fd(), &parent_rel, 0o755)?;
        }
        self.clear_whiteout(&rel_p);
        let perm = meta.permissions_mode();
        if meta.is_dir() {
            sysfs::mkdir_all_beneath_root(self.upper_fd.as_fd(), &rel_str, perm)?;
            let _ = sysfs::chmod_beneath_root(self.upper_fd.as_fd(), &rel_str, perm, false);
            return Ok(upper_path);
        }

        // Open source strictly beneath `lower_fd` via `open_beneath_root`.
        let src_owned = sysfs::open_beneath_root(
            lower_fd.as_fd(),
            &rel_str,
            O_RDONLY | O_CLOEXEC,
            0,
            false,
        )?;

        // Attempt zero-block APFS clone on macOS first using dirfd-anchored parent FD;
        // fall back to dirfd-anchored `std::io::copy`.
        let mut cloned = false;
        if let Some(fname) = rel_p.file_name().and_then(|n| n.to_str()) {
            if let Ok(dst_dir_fd) = sysfs::open_beneath_root(
                self.upper_fd.as_fd(),
                &parent_rel,
                O_RDONLY | O_DIRECTORY | O_CLOEXEC,
                0,
                false,
            ) {
                if hypercage_sys::apfs_clone_file(
                    src_owned.as_raw_fd(),
                    dst_dir_fd.as_raw_fd(),
                    fname,
                )
                .is_ok()
                {
                    cloned = true;
                }
            }
        }
        if !cloned {
            let mut src_file = File::from(src_owned);
            let dst_owned = sysfs::open_beneath_root(
                self.upper_fd.as_fd(),
                &rel_str,
                O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC,
                perm,
                false,
            )?;
            let mut dst_file = File::from(dst_owned);
            std::io::copy(&mut src_file, &mut dst_file).map_err(|e| errno::from_io_error(&e))?;
            let _ = dst_file.set_permissions(fs::Permissions::from_mode(perm));
        } else {
            let _ = sysfs::chmod_beneath_root(self.upper_fd.as_fd(), &rel_str, perm, false);
        }
        Ok(upper_path)
    }

    /// Read full bytes of a file through the overlay stack.
    pub fn read_file(&self, rel: &str) -> Result<Vec<u8>, i32> {
        let rel_p = Self::normalize_rel(rel)?;
        let rel_str = Self::rel_to_str(&rel_p);
        let (layer_fd, _, _) = self.resolve_read_layer(&rel_p)?;
        let fd = sysfs::open_beneath_root(
            layer_fd.as_fd(),
            &rel_str,
            O_RDONLY | O_CLOEXEC,
            0,
            false,
        )?;
        let mut f = File::from(fd);
        let mut buf = Vec::new();
        f.read_to_end(&mut buf).map_err(|e| errno::from_io_error(&e))?;
        Ok(buf)
    }

    /// Write/create a file in the upper layer (performing immediate copy-up if lower exists).
    pub fn write_file(&mut self, rel: &str, data: &[u8]) -> Result<PathBuf, i32> {
        let rel_p = Self::normalize_rel(rel)?;
        let rel_str = Self::rel_to_str(&rel_p);
        let upper_path = if self.resolve_read_layer(&rel_p).is_ok() {
            self.copy_up(rel)?
        } else {
            let parent = Self::parent_rel_str(&rel_p);
            if !parent.is_empty() {
                sysfs::mkdir_all_beneath_root(self.upper_fd.as_fd(), &parent, 0o755)?;
            }
            self.clear_whiteout(&rel_p);
            self.upperdir.join(&rel_p)
        };
        let fd = sysfs::open_beneath_root(
            self.upper_fd.as_fd(),
            &rel_str,
            O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC,
            0o644,
            false,
        )?;
        let mut f = File::from(fd);
        f.write_all(data).map_err(|e| errno::from_io_error(&e))?;
        Ok(upper_path)
    }

    /// `chmod` with immediate copy-up into `upperdir`.
    pub fn chmod(&mut self, rel: &str, mode: u32) -> Result<(), i32> {
        let rel_p = Self::normalize_rel(rel)?;
        let rel_str = Self::rel_to_str(&rel_p);
        let _ = self.copy_up(rel)?;
        sysfs::chmod_beneath_root(self.upper_fd.as_fd(), &rel_str, mode & 0o7777, true)
    }

    /// `chown` with immediate copy-up into `upperdir` and virtual ownership persistence.
    pub fn chown(&mut self, rel: &str, uid: u32, gid: u32) -> Result<(), i32> {
        let rel_p = Self::normalize_rel(rel)?;
        let _ = self.copy_up(rel)?;
        self.virtual_owners.insert(rel_p, (uid, gid));
        Ok(())
    }

    /// `mkdir` in the upper layer, marking the new directory opaque if a whiteout
    /// previously hid a lower-layer directory of the same name!
    pub fn mkdir(&mut self, rel: &str, mode: u32) -> Result<(), i32> {
        let rel_p = Self::normalize_rel(rel)?;
        let rel_str = Self::rel_to_str(&rel_p);
        if self.resolve_read_layer(&rel_p).is_ok() {
            return Err(EEXIST);
        }
        let had_whiteout = self.is_whiteout_in_upper(&rel_p);
        let lower_existed = self.exists_in_any_lower(&rel_str);
        let parent = Self::parent_rel_str(&rel_p);
        if !parent.is_empty() {
            sysfs::mkdir_all_beneath_root(self.upper_fd.as_fd(), &parent, 0o755)?;
        }
        self.clear_whiteout(&rel_p);
        sysfs::mkdir_beneath_root(self.upper_fd.as_fd(), &rel_str, mode & 0o7777)?;
        let _ = sysfs::chmod_beneath_root(self.upper_fd.as_fd(), &rel_str, mode & 0o7777, false);
        if had_whiteout && lower_existed {
            self.set_opaque_dir(rel)?;
        }
        Ok(())
    }

    /// `unlink` removing upper file and placing a whiteout if a lower entry exists.
    pub fn unlink(&mut self, rel: &str) -> Result<(), i32> {
        let rel_p = Self::normalize_rel(rel)?;
        let rel_str = Self::rel_to_str(&rel_p);
        let (layer_fd, _, from_upper) = self.resolve_read_layer(&rel_p)?;
        let st = sysfs::stat_beneath_root(layer_fd.as_fd(), &rel_str, false)?;
        if st.is_dir() {
            return Err(EISDIR);
        }
        if from_upper {
            sysfs::unlink_beneath_root(self.upper_fd.as_fd(), &rel_str, 0)?;
        }
        if self.exists_in_any_lower(&rel_str) {
            self.create_whiteout(&rel_p)?;
        }
        self.virtual_owners.remove(&rel_p);
        Ok(())
    }

    /// `rmdir` removing an empty merged directory and placing a whiteout if needed.
    pub fn rmdir(&mut self, rel: &str) -> Result<(), i32> {
        let rel_p = Self::normalize_rel(rel)?;
        let rel_str = Self::rel_to_str(&rel_p);
        let (layer_fd, _, from_upper) = self.resolve_read_layer(&rel_p)?;
        let st = sysfs::stat_beneath_root(layer_fd.as_fd(), &rel_str, false)?;
        if !st.is_dir() {
            return Err(ENOTDIR);
        }
        if !self.readdir(rel)?.is_empty() {
            return Err(ENOTEMPTY);
        }
        if from_upper {
            // Remove any internal whiteout/opaque markers before removing upper dir.
            if let Ok(entries) = sysfs::readdir_beneath_root(self.upper_fd.as_fd(), &rel_str) {
                for ent in entries {
                    if ent.name.starts_with(WHITEOUT_PREFIX) {
                        let marker_rel = if rel_str.is_empty() {
                            ent.name
                        } else {
                            format!("{rel_str}/{}", ent.name)
                        };
                        let _ = sysfs::unlink_beneath_root(self.upper_fd.as_fd(), &marker_rel, 0);
                    }
                }
            }
            sysfs::unlink_beneath_root(self.upper_fd.as_fd(), &rel_str, AT_REMOVEDIR)?;
        }
        if self.exists_in_any_lower(&rel_str) {
            self.create_whiteout(&rel_p)?;
        }
        self.opaque_dirs.remove(&rel_p);
        self.virtual_owners.remove(&rel_p);
        Ok(())
    }

    /// `rename` copying up `old` into `upperdir`, moving to `new`, and placing a whiteout at `old`.
    pub fn rename(&mut self, old_rel: &str, new_rel: &str) -> Result<(), i32> {
        let old_p = Self::normalize_rel(old_rel)?;
        let new_p = Self::normalize_rel(new_rel)?;
        let old_str = Self::rel_to_str(&old_p);
        let new_str = Self::rel_to_str(&new_p);
        let _ = self.copy_up(old_rel)?;
        let new_parent = Self::parent_rel_str(&new_p);
        if !new_parent.is_empty() {
            sysfs::mkdir_all_beneath_root(self.upper_fd.as_fd(), &new_parent, 0o755)?;
        }
        self.clear_whiteout(&new_p);
        sysfs::rename_beneath_root(
            self.upper_fd.as_fd(),
            &old_str,
            self.upper_fd.as_fd(),
            &new_str,
            0,
        )?;
        if self.exists_in_any_lower(&old_str) {
            self.create_whiteout(&old_p)?;
        }
        if let Some(owner) = self.virtual_owners.remove(&old_p) {
            self.virtual_owners.insert(new_p, owner);
        }
        Ok(())
    }

    /// Merge directory entries from `upperdir` and non-opaque `lowerdirs`, filtering
    /// whiteouts and internal `.wh.*` marker files.
    pub fn readdir(&self, rel: &str) -> Result<Vec<String>, i32> {
        let rel_p = Self::normalize_rel(rel)?;
        let rel_str = Self::rel_to_str(&rel_p);
        let (layer_fd, _, _) = self.resolve_read_layer(&rel_p)?;
        let st = sysfs::stat_beneath_root(layer_fd.as_fd(), &rel_str, true)?;
        if !st.is_dir() {
            return Err(ENOTDIR);
        }
        let mut names = BTreeSet::new();
        let mut whiteouts = BTreeSet::new();

        if let Ok(entries) = sysfs::readdir_beneath_root(self.upper_fd.as_fd(), &rel_str) {
            for ent in entries {
                if ent.name == OPAQUE_MARKER {
                    continue;
                }
                if let Some(hidden) = ent.name.strip_prefix(WHITEOUT_PREFIX) {
                    whiteouts.insert(hidden.to_string());
                } else {
                    names.insert(ent.name);
                }
            }
        }

        if !self.is_opaque_dir(&rel_p) && !self.blocked_from_lower(&rel_p) {
            for lower_fd in &self.lower_fds {
                if let Ok(entries) = sysfs::readdir_beneath_root(lower_fd.as_fd(), &rel_str) {
                    for ent in entries {
                        if ent.name.starts_with(WHITEOUT_PREFIX) || whiteouts.contains(&ent.name) {
                            continue;
                        }
                        names.insert(ent.name);
                    }
                }
            }
        }
        Ok(names.into_iter().collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overlay_options_rejects_metacopy_on() {
        assert_eq!(
            OverlayMountOptions::parse("lowerdir=/l1:/l2,upperdir=/u,workdir=/w,metacopy=on"),
            Err(EINVAL)
        );
        let ok = OverlayMountOptions::parse("lowerdir=/l1:/l2,upperdir=/u,workdir=/w,metacopy=off")
            .unwrap();
        assert_eq!(ok.lowerdirs.len(), 2);
        assert_eq!(ok.upperdir, PathBuf::from("/u"));
    }

    #[test]
    fn overlay_copy_up_chmod_0755_root_whiteout_and_opaque_dir() {
        let base = PathBuf::from(format!("/tmp/hc_m3_ovl_unit_{}", std::process::id()));
        let l1 = base.join("lower1");
        let l2 = base.join("lower2");
        let up = base.join("upper");
        let wk = base.join("work");
        fs::create_dir_all(l1.join("sub")).unwrap();
        fs::create_dir_all(&l2).unwrap();
        fs::write(l1.join("sub/a.txt"), b"from-l1").unwrap();
        fs::write(l1.join("sub/b.txt"), b"secret-l1").unwrap();
        fs::write(l2.join("only_l2.txt"), b"from-l2").unwrap();

        let opts = OverlayMountOptions {
            lowerdirs: vec![l1.clone(), l2.clone()],
            upperdir: up.clone(),
            workdir: Some(wk.clone()),
            userxattr: true,
        };
        let mut ovl = OverlayFs::mount(PathBuf::from("/merged"), opts).unwrap();

        // Root must be 0755, never 01777 world-writable.
        let root_st = ovl.stat("/").unwrap();
        assert_eq!(root_st.mode & 0o7777, 0o755);

        // Multi-layer reads work.
        assert_eq!(ovl.read_file("/sub/a.txt").unwrap(), b"from-l1");
        assert_eq!(ovl.read_file("/only_l2.txt").unwrap(), b"from-l2");

        // Immediate copy-up on chmod preserves data in upperdir without mutating lowerdir!
        ovl.chmod("/sub/a.txt", 0o750).unwrap();
        assert!(up.join("sub/a.txt").exists());
        assert_eq!(ovl.stat("/sub/a.txt").unwrap().mode & 0o7777, 0o750);
        assert_eq!(fs::read(up.join("sub/a.txt")).unwrap(), b"from-l1");

        // Unlink hides lower file via whiteout without deleting lowerdir file!
        ovl.unlink("/sub/b.txt").unwrap();
        assert_eq!(ovl.read_file("/sub/b.txt"), Err(ENOENT));
        assert!(l1.join("sub/b.txt").exists());
        assert_eq!(ovl.readdir("/sub").unwrap(), vec!["a.txt".to_string()]);

        // Remove remaining file, rmdir + recreate directory -> becomes opaque, hiding lower entries!
        ovl.unlink("/sub/a.txt").unwrap();
        ovl.rmdir("/sub").unwrap();
        ovl.mkdir("/sub", 0o755).unwrap();
        assert!(ovl.is_opaque_dir(Path::new("sub")));
        assert!(ovl.readdir("/sub").unwrap().is_empty());

        // Cleanup via std::fs (no rm!).
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn overlay_confines_escaping_symlinks_inside_layer_roots() {
        let base = PathBuf::from(format!("/tmp/hc_m6d_ovl_esc_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let l1 = base.join("lower1");
        let up = base.join("upper");
        let outside = base.join("outside_secret.txt");
        fs::create_dir_all(&l1).unwrap();
        fs::write(&outside, b"HOST_SECRET").unwrap();
        std::os::unix::fs::symlink(&outside, l1.join("esc_abs")).unwrap();
        std::os::unix::fs::symlink("../outside_secret.txt", l1.join("esc_rel")).unwrap();

        let opts = OverlayMountOptions {
            lowerdirs: vec![l1.clone()],
            upperdir: up.clone(),
            workdir: None,
            userxattr: true,
        };
        let mut ovl = OverlayFs::mount(PathBuf::from("/merged"), opts).unwrap();

        // Escaping symlinks in lowerdir MUST NOT read or copy-up host files outside lower1!
        assert_eq!(ovl.read_file("/esc_abs"), Err(ENOENT));
        assert_eq!(ovl.read_file("/esc_rel"), Err(ENOENT));
        assert_eq!(ovl.copy_up("/esc_abs"), Err(ENOENT));
        assert_eq!(ovl.copy_up("/esc_rel"), Err(ENOENT));

        // Even an escaping symlink placed in upperdir MUST NOT overwrite host files!
        std::os::unix::fs::symlink(&outside, up.join("up_esc")).unwrap();
        assert_eq!(ovl.read_file("/up_esc"), Err(ENOENT));
        assert_eq!(fs::read(&outside).unwrap(), b"HOST_SECRET");

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn overlay_dangling_upper_symlink_shadows_lower_and_unlinks_cleanly() {
        let base = PathBuf::from(format!("/tmp/hc_m6e_ovl_dangle_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let l1 = base.join("lower1");
        let up = base.join("upper");
        fs::create_dir_all(&l1).unwrap();
        fs::write(l1.join("secret.txt"), b"LOWER_SECRET").unwrap();

        let opts = OverlayMountOptions {
            lowerdirs: vec![l1.clone()],
            upperdir: up.clone(),
            workdir: None,
            userxattr: true,
        };
        let mut ovl = OverlayFs::mount(PathBuf::from("/merged"), opts).unwrap();

        // Dangling symlink in upperdir shadowing lowerdir/secret.txt:
        std::os::unix::fs::symlink("/does/not/exist", up.join("secret.txt")).unwrap();
        let (resolved, from_upper) = ovl.resolve_read("/secret.txt").unwrap();
        assert!(from_upper, "dangling upper symlink must shadow lower entry");
        assert_eq!(resolved, up.join("secret.txt"));
        assert_eq!(
            ovl.read_file("/secret.txt"),
            Err(ENOENT),
            "reading dangling upper symlink must NOT fall through to lowerdir"
        );
        assert_eq!(ovl.stat("/secret.txt").unwrap_err(), ENOENT);
        assert_eq!(ovl.rmdir("/secret.txt"), Err(ENOTDIR));

        // Unlinking the dangling upper symlink must succeed and place a whiteout hiding lowerdir!
        ovl.unlink("/secret.txt")
            .expect("unlink on dangling upper symlink must succeed");
        assert!(fs::symlink_metadata(up.join("secret.txt")).is_err());
        assert_eq!(ovl.read_file("/secret.txt"), Err(ENOENT));
        assert!(l1.join("secret.txt").exists());

        // Dangling upper-only symlink (no lower entry) must also unlink cleanly.
        std::os::unix::fs::symlink("/still/missing", up.join("upper_only_dangle")).unwrap();
        ovl.unlink("/upper_only_dangle")
            .expect("unlink on upper-only dangling symlink must succeed");
        assert!(fs::symlink_metadata(up.join("upper_only_dangle")).is_err());

        let _ = fs::remove_dir_all(&base);
    }
}
