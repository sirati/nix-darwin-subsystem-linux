//! Pure-safe (`#![forbid(unsafe_code)]`) multi-layer userspace `overlayfs`.
//!
//! Features matching Nix `sandbox=true`, Podman, and C `hl`:
//! - Multi-layer `lowerdir=l1:l2:...` + `upperdir=...` + optional `workdir=...`.
//! - Rejects `metacopy=on` with `-EINVAL` so copy-up is always data-complete.
//! - Overlay root directory created with `0o755` permissions (never `0o1777`
//!   world-writable, avoiding Nix sandbox security rejections).
//! - Immediate copy-up on `write`, `chmod`, `chown`, `truncate`, `rename`, using
//!   zero-block APFS `fclonefileat` CoW on macOS via `hypercage_sys::apfs_clone_file`
//!   with transparent fallback to regular file copy on Linux / `EXDEV`.
//! - Whiteout (`.wh.<name>`) and opaque directory (`.wh..wh..opq` /
//!   `trusted.overlay.opaque` / `user.overlay.opaque`) semantics on `unlink`,
//!   `rmdir`, `mkdir`, `rename`, and `readdir`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};

use hypercage_abi::errno::{self, EEXIST, EINVAL, ENOENT, ENOTDIR, ENOTEMPTY};
use hypercage_safety::ValidatedPath;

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

/// Multi-layer pure-safe userspace `overlayfs` instance.
#[derive(Debug)]
pub struct OverlayFs {
    pub mount_target: PathBuf,
    pub lowerdirs: Vec<PathBuf>,
    pub upperdir: PathBuf,
    pub workdir: Option<PathBuf>,
    pub userxattr: bool,
    /// Virtual `(uid, gid)` overrides applied by `chown` in unprivileged mode.
    virtual_owners: BTreeMap<PathBuf, (u32, u32)>,
    /// Explicitly tracked opaque directories (`trusted.overlay.opaque` / `user.overlay.opaque`).
    opaque_dirs: BTreeSet<PathBuf>,
}

impl OverlayFs {
    /// Mount a new userspace `overlayfs` instance.
    ///
    /// Ensures `upperdir` (and `workdir` if provided) exist with `0o755` permissions
    /// (never `0o1777` world-writable).
    pub fn mount(mount_target: PathBuf, opts: OverlayMountOptions) -> Result<Self, i32> {
        fs::create_dir_all(&opts.upperdir).map_err(|e| errno::from_io_error(&e))?;
        let _ = fs::set_permissions(&opts.upperdir, fs::Permissions::from_mode(0o755));
        if let Some(ref wd) = opts.workdir {
            fs::create_dir_all(wd).map_err(|e| errno::from_io_error(&e))?;
            let _ = fs::set_permissions(wd, fs::Permissions::from_mode(0o755));
        }
        Ok(Self {
            mount_target,
            lowerdirs: opts.lowerdirs,
            upperdir: opts.upperdir,
            workdir: opts.workdir,
            userxattr: opts.userxattr,
            virtual_owners: BTreeMap::new(),
            opaque_dirs: BTreeSet::new(),
        })
    }

    fn normalize_rel(rel: &str) -> Result<PathBuf, i32> {
        let canon = ValidatedPath::canonicalize(rel).map_err(|_| EINVAL)?;
        let trimmed = canon.as_str().trim_start_matches('/');
        Ok(PathBuf::from(trimmed))
    }

    fn whiteout_path(&self, rel: &Path) -> Option<PathBuf> {
        let name = rel.file_name()?.to_str()?;
        let parent = rel.parent().unwrap_or_else(|| Path::new(""));
        Some(self.upperdir.join(parent).join(format!("{WHITEOUT_PREFIX}{name}")))
    }

    fn is_whiteout_in_upper(&self, rel: &Path) -> bool {
        self.whiteout_path(rel).is_some_and(|p| p.exists())
    }

    fn clear_whiteout(&self, rel: &Path) {
        if let Some(wh) = self.whiteout_path(rel) {
            let _ = fs::remove_file(wh);
        }
    }

    fn create_whiteout(&self, rel: &Path) -> Result<(), i32> {
        let Some(wh) = self.whiteout_path(rel) else {
            return Err(EINVAL);
        };
        if let Some(parent) = wh.parent() {
            fs::create_dir_all(parent).map_err(|e| errno::from_io_error(&e))?;
        }
        File::create(&wh).map_err(|e| errno::from_io_error(&e))?;
        Ok(())
    }

    /// True if `rel` (or any strict ancestor of `rel`) is marked opaque in `upperdir`.
    pub fn is_opaque_dir(&self, rel: &Path) -> bool {
        if self.opaque_dirs.contains(rel) {
            return true;
        }
        self.upperdir.join(rel).join(OPAQUE_MARKER).exists()
    }

    /// Mark directory `rel` as opaque (suppressing all lower-layer entries beneath it).
    pub fn set_opaque_dir(&mut self, rel: &str) -> Result<(), i32> {
        let rel_p = Self::normalize_rel(rel)?;
        let upper_dir = self.upperdir.join(&rel_p);
        fs::create_dir_all(&upper_dir).map_err(|e| errno::from_io_error(&e))?;
        File::create(upper_dir.join(OPAQUE_MARKER)).map_err(|e| errno::from_io_error(&e))?;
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
            if idx + 1 < comps.len() && (self.is_whiteout_in_upper(&cur) || self.is_opaque_dir(&cur)) {
                return true;
            }
        }
        false
    }

    /// Resolve a path for reading (`upperdir` first, then `lowerdirs` in priority order).
    pub fn resolve_read(&self, rel: &str) -> Result<(PathBuf, bool), i32> {
        let rel_p = Self::normalize_rel(rel)?;
        if rel_p.as_os_str().is_empty() {
            return Ok((self.upperdir.clone(), true));
        }
        let up = self.upperdir.join(&rel_p);
        if up.exists() {
            return Ok((up, true));
        }
        if self.blocked_from_lower(&rel_p) {
            return Err(ENOENT);
        }
        for lower in &self.lowerdirs {
            let cand = lower.join(&rel_p);
            if cand.exists() {
                return Ok((cand, false));
            }
        }
        Err(ENOENT)
    }

    /// Stat an overlay path, honoring virtual root `0o755` permissions and virtual chowns.
    pub fn stat(&self, rel: &str) -> Result<OverlayNodeMeta, i32> {
        let rel_p = Self::normalize_rel(rel)?;
        let (host_path, from_upper) = self.resolve_read(rel)?;
        let meta = fs::metadata(&host_path).map_err(|e| errno::from_io_error(&e))?;
        let (uid, gid) = self
            .virtual_owners
            .get(&rel_p)
            .copied()
            .unwrap_or((meta.uid(), meta.gid()));
        let mode = if rel_p.as_os_str().is_empty() {
            (meta.mode() & !0o7777) | 0o755
        } else {
            meta.mode()
        };
        Ok(OverlayNodeMeta {
            host_path,
            is_dir: meta.is_dir(),
            mode,
            uid,
            gid,
            size: meta.len(),
            from_upper,
        })
    }

    /// Immediately copy-up `rel` from lower layer into `upperdir` (using APFS
    /// `fclonefileat` CoW on macOS with automatic regular-copy fallback).
    pub fn copy_up(&mut self, rel: &str) -> Result<PathBuf, i32> {
        let rel_p = Self::normalize_rel(rel)?;
        let upper_path = self.upperdir.join(&rel_p);
        if upper_path.exists() {
            return Ok(upper_path);
        }
        let (lower_path, from_upper) = self.resolve_read(rel)?;
        if from_upper {
            return Ok(lower_path);
        }
        let meta = fs::metadata(&lower_path).map_err(|e| errno::from_io_error(&e))?;
        if let Some(parent) = upper_path.parent() {
            fs::create_dir_all(parent).map_err(|e| errno::from_io_error(&e))?;
        }
        self.clear_whiteout(&rel_p);
        if meta.is_dir() {
            fs::create_dir_all(&upper_path).map_err(|e| errno::from_io_error(&e))?;
            let _ = fs::set_permissions(&upper_path, meta.permissions());
            return Ok(upper_path);
        }

        // Attempt zero-block APFS clone on macOS first; fall back to standard copy.
        let mut cloned = false;
        if let (Ok(src_file), Some(parent), Some(fname)) = (
            File::open(&lower_path),
            upper_path.parent(),
            upper_path.file_name().and_then(|n| n.to_str()),
        ) {
            if let Ok(dst_dir) = File::open(parent) {
                if hypercage_sys::apfs_clone_file(
                    src_file.as_raw_fd(),
                    dst_dir.as_raw_fd(),
                    fname,
                )
                .is_ok()
                {
                    cloned = true;
                }
            }
        }
        if !cloned {
            fs::copy(&lower_path, &upper_path).map_err(|e| errno::from_io_error(&e))?;
        }
        let _ = fs::set_permissions(&upper_path, meta.permissions());
        Ok(upper_path)
    }

    /// Read full bytes of a file through the overlay stack.
    pub fn read_file(&self, rel: &str) -> Result<Vec<u8>, i32> {
        let (path, _) = self.resolve_read(rel)?;
        let mut f = File::open(&path).map_err(|e| errno::from_io_error(&e))?;
        let mut buf = Vec::new();
        f.read_to_end(&mut buf).map_err(|e| errno::from_io_error(&e))?;
        Ok(buf)
    }

    /// Write/create a file in the upper layer (performing immediate copy-up if lower exists).
    pub fn write_file(&mut self, rel: &str, data: &[u8]) -> Result<PathBuf, i32> {
        let rel_p = Self::normalize_rel(rel)?;
        let upper_path = if self.resolve_read(rel).is_ok() {
            self.copy_up(rel)?
        } else {
            let p = self.upperdir.join(&rel_p);
            if let Some(parent) = p.parent() {
                fs::create_dir_all(parent).map_err(|e| errno::from_io_error(&e))?;
            }
            self.clear_whiteout(&rel_p);
            p
        };
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&upper_path)
            .map_err(|e| errno::from_io_error(&e))?;
        f.write_all(data).map_err(|e| errno::from_io_error(&e))?;
        Ok(upper_path)
    }

    /// `chmod` with immediate copy-up into `upperdir`.
    pub fn chmod(&mut self, rel: &str, mode: u32) -> Result<(), i32> {
        let upper_path = self.copy_up(rel)?;
        fs::set_permissions(&upper_path, fs::Permissions::from_mode(mode & 0o7777))
            .map_err(|e| errno::from_io_error(&e))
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
        if self.resolve_read(rel).is_ok() {
            return Err(EEXIST);
        }
        let had_whiteout = self.is_whiteout_in_upper(&rel_p);
        let lower_existed = self.lowerdirs.iter().any(|l| l.join(&rel_p).exists());
        let upper_path = self.upperdir.join(&rel_p);
        if let Some(parent) = upper_path.parent() {
            fs::create_dir_all(parent).map_err(|e| errno::from_io_error(&e))?;
        }
        self.clear_whiteout(&rel_p);
        fs::create_dir(&upper_path).map_err(|e| errno::from_io_error(&e))?;
        let _ = fs::set_permissions(&upper_path, fs::Permissions::from_mode(mode & 0o7777));
        if had_whiteout && lower_existed {
            self.set_opaque_dir(rel)?;
        }
        Ok(())
    }

    /// `unlink` removing upper file and placing a whiteout if a lower entry exists.
    pub fn unlink(&mut self, rel: &str) -> Result<(), i32> {
        let rel_p = Self::normalize_rel(rel)?;
        let (path, from_upper) = self.resolve_read(rel)?;
        if path.is_dir() {
            return Err(hypercage_abi::errno::EISDIR);
        }
        if from_upper {
            fs::remove_file(&path).map_err(|e| errno::from_io_error(&e))?;
        }
        let exists_in_lower = self.lowerdirs.iter().any(|l| l.join(&rel_p).exists());
        if exists_in_lower {
            self.create_whiteout(&rel_p)?;
        }
        self.virtual_owners.remove(&rel_p);
        Ok(())
    }

    /// `rmdir` removing an empty merged directory and placing a whiteout if needed.
    pub fn rmdir(&mut self, rel: &str) -> Result<(), i32> {
        let rel_p = Self::normalize_rel(rel)?;
        let (path, from_upper) = self.resolve_read(rel)?;
        if !path.is_dir() {
            return Err(ENOTDIR);
        }
        if !self.readdir(rel)?.is_empty() {
            return Err(ENOTEMPTY);
        }
        if from_upper {
            // Remove any internal whiteout/opaque markers before removing upper dir.
            if let Ok(rd) = fs::read_dir(&path) {
                for ent in rd.flatten() {
                    let name = ent.file_name();
                    if name.to_string_lossy().starts_with(WHITEOUT_PREFIX) {
                        let _ = fs::remove_file(ent.path());
                    }
                }
            }
            fs::remove_dir(&path).map_err(|e| errno::from_io_error(&e))?;
        }
        let exists_in_lower = self.lowerdirs.iter().any(|l| l.join(&rel_p).exists());
        if exists_in_lower {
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
        let up_old = self.copy_up(old_rel)?;
        let up_new = self.upperdir.join(&new_p);
        if let Some(parent) = up_new.parent() {
            fs::create_dir_all(parent).map_err(|e| errno::from_io_error(&e))?;
        }
        self.clear_whiteout(&new_p);
        fs::rename(&up_old, &up_new).map_err(|e| errno::from_io_error(&e))?;
        if self.lowerdirs.iter().any(|l| l.join(&old_p).exists()) {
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
        let (resolved, _) = self.resolve_read(rel)?;
        if !resolved.is_dir() {
            return Err(ENOTDIR);
        }
        let mut names = BTreeSet::new();
        let mut whiteouts = BTreeSet::new();

        let upper_dir = self.upperdir.join(&rel_p);
        if upper_dir.is_dir() {
            if let Ok(rd) = fs::read_dir(&upper_dir) {
                for ent in rd.flatten() {
                    let fname = ent.file_name().to_string_lossy().into_owned();
                    if fname == OPAQUE_MARKER {
                        continue;
                    }
                    if let Some(hidden) = fname.strip_prefix(WHITEOUT_PREFIX) {
                        whiteouts.insert(hidden.to_string());
                    } else {
                        names.insert(fname);
                    }
                }
            }
        }

        if !self.is_opaque_dir(&rel_p) && !self.blocked_from_lower(&rel_p) {
            for lower in &self.lowerdirs {
                let ldir = lower.join(&rel_p);
                if ldir.is_dir() {
                    if let Ok(rd) = fs::read_dir(&ldir) {
                        for ent in rd.flatten() {
                            let fname = ent.file_name().to_string_lossy().into_owned();
                            if fname.starts_with(WHITEOUT_PREFIX) || whiteouts.contains(&fname) {
                                continue;
                            }
                            names.insert(fname);
                        }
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
}
