//! Zero-roundtrip VFS caching layer for `hypercage-fuse`:
//! - Positive and negative dentry cache (`entry_valid` + `entry_valid_nsec` TTLs).
//! - Inode attribute cache (`attr_valid` + `attr_valid_nsec` TTLs + per-inode `FUSE_ATTR_NO_OPEN`).
//! - Symlink target cache (`FUSE_CACHE_SYMLINKS`).
//! - `READDIRPLUS` auto-population (populates both dentry and attr caches in one call).
//! - `FUSE_WRITEBACK_CACHE` dirty range coalescing with coherent read overlay.
//! - Daemon notification invalidation hooks (`INVAL_INODE`, `INVAL_ENTRY`, `DELETE`, `STORE`,
//!   `INC_EPOCH`, `PRUNE`).

use std::collections::{HashMap, VecDeque};
use std::sync::{RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::{Duration, Instant};

use crate::abi::{FuseAttr, FuseDirentplus, FuseEntryOut, FUSE_ATTR_NO_OPEN};
use crate::transport::FuseNotification;
use crate::{errno, FuseError, FuseResult};

/// Defensive upper bound on cached entry/attribute TTLs (365 days) so untrusted
/// FUSE reply TTLs (e.g. `u64::MAX` seconds) can never overflow `Instant::now() + ttl`.
pub const MAX_CACHE_TTL: Duration = Duration::from_secs(365 * 86_400);

/// Hard global byte limit for `stored_pages` (`FUSE_NOTIFY_STORE` / `FOPEN_KEEP_CACHE`).
pub const MAX_CACHED_PAGE_BYTES: usize = 16 * 1024 * 1024;

/// Hard per-inode dirty byte limit for `FUSE_WRITEBACK_CACHE`.
pub const MAX_WRITEBACK_INODE_BYTES: usize = 4 * 1024 * 1024;

/// Hard global dirty byte limit across all inodes for `FUSE_WRITEBACK_CACHE`.
pub const MAX_WRITEBACK_TOTAL_BYTES: usize = 16 * 1024 * 1024;

/// Result of querying the dentry cache.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DentryLookup {
    /// Positive hit: child inode ID and generation.
    Positive { nodeid: u64, generation: u64 },
    /// Cached negative entry (`ENOENT` without hitting the daemon).
    Negative,
    /// Cache miss or expired entry.
    Miss,
}

#[derive(Debug, Clone)]
struct CachedDentry {
    /// `Some((nodeid, generation))` for positive entry, `None` for negative entry.
    target: Option<(u64, u64)>,
    expires_at: Instant,
    epoch: u64,
}

#[derive(Debug, Clone)]
struct CachedAttr {
    attr: FuseAttr,
    generation: u64,
    expires_at: Instant,
    epoch: u64,
}

#[derive(Debug, Clone)]
struct CachedSymlink {
    target: String,
    epoch: u64,
}

/// Contiguous dirty writeback extent `[offset, offset + data.len())`.
#[derive(Debug, Clone)]
struct DirtyExtent {
    offset: u64,
    data: Vec<u8>,
}

impl DirtyExtent {
    fn end(&self) -> u64 {
        self.offset.saturating_add(self.data.len() as u64)
    }
}

/// Per-inode coalescing dirty buffer for `FUSE_WRITEBACK_CACHE`.
#[derive(Debug, Default)]
struct WritebackBuffer {
    /// Sorted, non-overlapping, non-adjacent dirty extents.
    extents: Vec<DirtyExtent>,
    /// Total bytes across all extents in `self.extents`.
    total_bytes: usize,
}

impl WritebackBuffer {
    fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    /// Compute the exact post-merge `total_bytes` if `[offset, offset + len)` were written.
    /// Returns `None` on arithmetic overflow.
    fn projected_bytes_after_write(&self, offset: u64, len: usize) -> Option<usize> {
        if len == 0 {
            return Some(self.total_bytes);
        }
        let new_end = offset.checked_add(len as u64)?;
        let mut merged_start = offset;
        let mut merged_end = new_end;
        let mut replaced_bytes = 0usize;

        for ext in &self.extents {
            let ext_end = ext.end();
            if ext_end >= offset && ext.offset <= new_end {
                merged_start = merged_start.min(ext.offset);
                merged_end = merged_end.max(ext_end);
                replaced_bytes = replaced_bytes.saturating_add(ext.data.len());
            }
        }

        let merged_len = usize::try_from(merged_end.checked_sub(merged_start)?).ok()?;
        self.total_bytes
            .saturating_sub(replaced_bytes)
            .checked_add(merged_len)
    }

    /// Insert `[offset, offset + src.len())`, coalescing with any overlapping or adjacent extents.
    fn write(&mut self, offset: u64, src: &[u8]) {
        if src.is_empty() {
            return;
        }
        let Some(new_end) = offset.checked_add(src.len() as u64) else {
            return;
        };

        let mut merged_start = offset;
        let mut merged_end = new_end;
        let mut first_overlap = None;
        let mut last_overlap = 0usize;

        for (i, ext) in self.extents.iter().enumerate() {
            let ext_end = ext.end();
            // Coalesce if overlapping OR directly adjacent (`ext_end == offset` or `new_end == ext.offset`).
            if ext_end >= offset && ext.offset <= new_end {
                if first_overlap.is_none() {
                    first_overlap = Some(i);
                }
                last_overlap = i;
                merged_start = merged_start.min(ext.offset);
                merged_end = merged_end.max(ext_end);
            }
        }

        let Some(first) = first_overlap else {
            // Insert in sorted position.
            let pos = self
                .extents
                .binary_search_by_key(&offset, |e| e.offset)
                .unwrap_or_else(|p| p);
            self.extents.insert(
                pos,
                DirtyExtent {
                    offset,
                    data: src.to_vec(),
                },
            );
            self.total_bytes = self.total_bytes.saturating_add(src.len());
            return;
        };

        let Some(merged_len_u64) = merged_end.checked_sub(merged_start) else {
            return;
        };
        let Ok(merged_len) = usize::try_from(merged_len_u64) else {
            return;
        };
        let mut merged_data = vec![0u8; merged_len];

        // Copy existing overlapping/adjacent extents first.
        let mut replaced_bytes = 0usize;
        for ext in &self.extents[first..=last_overlap] {
            let rel = (ext.offset - merged_start) as usize;
            merged_data[rel..rel + ext.data.len()].copy_from_slice(&ext.data);
            replaced_bytes = replaced_bytes.saturating_add(ext.data.len());
        }
        // Overlay the new write bytes on top.
        let rel_new = (offset - merged_start) as usize;
        merged_data[rel_new..rel_new + src.len()].copy_from_slice(src);

        self.extents.splice(
            first..=last_overlap,
            std::iter::once(DirtyExtent {
                offset: merged_start,
                data: merged_data,
            }),
        );
        self.total_bytes = self
            .total_bytes
            .saturating_sub(replaced_bytes)
            .saturating_add(merged_len);
    }

    /// Check if `[offset, offset + len)` is completely covered by a single dirty extent;
    /// if so, return a copy of those bytes directly.
    fn read_full(&self, offset: u64, len: usize) -> Option<Vec<u8>> {
        let req_end = offset.checked_add(len as u64)?;
        for ext in &self.extents {
            if ext.offset <= offset && ext.end() >= req_end {
                let rel = (offset - ext.offset) as usize;
                let end = rel.checked_add(len)?;
                if end <= ext.data.len() {
                    return Some(ext.data[rel..end].to_vec());
                }
            }
        }
        None
    }

    /// Overlay any dirty bytes intersecting `[offset, offset + dst.len())` onto `dst`.
    /// Extends `dst` if dirty data extends beyond `dst.len()` up to `max_len`.
    fn overlay(&self, offset: u64, dst: &mut Vec<u8>, max_len: usize) {
        let req_end = offset.saturating_add(max_len as u64);
        for ext in &self.extents {
            let ov_start = offset.max(ext.offset);
            let ov_end = req_end.min(ext.end());
            if ov_start < ov_end {
                let dst_start = (ov_start - offset) as usize;
                let dst_end = (ov_end - offset) as usize;
                let src_start = (ov_start - ext.offset) as usize;
                let src_end = (ov_end - ext.offset) as usize;
                if src_end <= ext.data.len() && dst_end <= max_len {
                    if dst.len() < dst_end {
                        dst.resize(dst_end, 0);
                    }
                    dst[dst_start..dst_end].copy_from_slice(&ext.data[src_start..src_end]);
                }
            }
        }
    }

    /// Maximum dirty end offset, if any extents exist.
    fn max_end(&self) -> Option<u64> {
        self.extents.last().map(DirtyExtent::end)
    }

    /// Invalidate/discard dirty data in `[off, off + len)` (or all if `len <= 0`).
    fn invalidate_range(&mut self, off: u64, len: i64) {
        if len <= 0 {
            self.extents.retain(|e| e.offset < off);
            if let Some(last) = self.extents.last_mut() {
                if last.end() > off {
                    last.data.truncate((off - last.offset) as usize);
                }
            }
            self.total_bytes = self.extents.iter().map(|e| e.data.len()).sum();
            return;
        }
        let inv_end = off.saturating_add(len as u64);
        let mut next = Vec::with_capacity(self.extents.len());
        for ext in self.extents.drain(..) {
            if ext.end() <= off || ext.offset >= inv_end {
                next.push(ext);
            } else {
                if ext.offset < off {
                    let prefix_len = (off - ext.offset) as usize;
                    next.push(DirtyExtent {
                        offset: ext.offset,
                        data: ext.data[..prefix_len].to_vec(),
                    });
                }
                if ext.end() > inv_end {
                    let suffix_start = (inv_end - ext.offset) as usize;
                    next.push(DirtyExtent {
                        offset: inv_end,
                        data: ext.data[suffix_start..].to_vec(),
                    });
                }
            }
        }
        self.extents = next;
        self.total_bytes = self.extents.iter().map(|e| e.data.len()).sum();
    }

    fn take_chunks(&mut self) -> Vec<(u64, Vec<u8>)> {
        self.total_bytes = 0;
        self.extents
            .drain(..)
            .map(|e| (e.offset, e.data))
            .collect()
    }
}

#[derive(Default)]
struct CacheInner {
    epoch: u64,
    symlink_caching_enabled: bool,
    dentries: HashMap<(u64, String), CachedDentry>,
    attrs: HashMap<u64, CachedAttr>,
    symlinks: HashMap<u64, CachedSymlink>,
    writeback: HashMap<u64, WritebackBuffer>,
    /// Total dirty bytes across all inodes in `writeback`.
    writeback_total_bytes: usize,
    /// Page cache populated by `FUSE_NOTIFY_STORE`, `FOPEN_KEEP_CACHE`, or `FUSE_NO_OPEN_SUPPORT` reads.
    stored_pages: HashMap<u64, WritebackBuffer>,
    /// FIFO insertion/refresh order for evicting `stored_pages` when `MAX_CACHED_PAGE_BYTES` is reached.
    stored_page_order: VecDeque<u64>,
    /// Total cached bytes across all inodes in `stored_pages`.
    stored_page_bytes: usize,
    /// Known cached EOF size per inode (set on short `FUSE_READ` when read caching is active).
    cached_eof: HashMap<u64, u64>,
}

impl CacheInner {
    fn remove_stored_pages(&mut self, ino: u64) {
        if let Some(removed) = self.stored_pages.remove(&ino) {
            self.stored_page_bytes = self
                .stored_page_bytes
                .saturating_sub(removed.total_bytes());
        }
        self.cached_eof.remove(&ino);
    }

    fn invalidate_stored_pages_range(&mut self, ino: u64, off: u64, len: i64) {
        if let Some(sp) = self.stored_pages.get_mut(&ino) {
            let before = sp.total_bytes();
            sp.invalidate_range(off, len);
            let after = sp.total_bytes();
            self.stored_page_bytes = self
                .stored_page_bytes
                .saturating_sub(before.saturating_sub(after));
            if sp.extents.is_empty() {
                self.stored_pages.remove(&ino);
            }
        }
    }

    fn invalidate_writeback_range(&mut self, ino: u64, off: u64, len: i64) {
        if let Some(wb) = self.writeback.get_mut(&ino) {
            let before = wb.total_bytes();
            wb.invalidate_range(off, len);
            let after = wb.total_bytes();
            self.writeback_total_bytes = self
                .writeback_total_bytes
                .saturating_sub(before.saturating_sub(after));
            if wb.extents.is_empty() {
                self.writeback.remove(&ino);
            }
        }
    }

    /// Insert page data into `stored_pages` while strictly enforcing `MAX_CACHED_PAGE_BYTES`.
    /// Evicts oldest other inodes when needed; returns `false` if the write cannot fit within
    /// the global cap.
    fn insert_stored_pages(&mut self, ino: u64, offset: u64, data: &[u8]) -> bool {
        if data.is_empty() {
            return true;
        }
        if data.len() > MAX_CACHED_PAGE_BYTES {
            return false;
        }
        if offset.checked_add(data.len() as u64).is_none() {
            return false;
        }

        let current_ino_bytes = self
            .stored_pages
            .get(&ino)
            .map_or(0, WritebackBuffer::total_bytes);
        let projected_ino_bytes = match self.stored_pages.get(&ino) {
            Some(buf) => match buf.projected_bytes_after_write(offset, data.len()) {
                Some(n) => n,
                None => return false,
            },
            None => data.len(),
        };
        if projected_ino_bytes > MAX_CACHED_PAGE_BYTES {
            // Even evicting all other inodes cannot make this single inode fit under the cap.
            return false;
        }

        let other_bytes = self.stored_page_bytes.saturating_sub(current_ino_bytes);
        let mut needed_total = other_bytes.saturating_add(projected_ino_bytes);

        while needed_total > MAX_CACHED_PAGE_BYTES {
            let mut evicted = false;
            while let Some(victim) = self.stored_page_order.pop_front() {
                if victim == ino {
                    continue;
                }
                if let Some(removed) = self.stored_pages.remove(&victim) {
                    let freed = removed.total_bytes();
                    self.stored_page_bytes = self.stored_page_bytes.saturating_sub(freed);
                    self.cached_eof.remove(&victim);
                    needed_total = needed_total.saturating_sub(freed);
                    evicted = true;
                    break;
                }
            }
            if !evicted {
                // Fallback scan in case `stored_page_order` had stale entries.
                let fallback_victim = self.stored_pages.keys().copied().find(|&k| k != ino);
                if let Some(victim) = fallback_victim {
                    if let Some(removed) = self.stored_pages.remove(&victim) {
                        let freed = removed.total_bytes();
                        self.stored_page_bytes = self.stored_page_bytes.saturating_sub(freed);
                        self.cached_eof.remove(&victim);
                        needed_total = needed_total.saturating_sub(freed);
                        continue;
                    }
                }
                return false;
            }
        }

        let is_new_ino = !self.stored_pages.contains_key(&ino);
        let buf = self.stored_pages.entry(ino).or_default();
        let before = buf.total_bytes();
        buf.write(offset, data);
        let after = buf.total_bytes();
        self.stored_page_bytes = self
            .stored_page_bytes
            .saturating_sub(before)
            .saturating_add(after);
        if is_new_ino {
            self.stored_page_order.push_back(ino);
        }
        true
    }

    /// Per Linux FUSE `fuse_change_attributes_common`, invalidate cached read pages if the
    /// daemon reports a changed `mtime`/`mtimensec` or (when no dirty writeback data explains
    /// a local size bump) a changed `size`.
    fn invalidate_read_cache_if_attr_changed(&mut self, ino: u64, new_attr: &FuseAttr) {
        if let Some(prev) = self.attrs.get(&ino) {
            let has_dirty = self
                .writeback
                .get(&ino)
                .is_some_and(|wb| !wb.extents.is_empty());
            let mtime_changed = prev.attr.mtime != new_attr.mtime
                || prev.attr.mtimensec != new_attr.mtimensec;
            let size_changed = !has_dirty && prev.attr.size != new_attr.size;
            if mtime_changed || size_changed {
                self.remove_stored_pages(ino);
            }
        }
    }
}

/// Thread-safe zero-roundtrip FUSE VFS cache.
pub struct FuseCache {
    inner: RwLock<CacheInner>,
}

impl Default for FuseCache {
    fn default() -> Self {
        Self::new()
    }
}

impl FuseCache {
    pub fn new() -> Self {
        Self {
            inner: RwLock::new(CacheInner::default()),
        }
    }

    fn read_inner(&self) -> RwLockReadGuard<'_, CacheInner> {
        self.inner.read().unwrap_or_else(|e| e.into_inner())
    }

    fn write_inner(&self) -> RwLockWriteGuard<'_, CacheInner> {
        self.inner.write().unwrap_or_else(|e| e.into_inner())
    }

    /// Enable or disable symlink target caching (`FUSE_CACHE_SYMLINKS`).
    pub fn set_symlink_caching(&self, enabled: bool) {
        self.write_inner().symlink_caching_enabled = enabled;
    }

    /// Current invalidation epoch (`FUSE_NOTIFY_INC_EPOCH`).
    pub fn epoch(&self) -> u64 {
        self.read_inner().epoch
    }

    /// Total bytes currently held in `stored_pages` across all inodes.
    pub fn stored_page_bytes(&self) -> usize {
        self.read_inner().stored_page_bytes
    }

    /// Total dirty bytes currently held in `writeback` across all inodes.
    pub fn writeback_dirty_bytes(&self) -> usize {
        self.read_inner().writeback_total_bytes
    }

    fn ttl_to_duration(secs: u64, nsec: u32) -> Duration {
        let max_secs = MAX_CACHE_TTL.as_secs();
        if secs >= max_secs {
            return MAX_CACHE_TTL;
        }
        let clamped_nsec = nsec.min(999_999_999);
        Duration::new(secs, clamped_nsec).min(MAX_CACHE_TTL)
    }

    fn deadline_after(now: Instant, ttl: Duration) -> Instant {
        let clamped = ttl.min(MAX_CACHE_TTL);
        now.checked_add(clamped)
            .or_else(|| now.checked_add(Duration::from_secs(3600)))
            .unwrap_or(now)
    }

    // -----------------------------------------------------------------------
    // Dentry cache
    // -----------------------------------------------------------------------

    /// Insert a positive dentry and its attributes from a `FuseEntryOut`.
    pub fn insert_entry(&self, parent: u64, name: &str, entry: &FuseEntryOut) {
        let now = Instant::now();
        let mut inner = self.write_inner();
        let epoch = inner.epoch;

        let entry_ttl = Self::ttl_to_duration(entry.entry_valid, entry.entry_valid_nsec);
        if !entry_ttl.is_zero() {
            let target = if entry.nodeid == 0 {
                None
            } else {
                Some((entry.nodeid, entry.generation))
            };
            inner.dentries.insert(
                (parent, name.to_owned()),
                CachedDentry {
                    target,
                    expires_at: Self::deadline_after(now, entry_ttl),
                    epoch,
                },
            );
        }

        if entry.nodeid != 0 {
            inner.invalidate_read_cache_if_attr_changed(entry.nodeid, &entry.attr);
            let attr_ttl = Self::ttl_to_duration(entry.attr_valid, entry.attr_valid_nsec);
            if !attr_ttl.is_zero() {
                inner.attrs.insert(
                    entry.nodeid,
                    CachedAttr {
                        attr: entry.attr,
                        generation: entry.generation,
                        expires_at: Self::deadline_after(now, attr_ttl),
                        epoch,
                    },
                );
            }
        }
    }

    /// Insert a negative dentry (`ENOENT`) with an explicit TTL.
    pub fn insert_negative_dentry(&self, parent: u64, name: &str, ttl: Duration) {
        if ttl.is_zero() {
            return;
        }
        let now = Instant::now();
        let mut inner = self.write_inner();
        let epoch = inner.epoch;
        inner.dentries.insert(
            (parent, name.to_owned()),
            CachedDentry {
                target: None,
                expires_at: Self::deadline_after(now, ttl),
                epoch,
            },
        );
    }

    /// Look up `(parent, name)` in the dentry cache, honoring TTL and epoch.
    pub fn lookup_dentry(&self, parent: u64, name: &str) -> DentryLookup {
        let now = Instant::now();
        let inner = self.read_inner();
        let Some(entry) = inner.dentries.get(&(parent, name.to_owned())) else {
            return DentryLookup::Miss;
        };
        if entry.epoch != inner.epoch || now >= entry.expires_at {
            return DentryLookup::Miss;
        }
        match entry.target {
            Some((nodeid, generation)) => DentryLookup::Positive { nodeid, generation },
            None => DentryLookup::Negative,
        }
    }

    // -----------------------------------------------------------------------
    // Inode attribute cache
    // -----------------------------------------------------------------------

    /// Insert or refresh inode attributes with TTL (`attr_valid`, `attr_valid_nsec`),
    /// preserving any previously cached generation when `preserve_existing_gen` is true.
    pub fn insert_attr_preserving_gen(
        &self,
        ino: u64,
        attr: FuseAttr,
        attr_valid: u64,
        attr_valid_nsec: u32,
    ) {
        let ttl = Self::ttl_to_duration(attr_valid, attr_valid_nsec);
        let now = Instant::now();
        let mut inner = self.write_inner();
        inner.invalidate_read_cache_if_attr_changed(ino, &attr);
        if ttl.is_zero() {
            return;
        }
        let epoch = inner.epoch;
        let generation = inner.attrs.get(&ino).map(|c| c.generation).unwrap_or(0);
        inner.attrs.insert(
            ino,
            CachedAttr {
                attr,
                generation,
                expires_at: Self::deadline_after(now, ttl),
                epoch,
            },
        );
    }

    /// Insert or refresh inode attributes with TTL (`attr_valid`, `attr_valid_nsec`).
    pub fn insert_attr(
        &self,
        ino: u64,
        generation: u64,
        attr: FuseAttr,
        attr_valid: u64,
        attr_valid_nsec: u32,
    ) {
        let ttl = Self::ttl_to_duration(attr_valid, attr_valid_nsec);
        let now = Instant::now();
        let mut inner = self.write_inner();
        inner.invalidate_read_cache_if_attr_changed(ino, &attr);
        if ttl.is_zero() {
            return;
        }
        let epoch = inner.epoch;
        inner.attrs.insert(
            ino,
            CachedAttr {
                attr,
                generation,
                expires_at: Self::deadline_after(now, ttl),
                epoch,
            },
        );
    }

    /// Query cached attributes for `ino`, overlaying dirty writeback size if larger.
    pub fn get_attr(&self, ino: u64) -> Option<(FuseAttr, u64)> {
        let now = Instant::now();
        let inner = self.read_inner();
        let cached = inner.attrs.get(&ino)?;
        if cached.epoch != inner.epoch || now >= cached.expires_at {
            return None;
        }
        let mut attr = cached.attr;
        if let Some(wb) = inner.writeback.get(&ino) {
            if let Some(end) = wb.max_end() {
                if end > attr.size {
                    attr.size = end;
                }
            }
        }
        Some((attr, cached.generation))
    }

    /// Check whether `ino` has `FUSE_ATTR_NO_OPEN` set in its cached attributes (7.48
    /// `FUSE_PER_INODE_NO_OPEN`).
    pub fn has_per_inode_no_open(&self, ino: u64) -> bool {
        self.get_attr(ino)
            .map(|(attr, _)| (attr.flags & FUSE_ATTR_NO_OPEN) != 0)
            .unwrap_or(false)
    }

    // -----------------------------------------------------------------------
    // Symlink target cache (`FUSE_CACHE_SYMLINKS`)
    // -----------------------------------------------------------------------

    pub fn insert_symlink(&self, ino: u64, target: String) {
        let mut inner = self.write_inner();
        if !inner.symlink_caching_enabled {
            return;
        }
        let epoch = inner.epoch;
        inner
            .symlinks
            .insert(ino, CachedSymlink { target, epoch });
    }

    pub fn get_symlink(&self, ino: u64) -> Option<String> {
        let inner = self.read_inner();
        if !inner.symlink_caching_enabled {
            return None;
        }
        let sym = inner.symlinks.get(&ino)?;
        if sym.epoch != inner.epoch {
            return None;
        }
        Some(sym.target.clone())
    }

    // -----------------------------------------------------------------------
    // READDIRPLUS auto-population
    // -----------------------------------------------------------------------

    /// Populate both dentry and inode attribute caches for all children returned by
    /// `FUSE_READDIRPLUS` (skipping `.` and `..`).
    pub fn populate_from_readdirplus(&self, parent: u64, entries: &[(FuseDirentplus, String)]) {
        let now = Instant::now();
        let mut inner = self.write_inner();
        let epoch = inner.epoch;
        for (dp, name) in entries {
            if name == "." || name == ".." || dp.entry_out.nodeid == 0 {
                continue;
            }
            let e = &dp.entry_out;
            let entry_ttl = Self::ttl_to_duration(e.entry_valid, e.entry_valid_nsec);
            if !entry_ttl.is_zero() {
                inner.dentries.insert(
                    (parent, name.clone()),
                    CachedDentry {
                        target: Some((e.nodeid, e.generation)),
                        expires_at: Self::deadline_after(now, entry_ttl),
                        epoch,
                    },
                );
            }
            inner.invalidate_read_cache_if_attr_changed(e.nodeid, &e.attr);
            let attr_ttl = Self::ttl_to_duration(e.attr_valid, e.attr_valid_nsec);
            if !attr_ttl.is_zero() {
                inner.attrs.insert(
                    e.nodeid,
                    CachedAttr {
                        attr: e.attr,
                        generation: e.generation,
                        expires_at: Self::deadline_after(now, attr_ttl),
                        epoch,
                    },
                );
            }
        }
    }

    // -----------------------------------------------------------------------
    // Writeback cache (`FUSE_WRITEBACK_CACHE`) & stored page cache
    // -----------------------------------------------------------------------

    /// Buffer and coalesce a write in `FUSE_WRITEBACK_CACHE`, enforcing per-inode
    /// (`MAX_WRITEBACK_INODE_BYTES`) and global (`MAX_WRITEBACK_TOTAL_BYTES`) dirty byte limits.
    pub fn try_writeback_write(&self, ino: u64, offset: u64, data: &[u8]) -> FuseResult<()> {
        if data.is_empty() {
            return Ok(());
        }
        let new_end = offset
            .checked_add(data.len() as u64)
            .ok_or(FuseError::Errno(errno::EOVERFLOW))?;

        let mut inner = self.write_inner();
        let current_ino_bytes = inner
            .writeback
            .get(&ino)
            .map_or(0, WritebackBuffer::total_bytes);
        let projected_ino_bytes = match inner.writeback.get(&ino) {
            Some(wb) => wb
                .projected_bytes_after_write(offset, data.len())
                .ok_or(FuseError::Errno(errno::ENOSPC))?,
            None => data.len(),
        };
        if projected_ino_bytes > MAX_WRITEBACK_INODE_BYTES {
            return Err(FuseError::Errno(errno::ENOSPC));
        }
        let projected_total = inner
            .writeback_total_bytes
            .saturating_sub(current_ino_bytes)
            .checked_add(projected_ino_bytes)
            .ok_or(FuseError::Errno(errno::ENOSPC))?;
        if projected_total > MAX_WRITEBACK_TOTAL_BYTES {
            return Err(FuseError::Errno(errno::ENOSPC));
        }

        let wb = inner.writeback.entry(ino).or_default();
        let before = wb.total_bytes();
        wb.write(offset, data);
        let after = wb.total_bytes();
        inner.writeback_total_bytes = inner
            .writeback_total_bytes
            .saturating_sub(before)
            .saturating_add(after);

        if let Some(eof) = inner.cached_eof.get_mut(&ino) {
            if new_end > *eof {
                *eof = new_end;
            }
        }
        if let Some(cached_attr) = inner.attrs.get_mut(&ino) {
            if new_end > cached_attr.attr.size {
                cached_attr.attr.size = new_end;
            }
        }
        Ok(())
    }

    /// Buffer and coalesce a write in `FUSE_WRITEBACK_CACHE`, updating cached EOF size.
    /// Silently refuses excess writes beyond `MAX_WRITEBACK_INODE_BYTES` /
    /// `MAX_WRITEBACK_TOTAL_BYTES` (call [`Self::try_writeback_write`] to receive `ENOSPC`).
    pub fn writeback_write(&self, ino: u64, offset: u64, data: &[u8]) {
        let _ = self.try_writeback_write(ino, offset, data);
    }

    /// Try to satisfy a read completely from dirty writeback extents or `NOTIFY_STORE` /
    /// `FOPEN_KEEP_CACHE` page cache.
    pub fn read_cached_full(&self, ino: u64, offset: u64, len: usize) -> Option<Vec<u8>> {
        let inner = self.read_inner();
        if let Some(wb) = inner.writeback.get(&ino) {
            if let Some(bytes) = wb.read_full(offset, len) {
                return Some(bytes);
            }
        }
        if let Some(stored) = inner.stored_pages.get(&ino) {
            if let Some(mut bytes) = stored.read_full(offset, len) {
                if let Some(wb) = inner.writeback.get(&ino) {
                    wb.overlay(offset, &mut bytes, len);
                }
                return Some(bytes);
            }
        }
        None
    }

    /// Try to satisfy a `FUSE_READ` of up to `len` bytes at `offset` directly from the
    /// in-VMM page cache (including EOF-clamped short reads when `FOPEN_KEEP_CACHE` cached
    /// the file's EOF).
    pub fn read_cached_for_read(&self, ino: u64, offset: u64, len: usize) -> Option<Vec<u8>> {
        let inner = self.read_inner();
        if let Some(wb) = inner.writeback.get(&ino) {
            if let Some(bytes) = wb.read_full(offset, len) {
                return Some(bytes);
            }
        }
        let wb_max = inner.writeback.get(&ino).and_then(WritebackBuffer::max_end);
        if let Some(stored) = inner.stored_pages.get(&ino) {
            if let Some(mut bytes) = stored.read_full(offset, len) {
                if let Some(wb) = inner.writeback.get(&ino) {
                    wb.overlay(offset, &mut bytes, len);
                }
                return Some(bytes);
            }
            if let Some(&eof) = inner.cached_eof.get(&ino) {
                let effective_eof = wb_max.map_or(eof, |w| w.max(eof));
                if offset >= effective_eof {
                    return Some(Vec::new());
                }
                let req_end = offset.saturating_add(len as u64);
                if req_end >= effective_eof {
                    let clamped = (effective_eof - offset) as usize;
                    if let Some(mut bytes) = stored.read_full(offset, clamped) {
                        if let Some(wb) = inner.writeback.get(&ino) {
                            wb.overlay(offset, &mut bytes, len);
                        }
                        return Some(bytes);
                    }
                }
            }
        } else if let Some(&eof) = inner.cached_eof.get(&ino) {
            let effective_eof = wb_max.map_or(eof, |w| w.max(eof));
            if offset >= effective_eof {
                return Some(Vec::new());
            }
        }
        None
    }

    /// Cache bytes returned by `FUSE_READ` for an `FOPEN_KEEP_CACHE` handle, recording
    /// EOF when the daemon returns fewer than `req_size` bytes.
    pub fn store_read_data(&self, ino: u64, offset: u64, req_size: usize, data: &[u8]) {
        const MAX_CACHED_READ_CHUNK: usize = 4 * 1024 * 1024;
        if data.len() > MAX_CACHED_READ_CHUNK {
            return;
        }
        let mut inner = self.write_inner();
        if !data.is_empty() && !inner.insert_stored_pages(ino, offset, data) {
            return;
        }
        if data.len() < req_size {
            inner
                .cached_eof
                .insert(ino, offset.saturating_add(data.len() as u64));
        }
    }

    /// Drop cached read pages for `ino` (invoked on `open` without `FOPEN_KEEP_CACHE`).
    pub fn invalidate_read_cache(&self, ino: u64) {
        let mut inner = self.write_inner();
        inner.remove_stored_pages(ino);
    }

    /// Overlay any buffered dirty writeback bytes on top of a buffer fetched from the daemon.
    pub fn overlay_writeback(&self, ino: u64, offset: u64, buf: &mut Vec<u8>, max_len: usize) {
        let inner = self.read_inner();
        if let Some(wb) = inner.writeback.get(&ino) {
            wb.overlay(offset, buf, max_len);
        }
    }

    /// Drain coalesced dirty `(offset, bytes)` chunks for `ino` so the VFS can flush them
    /// via `FUSE_WRITE`.
    pub fn take_dirty_chunks(&self, ino: u64) -> Vec<(u64, Vec<u8>)> {
        let mut inner = self.write_inner();
        inner
            .writeback
            .remove(&ino)
            .map(|mut wb| {
                let freed = wb.total_bytes();
                inner.writeback_total_bytes = inner.writeback_total_bytes.saturating_sub(freed);
                wb.take_chunks()
            })
            .unwrap_or_default()
    }

    /// Returns `true` if `ino` has unflushed dirty writeback extents.
    pub fn has_dirty_data(&self, ino: u64) -> bool {
        self.read_inner()
            .writeback
            .get(&ino)
            .map(|wb| !wb.extents.is_empty())
            .unwrap_or(false)
    }

    /// Store data pushed by the daemon via `FUSE_NOTIFY_STORE`, bounded globally by
    /// `MAX_CACHED_PAGE_BYTES`.
    pub fn store_page_data(&self, ino: u64, offset: u64, data: &[u8]) {
        let mut inner = self.write_inner();
        let _ = inner.insert_stored_pages(ino, offset, data);
    }

    // -----------------------------------------------------------------------
    // Explicit invalidation & daemon notification hooks
    // -----------------------------------------------------------------------

    /// Invalidate cached attributes (and optionally data range) for `ino`.
    /// Follows Linux `FUSE_NOTIFY_INVAL_INODE` semantics:
    /// - `off < 0`: invalidate attributes only.
    /// - `off >= 0, len <= 0`: invalidate attributes + cached data from `off` to EOF.
    /// - `off >= 0, len > 0`: invalidate attributes + cached data in `[off, off + len)`.
    pub fn invalidate_inode(&self, ino: u64, off: i64, len: i64) {
        let mut inner = self.write_inner();
        inner.attrs.remove(&ino);
        inner.symlinks.remove(&ino);
        if off >= 0 {
            inner.cached_eof.remove(&ino);
            inner.invalidate_writeback_range(ino, off as u64, len);
            inner.invalidate_stored_pages_range(ino, off as u64, len);
        }
    }

    /// Invalidate a single `(parent, name)` dentry (`FUSE_NOTIFY_INVAL_ENTRY` or mutating op).
    pub fn invalidate_entry(&self, parent: u64, name: &str, expire_only: bool) {
        let mut inner = self.write_inner();
        if expire_only {
            if let Some(entry) = inner.dentries.get_mut(&(parent, name.to_owned())) {
                entry.expires_at = Instant::now();
            }
        } else {
            inner.dentries.remove(&(parent, name.to_owned()));
        }
    }

    /// Delete `(parent, name)` from the dentry cache and invalidate `child` metadata
    /// and cached read pages (`FUSE_NOTIFY_DELETE`, `unlink`, `rmdir`).
    pub fn delete_entry(&self, parent: u64, child: u64, name: &str) {
        let mut inner = self.write_inner();
        let removed_ino = inner
            .dentries
            .remove(&(parent, name.to_owned()))
            .and_then(|d| d.target.map(|(id, _)| id))
            .unwrap_or(0);
        let ino = if child != 0 { child } else { removed_ino };
        if ino != 0 {
            inner.attrs.remove(&ino);
            inner.symlinks.remove(&ino);
            inner.remove_stored_pages(ino);
        }
    }

    /// Update the dentry cache for a rename (`old_parent/old_name` -> `new_parent/new_name`),
    /// invalidating cached read pages of both the moved and any replaced inode.
    pub fn rename_entry(
        &self,
        old_parent: u64,
        old_name: &str,
        new_parent: u64,
        new_name: &str,
        exchange: bool,
    ) {
        let mut inner = self.write_inner();
        let old_dentry = inner.dentries.remove(&(old_parent, old_name.to_owned()));
        let new_dentry = inner.dentries.remove(&(new_parent, new_name.to_owned()));

        if let Some(ref d) = old_dentry {
            if let Some((moved_ino, _)) = d.target {
                inner.attrs.remove(&moved_ino);
                inner.remove_stored_pages(moved_ino);
            }
        }
        if let Some(ref d) = new_dentry {
            if let Some((replaced_ino, _)) = d.target {
                inner.attrs.remove(&replaced_ino);
                inner.symlinks.remove(&replaced_ino);
                inner.remove_stored_pages(replaced_ino);
            }
        }

        if exchange {
            if let Some(d) = old_dentry {
                inner.dentries.insert((new_parent, new_name.to_owned()), d);
            }
            if let Some(d) = new_dentry {
                inner.dentries.insert((old_parent, old_name.to_owned()), d);
            }
        } else if let Some(d) = old_dentry {
            if d.target.is_some() {
                inner.dentries.insert((new_parent, new_name.to_owned()), d);
            }
        }
    }

    /// Invalidate all dentries belonging to `parent` (e.g. after directory rename/destroy).
    pub fn invalidate_parent_dentries(&self, parent: u64) {
        let mut inner = self.write_inner();
        inner.dentries.retain(|(p, _), _| *p != parent);
    }

    /// Increment global invalidation epoch (`FUSE_NOTIFY_INC_EPOCH`), invalidating all older
    /// cached dentries, attrs, and symlinks in O(1).
    pub fn increment_epoch(&self) {
        let mut inner = self.write_inner();
        inner.epoch = inner.epoch.saturating_add(1);
    }

    /// Prune cached metadata for a list of inode IDs (`FUSE_NOTIFY_PRUNE`, ABI 7.45).
    pub fn prune_inodes(&self, nodeids: &[u64]) {
        let mut inner = self.write_inner();
        for &ino in nodeids {
            inner.attrs.remove(&ino);
            inner.symlinks.remove(&ino);
            inner.remove_stored_pages(ino);
            inner.dentries.retain(|(parent, _), entry| {
                *parent != ino && entry.target.map(|(id, _)| id) != Some(ino)
            });
        }
    }

    /// Apply a daemon-initiated [`FuseNotification`] directly to the cache.
    pub fn apply_notification(&self, notif: &FuseNotification) {
        match notif {
            FuseNotification::InvalInode { ino, off, len } => {
                self.invalidate_inode(*ino, *off, *len);
            }
            FuseNotification::InvalEntry {
                parent,
                name,
                expire_only,
            } => {
                self.invalidate_entry(*parent, name, *expire_only);
            }
            FuseNotification::Delete {
                parent,
                child,
                name,
            } => {
                self.delete_entry(*parent, *child, name);
            }
            FuseNotification::Store {
                nodeid,
                offset,
                data,
            } => {
                self.store_page_data(*nodeid, *offset, data);
            }
            FuseNotification::IncEpoch => {
                self.increment_epoch();
            }
            FuseNotification::Prune { nodeids } => {
                self.prune_inodes(nodeids);
            }
            FuseNotification::PollWakeup { .. }
            | FuseNotification::Retrieve { .. }
            | FuseNotification::Resend => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::abi::FuseDirent;

    #[test]
    fn max_u64_ttl_does_not_panic_or_poison_cache() {
        let cache = FuseCache::new();
        let mut attr = FuseAttr::default();
        attr.ino = 42;
        attr.size = 123;
        let entry = FuseEntryOut {
            nodeid: 42,
            generation: 7,
            entry_valid: u64::MAX,
            attr_valid: u64::MAX,
            entry_valid_nsec: u32::MAX,
            attr_valid_nsec: u32::MAX,
            attr,
        };
        cache.insert_entry(1, "huge_ttl", &entry);
        assert_eq!(
            cache.lookup_dentry(1, "huge_ttl"),
            DentryLookup::Positive {
                nodeid: 42,
                generation: 7,
            }
        );
        assert_eq!(cache.get_attr(42).map(|(a, g)| (a.size, g)), Some((123, 7)));

        cache.insert_negative_dentry(1, "neg_huge", Duration::MAX);
        assert_eq!(cache.lookup_dentry(1, "neg_huge"), DentryLookup::Negative);

        cache.insert_attr(99, 3, attr, u64::MAX, u32::MAX);
        cache.insert_attr_preserving_gen(99, attr, u64::MAX, u32::MAX);
        assert_eq!(cache.get_attr(99).map(|(_, g)| g), Some(3));

        let dp = FuseDirentplus {
            entry_out: entry,
            dirent: FuseDirent {
                ino: 42,
                off: 1,
                namelen: 4,
                entry_type: 8,
            },
        };
        cache.populate_from_readdirplus(1, &[(dp, "plus".to_owned())]);
        assert_eq!(
            cache.lookup_dentry(1, "plus"),
            DentryLookup::Positive {
                nodeid: 42,
                generation: 7,
            }
        );
    }

    #[test]
    fn store_page_data_enforces_global_16mib_cap() {
        let cache = FuseCache::new();
        let chunk = vec![0x5Au8; 1024 * 1024]; // 1 MiB
        for ino in 1..=32u64 {
            cache.store_page_data(ino, 0, &chunk);
            assert!(
                cache.stored_page_bytes() <= MAX_CACHED_PAGE_BYTES,
                "stored_page_bytes {} exceeded cap {} at ino {}",
                cache.stored_page_bytes(),
                MAX_CACHED_PAGE_BYTES,
                ino
            );
        }
        assert_eq!(cache.stored_page_bytes(), MAX_CACHED_PAGE_BYTES);
        // Oldest inodes were evicted; most recent inode is still cached.
        assert!(cache.read_cached_full(1, 0, 16).is_none());
        assert_eq!(cache.read_cached_full(32, 0, 16), Some(vec![0x5Au8; 16]));

        // Single oversized payload (> 16 MiB) is rejected cleanly without exceeding cap.
        let oversized = vec![0xAAu8; MAX_CACHED_PAGE_BYTES + 4096];
        cache.store_page_data(999, 0, &oversized);
        assert!(cache.stored_page_bytes() <= MAX_CACHED_PAGE_BYTES);
        assert!(cache.read_cached_full(999, 0, 16).is_none());
    }

    #[test]
    fn writeback_enforces_per_inode_and_global_dirty_caps() {
        let cache = FuseCache::new();
        let one_mib = vec![0x33u8; 1024 * 1024];

        // Single inode accepts up to MAX_WRITEBACK_INODE_BYTES (4 MiB), then returns ENOSPC.
        for i in 0..4u64 {
            cache
                .try_writeback_write(10, i * (1024 * 1024), &one_mib)
                .unwrap();
        }
        assert_eq!(cache.writeback_dirty_bytes(), MAX_WRITEBACK_INODE_BYTES);
        assert_eq!(
            cache.try_writeback_write(10, 4 * 1024 * 1024, &[1u8; 4096]),
            Err(FuseError::Errno(errno::ENOSPC))
        );
        // In-place overwrite within already-dirty range does not grow dirty bytes and succeeds.
        cache.try_writeback_write(10, 0, &[0x77u8; 4096]).unwrap();
        assert_eq!(cache.writeback_dirty_bytes(), MAX_WRITEBACK_INODE_BYTES);

        // Fill across 4 inodes up to MAX_WRITEBACK_TOTAL_BYTES (16 MiB).
        for ino in [11u64, 12, 13] {
            for i in 0..4u64 {
                cache
                    .try_writeback_write(ino, i * (1024 * 1024), &one_mib)
                    .unwrap();
            }
        }
        assert_eq!(cache.writeback_dirty_bytes(), MAX_WRITEBACK_TOTAL_BYTES);

        // 5th inode fails with ENOSPC once global dirty budget is full.
        assert_eq!(
            cache.try_writeback_write(14, 0, &[1u8; 4096]),
            Err(FuseError::Errno(errno::ENOSPC))
        );

        // Flushing one inode reclaims its dirty budget.
        let flushed = cache.take_dirty_chunks(10);
        assert!(!flushed.is_empty());
        assert_eq!(
            cache.writeback_dirty_bytes(),
            MAX_WRITEBACK_TOTAL_BYTES - MAX_WRITEBACK_INODE_BYTES
        );
        cache.try_writeback_write(14, 0, &one_mib).unwrap();
    }
}
