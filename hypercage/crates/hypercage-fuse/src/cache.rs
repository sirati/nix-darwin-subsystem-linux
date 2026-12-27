//! Zero-roundtrip VFS caching layer for `hypercage-fuse`:
//! - Positive and negative dentry cache (`entry_valid` + `entry_valid_nsec` TTLs).
//! - Inode attribute cache (`attr_valid` + `attr_valid_nsec` TTLs + per-inode `FUSE_ATTR_NO_OPEN`).
//! - Symlink target cache (`FUSE_CACHE_SYMLINKS`).
//! - `READDIRPLUS` auto-population (populates both dentry and attr caches in one call).
//! - `FUSE_WRITEBACK_CACHE` dirty range coalescing with coherent read overlay.
//! - Daemon notification invalidation hooks (`INVAL_INODE`, `INVAL_ENTRY`, `DELETE`, `STORE`,
//!   `INC_EPOCH`, `PRUNE`).

use std::collections::HashMap;
use std::sync::RwLock;
use std::time::{Duration, Instant};

use crate::abi::{FuseAttr, FuseDirentplus, FuseEntryOut, FUSE_ATTR_NO_OPEN};
use crate::transport::FuseNotification;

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
}

impl WritebackBuffer {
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
        for ext in &self.extents[first..=last_overlap] {
            let rel = (ext.offset - merged_start) as usize;
            merged_data[rel..rel + ext.data.len()].copy_from_slice(&ext.data);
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
    }

    fn take_chunks(&mut self) -> Vec<(u64, Vec<u8>)> {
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
    /// Page cache populated by `FUSE_NOTIFY_STORE`, `FOPEN_KEEP_CACHE`, or `FUSE_NO_OPEN_SUPPORT` reads.
    stored_pages: HashMap<u64, WritebackBuffer>,
    /// Known cached EOF size per inode (set on short `FUSE_READ` when read caching is active).
    cached_eof: HashMap<u64, u64>,
}

impl CacheInner {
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
                self.stored_pages.remove(&ino);
                self.cached_eof.remove(&ino);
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

    /// Enable or disable symlink target caching (`FUSE_CACHE_SYMLINKS`).
    pub fn set_symlink_caching(&self, enabled: bool) {
        self.inner.write().unwrap().symlink_caching_enabled = enabled;
    }

    /// Current invalidation epoch (`FUSE_NOTIFY_INC_EPOCH`).
    pub fn epoch(&self) -> u64 {
        self.inner.read().unwrap().epoch
    }

    fn ttl_to_duration(secs: u64, nsec: u32) -> Duration {
        let clamped_nsec = nsec.min(999_999_999);
        Duration::new(secs, clamped_nsec)
    }

    // -----------------------------------------------------------------------
    // Dentry cache
    // -----------------------------------------------------------------------

    /// Insert a positive dentry and its attributes from a `FuseEntryOut`.
    pub fn insert_entry(&self, parent: u64, name: &str, entry: &FuseEntryOut) {
        let now = Instant::now();
        let mut inner = self.inner.write().unwrap();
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
                    expires_at: now + entry_ttl,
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
                        expires_at: now + attr_ttl,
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
        let mut inner = self.inner.write().unwrap();
        let epoch = inner.epoch;
        inner.dentries.insert(
            (parent, name.to_owned()),
            CachedDentry {
                target: None,
                expires_at: Instant::now() + ttl,
                epoch,
            },
        );
    }

    /// Look up `(parent, name)` in the dentry cache, honoring TTL and epoch.
    pub fn lookup_dentry(&self, parent: u64, name: &str) -> DentryLookup {
        let now = Instant::now();
        let inner = self.inner.read().unwrap();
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
        let mut inner = self.inner.write().unwrap();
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
                expires_at: Instant::now() + ttl,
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
        let mut inner = self.inner.write().unwrap();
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
                expires_at: Instant::now() + ttl,
                epoch,
            },
        );
    }

    /// Query cached attributes for `ino`, overlaying dirty writeback size if larger.
    pub fn get_attr(&self, ino: u64) -> Option<(FuseAttr, u64)> {
        let now = Instant::now();
        let inner = self.inner.read().unwrap();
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
        let mut inner = self.inner.write().unwrap();
        if !inner.symlink_caching_enabled {
            return;
        }
        let epoch = inner.epoch;
        inner
            .symlinks
            .insert(ino, CachedSymlink { target, epoch });
    }

    pub fn get_symlink(&self, ino: u64) -> Option<String> {
        let inner = self.inner.read().unwrap();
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
        let mut inner = self.inner.write().unwrap();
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
                        expires_at: now + entry_ttl,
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
                        expires_at: now + attr_ttl,
                        epoch,
                    },
                );
            }
        }
    }

    // -----------------------------------------------------------------------
    // Writeback cache (`FUSE_WRITEBACK_CACHE`) & stored page cache
    // -----------------------------------------------------------------------

    /// Buffer and coalesce a write in `FUSE_WRITEBACK_CACHE`, updating cached EOF size.
    pub fn writeback_write(&self, ino: u64, offset: u64, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        let mut inner = self.inner.write().unwrap();
        let wb = inner.writeback.entry(ino).or_default();
        wb.write(offset, data);
        let new_end = offset.saturating_add(data.len() as u64);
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
    }

    /// Try to satisfy a read completely from dirty writeback extents or `NOTIFY_STORE` /
    /// `FOPEN_KEEP_CACHE` page cache.
    pub fn read_cached_full(&self, ino: u64, offset: u64, len: usize) -> Option<Vec<u8>> {
        let inner = self.inner.read().unwrap();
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
        let inner = self.inner.read().unwrap();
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
        let mut inner = self.inner.write().unwrap();
        if !data.is_empty() {
            let buf = inner.stored_pages.entry(ino).or_default();
            // Keep per-inode cached data bounded to avoid unbounded memory growth on huge files.
            let total_cached: usize = buf.extents.iter().map(|e| e.data.len()).sum();
            if total_cached.saturating_add(data.len()) <= 16 * 1024 * 1024 {
                buf.write(offset, data);
            } else {
                return;
            }
        }
        if data.len() < req_size {
            inner
                .cached_eof
                .insert(ino, offset.saturating_add(data.len() as u64));
        }
    }

    /// Drop cached read pages for `ino` (invoked on `open` without `FOPEN_KEEP_CACHE`).
    pub fn invalidate_read_cache(&self, ino: u64) {
        let mut inner = self.inner.write().unwrap();
        inner.stored_pages.remove(&ino);
        inner.cached_eof.remove(&ino);
    }

    /// Overlay any buffered dirty writeback bytes on top of a buffer fetched from the daemon.
    pub fn overlay_writeback(&self, ino: u64, offset: u64, buf: &mut Vec<u8>, max_len: usize) {
        let inner = self.inner.read().unwrap();
        if let Some(wb) = inner.writeback.get(&ino) {
            wb.overlay(offset, buf, max_len);
        }
    }

    /// Drain coalesced dirty `(offset, bytes)` chunks for `ino` so the VFS can flush them
    /// via `FUSE_WRITE`.
    pub fn take_dirty_chunks(&self, ino: u64) -> Vec<(u64, Vec<u8>)> {
        let mut inner = self.inner.write().unwrap();
        inner
            .writeback
            .remove(&ino)
            .map(|mut wb| wb.take_chunks())
            .unwrap_or_default()
    }

    /// Returns `true` if `ino` has unflushed dirty writeback extents.
    pub fn has_dirty_data(&self, ino: u64) -> bool {
        self.inner
            .read()
            .unwrap()
            .writeback
            .get(&ino)
            .map(|wb| !wb.extents.is_empty())
            .unwrap_or(false)
    }

    /// Store data pushed by the daemon via `FUSE_NOTIFY_STORE`.
    pub fn store_page_data(&self, ino: u64, offset: u64, data: &[u8]) {
        let mut inner = self.inner.write().unwrap();
        inner
            .stored_pages
            .entry(ino)
            .or_default()
            .write(offset, data);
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
        let mut inner = self.inner.write().unwrap();
        inner.attrs.remove(&ino);
        inner.symlinks.remove(&ino);
        if off >= 0 {
            inner.cached_eof.remove(&ino);
            if let Some(wb) = inner.writeback.get_mut(&ino) {
                wb.invalidate_range(off as u64, len);
            }
            if let Some(sp) = inner.stored_pages.get_mut(&ino) {
                sp.invalidate_range(off as u64, len);
            }
        }
    }

    /// Invalidate a single `(parent, name)` dentry (`FUSE_NOTIFY_INVAL_ENTRY` or mutating op).
    pub fn invalidate_entry(&self, parent: u64, name: &str, expire_only: bool) {
        let mut inner = self.inner.write().unwrap();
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
        let mut inner = self.inner.write().unwrap();
        let removed_ino = inner
            .dentries
            .remove(&(parent, name.to_owned()))
            .and_then(|d| d.target.map(|(id, _)| id))
            .unwrap_or(0);
        let ino = if child != 0 { child } else { removed_ino };
        if ino != 0 {
            inner.attrs.remove(&ino);
            inner.symlinks.remove(&ino);
            inner.stored_pages.remove(&ino);
            inner.cached_eof.remove(&ino);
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
        let mut inner = self.inner.write().unwrap();
        let old_dentry = inner.dentries.remove(&(old_parent, old_name.to_owned()));
        let new_dentry = inner.dentries.remove(&(new_parent, new_name.to_owned()));

        if let Some(ref d) = old_dentry {
            if let Some((moved_ino, _)) = d.target {
                inner.attrs.remove(&moved_ino);
                inner.stored_pages.remove(&moved_ino);
                inner.cached_eof.remove(&moved_ino);
            }
        }
        if let Some(ref d) = new_dentry {
            if let Some((replaced_ino, _)) = d.target {
                inner.attrs.remove(&replaced_ino);
                inner.symlinks.remove(&replaced_ino);
                inner.stored_pages.remove(&replaced_ino);
                inner.cached_eof.remove(&replaced_ino);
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
        let mut inner = self.inner.write().unwrap();
        inner.dentries.retain(|(p, _), _| *p != parent);
    }

    /// Increment global invalidation epoch (`FUSE_NOTIFY_INC_EPOCH`), invalidating all older
    /// cached dentries, attrs, and symlinks in O(1).
    pub fn increment_epoch(&self) {
        let mut inner = self.inner.write().unwrap();
        inner.epoch = inner.epoch.saturating_add(1);
    }

    /// Prune cached metadata for a list of inode IDs (`FUSE_NOTIFY_PRUNE`, ABI 7.45).
    pub fn prune_inodes(&self, nodeids: &[u64]) {
        let mut inner = self.inner.write().unwrap();
        for &ino in nodeids {
            inner.attrs.remove(&ino);
            inner.symlinks.remove(&ino);
            inner.stored_pages.remove(&ino);
            inner.cached_eof.remove(&ino);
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
