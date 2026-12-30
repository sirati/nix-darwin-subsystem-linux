//! `FUSE_PASSTHROUGH` (7.40) and `FUSE_PASSTHROUGH_V2` (7.47) backing file table.
//!
//! When a FUSE daemon registers a backing file via `FUSE_DEV_IOC_BACKING_OPEN` (or 7.47
//! `FUSE_DEV_IOC_BACKING_CREATE`) and replies to `OPEN` / `CREATE` / `OPEN_ATOMIC` with
//! `FOPEN_PASSTHROUGH` + `backing_id`, subsequent `read`, `write`, `lseek`, and `fsync`
//! operations execute directly on the backing [`BackingFile`] with **0 round-trips** to
//! the FUSE daemon.

use std::collections::HashMap;
use std::fs::File;
#[cfg(unix)]
use std::os::unix::fs::FileExt;
use std::sync::atomic::{AtomicI32, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use crate::{errno, FuseError, FuseResult};

/// Standard POSIX `lseek` whence constants.
pub const SEEK_SET: u32 = 0;
pub const SEEK_CUR: u32 = 1;
pub const SEEK_END: u32 = 2;
pub const SEEK_DATA: u32 = 3;
pub const SEEK_HOLE: u32 = 4;

/// Direct backing file abstraction used for zero-roundtrip FUSE passthrough I/O.
pub trait BackingFile: Send + Sync {
    /// Read up to `buf.len()` bytes starting at `offset`.
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> FuseResult<usize>;

    /// Write `data` starting at `offset`, returning bytes written.
    fn write_at(&self, offset: u64, data: &[u8]) -> FuseResult<usize>;

    /// Resolve `lseek(offset, whence)` against the backing file.
    fn lseek(&self, offset: i64, whence: u32) -> FuseResult<u64>;

    /// Synchronize data (and metadata if `!datasync`) directly on the backing file.
    fn fsync(&self, datasync: bool) -> FuseResult<()>;

    /// Current file size in bytes.
    fn file_size(&self) -> FuseResult<u64>;

    /// Resize the backing file to `size` bytes.
    fn truncate(&self, size: u64) -> FuseResult<()>;

    /// Clone the underlying OS file handle when backed by a host `std::fs::File`.
    /// Used by `FuseBrokerServer` to transfer passthrough backing fds over `SCM_RIGHTS`.
    fn dup_backing_file(&self) -> Option<File> {
        None
    }
}

/// Lock-free `std::fs::File` passthrough backing file using positioned `pread`/`pwrite`
/// (`FileExt::{read_at, write_at}`), zero `unsafe`, portable across Linux & macOS.
///
/// Positioned I/O eliminates mutex serialization across concurrent readers and avoids
/// kernel open-file-description offset corruption when multiple open handles share one
/// backing file.
pub struct StdBackingFile {
    file: File,
}

impl StdBackingFile {
    pub fn new(file: File) -> Self {
        Self { file }
    }
}

impl BackingFile for StdBackingFile {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> FuseResult<usize> {
        let mut total = 0usize;
        while total < buf.len() {
            let cur_off = offset
                .checked_add(total as u64)
                .ok_or(FuseError::Errno(errno::EOVERFLOW))?;
            match self.file.read_at(&mut buf[total..], cur_off) {
                Ok(0) => break,
                Ok(n) => total += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    if total > 0 {
                        break;
                    }
                    return Err(e.into());
                }
            }
        }
        Ok(total)
    }

    fn write_at(&self, offset: u64, data: &[u8]) -> FuseResult<usize> {
        let mut total = 0usize;
        while total < data.len() {
            let cur_off = offset
                .checked_add(total as u64)
                .ok_or(FuseError::Errno(errno::EOVERFLOW))?;
            match self.file.write_at(&data[total..], cur_off) {
                Ok(0) => break,
                Ok(n) => total += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    if total > 0 {
                        break;
                    }
                    return Err(e.into());
                }
            }
        }
        Ok(total)
    }

    fn lseek(&self, offset: i64, whence: u32) -> FuseResult<u64> {
        let len = self.file_size()?;
        match whence {
            SEEK_SET => {
                if offset < 0 {
                    return Err(FuseError::Errno(errno::EINVAL));
                }
                Ok(offset as u64)
            }
            SEEK_END => {
                let base =
                    i64::try_from(len).map_err(|_| FuseError::Errno(errno::EOVERFLOW))?;
                let target = base
                    .checked_add(offset)
                    .ok_or(FuseError::Errno(errno::EOVERFLOW))?;
                if target < 0 {
                    return Err(FuseError::Errno(errno::EINVAL));
                }
                Ok(target as u64)
            }
            SEEK_DATA => {
                if offset < 0 || (offset as u64) >= len {
                    return Err(FuseError::Errno(errno::ENXIO));
                }
                Ok(offset as u64)
            }
            SEEK_HOLE => {
                if offset < 0 || (offset as u64) >= len {
                    return Err(FuseError::Errno(errno::ENXIO));
                }
                Ok(len)
            }
            _ => Err(FuseError::Errno(errno::EINVAL)),
        }
    }

    fn fsync(&self, datasync: bool) -> FuseResult<()> {
        if datasync {
            self.file.sync_data()?;
        } else {
            self.file.sync_all()?;
        }
        Ok(())
    }

    fn file_size(&self) -> FuseResult<u64> {
        Ok(self.file.metadata()?.len())
    }

    fn truncate(&self, size: u64) -> FuseResult<()> {
        self.file.set_len(size)?;
        Ok(())
    }

    fn dup_backing_file(&self) -> Option<File> {
        self.file.try_clone().ok()
    }
}

/// In-memory passthrough backing file for virtual filesystems, overlays, and zero-I/O testing.
pub struct MemoryBackingFile {
    data: RwLock<Vec<u8>>,
    fsync_count: AtomicU64,
}

impl Default for MemoryBackingFile {
    fn default() -> Self {
        Self::new()
    }
}

impl MemoryBackingFile {
    pub fn new() -> Self {
        Self {
            data: RwLock::new(Vec::new()),
            fsync_count: AtomicU64::new(0),
        }
    }

    pub fn from_bytes(bytes: Vec<u8>) -> Self {
        Self {
            data: RwLock::new(bytes),
            fsync_count: AtomicU64::new(0),
        }
    }

    pub fn snapshot(&self) -> Vec<u8> {
        self.data.read().unwrap().clone()
    }

    pub fn fsync_count(&self) -> u64 {
        self.fsync_count.load(Ordering::Relaxed)
    }
}

impl BackingFile for MemoryBackingFile {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> FuseResult<usize> {
        let data = self.data.read().unwrap();
        let off = offset as usize;
        if off >= data.len() {
            return Ok(0);
        }
        let avail = (data.len() - off).min(buf.len());
        buf[..avail].copy_from_slice(&data[off..off + avail]);
        Ok(avail)
    }

    fn write_at(&self, offset: u64, src: &[u8]) -> FuseResult<usize> {
        let mut data = self.data.write().unwrap();
        let off = offset as usize;
        let end = off
            .checked_add(src.len())
            .ok_or(FuseError::Errno(errno::EOVERFLOW))?;
        if end > data.len() {
            data.resize(end, 0);
        }
        data[off..end].copy_from_slice(src);
        Ok(src.len())
    }

    fn lseek(&self, offset: i64, whence: u32) -> FuseResult<u64> {
        let len = self.data.read().unwrap().len() as i64;
        let target = match whence {
            SEEK_SET => offset,
            SEEK_END => len
                .checked_add(offset)
                .ok_or(FuseError::Errno(errno::EOVERFLOW))?,
            SEEK_DATA => {
                if offset < 0 || offset >= len {
                    return Err(FuseError::Errno(errno::ENXIO));
                }
                offset
            }
            SEEK_HOLE => {
                if offset < 0 || offset >= len {
                    return Err(FuseError::Errno(errno::ENXIO));
                }
                len
            }
            _ => return Err(FuseError::Errno(errno::EINVAL)),
        };
        if target < 0 {
            return Err(FuseError::Errno(errno::EINVAL));
        }
        Ok(target as u64)
    }

    fn fsync(&self, _datasync: bool) -> FuseResult<()> {
        self.fsync_count.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    fn file_size(&self) -> FuseResult<u64> {
        Ok(self.data.read().unwrap().len() as u64)
    }

    fn truncate(&self, size: u64) -> FuseResult<()> {
        self.data.write().unwrap().resize(size as usize, 0);
        Ok(())
    }
}

struct BackingEntry {
    file: Option<Arc<dyn BackingFile>>,
    #[allow(dead_code)]
    flags: u32,
    /// Open VFS file handles referencing this backing entry.
    open_refs: usize,
    /// Set once the daemon invokes `FUSE_DEV_IOC_BACKING_CLOSE`.
    daemon_closed: bool,
}

/// Default maximum number of simultaneously live in-process passthrough backing entries
/// per [`PassthroughTable`].
pub const MAX_BACKING_IDS: usize = 1024;

/// Minimum backing ID budget used by [`PassthroughTable::new_process_scaled`].
pub const MIN_PROCESS_SCALED_BACKING_IDS: usize = MAX_BACKING_IDS;

/// Maximum backing ID budget used by [`PassthroughTable::new_process_scaled`].
pub const MAX_PROCESS_SCALED_BACKING_IDS: usize = 65_536;

/// High per-session cap for metadata-only backing ID registrations (zero host FDs held).
pub const MAX_META_BACKING_IDS: usize = 65_536;

/// Lookup interface for resolving `FUSE_PASSTHROUGH` backing IDs to direct backing files
/// or short-lived host [`File`] clones for `SCM_RIGHTS` handoff.
pub trait BackingLookup: Send + Sync {
    /// Attach an open VFS file handle reference to `backing_id`.
    fn attach_backing(&self, backing_id: i32) -> FuseResult<Arc<dyn BackingFile>>;

    /// Detach a previously attached open VFS file handle reference.
    fn detach_backing(&self, backing_id: i32);

    /// Clone the underlying host [`File`] for `backing_id` without holding an open
    /// reference beyond the call (used by `RemoteFuseServer` for direct `SCM_RIGHTS`
    /// daemon-to-client handoff).
    fn dup_backing_file(&self, backing_id: i32) -> Option<File> {
        let backing = self.attach_backing(backing_id).ok()?;
        let file = backing.dup_backing_file();
        self.detach_backing(backing_id);
        file
    }

    /// Returns `true` if `backing_id` is currently registered and not closed by the daemon.
    fn is_backing_registered(&self, backing_id: i32) -> bool;
}

/// Reference-counted `FUSE_PASSTHROUGH` / `FUSE_PASSTHROUGH_V2` backing file registry.
pub struct PassthroughTable {
    next_id: AtomicI32,
    max_stack_depth: AtomicU64,
    max_backing_ids: usize,
    entries: RwLock<HashMap<i32, BackingEntry>>,
}

impl Default for PassthroughTable {
    fn default() -> Self {
        Self::new(2)
    }
}

impl PassthroughTable {
    /// Create a new passthrough table with the given maximum filesystem stacking depth.
    pub fn new(max_stack_depth: u32) -> Self {
        Self::with_max_backing_ids(max_stack_depth, MAX_BACKING_IDS)
    }

    /// Create a new passthrough table with an explicit cap on live backing entries.
    pub fn with_max_backing_ids(max_stack_depth: u32, max_backing_ids: usize) -> Self {
        Self {
            next_id: AtomicI32::new(1),
            max_stack_depth: AtomicU64::new(max_stack_depth as u64),
            max_backing_ids,
            entries: RwLock::new(HashMap::new()),
        }
    }

    /// Compute a safe per-process passthrough backing ID budget from an effective
    /// `RLIMIT_NOFILE` limit, reserving 256 FDs for runtime/sockets and clamping to
    /// `[MIN_PROCESS_SCALED_BACKING_IDS, MAX_PROCESS_SCALED_BACKING_IDS]`.
    pub fn scale_budget_from_nofile(rlimit_nofile: u64) -> usize {
        let usable = rlimit_nofile.saturating_sub(256) / 2;
        (usable as usize).clamp(
            MIN_PROCESS_SCALED_BACKING_IDS,
            MAX_PROCESS_SCALED_BACKING_IDS,
        )
    }

    /// Create a process-scaled passthrough table clamped to a safe floor
    /// ([`MIN_PROCESS_SCALED_BACKING_IDS`]) and ceiling ([`MAX_PROCESS_SCALED_BACKING_IDS`]).
    pub fn new_process_scaled(max_backing_ids: usize) -> Self {
        let clamped = max_backing_ids.clamp(
            MIN_PROCESS_SCALED_BACKING_IDS,
            MAX_PROCESS_SCALED_BACKING_IDS,
        );
        Self::with_max_backing_ids(2, clamped)
    }

    /// Create a process-scaled passthrough table derived from `rlimit_nofile` and
    /// `max_stack_depth`.
    pub fn from_rlimit_nofile(max_stack_depth: u32, rlimit_nofile: u64) -> Self {
        Self::with_max_backing_ids(
            max_stack_depth,
            Self::scale_budget_from_nofile(rlimit_nofile),
        )
    }

    /// Update the negotiated `max_stack_depth` (from `FUSE_INIT` reply).
    pub fn set_max_stack_depth(&self, depth: u32) {
        self.max_stack_depth.store(depth as u64, Ordering::Release);
    }

    pub fn max_stack_depth(&self) -> u32 {
        self.max_stack_depth.load(Ordering::Acquire) as u32
    }

    /// Maximum number of simultaneously live backing entries permitted in this table.
    pub fn max_backing_ids(&self) -> usize {
        self.max_backing_ids
    }

    /// `FUSE_DEV_IOC_BACKING_OPEN`: register a backing file and return its positive `backing_id`.
    pub fn backing_open(&self, file: Arc<dyn BackingFile>, flags: u32) -> FuseResult<i32> {
        self.insert_entry(Some(file), flags)
    }

    /// 7.47 `FUSE_DEV_IOC_BACKING_CREATE`: register a backing file with stack-depth enforcement.
    pub fn backing_create(
        &self,
        file: Arc<dyn BackingFile>,
        flags: u32,
        stack_depth: u32,
    ) -> FuseResult<i32> {
        if stack_depth > self.max_stack_depth() {
            return Err(FuseError::Errno(errno::ELOOP));
        }
        self.backing_open(file, flags)
    }

    /// Register a metadata-only backing ID (holding **zero** host file descriptors) while
    /// enforcing `max_stack_depth` and backing ID lifecycle.
    ///
    /// Used by decentralized multi-process brokers (`FuseBrokerServer`) where each FUSE
    /// daemon owns its own backing FDs locally and attaches a short-lived duplicate only
    /// on `FUSE_OPEN` / `FUSE_CREATE` / `FUSE_OPEN_ATOMIC` replies.
    pub fn backing_register_meta(
        &self,
        flags: u32,
        stack_depth: Option<u32>,
    ) -> FuseResult<i32> {
        if let Some(depth) = stack_depth {
            if depth > self.max_stack_depth() {
                return Err(FuseError::Errno(errno::ELOOP));
            }
        }
        self.insert_entry(None, flags)
    }

    /// Close a metadata-only backing ID registration.
    pub fn backing_close_meta(&self, backing_id: i32) -> FuseResult<()> {
        self.backing_close(backing_id)
    }

    /// Returns `true` if `backing_id` is currently registered and not closed by the daemon.
    pub fn is_registered(&self, backing_id: i32) -> bool {
        self.entries
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&backing_id)
            .is_some_and(|e| !e.daemon_closed)
    }

    fn insert_entry(&self, file: Option<Arc<dyn BackingFile>>, flags: u32) -> FuseResult<i32> {
        let mut map = self.entries.write().unwrap_or_else(|e| e.into_inner());
        if map.len() >= self.max_backing_ids {
            return Err(FuseError::Errno(errno::EMFILE));
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        if id <= 0 {
            return Err(FuseError::Errno(errno::ENOSPC));
        }
        map.insert(
            id,
            BackingEntry {
                file,
                flags,
                open_refs: 0,
                daemon_closed: false,
            },
        );
        Ok(id)
    }

    /// `FUSE_DEV_IOC_BACKING_CLOSE`: unmap `backing_id` from the daemon table.
    ///
    /// Existing open files that already attached to `backing_id` retain their reference
    /// until released; the entry is freed once all open file references drop to zero.
    pub fn backing_close(&self, backing_id: i32) -> FuseResult<()> {
        let mut map = self.entries.write().unwrap();
        let entry = map
            .get_mut(&backing_id)
            .ok_or(FuseError::Errno(errno::ENOENT))?;
        if entry.daemon_closed {
            return Err(FuseError::Errno(errno::ENOENT));
        }
        entry.daemon_closed = true;
        if entry.open_refs == 0 {
            map.remove(&backing_id);
        }
        Ok(())
    }

    /// Attach an open VFS file handle to `backing_id` (increments refcount).
    pub fn attach_open_file(&self, backing_id: i32) -> FuseResult<Arc<dyn BackingFile>> {
        let mut map = self.entries.write().unwrap();
        let entry = map
            .get_mut(&backing_id)
            .ok_or(FuseError::Errno(errno::ENOENT))?;
        if entry.daemon_closed {
            return Err(FuseError::Errno(errno::ENOENT));
        }
        let file = entry
            .file
            .as_ref()
            .ok_or(FuseError::Errno(errno::ENOENT))?;
        entry.open_refs += 1;
        Ok(Arc::clone(file))
    }

    /// Detach an open VFS file handle on `RELEASE` (decrements refcount and reclaims if closed).
    pub fn detach_open_file(&self, backing_id: i32) {
        let mut map = self.entries.write().unwrap();
        if let Some(entry) = map.get_mut(&backing_id) {
            entry.open_refs = entry.open_refs.saturating_sub(1);
            if entry.daemon_closed && entry.open_refs == 0 {
                map.remove(&backing_id);
            }
        }
    }

    /// Number of backing entries currently live in the table.
    pub fn active_count(&self) -> usize {
        self.entries.read().unwrap().len()
    }

    /// Number of open VFS file handles attached to `backing_id`.
    pub fn open_ref_count(&self, backing_id: i32) -> usize {
        self.entries
            .read()
            .unwrap()
            .get(&backing_id)
            .map(|e| e.open_refs)
            .unwrap_or(0)
    }
}

impl BackingLookup for PassthroughTable {
    fn attach_backing(&self, backing_id: i32) -> FuseResult<Arc<dyn BackingFile>> {
        self.attach_open_file(backing_id)
    }

    fn detach_backing(&self, backing_id: i32) {
        self.detach_open_file(backing_id);
    }

    fn is_backing_registered(&self, backing_id: i32) -> bool {
        self.is_registered(backing_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::OpenOptions;
    use std::io::{Read, Seek, SeekFrom};
    use std::sync::atomic::AtomicU64;
    use std::thread;

    static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

    #[test]
    fn dup_backing_file_clones_std_backing_and_returns_none_for_memory() {
        let mem = MemoryBackingFile::from_bytes(b"in-memory".to_vec());
        assert!(mem.dup_backing_file().is_none());

        let path = std::env::temp_dir().join(format!(
            "hypercage-fuse-dup-test-{}-{}",
            std::process::id(),
            TMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::write(&path, b"backing-payload").unwrap();
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        let backing = StdBackingFile::new(file);

        let mut dup = backing
            .dup_backing_file()
            .expect("StdBackingFile must clone underlying host File");
        let mut buf = Vec::new();
        dup.seek(SeekFrom::Start(0)).unwrap();
        dup.read_to_end(&mut buf).unwrap();
        assert_eq!(buf, b"backing-payload");

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn backing_open_enforces_hard_cap_and_reclaims_on_close() {
        let table = PassthroughTable::new(2);
        assert_eq!(table.max_backing_ids(), MAX_BACKING_IDS);

        let mut ids = Vec::with_capacity(MAX_BACKING_IDS);
        for _ in 0..MAX_BACKING_IDS {
            let id = table
                .backing_open(Arc::new(MemoryBackingFile::new()), 0)
                .unwrap();
            ids.push(id);
        }
        assert_eq!(table.active_count(), MAX_BACKING_IDS);
        assert_eq!(
            table.backing_open(Arc::new(MemoryBackingFile::new()), 0),
            Err(FuseError::Errno(errno::EMFILE))
        );
        assert_eq!(
            table.backing_create(Arc::new(MemoryBackingFile::new()), 0, 1),
            Err(FuseError::Errno(errno::EMFILE))
        );

        // Closing one entry frees capacity for a new open.
        let closed = ids.pop().unwrap();
        table.backing_close(closed).unwrap();
        assert_eq!(table.active_count(), MAX_BACKING_IDS - 1);
        let replacement = table
            .backing_open(Arc::new(MemoryBackingFile::new()), 0)
            .unwrap();
        assert!(replacement > 0);
        assert_eq!(table.active_count(), MAX_BACKING_IDS);
    }

    #[test]
    fn std_backing_file_concurrent_read_write_zero_offset_drift() {
        let path = std::env::temp_dir().join(format!(
            "hypercage-fuse-lockfree-test-{}-{}",
            std::process::id(),
            TMP_SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        // 8 distinct 4 KiB stripes, one per thread.
        const THREADS: usize = 8;
        const STRIPE: usize = 4096;
        let initial = vec![0u8; THREADS * STRIPE];
        std::fs::write(&path, &initial).unwrap();

        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        // Also clone a sibling handle sharing the exact same OFD; verify our positioned
        // I/O never disturbs the sibling handle's kernel file offset!
        let mut sibling = file.try_clone().unwrap();
        sibling.seek(SeekFrom::Start(123)).unwrap();

        let backing = Arc::new(StdBackingFile::new(file));
        let mut handles = Vec::with_capacity(THREADS);
        for tid in 0..THREADS {
            let b = Arc::clone(&backing);
            handles.push(thread::spawn(move || {
                let tag = (0xA0u8).wrapping_add(tid as u8);
                let payload = vec![tag; STRIPE];
                let off = (tid * STRIPE) as u64;
                for _ in 0..32 {
                    assert_eq!(b.write_at(off, &payload).unwrap(), STRIPE);
                    let mut buf = vec![0u8; STRIPE];
                    assert_eq!(b.read_at(off, &mut buf).unwrap(), STRIPE);
                    assert!(buf.iter().all(|&byte| byte == tag));
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        // Kernel OFD offset on sibling clone must remain completely untouched at 123.
        assert_eq!(sibling.stream_position().unwrap(), 123);
        assert_eq!(backing.file_size().unwrap(), (THREADS * STRIPE) as u64);
        assert_eq!(backing.lseek(0, SEEK_END).unwrap(), (THREADS * STRIPE) as u64);
        assert_eq!(backing.lseek(-16, SEEK_END).unwrap(), (THREADS * STRIPE - 16) as u64);
        assert_eq!(backing.lseek(0, SEEK_CUR), Err(FuseError::Errno(errno::EINVAL)));

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn backing_register_meta_enforces_stack_depth_and_lifecycle_without_fds() {
        let table = PassthroughTable::with_max_backing_ids(2, MAX_META_BACKING_IDS);
        assert_eq!(table.max_backing_ids(), MAX_META_BACKING_IDS);

        assert_eq!(
            table.backing_register_meta(0, Some(3)),
            Err(FuseError::Errno(errno::ELOOP))
        );
        let id1 = table.backing_register_meta(0, None).unwrap();
        let id2 = table.backing_register_meta(0, Some(2)).unwrap();
        assert!(table.is_registered(id1));
        assert!(table.is_registered(id2));
        assert_eq!(table.active_count(), 2);

        // Metadata-only entries have no broker-held BackingFile.
        assert_eq!(
            table.attach_open_file(id1).err(),
            Some(FuseError::Errno(errno::ENOENT))
        );

        table.backing_close_meta(id1).unwrap();
        assert!(!table.is_registered(id1));
        assert_eq!(table.active_count(), 1);
        assert_eq!(
            table.backing_close_meta(id1),
            Err(FuseError::Errno(errno::ENOENT))
        );

        // Scale past old 2048 FD ceiling cleanly with pure RAM metadata.
        let mut extra = Vec::with_capacity(3000);
        for _ in 0..3000 {
            extra.push(table.backing_register_meta(0, None).unwrap());
        }
        assert_eq!(table.active_count(), 3001);
        for id in extra {
            table.backing_close_meta(id).unwrap();
        }
        table.backing_close_meta(id2).unwrap();
        assert_eq!(table.active_count(), 0);
    }
}
