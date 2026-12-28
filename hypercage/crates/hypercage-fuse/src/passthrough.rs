//! `FUSE_PASSTHROUGH` (7.40) and `FUSE_PASSTHROUGH_V2` (7.47) backing file table.
//!
//! When a FUSE daemon registers a backing file via `FUSE_DEV_IOC_BACKING_OPEN` (or 7.47
//! `FUSE_DEV_IOC_BACKING_CREATE`) and replies to `OPEN` / `CREATE` / `OPEN_ATOMIC` with
//! `FOPEN_PASSTHROUGH` + `backing_id`, subsequent `read`, `write`, `lseek`, and `fsync`
//! operations execute directly on the backing [`BackingFile`] with **0 round-trips** to
//! the FUSE daemon.

use std::collections::HashMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::sync::atomic::{AtomicI32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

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

/// Pure `std::fs::File` passthrough backing file (zero `unsafe`, portable across Linux & macOS).
pub struct StdBackingFile {
    file: Mutex<File>,
}

impl StdBackingFile {
    pub fn new(file: File) -> Self {
        Self {
            file: Mutex::new(file),
        }
    }
}

impl BackingFile for StdBackingFile {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> FuseResult<usize> {
        let mut f = self.file.lock().unwrap();
        f.seek(SeekFrom::Start(offset))?;
        let n = f.read(buf)?;
        Ok(n)
    }

    fn write_at(&self, offset: u64, data: &[u8]) -> FuseResult<usize> {
        let mut f = self.file.lock().unwrap();
        f.seek(SeekFrom::Start(offset))?;
        let n = f.write(data)?;
        Ok(n)
    }

    fn lseek(&self, offset: i64, whence: u32) -> FuseResult<u64> {
        let mut f = self.file.lock().unwrap();
        let len = f.metadata()?.len();
        let pos = match whence {
            SEEK_SET => {
                if offset < 0 {
                    return Err(FuseError::Errno(errno::EINVAL));
                }
                f.seek(SeekFrom::Start(offset as u64))?
            }
            SEEK_CUR => f.seek(SeekFrom::Current(offset))?,
            SEEK_END => f.seek(SeekFrom::End(offset))?,
            SEEK_DATA => {
                if offset < 0 || (offset as u64) >= len {
                    return Err(FuseError::Errno(errno::ENXIO));
                }
                f.seek(SeekFrom::Start(offset as u64))?
            }
            SEEK_HOLE => {
                if offset < 0 || (offset as u64) >= len {
                    return Err(FuseError::Errno(errno::ENXIO));
                }
                f.seek(SeekFrom::Start(len))?
            }
            _ => return Err(FuseError::Errno(errno::EINVAL)),
        };
        Ok(pos)
    }

    fn fsync(&self, datasync: bool) -> FuseResult<()> {
        let f = self.file.lock().unwrap();
        if datasync {
            f.sync_data()?;
        } else {
            f.sync_all()?;
        }
        Ok(())
    }

    fn file_size(&self) -> FuseResult<u64> {
        let f = self.file.lock().unwrap();
        Ok(f.metadata()?.len())
    }

    fn truncate(&self, size: u64) -> FuseResult<()> {
        let f = self.file.lock().unwrap();
        f.set_len(size)?;
        Ok(())
    }

    fn dup_backing_file(&self) -> Option<File> {
        let f = self.file.lock().unwrap_or_else(|e| e.into_inner());
        f.try_clone().ok()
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
    file: Arc<dyn BackingFile>,
    #[allow(dead_code)]
    flags: u32,
    /// Open VFS file handles referencing this backing entry.
    open_refs: usize,
    /// Set once the daemon invokes `FUSE_DEV_IOC_BACKING_CLOSE`.
    daemon_closed: bool,
}

/// Reference-counted `FUSE_PASSTHROUGH` / `FUSE_PASSTHROUGH_V2` backing file registry.
pub struct PassthroughTable {
    next_id: AtomicI32,
    max_stack_depth: AtomicU64,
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
        Self {
            next_id: AtomicI32::new(1),
            max_stack_depth: AtomicU64::new(max_stack_depth as u64),
            entries: RwLock::new(HashMap::new()),
        }
    }

    /// Update the negotiated `max_stack_depth` (from `FUSE_INIT` reply).
    pub fn set_max_stack_depth(&self, depth: u32) {
        self.max_stack_depth.store(depth as u64, Ordering::Release);
    }

    pub fn max_stack_depth(&self) -> u32 {
        self.max_stack_depth.load(Ordering::Acquire) as u32
    }

    /// `FUSE_DEV_IOC_BACKING_OPEN`: register a backing file and return its positive `backing_id`.
    pub fn backing_open(&self, file: Arc<dyn BackingFile>, flags: u32) -> FuseResult<i32> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        if id <= 0 {
            return Err(FuseError::Errno(errno::ENOSPC));
        }
        let mut map = self.entries.write().unwrap();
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
        entry.open_refs += 1;
        Ok(Arc::clone(&entry.file))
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::OpenOptions;
    use std::sync::atomic::AtomicU64;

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
}
