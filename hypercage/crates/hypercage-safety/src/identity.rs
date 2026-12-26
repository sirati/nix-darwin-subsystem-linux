#![forbid(unsafe_code)]

//! Host file identity (preventing Darwin `DTYPE_PSXSHM` `(0, 0)` cache
//! collisions) and generation-stamped `FdRef<T>` lifecycle handles.

use std::sync::Arc;

/// Cache-safe identity for an open host file description.
///
/// Darwin POSIX SHM descriptors (`shm_open`, `DTYPE_PSXSHM`) report
/// `st_dev == 0 && st_ino == 0`. Unlinked files have `st_nlink == 0`.
/// Encoding those as `AnonymousShm { unique_id }` guarantees that two distinct
/// shared-memory objects can never alias inside an RO cache or Stage-2 table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FileIdentity {
    /// Regular inode with non-zero `(dev, ino)` and `nlink > 0`.
    Regular { dev: u64, ino: u64 },
    /// Anonymous POSIX SHM (`st_dev == 0 && st_ino == 0`) or unlinked file
    /// (`st_nlink == 0`). Never cacheable by `(dev, ino)`.
    AnonymousShm { unique_id: u64 },
}

impl FileIdentity {
    /// Derive a collision-free `FileIdentity` from `stat(2)` metadata.
    pub fn from_stat(
        dev: u64,
        ino: u64,
        nlink: u64,
        alloc_unique_id: impl FnOnce() -> u64,
    ) -> Self {
        if (dev == 0 && ino == 0) || nlink == 0 {
            Self::AnonymousShm {
                unique_id: alloc_unique_id(),
            }
        } else {
            Self::Regular { dev, ino }
        }
    }

    /// True only for stable regular inodes safe to deduplicate in an RO cache.
    #[inline]
    pub const fn is_cacheable(self) -> bool {
        matches!(self, Self::Regular { .. })
    }
}

/// Monotonic generation stamp distinguishing reused guest FD numbers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FdGeneration(pub u64);

/// Generation-stamped RAII reference to an open file description.
///
/// Closing or replacing a guest FD slot drops only the table's handle; any
/// in-flight blocking syscall or active Stage-2 backing holding an `FdRef<T>`
/// retains the underlying `Arc<T>` safely until completion.
#[derive(Debug)]
pub struct FdRef<T> {
    generation: FdGeneration,
    inner: Arc<T>,
}

impl<T> FdRef<T> {
    #[inline]
    pub fn new(generation: u64, value: T) -> Self {
        Self {
            generation: FdGeneration(generation),
            inner: Arc::new(value),
        }
    }

    #[inline]
    pub fn from_arc(generation: u64, inner: Arc<T>) -> Self {
        Self {
            generation: FdGeneration(generation),
            inner,
        }
    }

    #[inline]
    pub fn clone_ref(&self) -> Self {
        Self {
            generation: self.generation,
            inner: Arc::clone(&self.inner),
        }
    }

    #[inline]
    pub const fn generation(&self) -> FdGeneration {
        self.generation
    }

    #[inline]
    pub fn get(&self) -> &T {
        &self.inner
    }

    #[inline]
    pub fn strong_count(&self) -> usize {
        Arc::strong_count(&self.inner)
    }
}

impl<T> Clone for FdRef<T> {
    fn clone(&self) -> Self {
        self.clone_ref()
    }
}
