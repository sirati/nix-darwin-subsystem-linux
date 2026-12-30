#![deny(unsafe_op_in_unsafe_fn)]
#![deny(clippy::undocumented_unsafe_blocks)]

//! Page-aligned anonymous POSIX `mmap` region with bounds-checked atomic
//! accessors (shared by `hypercage-uring` and Tier 3 ring buffers without
//! exposing raw pointers outside Tier 1).

#[cfg(unix)]
mod imp {
    use std::sync::atomic::{AtomicU32, AtomicU64, AtomicU8, Ordering};

    const ENOMEM: i32 = 12;
    const EFAULT: i32 = 14;
    const EINVAL: i32 = 22;

    const PROT_READ: i32 = 1;
    const PROT_WRITE: i32 = 2;
    const MAP_SHARED: i32 = 0x01;
    const MAP_PRIVATE: i32 = 0x02;
    #[cfg(target_os = "linux")]
    const MAP_ANONYMOUS: i32 = 0x20;
    #[cfg(target_os = "macos")]
    const MAP_ANONYMOUS: i32 = 0x1000;
    const MAP_FAILED: *mut u8 = usize::MAX as *mut u8;

    extern "C" {
        fn mmap(
            addr: *mut u8,
            len: usize,
            prot: i32,
            flags: i32,
            fd: i32,
            offset: i64,
        ) -> *mut u8;
        fn munmap(addr: *mut u8, len: usize) -> i32;
    }

    /// Page-aligned anonymous `mmap` region exposing strictly bounds-checked
    /// atomic byte and `u32` operations.
    pub struct MmapRegion {
        ptr: *mut u8,
        len: usize,
    }

    // SAFETY: `MmapRegion` exclusively owns its `MAP_PRIVATE | MAP_ANONYMOUS`
    // mapping and exposes access solely through bounds-checked atomic operations.
    unsafe impl Send for MmapRegion {}
    // SAFETY: See `Send` invariant above.
    unsafe impl Sync for MmapRegion {}

    impl MmapRegion {
        /// Allocate a zeroed page-aligned anonymous private `mmap` region of at least `size` bytes.
        pub fn new(size: usize) -> Result<Self, i32> {
            Self::alloc_flags(size, MAP_PRIVATE | MAP_ANONYMOUS)
        }

        /// Allocate a zeroed page-aligned anonymous `MAP_SHARED` `mmap` region of at least
        /// `size` bytes, coherent across `fork()` with `VmLck: 0 kB`.
        pub fn new_shared(size: usize) -> Result<Self, i32> {
            Self::alloc_flags(size, MAP_SHARED | MAP_ANONYMOUS)
        }

        fn alloc_flags(size: usize, flags: i32) -> Result<Self, i32> {
            let aligned = size.max(4096).checked_next_multiple_of(4096).ok_or(ENOMEM)?;
            // SAFETY: Anonymous mapping with `fd = -1` allocates fresh zeroed pages.
            let ptr = unsafe {
                mmap(
                    std::ptr::null_mut(),
                    aligned,
                    PROT_READ | PROT_WRITE,
                    flags,
                    -1,
                    0,
                )
            };
            if ptr.is_null() || ptr == MAP_FAILED {
                return Err(ENOMEM);
            }
            Ok(Self { ptr, len: aligned })
        }

        #[inline]
        pub fn len(&self) -> usize {
            self.len
        }

        #[inline]
        pub fn is_empty(&self) -> bool {
            self.len == 0
        }

        fn atomic_bytes(&self, addr: u64, len: usize) -> Result<&[AtomicU8], i32> {
            let start = usize::try_from(addr).map_err(|_| EFAULT)?;
            let end = start.checked_add(len).ok_or(EFAULT)?;
            if end > self.len {
                return Err(EFAULT);
            }
            // SAFETY: `AtomicU8` has alignment 1 and size 1; `start..end` is in bounds of `self.ptr`.
            Ok(unsafe { std::slice::from_raw_parts(self.ptr.add(start) as *const AtomicU8, len) })
        }

        fn atomic_u32(&self, addr: u64) -> Result<&AtomicU32, i32> {
            if (addr & 3) != 0 {
                return Err(EINVAL);
            }
            let start = usize::try_from(addr).map_err(|_| EFAULT)?;
            let end = start.checked_add(4).ok_or(EFAULT)?;
            if end > self.len {
                return Err(EFAULT);
            }
            // SAFETY: `self.ptr` is page-aligned, `start` is 4-byte aligned, and `start..end <= self.len`.
            Ok(unsafe { &*(self.ptr.add(start) as *const AtomicU32) })
        }

        fn atomic_u64(&self, addr: u64) -> Result<&AtomicU64, i32> {
            if (addr & 7) != 0 {
                return Err(EINVAL);
            }
            let start = usize::try_from(addr).map_err(|_| EFAULT)?;
            let end = start.checked_add(8).ok_or(EFAULT)?;
            if end > self.len {
                return Err(EFAULT);
            }
            // SAFETY: `self.ptr` is page-aligned, `start` is 8-byte aligned, and `start..end <= self.len`.
            Ok(unsafe { &*(self.ptr.add(start) as *const AtomicU64) })
        }

        pub fn atomic_compare_exchange_u32(
            &self,
            addr: u64,
            current: u32,
            new: u32,
            success: Ordering,
            failure: Ordering,
        ) -> Result<Result<u32, u32>, i32> {
            Ok(self.atomic_u32(addr)?.compare_exchange(current, new, success, failure))
        }

        pub fn atomic_load_u64(&self, addr: u64, order: Ordering) -> Result<u64, i32> {
            Ok(self.atomic_u64(addr)?.load(order))
        }

        pub fn atomic_store_u64(&self, addr: u64, val: u64, order: Ordering) -> Result<(), i32> {
            self.atomic_u64(addr)?.store(val, order);
            Ok(())
        }

        pub fn atomic_fetch_add_u64(
            &self,
            addr: u64,
            val: u64,
            order: Ordering,
        ) -> Result<u64, i32> {
            Ok(self.atomic_u64(addr)?.fetch_add(val, order))
        }

        pub fn read_bytes(&self, addr: u64, buf: &mut [u8]) -> Result<(), i32> {
            if buf.is_empty() {
                return Ok(());
            }
            let src = self.atomic_bytes(addr, buf.len())?;
            for (d, s) in buf.iter_mut().zip(src.iter()) {
                *d = s.load(Ordering::Relaxed);
            }
            Ok(())
        }

        pub fn write_bytes(&self, addr: u64, data: &[u8]) -> Result<(), i32> {
            if data.is_empty() {
                return Ok(());
            }
            let dst = self.atomic_bytes(addr, data.len())?;
            for (d, &s) in dst.iter().zip(data.iter()) {
                d.store(s, Ordering::Relaxed);
            }
            Ok(())
        }

        pub fn atomic_load_u32(&self, addr: u64, order: Ordering) -> Result<u32, i32> {
            Ok(self.atomic_u32(addr)?.load(order))
        }

        pub fn atomic_store_u32(&self, addr: u64, val: u32, order: Ordering) -> Result<(), i32> {
            self.atomic_u32(addr)?.store(val, order);
            Ok(())
        }

        pub fn atomic_fetch_or_u32(&self, addr: u64, val: u32, order: Ordering) -> Result<u32, i32> {
            Ok(self.atomic_u32(addr)?.fetch_or(val, order))
        }

        pub fn atomic_fetch_and_u32(&self, addr: u64, val: u32, order: Ordering) -> Result<u32, i32> {
            Ok(self.atomic_u32(addr)?.fetch_and(val, order))
        }
    }

    impl Drop for MmapRegion {
        fn drop(&mut self) {
            if !self.ptr.is_null() && self.ptr != MAP_FAILED {
                // SAFETY: `self.ptr` and `self.len` came from a successful `mmap` call.
                unsafe {
                    munmap(self.ptr, self.len);
                }
            }
        }
    }
}

#[cfg(unix)]
pub use imp::MmapRegion;

#[cfg(all(test, unix))]
mod tests {
    use std::sync::atomic::Ordering;

    use super::MmapRegion;

    #[test]
    fn mmap_region_atomic_and_bounds_checks() {
        let reg = MmapRegion::new(8192).expect("MmapRegion::new");
        assert_eq!(reg.len(), 8192);
        reg.write_bytes(16, b"hypercage").unwrap();
        let mut out = [0u8; 9];
        reg.read_bytes(16, &mut out).unwrap();
        assert_eq!(&out, b"hypercage");

        reg.atomic_store_u32(64, 0x10, Ordering::SeqCst).unwrap();
        assert_eq!(reg.atomic_fetch_or_u32(64, 0x05, Ordering::SeqCst).unwrap(), 0x10);
        assert_eq!(reg.atomic_load_u32(64, Ordering::SeqCst).unwrap(), 0x15);
        assert_eq!(reg.atomic_fetch_and_u32(64, 0x0F, Ordering::SeqCst).unwrap(), 0x15);
        assert_eq!(reg.atomic_load_u32(64, Ordering::SeqCst).unwrap(), 0x05);

        // Unaligned u32 -> EINVAL (22), OOB -> EFAULT (14)
        assert_eq!(reg.atomic_load_u32(65, Ordering::SeqCst), Err(22));
        assert_eq!(reg.read_bytes(8190, &mut out), Err(14));
    }
}
