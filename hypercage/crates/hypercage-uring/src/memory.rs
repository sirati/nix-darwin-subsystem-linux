#![forbid(unsafe_code)]

//! Safe thread-safe ring memory trait (`RingMemory`) and a 100% safe-Rust atomic
//! in-memory backing (`AtomicRingMemory`) for standalone/cross-platform tests.

use std::sync::atomic::{AtomicU32, Ordering};

use crate::errno::{EFAULT, EINVAL};

/// Thread-safe shared memory interface through which `IoUringEngine`, `SQPOLL`,
/// and `UringWorkerPool` read SQEs/buffers and write CQEs/ring heads/tails.
pub trait RingMemory: Send + Sync {
    /// Read `buf.len()` bytes starting at guest/virtual address `addr`.
    fn read_bytes(&self, addr: u64, buf: &mut [u8]) -> Result<(), i32>;

    /// Write `data` starting at guest/virtual address `addr`.
    fn write_bytes(&self, addr: u64, data: &[u8]) -> Result<(), i32>;

    /// Atomic 32-bit load from a 4-byte aligned address.
    fn atomic_load_u32(&self, addr: u64, order: Ordering) -> Result<u32, i32>;

    /// Atomic 32-bit store to a 4-byte aligned address.
    fn atomic_store_u32(&self, addr: u64, val: u32, order: Ordering) -> Result<(), i32>;

    /// Atomic bitwise-OR on a 4-byte aligned `u32` (returns previous value).
    fn atomic_fetch_or_u32(&self, addr: u64, val: u32, order: Ordering) -> Result<u32, i32>;

    /// Atomic bitwise-AND on a 4-byte aligned `u32` (returns previous value).
    fn atomic_fetch_and_u32(&self, addr: u64, val: u32, order: Ordering) -> Result<u32, i32>;

    /// Read a little-endian `u32`.
    fn read_u32(&self, addr: u64) -> Result<u32, i32> {
        let mut b = [0u8; 4];
        self.read_bytes(addr, &mut b)?;
        Ok(u32::from_le_bytes(b))
    }

    /// Write a little-endian `u32`.
    fn write_u32(&self, addr: u64, val: u32) -> Result<(), i32> {
        self.write_bytes(addr, &val.to_le_bytes())
    }

    /// Read a little-endian `u64`.
    fn read_u64(&self, addr: u64) -> Result<u64, i32> {
        let mut b = [0u8; 8];
        self.read_bytes(addr, &mut b)?;
        Ok(u64::from_le_bytes(b))
    }

    /// Write a little-endian `u64`.
    fn write_u64(&self, addr: u64, val: u64) -> Result<(), i32> {
        self.write_bytes(addr, &val.to_le_bytes())
    }

    /// Read a NUL-terminated UTF-8 string up to `max_len` bytes.
    fn read_cstr(&self, addr: u64, max_len: usize) -> Result<String, i32> {
        if addr == 0 {
            return Err(EFAULT);
        }
        let mut out = Vec::with_capacity(max_len.min(256));
        let mut chunk = [0u8; 64];
        let mut cur = addr;
        while out.len() < max_len {
            let take = (max_len - out.len()).min(chunk.len());
            self.read_bytes(cur, &mut chunk[..take])?;
            if let Some(pos) = chunk[..take].iter().position(|&b| b == 0) {
                out.extend_from_slice(&chunk[..pos]);
                return String::from_utf8(out).map_err(|_| EINVAL);
            }
            out.extend_from_slice(&chunk[..take]);
            cur = cur.checked_add(take as u64).ok_or(EFAULT)?;
        }
        Err(EINVAL)
    }
}

/// 100% safe-Rust (`#![forbid(unsafe_code)]`) atomic-backed shared ring memory
/// usable on all platforms (Linux, macOS, etc.) without `unsafe`.
pub struct AtomicRingMemory {
    words: Box<[AtomicU32]>,
    byte_len: usize,
}

impl AtomicRingMemory {
    /// Allocate a zero-initialized atomic shared memory region of `size` bytes (rounded up to 4).
    pub fn new(size: usize) -> Self {
        let word_count = size.div_ceil(4);
        let mut v = Vec::with_capacity(word_count);
        for _ in 0..word_count {
            v.push(AtomicU32::new(0));
        }
        Self {
            words: v.into_boxed_slice(),
            byte_len: word_count * 4,
        }
    }

    pub fn len(&self) -> usize {
        self.byte_len
    }

    pub fn is_empty(&self) -> bool {
        self.byte_len == 0
    }

    fn word(&self, addr: u64) -> Result<&AtomicU32, i32> {
        if (addr & 3) != 0 {
            return Err(EINVAL);
        }
        let idx = (addr / 4) as usize;
        self.words.get(idx).ok_or(EFAULT)
    }
}

impl RingMemory for AtomicRingMemory {
    fn read_bytes(&self, addr: u64, buf: &mut [u8]) -> Result<(), i32> {
        let start = usize::try_from(addr).map_err(|_| EFAULT)?;
        let end = start.checked_add(buf.len()).ok_or(EFAULT)?;
        if end > self.byte_len {
            return Err(EFAULT);
        }
        let mut i = 0usize;
        while i < buf.len() {
            let pos = start + i;
            let word_idx = pos / 4;
            let byte_in_word = pos % 4;
            let bytes = self.words[word_idx].load(Ordering::Relaxed).to_le_bytes();
            let take = (4 - byte_in_word).min(buf.len() - i);
            buf[i..i + take].copy_from_slice(&bytes[byte_in_word..byte_in_word + take]);
            i += take;
        }
        Ok(())
    }

    fn write_bytes(&self, addr: u64, data: &[u8]) -> Result<(), i32> {
        let start = usize::try_from(addr).map_err(|_| EFAULT)?;
        let end = start.checked_add(data.len()).ok_or(EFAULT)?;
        if end > self.byte_len {
            return Err(EFAULT);
        }
        let mut i = 0usize;
        while i < data.len() {
            let pos = start + i;
            let word_idx = pos / 4;
            let byte_in_word = pos % 4;
            let take = (4 - byte_in_word).min(data.len() - i);
            if byte_in_word == 0 && take == 4 {
                let val = u32::from_le_bytes(data[i..i + 4].try_into().unwrap());
                self.words[word_idx].store(val, Ordering::Relaxed);
            } else {
                let slice = &data[i..i + take];
                let _ = self.words[word_idx].fetch_update(
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                    |cur| {
                        let mut bytes = cur.to_le_bytes();
                        bytes[byte_in_word..byte_in_word + take].copy_from_slice(slice);
                        Some(u32::from_le_bytes(bytes))
                    },
                );
            }
            i += take;
        }
        Ok(())
    }

    fn atomic_load_u32(&self, addr: u64, order: Ordering) -> Result<u32, i32> {
        Ok(self.word(addr)?.load(order))
    }

    fn atomic_store_u32(&self, addr: u64, val: u32, order: Ordering) -> Result<(), i32> {
        self.word(addr)?.store(val, order);
        Ok(())
    }

    fn atomic_fetch_or_u32(&self, addr: u64, val: u32, order: Ordering) -> Result<u32, i32> {
        Ok(self.word(addr)?.fetch_or(val, order))
    }

    fn atomic_fetch_and_u32(&self, addr: u64, val: u32, order: Ordering) -> Result<u32, i32> {
        Ok(self.word(addr)?.fetch_and(val, order))
    }
}
