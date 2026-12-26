#![forbid(unsafe_code)]

//! Copy-once guest memory transfer traits and bounded decoders (`read_guest_cstr`,
//! `read_guest_struct`, `write_guest_struct`, `GuestIovIter`) eliminating TOCTOU
//! double-fetch bugs.

use crate::addr::{GuestAddr, GuestRange, SafetyError, IOV_MAX, MAX_SINGLE_COPY, PAGE_SIZE_4K};
use crate::path::PATH_MAX;
use crate::untrusted::Untrusted;

/// Safe read-only view of guest RAM taking only validated [`GuestRange`]s.
pub trait GuestMemoryReader {
    fn ram_size(&self) -> u64;
    fn read_guest_bytes(&self, range: GuestRange, dst: &mut [u8]) -> Result<(), SafetyError>;
}

/// Safe writable view of guest RAM taking only validated [`GuestRange`]s.
pub trait GuestMemoryWriter {
    fn ram_size(&self) -> u64;
    fn write_guest_bytes(&mut self, range: GuestRange, src: &[u8]) -> Result<(), SafetyError>;
}

/// Copy a fixed-size `N`-byte guest struct once into host memory and decode it.
pub fn read_guest_struct<R, T, const N: usize>(
    reader: &R,
    addr: Untrusted<u64>,
    min_addr: u64,
    decode: impl FnOnce(&[u8; N]) -> T,
) -> Result<T, SafetyError>
where
    R: GuestMemoryReader + ?Sized,
{
    let range = addr.validate(|raw| {
        GuestRange::new(raw, N as u64, min_addr, reader.ram_size(), MAX_SINGLE_COPY)
    })?;
    let mut buf = [0u8; N];
    reader.read_guest_bytes(range, &mut buf)?;
    Ok(decode(&buf))
}

/// Write a fixed-size `N`-byte host-encoded struct once into guest memory.
pub fn write_guest_struct<W, const N: usize>(
    writer: &mut W,
    addr: Untrusted<u64>,
    min_addr: u64,
    bytes: &[u8; N],
) -> Result<(), SafetyError>
where
    W: GuestMemoryWriter + ?Sized,
{
    let range = addr.validate(|raw| {
        GuestRange::new(raw, N as u64, min_addr, writer.ram_size(), MAX_SINGLE_COPY)
    })?;
    writer.write_guest_bytes(range, bytes)
}

/// Copy a NUL-terminated byte string once from guest memory without crossing a
/// 4 KiB page boundary before scanning for NUL (Linux `strncpy_from_user` model).
pub fn read_guest_cstr_bytes<R>(
    reader: &R,
    addr: Untrusted<u64>,
    max_len: usize,
    min_addr: u64,
) -> Result<Vec<u8>, SafetyError>
where
    R: GuestMemoryReader + ?Sized,
{
    let cap = max_len.min(PATH_MAX);
    let limit = reader.ram_size();
    let mut cur = addr.validate(|raw| GuestAddr::new(raw, min_addr, limit))?;
    let mut out = Vec::with_capacity(cap.min(256));
    let mut chunk = [0u8; 64];

    while out.len() < cap {
        let page_rem = (PAGE_SIZE_4K - (cur.raw() & (PAGE_SIZE_4K - 1))) as usize;
        let to_read = (cap - out.len()).min(chunk.len()).min(page_rem);
        let range = cur.checked_add(to_read as u64, limit)?;
        reader.read_guest_bytes(range, &mut chunk[..to_read])?;
        if let Some(pos) = chunk[..to_read].iter().position(|&b| b == 0) {
            out.extend_from_slice(&chunk[..pos]);
            return Ok(out);
        }
        out.extend_from_slice(&chunk[..to_read]);
        cur = GuestAddr::new(range.end(), min_addr, limit)?;
    }
    Err(SafetyError::StringTooLong)
}

/// Copy a NUL-terminated UTF-8 string once from guest memory.
pub fn read_guest_cstr<R>(
    reader: &R,
    addr: Untrusted<u64>,
    max_len: usize,
    min_addr: u64,
) -> Result<String, SafetyError>
where
    R: GuestMemoryReader + ?Sized,
{
    let bytes = read_guest_cstr_bytes(reader, addr, max_len, min_addr)?;
    String::from_utf8(bytes).map_err(|_| SafetyError::InvalidUtf8)
}

/// Decoded 64-bit Linux `struct iovec` (`iov_base`, `iov_len`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RawIoVec {
    pub base: u64,
    pub len: u64,
}

/// Copy-once, bounds-validated scatter/gather `iovec` list capped by `IOV_MAX`
/// and `max_total_bytes`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuestIovIter {
    ranges: Vec<GuestRange>,
    total_bytes: u64,
}

impl GuestIovIter {
    /// Parse `iovcnt` guest `struct iovec` entries in one copy-once pass.
    pub fn parse<R>(
        reader: &R,
        iov_addr: Untrusted<u64>,
        iovcnt: Untrusted<u64>,
        min_addr: u64,
        max_total_bytes: u64,
    ) -> Result<Self, SafetyError>
    where
        R: GuestMemoryReader + ?Sized,
    {
        let count = iovcnt.validate(|c| {
            if c > IOV_MAX as u64 {
                Err(SafetyError::IovCountExceeded)
            } else {
                Ok(c as usize)
            }
        })?;
        if count == 0 {
            return Ok(Self {
                ranges: Vec::new(),
                total_bytes: 0,
            });
        }
        let table_bytes = (count as u64)
            .checked_mul(16)
            .ok_or(SafetyError::Overflow)?;
        let limit = reader.ram_size();
        let table_range = iov_addr.validate(|raw| {
            GuestRange::new(raw, table_bytes, min_addr, limit, MAX_SINGLE_COPY)
        })?;
        let mut raw_table = vec![0u8; table_bytes as usize];
        reader.read_guest_bytes(table_range, &mut raw_table)?;

        let mut ranges = Vec::with_capacity(count);
        let mut total_bytes = 0u64;
        for chunk in raw_table.chunks_exact(16) {
            let base = u64::from_le_bytes(chunk[0..8].try_into().unwrap());
            let len = u64::from_le_bytes(chunk[8..16].try_into().unwrap());
            let next_total = total_bytes
                .checked_add(len)
                .ok_or(SafetyError::Overflow)?;
            if next_total > max_total_bytes {
                return Err(SafetyError::TotalBytesExceeded);
            }
            if len > 0 {
                let r = GuestRange::new(base, len, min_addr, limit, max_total_bytes)?;
                ranges.push(r);
            }
            total_bytes = next_total;
        }
        Ok(Self {
            ranges,
            total_bytes,
        })
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.ranges.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }

    #[inline]
    pub fn total_bytes(&self) -> u64 {
        self.total_bytes
    }

    #[inline]
    pub fn iter(&self) -> std::slice::Iter<'_, GuestRange> {
        self.ranges.iter()
    }
}

impl IntoIterator for GuestIovIter {
    type Item = GuestRange;
    type IntoIter = std::vec::IntoIter<GuestRange>;

    fn into_iter(self) -> Self::IntoIter {
        self.ranges.into_iter()
    }
}
