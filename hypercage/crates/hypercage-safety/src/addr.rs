#![forbid(unsafe_code)]

//! Overflow-safe guest address and range types.

use std::fmt;

/// Standard 4 KiB guest page size.
pub const PAGE_SIZE_4K: u64 = 4096;

/// Hard upper bound for a single bounded copy into/out of guest RAM (64 MiB).
pub const MAX_SINGLE_COPY: u64 = 64 * 1024 * 1024;

/// POSIX `IOV_MAX` cap for scatter/gather vectors.
pub const IOV_MAX: usize = 1024;

/// Errors returned by Tier 2 safety validation primitives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SafetyError {
    OutOfBounds { addr: u64, len: usize },
    Overflow,
    Unaligned { addr: u64 },
    WxViolation,
    StringTooLong,
    InvalidUtf8,
    NulByteInPath,
    PathTooLong,
    PathEscape,
    SymlinkLoop,
    ReservedXattr,
    InvalidXattrName,
    IovCountExceeded,
    TotalBytesExceeded,
    InvalidArgument,
}

impl fmt::Display for SafetyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OutOfBounds { addr, len } => {
                write!(f, "guest memory out of bounds: addr={addr:#x} len={len}")
            }
            Self::Overflow => write!(f, "guest address or length arithmetic overflow"),
            Self::Unaligned { addr } => write!(f, "unaligned guest address {addr:#x}"),
            Self::WxViolation => write!(f, "W^X policy violation: writable + executable page"),
            Self::StringTooLong => write!(f, "unterminated or overly long guest C string"),
            Self::InvalidUtf8 => write!(f, "invalid UTF-8 in guest string"),
            Self::NulByteInPath => write!(f, "interior NUL byte in guest path"),
            Self::PathTooLong => write!(f, "guest path exceeds PATH_MAX"),
            Self::PathEscape => write!(f, "guest path attempts to escape confined root"),
            Self::SymlinkLoop => write!(f, "symlink resolution depth exceeded MAX_SYMLINKS"),
            Self::ReservedXattr => write!(f, "access to reserved host xattr namespace denied"),
            Self::InvalidXattrName => write!(f, "invalid extended attribute name"),
            Self::IovCountExceeded => write!(f, "iovec count exceeds IOV_MAX"),
            Self::TotalBytesExceeded => write!(f, "total transfer byte count exceeds limit"),
            Self::InvalidArgument => write!(f, "invalid safety argument"),
        }
    }
}

impl std::error::Error for SafetyError {}

/// Validated guest address guaranteed to lie within `[min_addr, limit]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GuestAddr {
    addr: u64,
}

impl GuestAddr {
    /// Construct a validated guest address within `[min_addr, limit]`.
    #[inline]
    pub fn new(raw: u64, min_addr: u64, limit: u64) -> Result<Self, SafetyError> {
        if raw < min_addr || raw > limit {
            return Err(SafetyError::OutOfBounds { addr: raw, len: 0 });
        }
        Ok(Self { addr: raw })
    }

    /// Return the validated raw guest address.
    #[inline]
    pub const fn raw(self) -> u64 {
        self.addr
    }

    /// True if `self.addr` is aligned to `granule` (which must be a non-zero power of two).
    #[inline]
    pub const fn is_aligned(self, granule: u64) -> bool {
        granule.is_power_of_two() && (self.addr & (granule - 1)) == 0
    }

    /// Round down to the nearest multiple of `granule` (power of two).
    #[inline]
    pub const fn align_down(self, granule: u64) -> Self {
        if !granule.is_power_of_two() {
            return self;
        }
        Self {
            addr: self.addr & !(granule - 1),
        }
    }

    /// Round up to the nearest multiple of `granule`, rejecting overflow or values > `limit`.
    #[inline]
    pub fn align_up(self, granule: u64, limit: u64) -> Result<Self, SafetyError> {
        if !granule.is_power_of_two() {
            return Err(SafetyError::InvalidArgument);
        }
        let mask = granule - 1;
        let rounded = self
            .addr
            .checked_add(mask)
            .ok_or(SafetyError::Overflow)?
            & !mask;
        if rounded > limit {
            return Err(SafetyError::OutOfBounds {
                addr: rounded,
                len: 0,
            });
        }
        Ok(Self { addr: rounded })
    }

    /// Compute the validated range `[self, self + len)` strictly inside `[self, limit]`.
    #[inline]
    pub fn checked_add(self, len: u64, limit: u64) -> Result<GuestRange, SafetyError> {
        let end = self.addr.checked_add(len).ok_or(SafetyError::Overflow)?;
        if end > limit {
            return Err(SafetyError::OutOfBounds {
                addr: self.addr,
                len: usize::try_from(len).unwrap_or(usize::MAX),
            });
        }
        Ok(GuestRange {
            start: self.addr,
            end,
        })
    }
}

/// Validated half-open guest memory range `[start, end)` with `start <= end`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct GuestRange {
    start: u64,
    end: u64,
}

impl GuestRange {
    /// Validate `[start, start + len)` against `[min_addr, limit]` and `max_len`.
    #[inline]
    pub fn new(
        start: u64,
        len: u64,
        min_addr: u64,
        limit: u64,
        max_len: u64,
    ) -> Result<Self, SafetyError> {
        if len > max_len {
            return Err(SafetyError::TotalBytesExceeded);
        }
        let base = GuestAddr::new(start, min_addr, limit)?;
        base.checked_add(len, limit)
    }

    /// Validate a page-aligned range `[start, start + len)` against `granule`.
    #[inline]
    pub fn new_aligned(
        start: u64,
        len: u64,
        granule: u64,
        min_addr: u64,
        limit: u64,
    ) -> Result<Self, SafetyError> {
        if !granule.is_power_of_two() {
            return Err(SafetyError::InvalidArgument);
        }
        if (start & (granule - 1)) != 0 {
            return Err(SafetyError::Unaligned { addr: start });
        }
        if (len & (granule - 1)) != 0 {
            return Err(SafetyError::Unaligned { addr: len });
        }
        Self::new(start, len, min_addr, limit, u64::MAX)
    }

    #[inline]
    pub const fn start(self) -> u64 {
        self.start
    }

    #[inline]
    pub const fn end(self) -> u64 {
        self.end
    }

    #[inline]
    pub const fn checked_end(self) -> Option<u64> {
        Some(self.end)
    }

    #[inline]
    pub const fn len(self) -> u64 {
        self.end - self.start
    }

    #[inline]
    pub const fn is_empty(self) -> bool {
        self.start == self.end
    }

    #[inline]
    pub const fn contains(self, addr: u64) -> bool {
        addr >= self.start && addr < self.end
    }

    #[inline]
    pub const fn overlaps(self, other: Self) -> bool {
        self.start < other.end && other.start < self.end
    }
}
