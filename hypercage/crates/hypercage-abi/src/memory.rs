//! Safe, bounds-checked guest memory abstraction and W^X page permissions.

use std::fmt;
use std::sync::atomic::Ordering;
use std::sync::Arc;

/// Page-level permissions for Ring-3 guest virtual memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PagePerms {
    pub read: bool,
    pub write: bool,
    pub exec: bool,
    pub user: bool,
}

impl PagePerms {
    pub const USER_NONE: Self = Self {
        read: false,
        write: false,
        exec: false,
        user: true,
    };
    pub const USER_RO: Self = Self {
        read: true,
        write: false,
        exec: false,
        user: true,
    };
    pub const USER_RW: Self = Self {
        read: true,
        write: true,
        exec: false,
        user: true,
    };
    pub const USER_RX: Self = Self {
        read: true,
        write: false,
        exec: true,
        user: true,
    };

    /// Construct W^X-enforced user page permissions from Linux `PROT_*` bits
    /// via Tier 2 `hypercage_safety::PagePerms`.
    pub fn from_linux_prot(prot: u32) -> Result<Self, MemoryError> {
        let checked = hypercage_safety::PagePerms::from_linux_prot(prot)?;
        Ok(Self::from(checked))
    }

    /// Validate these permissions into a W^X-checked `hypercage_safety::PagePerms`.
    pub fn to_checked(self) -> Result<hypercage_safety::PagePerms, MemoryError> {
        hypercage_safety::PagePerms::new(self.read, self.write, self.exec, self.user)
            .map_err(MemoryError::from)
    }
}

impl From<hypercage_safety::PagePerms> for PagePerms {
    fn from(p: hypercage_safety::PagePerms) -> Self {
        Self {
            read: p.can_read(),
            write: p.can_write(),
            exec: p.can_exec(),
            user: p.is_user(),
        }
    }
}

impl From<hypercage_safety::SafetyError> for MemoryError {
    fn from(e: hypercage_safety::SafetyError) -> Self {
        match e {
            hypercage_safety::SafetyError::OutOfBounds { addr, len } => {
                Self::OutOfBounds { addr, len }
            }
            hypercage_safety::SafetyError::Unaligned { addr } => Self::Unaligned { addr },
            hypercage_safety::SafetyError::WxViolation => Self::WxViolation,
            hypercage_safety::SafetyError::StringTooLong => Self::StringTooLong,
            hypercage_safety::SafetyError::InvalidUtf8 => Self::InvalidUtf8,
            _ => Self::OutOfBounds { addr: 0, len: 0 },
        }
    }
}

/// Errors returned by bounds-checked guest memory operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MemoryError {
    OutOfBounds { addr: u64, len: usize },
    ReadOnly { addr: u64 },
    Unaligned { addr: u64 },
    WxViolation,
    StringTooLong,
    InvalidUtf8,
    PageTableExhausted,
}

impl fmt::Display for MemoryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OutOfBounds { addr, len } => {
                write!(f, "guest memory out of bounds: addr={addr:#x} len={len}")
            }
            Self::ReadOnly { addr } => write!(f, "write to read-only guest address {addr:#x}"),
            Self::Unaligned { addr } => write!(f, "unaligned guest address {addr:#x}"),
            Self::WxViolation => write!(f, "W^X policy violation: writable + executable page"),
            Self::StringTooLong => write!(f, "unterminated or overly long guest C string"),
            Self::InvalidUtf8 => write!(f, "invalid UTF-8 in guest string"),
            Self::PageTableExhausted => write!(f, "guest page table pool exhausted"),
        }
    }
}

impl std::error::Error for MemoryError {}

/// Thread-safe shared view of live guest RAM for concurrent `io_uring` `SQPOLL`
/// ring polling and async worker completion without holding `&mut GuestMemory`.
pub trait SharedGuestMemory: Send + Sync {
    /// Total writable guest RAM size in bytes.
    fn ram_size(&self) -> u64;

    /// Read bytes from guest virtual address `addr` (bounds-checked).
    fn read_bytes(&self, addr: u64, buf: &mut [u8]) -> Result<(), MemoryError>;

    /// Write bytes to guest virtual address `addr` (bounds-checked).
    fn write_bytes(&self, addr: u64, data: &[u8]) -> Result<(), MemoryError>;

    /// Atomic `u32` load from a 4-byte aligned guest address.
    fn atomic_load_u32(&self, addr: u64, order: Ordering) -> Result<u32, MemoryError>;

    /// Atomic `u32` store to a 4-byte aligned guest address.
    fn atomic_store_u32(&self, addr: u64, val: u32, order: Ordering) -> Result<(), MemoryError>;

    /// Atomic bitwise-OR on a 4-byte aligned guest `u32` (e.g. `IORING_SQ_NEED_WAKEUP`).
    fn atomic_fetch_or_u32(&self, addr: u64, val: u32, order: Ordering)
        -> Result<u32, MemoryError>;

    /// Atomic bitwise-AND on a 4-byte aligned guest `u32` (e.g. clearing `IORING_SQ_NEED_WAKEUP`).
    fn atomic_fetch_and_u32(
        &self,
        addr: u64,
        val: u32,
        order: Ordering,
    ) -> Result<u32, MemoryError>;

    /// Atomic compare-exchange on a 4-byte aligned guest `u32` (used for PI futex ownership).
    fn atomic_compare_exchange_u32(
        &self,
        addr: u64,
        current: u32,
        new: u32,
    ) -> Result<Result<u32, u32>, MemoryError> {
        let cur = self.atomic_load_u32(addr, Ordering::SeqCst)?;
        if cur == current {
            self.atomic_store_u32(addr, new, Ordering::SeqCst)?;
            Ok(Ok(cur))
        } else {
            Ok(Err(cur))
        }
    }

    /// Monotonic kick sequence incremented whenever a host vCPU/futex kick is issued,
    /// closing the lost-wakeup window before entering `host_shared_futex_wait`.
    fn host_shared_futex_kick_seq(&self) -> u64 {
        0
    }

    /// Optional host-kernel shared `FUTEX_WAIT_BITSET` on a `MAP_SHARED` guest RAM word
    /// (enables true cross-VM process-shared futexes such as LTP checkpoints & pthread_mutex).
    /// `timeout_ns == None` performs an infinite wait interruptible by vCPU/futex kicks (`EINTR`).
    /// Returns `Some(Ok(()))` on wake, `Some(Err(errno))` on `EAGAIN`/`ETIMEDOUT`/`EINTR`/etc.,
    /// or `None` if host shared futexes are unavailable on this backend.
    fn host_shared_futex_wait(
        &self,
        _addr: u64,
        _expected: u32,
        _bitset: u32,
        _timeout_ns: Option<u64>,
        _expected_kick_seq: u64,
    ) -> Option<Result<(), i32>> {
        None
    }

    /// Optional host-kernel shared `FUTEX_WAKE_BITSET` on a `MAP_SHARED` guest RAM word.
    fn host_shared_futex_wake(
        &self,
        _addr: u64,
        _max_wake: u32,
        _bitset: u32,
    ) -> Option<Result<u32, i32>> {
        None
    }

    /// Optional host-kernel shared `FUTEX_CMP_REQUEUE` / `FUTEX_REQUEUE` on `MAP_SHARED` RAM words.
    fn host_shared_futex_requeue(
        &self,
        _addr: u64,
        _addr2: u64,
        _nr_wake: u32,
        _nr_requeue: u32,
        _cmp_expected: Option<u32>,
    ) -> Option<Result<u32, i32>> {
        None
    }
}

/// Safe interface through which `#![forbid(unsafe_code)]` `hypercage-kernel`
/// accesses guest RAM and updates hardware page-table permissions.
pub trait GuestMemory {
    /// Total writable guest RAM size in bytes (starts at `user_va_base()`).
    fn ram_size(&self) -> u64;

    /// Base guest virtual address of the linear guest RAM arena (`0` for KVM,
    /// Apple Silicon HVF, Intel VMX, and `InMemoryVm`; non-zero e.g. `0x2_0000_0000`
    /// for non-HVF `x86_64-apple-darwin` `SIGSYS` user-mode execution above `__PAGEZERO`).
    fn user_va_base(&self) -> u64 {
        0
    }

    /// Returns `true` when this backend supports sparse 48-bit high virtual addresses
    /// (`>= 0x10_0000_0000`, e.g. Go `0x00c0_0000_0000` heap arenas or multi-GiB
    /// `PROT_NONE` JIT/Wasm reservations) backed on demand by a physical frame pool.
    fn supports_sparse_va(&self) -> bool {
        false
    }

    /// Optional thread-safe shared view of guest RAM for background `io_uring` `SQPOLL`
    /// and async worker threads.
    fn shared_memory(&self) -> Option<Arc<dyn SharedGuestMemory>> {
        None
    }

    /// Read `buf.len()` bytes from guest virtual address `addr`.
    fn read_bytes(&self, addr: u64, buf: &mut [u8]) -> Result<(), MemoryError>;

    /// Write `data` into guest virtual address `addr`.
    fn write_bytes(&mut self, addr: u64, data: &[u8]) -> Result<(), MemoryError>;

    /// Zero `len` bytes starting at guest virtual address `addr`.
    fn zero_bytes(&mut self, addr: u64, len: usize) -> Result<(), MemoryError> {
        let mut remaining = len;
        let mut cur = addr;
        let zeros = [0u8; 4096];
        while remaining > 0 {
            let chunk = remaining.min(zeros.len());
            self.write_bytes(cur, &zeros[..chunk])?;
            cur = cur
                .checked_add(chunk as u64)
                .ok_or(MemoryError::OutOfBounds { addr, len })?;
            remaining -= chunk;
        }
        Ok(())
    }

    /// Map or update page permissions for `[addr, addr + len)` (page-aligned).
    fn map_pages(&mut self, addr: u64, len: u64, perms: PagePerms) -> Result<(), MemoryError>;

    /// Unmap pages in `[addr, addr + len)` (page-aligned).
    fn unmap_pages(&mut self, addr: u64, len: u64) -> Result<(), MemoryError>;

    /// Unmap hardware page-table entries for `[addr, addr + len)` (`PROT_NONE`)
    /// without discarding or zeroing the underlying physical backing bytes, so a
    /// subsequent `mprotect(PROT_READ|...)` restores the exact previous contents.
    fn protect_none_pages(&mut self, addr: u64, len: u64) -> Result<(), MemoryError> {
        self.unmap_pages(addr, len)
    }

    /// Optionally overlay a host `MAP_SHARED` file directly onto guest RAM pages
    /// `[addr, addr + len)` so forked VMs share hardware physical pages coherently
    /// (e.g. POSIX `sem_open`, Python `multiprocessing.Queue`, `memfd`, SQLite `-shm`).
    /// Returns `Ok(true)` if direct host `MAP_SHARED` backing was installed, or
    /// `Ok(false)` on non-KVM/in-memory backends that use software diff-sync fallback.
    fn map_shared_file(
        &mut self,
        _addr: u64,
        _len: u64,
        _raw_fd: i32,
        _file_offset: u64,
        _writable: bool,
    ) -> Result<bool, MemoryError> {
        Ok(false)
    }

    /// Optionally overlay a host read-only file via `MAP_PRIVATE | MAP_FIXED` directly onto
    /// guest RAM pages `[addr, addr + len)` for zero-copy dynamic library loading (e.g. `/nix/store/*`
    /// `libc.so.6`, `ld-linux`, `libpython`) with automatic hardware COW on writes.
    fn map_private_file(
        &mut self,
        _addr: u64,
        _len: u64,
        _raw_fd: i32,
        _file_offset: u64,
    ) -> Result<bool, MemoryError> {
        Ok(false)
    }

    /// Restore zeroed private anonymous RAM backing over `[addr, addr + len)` when
    /// unmapping or replacing a direct host `MAP_SHARED` or `MAP_PRIVATE` file overlay.
    fn unmap_shared_file(&mut self, _addr: u64, _len: u64) -> Result<(), MemoryError> {
        Ok(())
    }

    /// Reclaim anonymous guest pages in `[addr, addr + len)` so host physical RSS is
    /// dropped immediately and future reads observe demand-zeroed memory.
    ///
    /// Backends without lazy zero-reclaim fall back to `zero_bytes`.
    fn reclaim_anon_pages(&mut self, addr: u64, len: u64) -> Result<(), MemoryError> {
        if len == 0 {
            return Ok(());
        }
        let n = usize::try_from(len).map_err(|_| MemoryError::OutOfBounds {
            addr,
            len: usize::MAX,
        })?;
        self.zero_bytes(addr, n)
    }

    /// Set the guest vCPU `FS.base` (used by `arch_prctl(ARCH_SET_FS)`).
    fn set_fs_base(&mut self, base: u64) -> Result<(), MemoryError>;

    /// Read the guest vCPU `FS.base` (used by `arch_prctl(ARCH_GET_FS)`).
    fn fs_base(&self) -> u64;

    /// Optionally read `(tv_sec, tv_nsec)` for `clk_id` using the exact same
    /// guest-TSC + `vvar` timekeeper as the Ring-3 vDSO stub so mixed vDSO and
    /// `SYS_clock_gettime` reads are guaranteed strictly non-decreasing.
    fn read_vvar_clock(&self, _clk_id: i32) -> Option<(i64, i64)> {
        None
    }

    /// Read a little-endian `u32` from guest memory.
    fn read_u32(&self, addr: u64) -> Result<u32, MemoryError> {
        let mut buf = [0u8; 4];
        self.read_bytes(addr, &mut buf)?;
        Ok(u32::from_le_bytes(buf))
    }

    /// Write a little-endian `u32` to guest memory.
    fn write_u32(&mut self, addr: u64, val: u32) -> Result<(), MemoryError> {
        self.write_bytes(addr, &val.to_le_bytes())
    }

    /// Read a little-endian `u64` from guest memory.
    fn read_u64(&self, addr: u64) -> Result<u64, MemoryError> {
        let mut buf = [0u8; 8];
        self.read_bytes(addr, &mut buf)?;
        Ok(u64::from_le_bytes(buf))
    }

    /// Write a little-endian `u64` to guest memory.
    fn write_u64(&mut self, addr: u64, val: u64) -> Result<(), MemoryError> {
        self.write_bytes(addr, &val.to_le_bytes())
    }

    /// Read raw NUL-terminated bytes up to `max_len` (including the NUL terminator)
    /// from guest memory. Never crosses a 4 KiB page boundary until verifying no NUL
    /// byte exists in the current page (matching Linux `strncpy_from_user`).
    fn read_cstr_bytes(&self, addr: u64, max_len: usize) -> Result<Vec<u8>, MemoryError> {
        let mut out = Vec::with_capacity(max_len.min(256));
        let mut chunk = [0u8; 64];
        let mut cur = addr;
        while out.len() < max_len {
            let page_rem = (4096 - (cur & 4095)) as usize;
            let to_read = (max_len - out.len()).min(chunk.len()).min(page_rem);
            self.read_bytes(cur, &mut chunk[..to_read])?;
            if let Some(pos) = chunk[..to_read].iter().position(|&b| b == 0) {
                out.extend_from_slice(&chunk[..pos]);
                return Ok(out);
            }
            out.extend_from_slice(&chunk[..to_read]);
            cur = cur
                .checked_add(to_read as u64)
                .ok_or(MemoryError::OutOfBounds { addr, len: max_len })?;
        }
        Err(MemoryError::StringTooLong)
    }

    /// Read a NUL-terminated UTF-8 string up to `max_len` bytes from guest memory.
    /// Never crosses a 4 KiB page boundary until verifying no NUL byte exists in the
    /// current page (matching Linux `strncpy_from_user` so strings near the end of a
    /// mapped page adjacent to an unmapped page never spuriously return `-EFAULT`).
    fn read_cstr(&self, addr: u64, max_len: usize) -> Result<String, MemoryError> {
        let out = self.read_cstr_bytes(addr, max_len)?;
        String::from_utf8(out).map_err(|_| MemoryError::InvalidUtf8)
    }
}
