//! Pure-safe (`#![forbid(unsafe_code)]`) stateful Linux `memfd_create` seal
//! tracker (`F_ADD_SEALS` / `F_GET_SEALS`) for macOS (where XNU lacks native
//! `memfd_create` seals) and cross-platform VFS enforcement.

use hypercage_abi::errno::{EBUSY, EINVAL, EPERM};

pub const F_SEAL_SEAL: u32 = 0x0001;
pub const F_SEAL_SHRINK: u32 = 0x0002;
pub const F_SEAL_GROW: u32 = 0x0004;
pub const F_SEAL_WRITE: u32 = 0x0008;
pub const F_SEAL_FUTURE_WRITE: u32 = 0x0010;

const KNOWN_SEALS: u32 =
    F_SEAL_SEAL | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE | F_SEAL_FUTURE_WRITE;

/// Stateful seal bitmask and active writable shared-mapping counter for a `memfd`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct MemfdSealState {
    seals: u32,
    allow_sealing: bool,
    active_writable_shared_mmaps: u32,
}

impl MemfdSealState {
    /// Construct a new seal state (`MFD_ALLOW_SEALING` sets `allow_sealing = true`;
    /// without `MFD_ALLOW_SEALING`, Linux initializes the seal mask to `F_SEAL_SEAL`).
    pub const fn new(allow_sealing: bool) -> Self {
        Self {
            seals: if allow_sealing { 0 } else { F_SEAL_SEAL },
            allow_sealing,
            active_writable_shared_mmaps: 0,
        }
    }

    /// `fcntl(fd, F_GET_SEALS)`.
    #[inline]
    pub const fn get_seals(&self) -> u32 {
        self.seals
    }

    /// `fcntl(fd, F_ADD_SEALS, mask)`.
    ///
    /// Enforces exact Linux semantics:
    /// - Rejects unknown bits with `EINVAL`.
    /// - Rejects any update once `F_SEAL_SEAL` is active (or `!allow_sealing`) with `EPERM`.
    /// - Rejects adding `F_SEAL_WRITE` while any shared writable `mmap` is active with `EBUSY`.
    pub fn add_seals(&mut self, mask: u32) -> Result<(), i32> {
        if (mask & !KNOWN_SEALS) != 0 {
            return Err(EINVAL);
        }
        if !self.allow_sealing || (self.seals & F_SEAL_SEAL) != 0 {
            return Err(EPERM);
        }
        if (mask & F_SEAL_WRITE) != 0 && self.active_writable_shared_mmaps > 0 {
            return Err(EBUSY);
        }
        self.seals |= mask;
        Ok(())
    }

    /// Validate a write of `write_len` bytes at `offset` against `current_len`.
    pub fn check_write(&self, offset: u64, write_len: u64, current_len: u64) -> Result<(), i32> {
        if (self.seals & (F_SEAL_WRITE | F_SEAL_FUTURE_WRITE)) != 0 {
            return Err(EPERM);
        }
        let end = offset.saturating_add(write_len);
        if end > current_len && (self.seals & F_SEAL_GROW) != 0 {
            return Err(EPERM);
        }
        Ok(())
    }

    /// Validate `ftruncate(fd, new_len)` against `current_len`.
    pub fn check_truncate(&self, current_len: u64, new_len: u64) -> Result<(), i32> {
        if (self.seals & (F_SEAL_WRITE | F_SEAL_FUTURE_WRITE)) != 0 {
            return Err(EPERM);
        }
        if new_len < current_len && (self.seals & F_SEAL_SHRINK) != 0 {
            return Err(EPERM);
        }
        if new_len > current_len && (self.seals & F_SEAL_GROW) != 0 {
            return Err(EPERM);
        }
        Ok(())
    }

    /// Validate a new `mmap` (`writable && shared` fails under `F_SEAL_WRITE` or
    /// `F_SEAL_FUTURE_WRITE`) and increment the active writable shared mapping counter.
    pub fn acquire_mmap(&mut self, writable: bool, shared: bool) -> Result<(), i32> {
        if writable && shared {
            if (self.seals & (F_SEAL_WRITE | F_SEAL_FUTURE_WRITE)) != 0 {
                return Err(EPERM);
            }
            self.active_writable_shared_mmaps = self.active_writable_shared_mmaps.saturating_add(1);
        }
        Ok(())
    }

    /// Decrement active writable shared mapping counter on `munmap`.
    pub fn release_mmap(&mut self, writable: bool, shared: bool) {
        if writable && shared {
            self.active_writable_shared_mmaps = self.active_writable_shared_mmaps.saturating_sub(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memfd_seals_enforce_write_shrink_grow_future_write_and_seal_seal() {
        let mut unsealable = MemfdSealState::new(false);
        assert_eq!(unsealable.get_seals(), F_SEAL_SEAL);
        assert_eq!(unsealable.add_seals(F_SEAL_WRITE), Err(EPERM));

        let mut st = MemfdSealState::new(true);
        st.acquire_mmap(true, true).unwrap();
        // F_SEAL_WRITE must return EBUSY while a shared writable mmap is live!
        assert_eq!(st.add_seals(F_SEAL_WRITE), Err(EBUSY));
        // F_SEAL_FUTURE_WRITE is allowed with an existing writable mmap (blocks new ones).
        st.add_seals(F_SEAL_FUTURE_WRITE).unwrap();
        assert_eq!(st.acquire_mmap(true, true), Err(EPERM));
        st.release_mmap(true, true);

        st.add_seals(F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE)
            .unwrap();
        assert_eq!(st.check_write(0, 4, 16), Err(EPERM));
        assert_eq!(st.check_truncate(16, 8), Err(EPERM));
        assert_eq!(st.check_truncate(16, 32), Err(EPERM));

        // Locking with F_SEAL_SEAL makes any further seal change return EPERM.
        st.add_seals(F_SEAL_SEAL).unwrap();
        assert_eq!(st.add_seals(F_SEAL_SHRINK), Err(EPERM));
    }
}
