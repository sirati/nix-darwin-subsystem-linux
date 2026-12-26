#![forbid(unsafe_code)]

//! W^X-enforced page permission type where `write && exec` is unrepresentable.

use crate::addr::SafetyError;

const LINUX_PROT_READ: u32 = 1;
const LINUX_PROT_WRITE: u32 = 2;
const LINUX_PROT_EXEC: u32 = 4;

/// Page-level permissions where simultaneous `write && exec` is structurally
/// unrepresentable: fields are private and every constructor enforces W^X.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PagePerms {
    read: bool,
    write: bool,
    exec: bool,
    user: bool,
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
    pub const SUPERVISOR_RO: Self = Self {
        read: true,
        write: false,
        exec: false,
        user: false,
    };
    pub const SUPERVISOR_RW: Self = Self {
        read: true,
        write: true,
        exec: false,
        user: false,
    };
    pub const SUPERVISOR_RX: Self = Self {
        read: true,
        write: false,
        exec: true,
        user: false,
    };

    /// Construct W^X-checked permissions. Rejects `write && exec`.
    #[inline]
    pub const fn new(read: bool, write: bool, exec: bool, user: bool) -> Result<Self, SafetyError> {
        if write && exec {
            return Err(SafetyError::WxViolation);
        }
        Ok(Self {
            read,
            write,
            exec,
            user,
        })
    }

    /// Construct W^X-checked user permissions from Linux `PROT_*` flags.
    #[inline]
    pub const fn from_linux_prot(prot: u32) -> Result<Self, SafetyError> {
        let read = (prot & LINUX_PROT_READ) != 0;
        let write = (prot & LINUX_PROT_WRITE) != 0;
        let exec = (prot & LINUX_PROT_EXEC) != 0;
        Self::new(read, write, exec, true)
    }

    #[inline]
    pub const fn can_read(self) -> bool {
        self.read
    }

    #[inline]
    pub const fn can_write(self) -> bool {
        self.write
    }

    #[inline]
    pub const fn can_exec(self) -> bool {
        self.exec
    }

    #[inline]
    pub const fn is_user(self) -> bool {
        self.user
    }

    #[inline]
    pub const fn is_none(self) -> bool {
        !self.read && !self.write && !self.exec
    }
}

/// Capability token granting opt-in Hardware W^X page-flipping for JIT arenas.
/// Even with this token, hardware PTEs are only ever mapped `USER_RW` or `USER_RX`,
/// never writable and executable simultaneously.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JitWxFlipToken {
    _private: (),
}

impl JitWxFlipToken {
    /// Mint a JIT W^X flip capability token (only when `--allow-jit` is enabled).
    #[inline]
    pub const fn mint() -> Self {
        Self { _private: () }
    }

    /// Page permissions for a data-write fault inside a dual-mode JIT arena.
    #[inline]
    pub const fn flip_for_write(self) -> PagePerms {
        PagePerms::USER_RW
    }

    /// Page permissions for an instruction-fetch fault inside a dual-mode JIT arena.
    #[inline]
    pub const fn flip_for_exec(self) -> PagePerms {
        PagePerms::USER_RX
    }
}
