//! Safe-Rust Linux x86_64 ABI structs with explicit byte serialization
//! (zero `unsafe` transmutes or raw pointer casts).

/// General-purpose registers passed across the KVM <-> kernel boundary.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct GuestRegs {
    pub rax: u64,
    pub rbx: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub rsp: u64,
    pub rbp: u64,
    pub r8: u64,
    pub r9: u64,
    pub r10: u64,
    pub r11: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
    pub rip: u64,
    pub rflags: u64,
}

impl GuestRegs {
    /// Linux x86_64 syscall number (`RAX`).
    #[inline]
    pub const fn syscall_nr(&self) -> u64 {
        self.rax
    }

    /// Linux x86_64 syscall 6 arguments (`RDI, RSI, RDX, R10, R8, R9`).
    #[inline]
    pub const fn syscall_args(&self) -> [u64; 6] {
        [self.rdi, self.rsi, self.rdx, self.r10, self.r8, self.r9]
    }
}

/// Linux `struct iovec` (16 bytes on x86_64).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct LinuxIovec {
    pub iov_base: u64,
    pub iov_len: u64,
}

impl LinuxIovec {
    pub const SIZE: usize = 16;

    pub fn from_bytes(b: &[u8; Self::SIZE]) -> Self {
        Self {
            iov_base: u64::from_le_bytes(b[0..8].try_into().unwrap()),
            iov_len: u64::from_le_bytes(b[8..16].try_into().unwrap()),
        }
    }
}

/// Linux `struct timespec` (16 bytes on x86_64).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct LinuxTimespec {
    pub tv_sec: i64,
    pub tv_nsec: i64,
}

impl LinuxTimespec {
    pub const SIZE: usize = 16;

    pub fn to_bytes(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..8].copy_from_slice(&self.tv_sec.to_le_bytes());
        out[8..16].copy_from_slice(&self.tv_nsec.to_le_bytes());
        out
    }
}

/// Linux `struct new_utsname` (6 * 65 = 390 bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinuxUtsname {
    pub sysname: [u8; 65],
    pub nodename: [u8; 65],
    pub release: [u8; 65],
    pub version: [u8; 65],
    pub machine: [u8; 65],
    pub domainname: [u8; 65],
}

impl LinuxUtsname {
    pub const SIZE: usize = 390;

    pub fn hypercage_default() -> Self {
        Self {
            sysname: copy_cstr65("Linux"),
            nodename: copy_cstr65("hypercage"),
            release: copy_cstr65("6.18.0-hypercage"),
            version: copy_cstr65("#1 HyperCage KVM Rust Sandbox"),
            machine: copy_cstr65("x86_64"),
            domainname: copy_cstr65("(none)"),
        }
    }

    pub fn to_bytes(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..65].copy_from_slice(&self.sysname);
        out[65..130].copy_from_slice(&self.nodename);
        out[130..195].copy_from_slice(&self.release);
        out[195..260].copy_from_slice(&self.version);
        out[260..325].copy_from_slice(&self.machine);
        out[325..390].copy_from_slice(&self.domainname);
        out
    }
}

fn copy_cstr65(s: &str) -> [u8; 65] {
    let mut out = [0u8; 65];
    let bytes = s.as_bytes();
    let n = bytes.len().min(64);
    out[..n].copy_from_slice(&bytes[..n]);
    out
}

/// Linux x86_64 `struct stat` (144 bytes).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct LinuxStat {
    pub st_dev: u64,
    pub st_ino: u64,
    pub st_nlink: u64,
    pub st_mode: u32,
    pub st_uid: u32,
    pub st_gid: u32,
    pub pad0: u32,
    pub st_rdev: u64,
    pub st_size: i64,
    pub st_blksize: i64,
    pub st_blocks: i64,
    pub st_atime: i64,
    pub st_atime_nsec: i64,
    pub st_mtime: i64,
    pub st_mtime_nsec: i64,
    pub st_ctime: i64,
    pub st_ctime_nsec: i64,
}

impl LinuxStat {
    pub const SIZE: usize = 144;

    pub fn to_bytes(&self) -> [u8; Self::SIZE] {
        let mut b = [0u8; Self::SIZE];
        b[0..8].copy_from_slice(&self.st_dev.to_le_bytes());
        b[8..16].copy_from_slice(&self.st_ino.to_le_bytes());
        b[16..24].copy_from_slice(&self.st_nlink.to_le_bytes());
        b[24..28].copy_from_slice(&self.st_mode.to_le_bytes());
        b[28..32].copy_from_slice(&self.st_uid.to_le_bytes());
        b[32..36].copy_from_slice(&self.st_gid.to_le_bytes());
        b[36..40].copy_from_slice(&self.pad0.to_le_bytes());
        b[40..48].copy_from_slice(&self.st_rdev.to_le_bytes());
        b[48..56].copy_from_slice(&self.st_size.to_le_bytes());
        b[56..64].copy_from_slice(&self.st_blksize.to_le_bytes());
        b[64..72].copy_from_slice(&self.st_blocks.to_le_bytes());
        b[72..80].copy_from_slice(&self.st_atime.to_le_bytes());
        b[80..88].copy_from_slice(&self.st_atime_nsec.to_le_bytes());
        b[88..96].copy_from_slice(&self.st_mtime.to_le_bytes());
        b[96..104].copy_from_slice(&self.st_mtime_nsec.to_le_bytes());
        b[104..112].copy_from_slice(&self.st_ctime.to_le_bytes());
        b[112..120].copy_from_slice(&self.st_ctime_nsec.to_le_bytes());
        // 120..144: __glibc_reserved[3] = 0
        b
    }

    /// Convert to Linux x86_64 `struct statx` (256 bytes).
    pub fn to_statx_bytes(&self) -> [u8; 256] {
        let mut b = [0u8; 256];
        let mask = crate::syscall::STATX_BASIC_STATS;
        b[0..4].copy_from_slice(&mask.to_le_bytes());
        b[4..8].copy_from_slice(&(self.st_blksize as u32).to_le_bytes());
        // 8..16: stx_attributes = 0
        b[16..20].copy_from_slice(&(self.st_nlink as u32).to_le_bytes());
        b[20..24].copy_from_slice(&self.st_uid.to_le_bytes());
        b[24..28].copy_from_slice(&self.st_gid.to_le_bytes());
        b[28..30].copy_from_slice(&(self.st_mode as u16).to_le_bytes());
        // 30..32: __spare0 = 0
        b[32..40].copy_from_slice(&self.st_ino.to_le_bytes());
        b[40..48].copy_from_slice(&(self.st_size as u64).to_le_bytes());
        b[48..56].copy_from_slice(&(self.st_blocks as u64).to_le_bytes());
        // 56..64: stx_attributes_mask = 0
        // 64..80: stx_atime (i64 sec, u32 nsec, i32 reserved)
        b[64..72].copy_from_slice(&self.st_atime.to_le_bytes());
        b[72..76].copy_from_slice(&(self.st_atime_nsec as u32).to_le_bytes());
        // 80..96: stx_btime = 0
        // 96..112: stx_ctime
        b[96..104].copy_from_slice(&self.st_ctime.to_le_bytes());
        b[104..108].copy_from_slice(&(self.st_ctime_nsec as u32).to_le_bytes());
        // 112..128: stx_mtime
        b[112..120].copy_from_slice(&self.st_mtime.to_le_bytes());
        b[120..124].copy_from_slice(&(self.st_mtime_nsec as u32).to_le_bytes());
        // rdev major/minor
        let rdev_major = ((self.st_rdev >> 8) & 0xfff) as u32 | (((self.st_rdev >> 32) & !0xfff) as u32);
        let rdev_minor = (self.st_rdev & 0xff) as u32 | (((self.st_rdev >> 12) & !0xff) as u32);
        let dev_major = ((self.st_dev >> 8) & 0xfff) as u32 | (((self.st_dev >> 32) & !0xfff) as u32);
        let dev_minor = (self.st_dev & 0xff) as u32 | (((self.st_dev >> 12) & !0xff) as u32);
        b[128..132].copy_from_slice(&rdev_major.to_le_bytes());
        b[132..136].copy_from_slice(&rdev_minor.to_le_bytes());
        b[136..140].copy_from_slice(&dev_major.to_le_bytes());
        b[140..144].copy_from_slice(&dev_minor.to_le_bytes());
        b
    }
}

/// Linux x86_64 `struct statfs` (120 bytes).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct LinuxStatfs {
    pub f_type: i64,
    pub f_bsize: i64,
    pub f_blocks: u64,
    pub f_bfree: u64,
    pub f_bavail: u64,
    pub f_files: u64,
    pub f_ffree: u64,
    pub f_fsid: [i32; 2],
    pub f_namelen: i64,
    pub f_frsize: i64,
    pub f_flags: i64,
}

impl LinuxStatfs {
    pub const SIZE: usize = 120;

    pub fn hypercage_default() -> Self {
        Self {
            f_type: 0x0102_1994, // TMPFS_MAGIC
            f_bsize: 4096,
            f_blocks: 1_048_576,
            f_bfree: 524_288,
            f_bavail: 524_288,
            f_files: 1_048_576,
            f_ffree: 524_288,
            f_fsid: [0, 0],
            f_namelen: 255,
            f_frsize: 4096,
            f_flags: 0,
        }
    }

    pub fn to_bytes(&self) -> [u8; Self::SIZE] {
        let mut b = [0u8; Self::SIZE];
        b[0..8].copy_from_slice(&self.f_type.to_le_bytes());
        b[8..16].copy_from_slice(&self.f_bsize.to_le_bytes());
        b[16..24].copy_from_slice(&self.f_blocks.to_le_bytes());
        b[24..32].copy_from_slice(&self.f_bfree.to_le_bytes());
        b[32..40].copy_from_slice(&self.f_bavail.to_le_bytes());
        b[40..48].copy_from_slice(&self.f_files.to_le_bytes());
        b[48..56].copy_from_slice(&self.f_ffree.to_le_bytes());
        b[56..60].copy_from_slice(&self.f_fsid[0].to_le_bytes());
        b[60..64].copy_from_slice(&self.f_fsid[1].to_le_bytes());
        b[64..72].copy_from_slice(&self.f_namelen.to_le_bytes());
        b[72..80].copy_from_slice(&self.f_frsize.to_le_bytes());
        b[80..88].copy_from_slice(&self.f_flags.to_le_bytes());
        // 88..120: f_spare[4] = 0
        b
    }
}

/// Linux `struct rlimit64` (16 bytes).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct LinuxRlimit {
    pub rlim_cur: u64,
    pub rlim_max: u64,
}

impl LinuxRlimit {
    pub const SIZE: usize = 16;

    pub fn to_bytes(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..8].copy_from_slice(&self.rlim_cur.to_le_bytes());
        out[8..16].copy_from_slice(&self.rlim_max.to_le_bytes());
        out
    }
}

/// Linux `struct landlock_ruleset_attr` (up to 24 bytes; ABI v1 is 8 bytes).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct LandlockRulesetAttr {
    pub handled_access_fs: u64,
    pub handled_access_net: u64,
    pub scoped: u64,
}

impl LandlockRulesetAttr {
    pub fn from_slice(data: &[u8]) -> Option<Self> {
        if data.len() < 8 {
            return None;
        }
        let handled_access_fs = u64::from_le_bytes(data[0..8].try_into().ok()?);
        let handled_access_net = if data.len() >= 16 {
            u64::from_le_bytes(data[8..16].try_into().ok()?)
        } else {
            0
        };
        let scoped = if data.len() >= 24 {
            u64::from_le_bytes(data[16..24].try_into().ok()?)
        } else {
            0
        };
        Some(Self {
            handled_access_fs,
            handled_access_net,
            scoped,
        })
    }
}

/// Linux `struct landlock_path_beneath_attr` (packed, 12 bytes).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct LandlockPathBeneathAttr {
    pub allowed_access: u64,
    pub parent_fd: i32,
}

impl LandlockPathBeneathAttr {
    pub const SIZE: usize = 12;

    pub fn from_bytes(b: &[u8; Self::SIZE]) -> Self {
        Self {
            allowed_access: u64::from_le_bytes(b[0..8].try_into().unwrap()),
            parent_fd: i32::from_le_bytes(b[8..12].try_into().unwrap()),
        }
    }
}

/// Linux `struct __user_cap_header_struct` (8 bytes).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct CapUserHeader {
    pub version: u32,
    pub pid: i32,
}

impl CapUserHeader {
    pub const SIZE: usize = 8;

    pub fn from_bytes(b: &[u8; Self::SIZE]) -> Self {
        Self {
            version: u32::from_le_bytes(b[0..4].try_into().unwrap()),
            pid: i32::from_le_bytes(b[4..8].try_into().unwrap()),
        }
    }

    pub fn to_bytes(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..4].copy_from_slice(&self.version.to_le_bytes());
        out[4..8].copy_from_slice(&self.pid.to_le_bytes());
        out
    }
}

/// Linux `struct __user_cap_data_struct` (12 bytes per 32-bit word; version 3 uses 2 words = 24 bytes).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct CapUserData {
    pub effective: u32,
    pub permitted: u32,
    pub inheritable: u32,
}

impl CapUserData {
    pub const SIZE: usize = 12;

    pub fn from_bytes(b: &[u8; Self::SIZE]) -> Self {
        Self {
            effective: u32::from_le_bytes(b[0..4].try_into().unwrap()),
            permitted: u32::from_le_bytes(b[4..8].try_into().unwrap()),
            inheritable: u32::from_le_bytes(b[8..12].try_into().unwrap()),
        }
    }

    pub fn to_bytes(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..4].copy_from_slice(&self.effective.to_le_bytes());
        out[4..8].copy_from_slice(&self.permitted.to_le_bytes());
        out[8..12].copy_from_slice(&self.inheritable.to_le_bytes());
        out
    }
}
