#![deny(unsafe_op_in_unsafe_fn)]
#![deny(clippy::undocumented_unsafe_blocks)]

//! Audited host security boundary for HyperCage (Linux Landlock + seccomp-bpf +
//! capabilities, and macOS Seatbelt SBPL v1 profiles).
//!
//! Wraps Linux `PR_SET_NO_NEW_PRIVS`, Landlock LSM (`landlock_create_ruleset`,
//! `landlock_add_rule`, `landlock_restrict_self`), seccomp-bpf
//! (`SECCOMP_SET_MODE_FILTER`), and POSIX capabilities (`capget`/`capset`,
//! `PR_CAPBSET_DROP`), plus macOS Seatbelt (`sandbox_init_with_parameters`)
//! with zero external crate dependencies.
//!
//! Every `unsafe` block is strictly confined to the raw OS syscall boundary
//! and carries an explicit `// SAFETY:` invariant.

pub mod seatbelt;

#[cfg(target_os = "linux")]
use std::ffi::CString;
#[cfg(target_os = "linux")]
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

#[cfg(target_os = "linux")]
use hypercage_abi::errno;
#[cfg(any(target_os = "linux", test))]
use hypercage_abi::errno::EACCES;
use hypercage_abi::errno::{EINVAL, ENOSYS, EPERM};
use hypercage_abi::ratchet::{
    FsPathRule, OuterSeccompTightening, PrivilegeRatchet, RatchetEvent, RatchetSnapshot,
};
#[cfg(target_os = "linux")]
use hypercage_abi::syscall::{
    LANDLOCK_CREATE_RULESET_VERSION, LANDLOCK_RULE_PATH_BENEATH, LINUX_CAPABILITY_VERSION_3,
    O_CLOEXEC, O_PATH, PR_CAPBSET_DROP, PR_SET_NO_NEW_PRIVS, SECCOMP_SET_MODE_FILTER, SYS_CAPGET,
    SYS_CAPSET, SYS_LANDLOCK_ADD_RULE, SYS_LANDLOCK_CREATE_RULESET, SYS_LANDLOCK_RESTRICT_SELF,
    SYS_SECCOMP,
};
use hypercage_abi::syscall::{
    self, LANDLOCK_ACCESS_FS_ABI_V1, LANDLOCK_ACCESS_FS_ABI_V2, LANDLOCK_ACCESS_FS_ABI_V3,
    LANDLOCK_ACCESS_FS_ABI_V5, LANDLOCK_ACCESS_FS_EXECUTE, LANDLOCK_ACCESS_FS_IOCTL_DEV,
    LANDLOCK_ACCESS_FS_READ_FILE, LANDLOCK_ACCESS_FS_TRUNCATE, LANDLOCK_ACCESS_FS_WRITE_FILE,
    O_CREAT, O_RDWR, O_TRUNC, O_WRONLY, S_IFIFO, S_IFMT,
};
pub use seatbelt::{SeatbeltPathRule, SeatbeltPolicy, SeatbeltProfile};

#[cfg(target_os = "linux")]
extern "C" {
    fn syscall(number: i64, ...) -> i64;
    fn prctl(option: i32, arg2: u64, arg3: u64, arg4: u64, arg5: u64) -> i32;
    fn open(pathname: *const i8, flags: i32, ...) -> i32;
    fn close(fd: i32) -> i32;
    fn __errno_location() -> *mut i32;
}

#[cfg(target_os = "linux")]
fn last_errno() -> i32 {
    // SAFETY: `__errno_location` returns a valid thread-local pointer to `errno` in glibc.
    unsafe { *__errno_location() }
}

/// Create a named FIFO (`S_IFIFO`) at `path` with permission bits `mode & 0o7777`.
/// Never creates device nodes (`S_IFCHR`/`S_IFBLK`).
pub fn create_fifo(path: &Path, mode: u32) -> Result<(), i32> {
    hypercage_sys::create_fifo(path, mode)
}

/// Irrevocably enable `PR_SET_NO_NEW_PRIVS` on the current host thread/process.
pub fn apply_no_new_privs() -> Result<(), i32> {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: `prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)` takes only scalar integers
        // and cannot violate memory safety.
        let rc = unsafe { prctl(PR_SET_NO_NEW_PRIVS as i32, 1, 0, 0, 0) };
        if rc == 0 {
            Ok(())
        } else {
            Err(last_errno())
        }
    }
    #[cfg(target_os = "macos")]
    {
        seatbelt::disable_core_dumps()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        Err(ENOSYS)
    }
}

/// Read the kernel-reported `NoNewPrivs` status from `/proc/thread-self/status`
/// (or `/proc/self/status` for process-wide check).
pub fn read_no_new_privs() -> Result<bool, std::io::Error> {
    read_no_new_privs_from("/proc/thread-self/status")
        .or_else(|_| read_no_new_privs_from("/proc/self/status"))
}

/// Read `NoNewPrivs` specifically from `/proc/self/status` (main thread / TGID).
pub fn read_process_no_new_privs() -> Result<bool, std::io::Error> {
    read_no_new_privs_from("/proc/self/status")
}

fn read_no_new_privs_from(path: &str) -> Result<bool, std::io::Error> {
    let status = std::fs::read_to_string(path)?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("NoNewPrivs:") {
            return Ok(rest.trim() == "1");
        }
    }
    Ok(false)
}

/// Read `(Seccomp mode, Seccomp_filters count)` from `/proc/thread-self/status`.
pub fn read_seccomp_status() -> Result<(u32, u32), std::io::Error> {
    read_seccomp_status_from("/proc/thread-self/status")
        .or_else(|_| read_seccomp_status_from("/proc/self/status"))
}

/// Read `(Seccomp mode, Seccomp_filters count)` from `/proc/self/status` (main thread).
pub fn read_process_seccomp_status() -> Result<(u32, u32), std::io::Error> {
    read_seccomp_status_from("/proc/self/status")
}

/// Parsed privilege/seccomp fields from Linux `/proc/self/status` or `/proc/thread-self/status`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct HostProcStatus {
    pub no_new_privs: u32,
    pub cap_inh: u64,
    pub cap_prm: u64,
    pub cap_eff: u64,
    pub cap_bnd: u64,
    pub seccomp: u32,
    pub seccomp_filters: u32,
}

/// Parse `/proc/self/status` text into `HostProcStatus`.
pub fn parse_proc_status(status: &str) -> HostProcStatus {
    let mut out = HostProcStatus::default();
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("NoNewPrivs:") {
            out.no_new_privs = rest.trim().parse().unwrap_or(0);
        } else if let Some(rest) = line.strip_prefix("CapInh:") {
            out.cap_inh = u64::from_str_radix(rest.trim(), 16).unwrap_or(0);
        } else if let Some(rest) = line.strip_prefix("CapPrm:") {
            out.cap_prm = u64::from_str_radix(rest.trim(), 16).unwrap_or(0);
        } else if let Some(rest) = line.strip_prefix("CapEff:") {
            out.cap_eff = u64::from_str_radix(rest.trim(), 16).unwrap_or(0);
        } else if let Some(rest) = line.strip_prefix("CapBnd:") {
            out.cap_bnd = u64::from_str_radix(rest.trim(), 16).unwrap_or(0);
        } else if let Some(rest) = line.strip_prefix("Seccomp:") {
            out.seccomp = rest.trim().parse().unwrap_or(0);
        } else if let Some(rest) = line.strip_prefix("Seccomp_filters:") {
            out.seccomp_filters = rest.trim().parse().unwrap_or(0);
        }
    }
    out
}

/// Read `HostProcStatus` from `/proc/thread-self/status` (falling back to `/proc/self/status`).
pub fn read_proc_status() -> Result<HostProcStatus, std::io::Error> {
    let text = std::fs::read_to_string("/proc/thread-self/status")
        .or_else(|_| std::fs::read_to_string("/proc/self/status"))?;
    Ok(parse_proc_status(&text))
}

/// Read `HostProcStatus` specifically from `/proc/self/status` (main thread / TGID).
pub fn read_process_proc_status() -> Result<HostProcStatus, std::io::Error> {
    let text = std::fs::read_to_string("/proc/self/status")?;
    Ok(parse_proc_status(&text))
}

/// Read `HostProcStatus` from an already-open `/proc/self/status` file handle
/// (seeking back to offset 0 so it works even after Landlock blocks fresh `/proc` opens).
pub fn read_proc_status_from_file(file: &mut std::fs::File) -> Result<(HostProcStatus, String), std::io::Error> {
    use std::io::{Read, Seek, SeekFrom};
    file.seek(SeekFrom::Start(0))?;
    let mut text = String::new();
    file.read_to_string(&mut text)?;
    Ok((parse_proc_status(&text), text))
}

/// Read the effective capability mask (`CapEff`) from `/proc/thread-self/status`.
pub fn read_cap_eff() -> Result<u64, std::io::Error> {
    Ok(read_proc_status()?.cap_eff)
}

fn read_seccomp_status_from(path: &str) -> Result<(u32, u32), std::io::Error> {
    let status = std::fs::read_to_string(path)?;
    let mut mode = 0u32;
    let mut filters = 0u32;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Seccomp:") {
            mode = rest.trim().parse().unwrap_or(0);
        } else if let Some(rest) = line.strip_prefix("Seccomp_filters:") {
            filters = rest.trim().parse().unwrap_or(0);
        }
    }
    Ok((mode, filters))
}

#[cfg(target_os = "linux")]
#[repr(C)]
struct RawCapHeader {
    version: u32,
    pid: i32,
}

#[cfg(target_os = "linux")]
#[repr(C)]
#[derive(Default, Clone, Copy)]
struct RawCapData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

/// Monotonically drop bounding and active capabilities on the current host thread.
///
/// Any capability bit already absent stays absent (monotonic intersection).
pub fn drop_capabilities(
    keep_effective: u64,
    keep_permitted: u64,
    keep_inheritable: u64,
    drop_bounding: &[u32],
) -> Result<(), i32> {
    #[cfg(target_os = "linux")]
    {
        for &cap in drop_bounding {
            // SAFETY: `prctl(PR_CAPBSET_DROP, cap, 0, 0, 0)` takes scalar integers only.
            let rc = unsafe { prctl(PR_CAPBSET_DROP as i32, u64::from(cap), 0, 0, 0) };
            if rc != 0 {
                let err = last_errno();
                // EPERM is expected for unprivileged processes that lack CAP_SETPCAP.
                if err != EPERM {
                    return Err(err);
                }
            }
        }

        let mut hdr = RawCapHeader {
            version: LINUX_CAPABILITY_VERSION_3,
            pid: 0,
        };
        let mut data = [RawCapData::default(); 2];
        // SAFETY: `hdr` and `data` match Linux `_LINUX_CAPABILITY_VERSION_3` layout
        // and live for the entire `capget` syscall.
        let rc = unsafe {
            syscall(
                SYS_CAPGET as i64,
                &mut hdr as *mut RawCapHeader,
                data.as_mut_ptr(),
            )
        };
        if rc != 0 {
            return Err(last_errno());
        }

        let cur_eff = u64::from(data[0].effective) | (u64::from(data[1].effective) << 32);
        let cur_prm = u64::from(data[0].permitted) | (u64::from(data[1].permitted) << 32);
        let cur_inh = u64::from(data[0].inheritable) | (u64::from(data[1].inheritable) << 32);

        let new_eff = cur_eff & keep_effective;
        let new_prm = cur_prm & keep_permitted;
        let new_inh = cur_inh & keep_inheritable;

        data[0].effective = new_eff as u32;
        data[1].effective = (new_eff >> 32) as u32;
        data[0].permitted = new_prm as u32;
        data[1].permitted = (new_prm >> 32) as u32;
        data[0].inheritable = new_inh as u32;
        data[1].inheritable = (new_inh >> 32) as u32;

        // SAFETY: `hdr` and `data` match Linux `_LINUX_CAPABILITY_VERSION_3` layout
        // and only clear bits from the current thread's capability sets.
        let rc = unsafe {
            syscall(
                SYS_CAPSET as i64,
                &mut hdr as *mut RawCapHeader,
                data.as_ptr(),
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(last_errno())
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (keep_effective, keep_permitted, keep_inheritable, drop_bounding);
        Ok(())
    }
}

/// Drop all effective, permitted, and inheritable capabilities on the current host thread.
pub fn drop_all_caps() -> Result<(), i32> {
    drop_capabilities(0, 0, 0, &[])
}

#[cfg(target_os = "linux")]
#[repr(C)]
struct RawLandlockRulesetAttr {
    handled_access_fs: u64,
}

#[cfg(target_os = "linux")]
#[repr(C, packed)]
struct RawLandlockPathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
}

/// Probe the running host Linux kernel's Landlock ABI version (1..N).
pub fn probe_landlock_abi() -> Result<u32, i32> {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: Passing NULL attr, size 0, and LANDLOCK_CREATE_RULESET_VERSION queries
        // the kernel's Landlock ABI version without dereferencing any pointer.
        let ver = unsafe {
            syscall(
                SYS_LANDLOCK_CREATE_RULESET as i64,
                0usize,
                0usize,
                u64::from(LANDLOCK_CREATE_RULESET_VERSION),
            )
        };
        if ver < 0 {
            Err(last_errno())
        } else {
            Ok(ver as u32)
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err(ENOSYS)
    }
}

/// Return the filesystem access mask supported by a given Landlock ABI version.
pub const fn landlock_fs_mask_for_abi(abi: u32) -> u64 {
    match abi {
        0 => 0,
        1 => LANDLOCK_ACCESS_FS_ABI_V1,
        2 => LANDLOCK_ACCESS_FS_ABI_V2,
        3 | 4 => LANDLOCK_ACCESS_FS_ABI_V3,
        _ => LANDLOCK_ACCESS_FS_ABI_V5,
    }
}

#[cfg(target_os = "linux")]
const LANDLOCK_FILE_ONLY_RIGHTS: u64 = LANDLOCK_ACCESS_FS_EXECUTE
    | LANDLOCK_ACCESS_FS_WRITE_FILE
    | LANDLOCK_ACCESS_FS_READ_FILE
    | LANDLOCK_ACCESS_FS_TRUNCATE
    | LANDLOCK_ACCESS_FS_IOCTL_DEV;

/// Safe RAII handle to a Linux Landlock ruleset descriptor.
#[cfg(target_os = "linux")]
pub struct LandlockRuleset {
    fd: i32,
    handled_access_fs: u64,
    abi_version: u32,
}

#[cfg(target_os = "linux")]
impl LandlockRuleset {
    /// Create a new host Landlock ruleset handling `handled_access_fs`
    /// (automatically clamped to the host kernel's supported Landlock ABI).
    pub fn new(handled_access_fs: u64) -> Result<Self, i32> {
        let abi_version = probe_landlock_abi()?;
        let clamped = handled_access_fs & landlock_fs_mask_for_abi(abi_version);
        if clamped == 0 {
            return Err(EINVAL);
        }

        let attr = RawLandlockRulesetAttr {
            handled_access_fs: clamped,
        };
        // SAFETY: `attr` is a valid 8-byte `landlock_ruleset_attr` prefix accepted by
        // Linux Landlock ABI v1+ for filesystem rulesets.
        let fd = unsafe {
            syscall(
                SYS_LANDLOCK_CREATE_RULESET as i64,
                &attr as *const RawLandlockRulesetAttr,
                std::mem::size_of::<RawLandlockRulesetAttr>(),
                0u64,
            )
        };
        if fd < 0 {
            Err(last_errno())
        } else {
            Ok(Self {
                fd: fd as i32,
                handled_access_fs: clamped,
                abi_version,
            })
        }
    }

    pub fn abi_version(&self) -> u32 {
        self.abi_version
    }

    /// Grant `allowed_access` beneath `path` (automatically clamped to handled bits
    /// and file-only bits when `path` is not a directory).
    pub fn add_path_beneath(&self, path: &Path, allowed_access: u64) -> Result<(), i32> {
        let is_dir = std::fs::metadata(path)
            .map(|m| m.is_dir())
            .map_err(|e| errno::from_io_error(&e))?;
        let mut mask = allowed_access & self.handled_access_fs;
        if !is_dir {
            mask &= LANDLOCK_FILE_ONLY_RIGHTS;
        }
        if mask == 0 {
            return Ok(());
        }

        let c_path = CString::new(path.as_os_str().as_bytes()).map_err(|_| EINVAL)?;
        // SAFETY: `c_path` is a valid NUL-terminated C string; `O_PATH | O_CLOEXEC`
        // opens a path-only descriptor without reading/executing the file.
        let parent_fd = unsafe { open(c_path.as_ptr(), O_PATH | O_CLOEXEC) };
        if parent_fd < 0 {
            return Err(last_errno());
        }

        let rule = RawLandlockPathBeneathAttr {
            allowed_access: mask,
            parent_fd,
        };
        // SAFETY: `self.fd` is an open Landlock ruleset fd and `rule` matches the packed
        // 12-byte kernel `struct landlock_path_beneath_attr`.
        let rc = unsafe {
            syscall(
                SYS_LANDLOCK_ADD_RULE as i64,
                i64::from(self.fd),
                u64::from(LANDLOCK_RULE_PATH_BENEATH),
                &rule as *const RawLandlockPathBeneathAttr,
                0u64,
            )
        };
        let err = if rc < 0 { Some(last_errno()) } else { None };
        // SAFETY: `parent_fd` was opened above and is not used after closing.
        unsafe {
            close(parent_fd);
        }
        if let Some(e) = err {
            Err(e)
        } else {
            Ok(())
        }
    }

    /// Irrevocably enforce this Landlock ruleset across all threads of the current
    /// host process (using `LANDLOCK_RESTRICT_SELF_TSYNC` when supported, falling
    /// back to current-thread restriction on older kernels).
    pub fn restrict_self(self) -> Result<(), i32> {
        apply_no_new_privs()?;
        const LANDLOCK_RESTRICT_SELF_TSYNC: u64 = 1 << 3;
        // SAFETY: `self.fd` is a valid Landlock ruleset fd and `PR_SET_NO_NEW_PRIVS`
        // was just confirmed active.
        let rc = unsafe {
            syscall(
                SYS_LANDLOCK_RESTRICT_SELF as i64,
                i64::from(self.fd),
                LANDLOCK_RESTRICT_SELF_TSYNC,
            )
        };
        if rc == 0 {
            return Ok(());
        }
        let err = last_errno();
        if err != EINVAL {
            return Err(err);
        }
        // SAFETY: `self.fd` is a valid Landlock ruleset fd and `PR_SET_NO_NEW_PRIVS` is active.
        let rc2 = unsafe {
            syscall(
                SYS_LANDLOCK_RESTRICT_SELF as i64,
                i64::from(self.fd),
                0u64,
            )
        };
        if rc2 == 0 {
            Ok(())
        } else {
            Err(last_errno())
        }
    }
}

#[cfg(target_os = "linux")]
impl Drop for LandlockRuleset {
    fn drop(&mut self) {
        if self.fd >= 0 {
            // SAFETY: `self.fd` is exclusively owned by this `LandlockRuleset`.
            unsafe {
                close(self.fd);
            }
            self.fd = -1;
        }
    }
}

/// Non-Linux stub for `LandlockRuleset` returning `ENOSYS`.
#[cfg(not(target_os = "linux"))]
pub struct LandlockRuleset;

#[cfg(not(target_os = "linux"))]
impl LandlockRuleset {
    pub fn new(_handled_access_fs: u64) -> Result<Self, i32> {
        let _ = (
            LANDLOCK_ACCESS_FS_EXECUTE,
            LANDLOCK_ACCESS_FS_WRITE_FILE,
            LANDLOCK_ACCESS_FS_READ_FILE,
            LANDLOCK_ACCESS_FS_TRUNCATE,
            LANDLOCK_ACCESS_FS_IOCTL_DEV,
        );
        Err(ENOSYS)
    }

    pub fn abi_version(&self) -> u32 {
        0
    }

    pub fn add_path_beneath(&self, _path: &Path, _allowed_access: u64) -> Result<(), i32> {
        Err(ENOSYS)
    }

    pub fn restrict_self(self) -> Result<(), i32> {
        Err(ENOSYS)
    }
}

// Classic BPF constants for seccomp-bpf on Linux x86_64.
const BPF_LD: u16 = 0x00;
const BPF_W: u16 = 0x00;
const BPF_ABS: u16 = 0x20;
const BPF_ALU: u16 = 0x04;
const BPF_AND: u16 = 0x50;
const BPF_JMP: u16 = 0x05;
const BPF_JEQ: u16 = 0x10;
const BPF_JSET: u16 = 0x40;
const BPF_K: u16 = 0x00;
const BPF_RET: u16 = 0x06;

#[cfg(not(all(target_os = "linux", target_arch = "aarch64")))]
const AUDIT_ARCH_NATIVE: u32 = 0xC000_003E; // AUDIT_ARCH_X86_64
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
const AUDIT_ARCH_NATIVE: u32 = 0xC000_00B7; // AUDIT_ARCH_AARCH64
const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
const SECCOMP_RET_ALLOW: u32 = 0x7FFF_0000;

const OFFSET_NR: u32 = 0;
const OFFSET_ARCH: u32 = 4;
const OFFSET_ARG0_LO: u32 = 16;
const OFFSET_ARG0_HI: u32 = 20;
const OFFSET_ARG1_LO: u32 = 24;
const OFFSET_ARG2_LO: u32 = 32;
const OFFSET_ARG4_LO: u32 = 48;
const OFFSET_ARG4_HI: u32 = 52;

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct SockFilter {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

#[cfg(target_os = "linux")]
#[repr(C)]
struct SockFprog {
    len: u16,
    filter: *const SockFilter,
}

/// Safe builder for Linux seccomp-bpf filters on x86_64.
#[derive(Debug, Clone)]
pub struct SeccompFilter {
    insns: Vec<SockFilter>,
}

impl SeccompFilter {
    fn arch_prologue() -> Vec<SockFilter> {
        vec![
            // A = seccomp_data.arch
            SockFilter {
                code: BPF_LD | BPF_W | BPF_ABS,
                jt: 0,
                jf: 0,
                k: OFFSET_ARCH,
            },
            // if A == AUDIT_ARCH_NATIVE skip kill
            SockFilter {
                code: BPF_JMP | BPF_JEQ | BPF_K,
                jt: 1,
                jf: 0,
                k: AUDIT_ARCH_NATIVE,
            },
            SockFilter {
                code: BPF_RET | BPF_K,
                jt: 0,
                jf: 0,
                k: SECCOMP_RET_KILL_PROCESS,
            },
            // A = seccomp_data.nr
            SockFilter {
                code: BPF_LD | BPF_W | BPF_ABS,
                jt: 0,
                jf: 0,
                k: OFFSET_NR,
            },
        ]
    }

    /// Build a seccomp-bpf filter that returns `errno_val` for every syscall in
    /// `denied` and allows all others (used to stack monotonic denials).
    pub fn denylist(denied: &[u32], errno_val: u16) -> Self {
        let mut insns = Self::arch_prologue();
        let ret_deny = SECCOMP_RET_ERRNO | u32::from(errno_val);
        for &nr in denied {
            // If match, jump to deny instruction (next insn); else skip it.
            insns.push(SockFilter {
                code: BPF_JMP | BPF_JEQ | BPF_K,
                jt: 0,
                jf: 1,
                k: nr,
            });
            insns.push(SockFilter {
                code: BPF_RET | BPF_K,
                jt: 0,
                jf: 0,
                k: ret_deny,
            });
        }
        insns.push(SockFilter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ALLOW,
        });
        Self { insns }
    }

    /// Build a strict allowlist seccomp-bpf filter: only syscalls in `allowed`
    /// succeed; all other syscalls return `default_errno`.
    pub fn allowlist(allowed: &[u32], default_errno: u16) -> Self {
        let mut insns = Self::arch_prologue();
        for &nr in allowed {
            insns.push(SockFilter {
                code: BPF_JMP | BPF_JEQ | BPF_K,
                jt: 0,
                jf: 1,
                k: nr,
            });
            insns.push(SockFilter {
                code: BPF_RET | BPF_K,
                jt: 0,
                jf: 0,
                k: SECCOMP_RET_ALLOW,
            });
        }
        insns.push(SockFilter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ERRNO | u32::from(default_errno),
        });
        Self { insns }
    }

    /// Build a seccomp-bpf filter denying all host network creation/addressing while
    /// preserving already-open connected `AF_UNIX` IPC streams (`sendto`/`recvfrom` with
    /// `addr == NULL`, which Rust's `UnixStream::{read,write}` emits on Linux) and anonymous
    /// local `socketpair(AF_UNIX, ...)`.
    pub fn deny_network(errno_val: u16) -> Self {
        let mut insns = Self::arch_prologue();
        let ret_deny = SECCOMP_RET_ERRNO | u32::from(errno_val);
        let unconditional_deny = [
            syscall::SYS_SOCKET as u32,
            syscall::SYS_CONNECT as u32,
            syscall::SYS_BIND as u32,
            syscall::SYS_LISTEN as u32,
            syscall::SYS_ACCEPT as u32,
            syscall::SYS_ACCEPT4 as u32,
        ];
        for nr in unconditional_deny {
            insns.push(SockFilter {
                code: BPF_JMP | BPF_JEQ | BPF_K,
                jt: 0,
                jf: 1,
                k: nr,
            });
            insns.push(SockFilter {
                code: BPF_RET | BPF_K,
                jt: 0,
                jf: 0,
                k: ret_deny,
            });
        }
        // `socketpair`: allow only `domain == AF_UNIX (1)`.
        insns.extend_from_slice(&[
            SockFilter {
                code: BPF_JMP | BPF_JEQ | BPF_K,
                jt: 0,
                jf: 6,
                k: syscall::SYS_SOCKETPAIR as u32,
            },
            SockFilter {
                code: BPF_LD | BPF_W | BPF_ABS,
                jt: 0,
                jf: 0,
                k: OFFSET_ARG0_LO,
            },
            SockFilter {
                code: BPF_JMP | BPF_JEQ | BPF_K,
                jt: 0,
                jf: 3,
                k: u32::from(syscall::AF_UNIX),
            },
            SockFilter {
                code: BPF_LD | BPF_W | BPF_ABS,
                jt: 0,
                jf: 0,
                k: OFFSET_ARG0_HI,
            },
            SockFilter {
                code: BPF_JMP | BPF_JEQ | BPF_K,
                jt: 0,
                jf: 1,
                k: 0,
            },
            SockFilter {
                code: BPF_RET | BPF_K,
                jt: 0,
                jf: 0,
                k: SECCOMP_RET_ALLOW,
            },
            SockFilter {
                code: BPF_RET | BPF_K,
                jt: 0,
                jf: 0,
                k: ret_deny,
            },
            // `sendto` / `recvfrom`: allow only when `addr` (`args[4]`) is NULL.
            SockFilter {
                code: BPF_JMP | BPF_JEQ | BPF_K,
                jt: 1,
                jf: 0,
                k: syscall::SYS_SENDTO as u32,
            },
            SockFilter {
                code: BPF_JMP | BPF_JEQ | BPF_K,
                jt: 0,
                jf: 6,
                k: syscall::SYS_RECVFROM as u32,
            },
            SockFilter {
                code: BPF_LD | BPF_W | BPF_ABS,
                jt: 0,
                jf: 0,
                k: OFFSET_ARG4_LO,
            },
            SockFilter {
                code: BPF_JMP | BPF_JEQ | BPF_K,
                jt: 0,
                jf: 3,
                k: 0,
            },
            SockFilter {
                code: BPF_LD | BPF_W | BPF_ABS,
                jt: 0,
                jf: 0,
                k: OFFSET_ARG4_HI,
            },
            SockFilter {
                code: BPF_JMP | BPF_JEQ | BPF_K,
                jt: 0,
                jf: 1,
                k: 0,
            },
            SockFilter {
                code: BPF_RET | BPF_K,
                jt: 0,
                jf: 0,
                k: SECCOMP_RET_ALLOW,
            },
            SockFilter {
                code: BPF_RET | BPF_K,
                jt: 0,
                jf: 0,
                k: ret_deny,
            },
            SockFilter {
                code: BPF_RET | BPF_K,
                jt: 0,
                jf: 0,
                k: SECCOMP_RET_ALLOW,
            },
        ]);
        Self { insns }
    }

    /// Build a seccomp-bpf filter denying filesystem write/mutation syscalls,
    /// including `openat`/`open` calls carrying write/create/truncate flags.
    ///
    /// Returns `ENOSYS` for `SYS_openat2` (classic seccomp-bpf cannot inspect
    /// `struct open_how` behind a user-space pointer) so Tier 1
    /// `hypercage_sys::fs::open_beneath_root` transparently falls back to
    /// `SYS_openat(..., O_NOFOLLOW)` where the write-flag rule below enforces
    /// read-only confinement in the kernel.
    pub fn deny_fs_writes(errno_val: u16) -> Self {
        let mut insns = Self::arch_prologue();
        let ret_deny = SECCOMP_RET_ERRNO | u32::from(errno_val);
        let ret_enosys = SECCOMP_RET_ERRNO | (ENOSYS as u32);
        let write_flags = (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC) as u32;

        // `openat2` (nr=437): return `ENOSYS` so `open_beneath_root` falls back to
        // `openat`, which is inspected by the write-flag rule immediately below.
        insns.push(SockFilter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 0,
            jf: 1,
            k: syscall::SYS_OPENAT2 as u32,
        });
        insns.push(SockFilter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: ret_enosys,
        });

        #[cfg(not(all(target_os = "linux", target_arch = "aarch64")))]
        let sys_openat = syscall::SYS_OPENAT as u32;
        #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
        let sys_openat: u32 = 56; // aarch64 __NR_openat

        // Check `openat`: arg2 is flags.
        insns.push(SockFilter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 0,
            jf: 4,
            k: sys_openat,
        });
        insns.push(SockFilter {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: OFFSET_ARG2_LO,
        });
        insns.push(SockFilter {
            code: BPF_JMP | BPF_JSET | BPF_K,
            jt: 0,
            jf: 1,
            k: write_flags,
        });
        insns.push(SockFilter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: ret_deny,
        });
        insns.push(SockFilter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ALLOW,
        });

        // Check legacy `open` (nr=2 on x86_64; absent on aarch64 Linux): arg1 is flags.
        #[cfg(not(all(target_os = "linux", target_arch = "aarch64")))]
        {
            insns.push(SockFilter {
                code: BPF_JMP | BPF_JEQ | BPF_K,
                jt: 0,
                jf: 4,
                k: syscall::SYS_OPEN as u32,
            });
            insns.push(SockFilter {
                code: BPF_LD | BPF_W | BPF_ABS,
                jt: 0,
                jf: 0,
                k: OFFSET_ARG1_LO,
            });
            insns.push(SockFilter {
                code: BPF_JMP | BPF_JSET | BPF_K,
                jt: 0,
                jf: 1,
                k: write_flags,
            });
            insns.push(SockFilter {
                code: BPF_RET | BPF_K,
                jt: 0,
                jf: 0,
                k: ret_deny,
            });
            insns.push(SockFilter {
                code: BPF_RET | BPF_K,
                jt: 0,
                jf: 0,
                k: SECCOMP_RET_ALLOW,
            });
        }

        #[cfg(not(all(target_os = "linux", target_arch = "aarch64")))]
        let denied_mutations: &[u32] = &[
            syscall::SYS_CREAT as u32,
            syscall::SYS_MKDIR as u32,
            syscall::SYS_MKDIRAT as u32,
            syscall::SYS_MKNOD as u32,
            syscall::SYS_MKNODAT as u32,
            syscall::SYS_RMDIR as u32,
            syscall::SYS_UNLINK as u32,
            syscall::SYS_UNLINKAT as u32,
            syscall::SYS_RENAME as u32,
            syscall::SYS_RENAMEAT as u32,
            syscall::SYS_RENAMEAT2 as u32,
            syscall::SYS_TRUNCATE as u32,
            syscall::SYS_FTRUNCATE as u32,
            syscall::SYS_FALLOCATE as u32,
            syscall::SYS_CHMOD as u32,
            syscall::SYS_FCHMOD as u32,
            syscall::SYS_FCHMODAT as u32,
            syscall::SYS_FCHMODAT2 as u32,
            syscall::SYS_CHOWN as u32,
            syscall::SYS_FCHOWN as u32,
            syscall::SYS_LCHOWN as u32,
            syscall::SYS_FCHOWNAT as u32,
            syscall::SYS_SYMLINK as u32,
            syscall::SYS_SYMLINKAT as u32,
            syscall::SYS_LINK as u32,
            syscall::SYS_LINKAT as u32,
            syscall::SYS_UTIME as u32,
            syscall::SYS_UTIMES as u32,
            syscall::SYS_FUTIMESAT as u32,
            syscall::SYS_UTIMENSAT as u32,
            syscall::SYS_SETXATTR as u32,
            syscall::SYS_LSETXATTR as u32,
            syscall::SYS_FSETXATTR as u32,
            syscall::SYS_REMOVEXATTR as u32,
            syscall::SYS_LREMOVEXATTR as u32,
            syscall::SYS_FREMOVEXATTR as u32,
            syscall::SYS_COPY_FILE_RANGE as u32,
            syscall::SYS_IO_URING_SETUP as u32,
            syscall::SYS_IO_URING_ENTER as u32,
            syscall::SYS_IO_URING_REGISTER as u32,
        ];
        #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
        let denied_mutations: &[u32] = &[
            34,  // mkdirat
            33,  // mknodat
            35,  // unlinkat
            38,  // renameat
            276, // renameat2
            45,  // truncate
            46,  // ftruncate
            47,  // fallocate
            52,  // fchmod
            53,  // fchmodat
            452, // fchmodat2
            55,  // fchown
            54,  // fchownat
            36,  // symlinkat
            37,  // linkat
            88,  // utimensat
            5,   // setxattr
            6,   // lsetxattr
            7,   // fsetxattr
            14,  // removexattr
            15,  // lremovexattr
            16,  // fremovexattr
            285, // copy_file_range
            425, // io_uring_setup
            426, // io_uring_enter
            427, // io_uring_register
        ];
        for &nr in denied_mutations {
            insns.push(SockFilter {
                code: BPF_JMP | BPF_JEQ | BPF_K,
                jt: 0,
                jf: 1,
                k: nr,
            });
            insns.push(SockFilter {
                code: BPF_RET | BPF_K,
                jt: 0,
                jf: 0,
                k: ret_deny,
            });
        }

        insns.push(SockFilter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ALLOW,
        });
        Self { insns }
    }

    /// Minimal outer VMM allowlist for `--seccomp-vmm` self-hardening.
    ///
    /// Permits KVM vCPU execution, peer vCPU thread creation (`clone`/`clone3`),
    /// anonymous `socketpair(AF_UNIX, ...)` for cross-`fork` guest pipes,
    /// Landlock-confined `JailedFs` file operations, and child-reaping pipes while
    /// irrevocably blocking all host networking (`socket`/`connect`/`bind`/etc. and
    /// non-`AF_UNIX` `socketpair`), host `execve`/`execveat`, `ptrace`, `bpf`,
    /// `io_uring_setup`, `userfaultfd`, `mount`, `chroot`, and privilege-changing
    /// syscalls with `EPERM`.
    pub fn vmm_baseline_allowlist() -> Self {
        Self::vmm_baseline_allowlist_with_portals(false)
    }

    /// Outer host VMM seccomp-bpf allowlist with optional `AF_UNIX`-only host portal
    /// support (enabled ONLY when `--allow-vulkan-unsafe`, `--allow-wayland`, `--allow-audio`,
    /// or `--allow-dbus` is explicitly granted; `AF_INET`/`AF_INET6`/`execve`/`ptrace` stay denied).
    pub fn vmm_baseline_allowlist_with_portals(allow_unix_portals: bool) -> Self {
        let mut allowed = vec![
            syscall::SYS_READ as u32,
            syscall::SYS_WRITE as u32,
            syscall::SYS_OPEN as u32,
            syscall::SYS_CLOSE as u32,
            syscall::SYS_STAT as u32,
            syscall::SYS_FSTAT as u32,
            syscall::SYS_LSTAT as u32,
            syscall::SYS_POLL as u32,
            syscall::SYS_LSEEK as u32,
            syscall::SYS_MMAP as u32,
            syscall::SYS_MPROTECT as u32,
            syscall::SYS_MUNMAP as u32,
            syscall::SYS_BRK as u32,
            syscall::SYS_RT_SIGACTION as u32,
            syscall::SYS_RT_SIGPROCMASK as u32,
            syscall::SYS_RT_SIGRETURN as u32,
            syscall::SYS_IOCTL as u32,
            syscall::SYS_PREAD64 as u32,
            syscall::SYS_PWRITE64 as u32,
            syscall::SYS_READV as u32,
            syscall::SYS_WRITEV as u32,
            syscall::SYS_SCHED_YIELD as u32,
            syscall::SYS_MREMAP as u32,
            syscall::SYS_MADVISE as u32,
            syscall::SYS_DUP as u32,
            syscall::SYS_DUP2 as u32,
            syscall::SYS_NANOSLEEP as u32,
            syscall::SYS_GETPID as u32,
            syscall::SYS_CLONE as u32,
            syscall::SYS_EXIT as u32,
            syscall::SYS_WAIT4 as u32,
            syscall::SYS_FCNTL as u32,
            syscall::SYS_FLOCK as u32,
            syscall::SYS_FSYNC as u32,
            syscall::SYS_FDATASYNC as u32,
            syscall::SYS_TRUNCATE as u32,
            syscall::SYS_FTRUNCATE as u32,
            syscall::SYS_GETCWD as u32,
            syscall::SYS_RENAME as u32,
            syscall::SYS_MKDIR as u32,
            syscall::SYS_RMDIR as u32,
            syscall::SYS_LINK as u32,
            syscall::SYS_UNLINK as u32,
            syscall::SYS_SYMLINK as u32,
            syscall::SYS_READLINK as u32,
            syscall::SYS_CHMOD as u32,
            syscall::SYS_FCHMOD as u32,
            syscall::SYS_CAPGET as u32,
            syscall::SYS_CAPSET as u32,
            syscall::SYS_SIGALTSTACK as u32,
            syscall::SYS_STATFS as u32,
            syscall::SYS_FSTATFS as u32,
            syscall::SYS_PRCTL as u32,
            syscall::SYS_GETTID as u32,
            syscall::SYS_FUTEX as u32,
            syscall::SYS_SCHED_GETAFFINITY as u32,
            syscall::SYS_GETDENTS64 as u32,
            syscall::SYS_CLOCK_GETTIME as u32,
            syscall::SYS_CLOCK_NANOSLEEP as u32,
            syscall::SYS_EXIT_GROUP as u32,
            syscall::SYS_TGKILL as u32,
            syscall::SYS_OPENAT as u32,
            syscall::SYS_MKDIRAT as u32,
            syscall::SYS_NEWFSTATAT as u32,
            syscall::SYS_UNLINKAT as u32,
            syscall::SYS_RENAMEAT as u32,
            syscall::SYS_LINKAT as u32,
            syscall::SYS_SYMLINKAT as u32,
            syscall::SYS_READLINKAT as u32,
            syscall::SYS_FCHMODAT as u32,
            syscall::SYS_PPOLL as u32,
            syscall::SYS_SET_ROBUST_LIST as u32,
            syscall::SYS_UTIMENSAT as u32,
            syscall::SYS_DUP3 as u32,
            syscall::SYS_PIPE2 as u32,
            syscall::SYS_EPOLL_CREATE1 as u32,
            syscall::SYS_EPOLL_CTL as u32,
            syscall::SYS_EPOLL_WAIT as u32,
            syscall::SYS_EVENTFD2 as u32,
            syscall::SYS_MEMFD_CREATE as u32,
            syscall::SYS_PRLIMIT64 as u32,
            syscall::SYS_RENAMEAT2 as u32,
            syscall::SYS_SECCOMP as u32,
            syscall::SYS_GETRANDOM as u32,
            syscall::SYS_STATX as u32,
            syscall::SYS_RSEQ as u32,
            syscall::SYS_CLONE3 as u32,
            syscall::SYS_OPENAT2 as u32,
            syscall::SYS_LANDLOCK_CREATE_RULESET as u32,
            syscall::SYS_LANDLOCK_ADD_RULE as u32,
            syscall::SYS_LANDLOCK_RESTRICT_SELF as u32,
        ];
        if allow_unix_portals {
            allowed.extend_from_slice(&[
                syscall::SYS_CONNECT as u32,
                syscall::SYS_BIND as u32,
                syscall::SYS_LISTEN as u32,
                syscall::SYS_ACCEPT as u32,
                syscall::SYS_ACCEPT4 as u32,
                syscall::SYS_SENDMSG as u32,
                syscall::SYS_RECVMSG as u32,
                syscall::SYS_SETSOCKOPT as u32,
                syscall::SYS_GETSOCKOPT as u32,
                syscall::SYS_SHUTDOWN as u32,
            ]);
        }
        let mut filter = Self::allowlist(&allowed, EPERM as u16);
        // Replace the trailing default-deny RET with strict checks for:
        // 1. Anonymous `socketpair(AF_UNIX, ...)` (for cross-fork guest pipes),
        // 2. Connected-only `sendto`/`recvfrom` with `addr == NULL` (used by Rust's
        //    `UnixStream::read`/`write` on those anonymous pairs; unconnected datagram
        //    sends with a non-NULL destination remain denied with `EPERM`), and
        // 3. `mknodat` restricted strictly to named pipes (`(mode & S_IFMT) == S_IFIFO`,
        //    blocking all character/block device node creation with `EPERM`).
        let deny_ret = filter.insns.pop().unwrap();
        if allow_unix_portals {
            // If nr == SYS_SOCKET: allow strictly AF_UNIX (1) for host portal IPC,
            // returning EPERM immediately for AF_INET/AF_INET6/AF_NETLINK/etc.
            filter.insns.extend_from_slice(&[
                SockFilter {
                    code: BPF_JMP | BPF_JEQ | BPF_K,
                    jt: 0,
                    jf: 6,
                    k: syscall::SYS_SOCKET as u32,
                },
                SockFilter {
                    code: BPF_LD | BPF_W | BPF_ABS,
                    jt: 0,
                    jf: 0,
                    k: OFFSET_ARG0_LO,
                },
                SockFilter {
                    code: BPF_JMP | BPF_JEQ | BPF_K,
                    jt: 0,
                    jf: 3,
                    k: u32::from(syscall::AF_UNIX),
                },
                SockFilter {
                    code: BPF_LD | BPF_W | BPF_ABS,
                    jt: 0,
                    jf: 0,
                    k: OFFSET_ARG0_HI,
                },
                SockFilter {
                    code: BPF_JMP | BPF_JEQ | BPF_K,
                    jt: 0,
                    jf: 1,
                    k: 0,
                },
                SockFilter {
                    code: BPF_RET | BPF_K,
                    jt: 0,
                    jf: 0,
                    k: SECCOMP_RET_ALLOW,
                },
                deny_ret,
            ]);
        }
        filter.insns.extend_from_slice(&[
            // [0] if nr != SYS_SOCKETPAIR -> [6]
            SockFilter {
                code: BPF_JMP | BPF_JEQ | BPF_K,
                jt: 0,
                jf: 5,
                k: syscall::SYS_SOCKETPAIR as u32,
            },
            // [1] A = args[0] lo
            SockFilter {
                code: BPF_LD | BPF_W | BPF_ABS,
                jt: 0,
                jf: 0,
                k: OFFSET_ARG0_LO,
            },
            // [2] if A != AF_UNIX (1) -> [18] deny
            SockFilter {
                code: BPF_JMP | BPF_JEQ | BPF_K,
                jt: 0,
                jf: 15,
                k: u32::from(syscall::AF_UNIX),
            },
            // [3] A = args[0] hi
            SockFilter {
                code: BPF_LD | BPF_W | BPF_ABS,
                jt: 0,
                jf: 0,
                k: OFFSET_ARG0_HI,
            },
            // [4] if A != 0 -> [18] deny
            SockFilter {
                code: BPF_JMP | BPF_JEQ | BPF_K,
                jt: 0,
                jf: 13,
                k: 0,
            },
            // [5] ALLOW
            SockFilter {
                code: BPF_RET | BPF_K,
                jt: 0,
                jf: 0,
                k: SECCOMP_RET_ALLOW,
            },
            // [6] if nr == SYS_SENDTO -> [8], else -> [7]
            SockFilter {
                code: BPF_JMP | BPF_JEQ | BPF_K,
                jt: 1,
                jf: 0,
                k: syscall::SYS_SENDTO as u32,
            },
            // [7] if nr == SYS_RECVFROM -> [8], else -> [13]
            SockFilter {
                code: BPF_JMP | BPF_JEQ | BPF_K,
                jt: 0,
                jf: 5,
                k: syscall::SYS_RECVFROM as u32,
            },
            // [8] A = args[4] lo (dest_addr / src_addr)
            SockFilter {
                code: BPF_LD | BPF_W | BPF_ABS,
                jt: 0,
                jf: 0,
                k: OFFSET_ARG4_LO,
            },
            // [9] if A != 0 -> [18] deny
            SockFilter {
                code: BPF_JMP | BPF_JEQ | BPF_K,
                jt: 0,
                jf: 8,
                k: 0,
            },
            // [10] A = args[4] hi
            SockFilter {
                code: BPF_LD | BPF_W | BPF_ABS,
                jt: 0,
                jf: 0,
                k: OFFSET_ARG4_HI,
            },
            // [11] if A != 0 -> [18] deny
            SockFilter {
                code: BPF_JMP | BPF_JEQ | BPF_K,
                jt: 0,
                jf: 6,
                k: 0,
            },
            // [12] ALLOW
            SockFilter {
                code: BPF_RET | BPF_K,
                jt: 0,
                jf: 0,
                k: SECCOMP_RET_ALLOW,
            },
            // [13] if nr != SYS_MKNODAT -> [18] deny
            SockFilter {
                code: BPF_JMP | BPF_JEQ | BPF_K,
                jt: 0,
                jf: 4,
                k: syscall::SYS_MKNODAT as u32,
            },
            // [14] A = args[2] lo (mode)
            SockFilter {
                code: BPF_LD | BPF_W | BPF_ABS,
                jt: 0,
                jf: 0,
                k: OFFSET_ARG2_LO,
            },
            // [15] A &= S_IFMT
            SockFilter {
                code: BPF_ALU | BPF_AND | BPF_K,
                jt: 0,
                jf: 0,
                k: S_IFMT,
            },
            // [16] if A != S_IFIFO -> [18] deny
            SockFilter {
                code: BPF_JMP | BPF_JEQ | BPF_K,
                jt: 0,
                jf: 1,
                k: S_IFIFO,
            },
            // [17] ALLOW
            SockFilter {
                code: BPF_RET | BPF_K,
                jt: 0,
                jf: 0,
                k: SECCOMP_RET_ALLOW,
            },
            // [18] DENY (EPERM)
            deny_ret,
        ]);
        filter
    }

    /// Strict compute + KVM + already-open FD I/O allowlist (no `openat`, `socket`, `execve`).
    pub fn strict_compute_allowlist() -> Self {
        Self::allowlist(
            &[
                syscall::SYS_READ as u32,
                syscall::SYS_WRITE as u32,
                syscall::SYS_WRITEV as u32,
                syscall::SYS_CLOSE as u32,
                syscall::SYS_IOCTL as u32,
                syscall::SYS_MMAP as u32,
                syscall::SYS_MPROTECT as u32,
                syscall::SYS_MUNMAP as u32,
                syscall::SYS_BRK as u32,
                syscall::SYS_RT_SIGRETURN as u32,
                syscall::SYS_SIGALTSTACK as u32,
                syscall::SYS_SCHED_YIELD as u32,
                syscall::SYS_FUTEX as u32,
                syscall::SYS_CLOCK_GETTIME as u32,
                syscall::SYS_GETRANDOM as u32,
                syscall::SYS_GETPID as u32,
                syscall::SYS_GETTID as u32,
                syscall::SYS_PRCTL as u32,
                syscall::SYS_EXIT as u32,
                syscall::SYS_EXIT_GROUP as u32,
            ],
            EPERM as u16,
        )
    }

    /// Irrevocably install this BPF filter across all threads of the current host
    /// process via `seccomp(SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC)`.
    pub fn install(&self) -> Result<(), i32> {
        const BPF_MAXINSNS: usize = 4096;
        if self.insns.is_empty() || self.insns.len() > BPF_MAXINSNS {
            return Err(EINVAL);
        }
        #[cfg(target_os = "linux")]
        {
            apply_no_new_privs()?;
            let prog = SockFprog {
                len: self.insns.len() as u16,
                filter: self.insns.as_ptr(),
            };
            const SECCOMP_FILTER_FLAG_TSYNC: u64 = 1 << 0;
            // SAFETY: `prog` points to `self.insns` which stays alive for the syscall duration,
            // and `PR_SET_NO_NEW_PRIVS` was enabled immediately before installation.
            let rc = unsafe {
                syscall(
                    SYS_SECCOMP as i64,
                    SECCOMP_SET_MODE_FILTER,
                    SECCOMP_FILTER_FLAG_TSYNC,
                    &prog as *const SockFprog,
                )
            };
            if rc == 0 {
                Ok(())
            } else {
                Err(last_errno())
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            Err(ENOSYS)
        }
    }
}

#[derive(Debug, Clone)]
struct SeatbeltRatchetState {
    desired_policy: SeatbeltPolicy,
    applied_policy: Option<SeatbeltPolicy>,
    staged: bool,
    dirty: bool,
}

/// Live host implementation of `PrivilegeRatchet` enforcing every guest privilege drop
/// irrevocably on the outer HyperCage VMM process via Linux LSMs/seccomp (`TSYNC`)
/// or macOS Seatbelt (single-commit staged startup + deferred tightening tracking).
#[derive(Debug, Clone)]
pub struct HostPrivilegeRatchet {
    state: std::sync::Arc<std::sync::Mutex<RatchetSnapshot>>,
    seatbelt: std::sync::Arc<std::sync::Mutex<SeatbeltRatchetState>>,
}

impl Default for HostPrivilegeRatchet {
    fn default() -> Self {
        Self::new()
    }
}

impl HostPrivilegeRatchet {
    fn default_seatbelt_policy() -> SeatbeltPolicy {
        let mut pol = SeatbeltPolicy::vmm_baseline(false);
        pol.self_fork_exe = std::env::current_exe()
            .ok()
            .and_then(|p| std::fs::canonicalize(&p).ok().or(Some(p)));
        pol
    }

    pub fn new() -> Self {
        Self {
            state: std::sync::Arc::new(std::sync::Mutex::new(RatchetSnapshot::default())),
            seatbelt: std::sync::Arc::new(std::sync::Mutex::new(SeatbeltRatchetState {
                desired_policy: Self::default_seatbelt_policy(),
                applied_policy: None,
                staged: false,
                dirty: false,
            })),
        }
    }

    /// Create a ratchet in staged initial-policy mode: startup confinement calls
    /// accumulate into one combined `SeatbeltPolicy` on macOS and invoke
    /// `sandbox_init_with_parameters` once when `commit_initial_policy()` runs.
    pub fn new_staged() -> Self {
        Self {
            state: std::sync::Arc::new(std::sync::Mutex::new(RatchetSnapshot::default())),
            seatbelt: std::sync::Arc::new(std::sync::Mutex::new(SeatbeltRatchetState {
                desired_policy: Self::default_seatbelt_policy(),
                applied_policy: None,
                staged: true,
                dirty: false,
            })),
        }
    }

    /// Construct a live host ratchet pre-populated with a propagated `SeatbeltPolicy`
    /// (for example in a Darwin `posix_spawn("--fork-child")` worker).
    pub fn from_seatbelt_policy(policy: SeatbeltPolicy) -> Self {
        Self {
            state: std::sync::Arc::new(std::sync::Mutex::new(RatchetSnapshot::default())),
            seatbelt: std::sync::Arc::new(std::sync::Mutex::new(SeatbeltRatchetState {
                desired_policy: policy,
                applied_policy: None,
                staged: false,
                dirty: false,
            })),
        }
    }

    /// Export a snapshot of the current desired `SeatbeltPolicy`.
    pub fn export_seatbelt_policy(&self) -> SeatbeltPolicy {
        self.seatbelt.lock().unwrap().desired_policy.clone()
    }

    /// Compile the current desired `SeatbeltPolicy` into an SBPL v1 profile without
    /// installing it (useful for auditing and cross-platform unit tests).
    pub fn build_desired_seatbelt_profile(&self) -> Result<SeatbeltProfile, i32> {
        self.seatbelt.lock().unwrap().desired_policy.build_profile()
    }

    #[cfg(target_os = "macos")]
    fn apply_seatbelt_now(&self, sb: &mut SeatbeltRatchetState) -> Result<(), i32> {
        let profile = sb.desired_policy.build_profile()?;
        match profile.apply_report()? {
            seatbelt::SeatbeltApplyOutcome::Applied => {
                sb.applied_policy = Some(sb.desired_policy.clone());
                sb.dirty = false;
                Ok(())
            }
            seatbelt::SeatbeltApplyOutcome::AlreadySandboxedDeferred => {
                if sb.applied_policy.as_ref() != Some(&sb.desired_policy) {
                    self.state.lock().unwrap().deferred_tighten_count += 1;
                }
                sb.dirty = false;
                Ok(())
            }
        }
    }

    /// Install the outer VMM baseline seccomp-bpf allowlist (`--seccomp-vmm`) on Linux
    /// or Seatbelt SBPL v1 baseline profile on macOS.
    pub fn harden_vmm_baseline(&mut self) -> Result<(), i32> {
        <Self as PrivilegeRatchet>::harden_vmm_baseline_with_portals(self, false)
    }

    /// Install the outer VMM seccomp-bpf allowlist (Linux) or Seatbelt profile (macOS),
    /// optionally permitting `AF_UNIX`-only host portal sockets when explicitly requested
    /// (`--allow-vulkan-unsafe`, etc.).
    pub fn harden_vmm_baseline_with_portals(&mut self, allow_unix_portals: bool) -> Result<(), i32> {
        <Self as PrivilegeRatchet>::harden_vmm_baseline_with_portals(self, allow_unix_portals)
    }
}

impl PrivilegeRatchet for HostPrivilegeRatchet {
    fn begin_initial_policy_staging(&mut self) {
        let mut sb = self.seatbelt.lock().unwrap();
        if sb.applied_policy.is_none() {
            sb.staged = true;
        }
    }

    fn add_unix_socket_connect_paths(&mut self, paths: &[std::path::PathBuf]) {
        let mut sb = self.seatbelt.lock().unwrap();
        for p in paths {
            sb.desired_policy.allow_unix_socket_connect_path(p.clone());
        }
    }

    fn add_unix_socket_bind_dirs(&mut self, dirs: &[std::path::PathBuf]) {
        let mut sb = self.seatbelt.lock().unwrap();
        for d in dirs {
            sb.desired_policy.allow_unix_socket_bind_dir(d.clone());
        }
    }

    fn harden_vmm_baseline_with_portals(&mut self, allow_unix_portals: bool) -> Result<(), i32> {
        {
            let mut sb = self.seatbelt.lock().unwrap();
            sb.desired_policy.deny_exec();
            let has_scoped = !sb.desired_policy.unix_socket_connect_paths.is_empty()
                || !sb.desired_policy.unix_socket_bind_dirs.is_empty();
            if allow_unix_portals && !has_scoped && !sb.desired_policy.strict_compute_only {
                sb.desired_policy.allow_unix_portals = true;
            } else if !allow_unix_portals && !has_scoped {
                sb.desired_policy.deny_network();
            } else {
                sb.desired_policy.allow_network = false;
            }
            sb.dirty = true;
            #[cfg(target_os = "macos")]
            if !sb.staged {
                self.apply_seatbelt_now(&mut sb)?;
            }
        }
        #[cfg(target_os = "linux")]
        {
            let filter = SeccompFilter::vmm_baseline_allowlist_with_portals(allow_unix_portals);
            filter.install()?;
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            return Err(ENOSYS);
        }
        let mut st = self.state.lock().unwrap();
        st.no_new_privs = true;
        st.seccomp_filters_applied += 1;
        Ok(())
    }

    fn commit_initial_policy(&mut self) -> Result<(), i32> {
        let mut sb = self.seatbelt.lock().unwrap();
        sb.staged = false;
        #[cfg(target_os = "macos")]
        if sb.dirty {
            self.apply_seatbelt_now(&mut sb)?;
        }
        #[cfg(not(target_os = "macos"))]
        {
            sb.dirty = false;
        }
        Ok(())
    }

    fn export_policy_bytes(&self) -> Option<Vec<u8>> {
        Some(self.export_seatbelt_policy().encode())
    }

    fn set_no_new_privs(&mut self) -> Result<(), i32> {
        apply_no_new_privs()?;
        let mut st = self.state.lock().unwrap();
        st.no_new_privs = true;
        st.events.push(RatchetEvent::NoNewPrivs);
        Ok(())
    }

    fn drop_capabilities(
        &mut self,
        effective: u64,
        permitted: u64,
        inheritable: u64,
        drop_bounding: &[u32],
    ) -> Result<(), i32> {
        drop_capabilities(effective, permitted, inheritable, drop_bounding)?;
        let mut st = self.state.lock().unwrap();
        st.cap_drops_applied += 1;
        st.events.push(RatchetEvent::CapabilitiesDropped {
            effective,
            permitted,
            bounding_dropped: drop_bounding.to_vec(),
        });
        Ok(())
    }

    fn restrict_filesystem(&mut self, rules: &[FsPathRule], handled_access: u64) -> Result<(), i32> {
        {
            let mut sb = self.seatbelt.lock().unwrap();
            sb.desired_policy.restrict_filesystem(rules);
            sb.dirty = true;
            #[cfg(target_os = "macos")]
            if !sb.staged {
                self.apply_seatbelt_now(&mut sb)?;
            }
        }
        #[cfg(target_os = "linux")]
        {
            let ruleset = LandlockRuleset::new(handled_access)?;
            for rule in rules {
                ruleset.add_path_beneath(&rule.host_path, rule.allowed_access)?;
            }
            ruleset.restrict_self()?;
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            let _ = handled_access;
            return Err(ENOSYS);
        }
        let mut st = self.state.lock().unwrap();
        st.no_new_privs = true;
        st.landlock_domains_applied += 1;
        st.events.push(RatchetEvent::FilesystemRestricted {
            handled_access,
            rule_count: rules.len(),
        });
        Ok(())
    }

    fn tighten_seccomp(&mut self, policy: OuterSeccompTightening) -> Result<(), i32> {
        {
            let mut sb = self.seatbelt.lock().unwrap();
            sb.desired_policy.tighten(policy);
            sb.dirty = true;
            #[cfg(target_os = "macos")]
            if !sb.staged {
                self.apply_seatbelt_now(&mut sb)?;
            }
        }
        #[cfg(target_os = "linux")]
        {
            let filter = match policy {
                OuterSeccompTightening::DenyNetwork => {
                    SeccompFilter::deny_network(EPERM as u16)
                }
                OuterSeccompTightening::DenyExec => SeccompFilter::denylist(
                    &[syscall::SYS_EXECVE as u32, syscall::SYS_EXECVEAT as u32],
                    EPERM as u16,
                ),
                OuterSeccompTightening::DenyFsWrites => {
                    SeccompFilter::deny_fs_writes(EACCES as u16)
                }
                OuterSeccompTightening::StrictComputeOnly => {
                    SeccompFilter::strict_compute_allowlist()
                }
            };
            filter.install()?;
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            return Err(ENOSYS);
        }
        let mut st = self.state.lock().unwrap();
        st.no_new_privs = true;
        st.seccomp_filters_applied += 1;
        st.events.push(RatchetEvent::SeccompTightened(policy));
        Ok(())
    }

    fn snapshot(&self) -> RatchetSnapshot {
        self.state.lock().unwrap().clone()
    }

    fn clone_for_thread(&self) -> Self {
        self.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn probe_host_landlock_and_status() {
        let abi = probe_landlock_abi().expect("host Linux 6.x should expose Landlock ABI");
        assert!(abi >= 1, "expected Landlock ABI >= 1, got {abi}");
        let _ = read_no_new_privs().expect("/proc/self/status readable");
        let _ = read_seccomp_status().expect("seccomp status readable");
    }

    #[test]
    fn seccomp_filter_builders_are_cross_platform() {
        let f = SeccompFilter::vmm_baseline_allowlist();
        assert!(!f.insns.is_empty());
        let f2 = SeccompFilter::deny_fs_writes(EACCES as u16);
        assert!(!f2.insns.is_empty());
        let _ = (EPERM, EINVAL);
    }

    #[test]
    fn deny_fs_writes_covers_all_mutation_and_io_uring_syscalls() {
        let filter = SeccompFilter::deny_fs_writes(EACCES as u16);
        let ret_deny = SECCOMP_RET_ERRNO | u32::from(EACCES as u16);

        let has_deny_rule = |nr: u32| -> bool {
            filter.insns.windows(2).any(|pair| {
                pair[0].code == (BPF_JMP | BPF_JEQ | BPF_K)
                    && pair[0].jt == 0
                    && pair[0].jf == 1
                    && pair[0].k == nr
                    && pair[1].code == (BPF_RET | BPF_K)
                    && pair[1].k == ret_deny
            })
        };

        #[cfg(not(all(target_os = "linux", target_arch = "aarch64")))]
        let required: &[u32] = &[
            syscall::SYS_FCHMODAT2 as u32,
            syscall::SYS_FALLOCATE as u32,
            syscall::SYS_UTIME as u32,
            syscall::SYS_UTIMES as u32,
            syscall::SYS_FUTIMESAT as u32,
            syscall::SYS_SETXATTR as u32,
            syscall::SYS_LSETXATTR as u32,
            syscall::SYS_FSETXATTR as u32,
            syscall::SYS_REMOVEXATTR as u32,
            syscall::SYS_LREMOVEXATTR as u32,
            syscall::SYS_FREMOVEXATTR as u32,
            syscall::SYS_CHOWN as u32,
            syscall::SYS_FCHOWN as u32,
            syscall::SYS_LCHOWN as u32,
            syscall::SYS_FCHOWNAT as u32,
            syscall::SYS_COPY_FILE_RANGE as u32,
            syscall::SYS_IO_URING_SETUP as u32,
            syscall::SYS_IO_URING_ENTER as u32,
            syscall::SYS_IO_URING_REGISTER as u32,
        ];
        #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
        let required: &[u32] = &[
            452, // fchmodat2
            47,  // fallocate
            5,   // setxattr
            6,   // lsetxattr
            7,   // fsetxattr
            14,  // removexattr
            15,  // lremovexattr
            16,  // fremovexattr
            55,  // fchown
            54,  // fchownat
            285, // copy_file_range
            425, // io_uring_setup
            426, // io_uring_enter
            427, // io_uring_register
        ];

        for &nr in required {
            assert!(
                has_deny_rule(nr),
                "SeccompFilter::deny_fs_writes must deny syscall nr={nr}"
            );
        }
    }
}
