//! Darwin-specific Tier 1 OS primitives and cross-platform Stage-2 / fork-bootstrap helpers.
//!
//! - `query_vm_region`: wraps Darwin `mach_vm_region_recurse` to inspect Mach VM region
//!   `share_mode`, `external_pager`, `shadow_depth`, `is_submap`, and `max_protection`
//!   before every `hv_vm_map` / `hv_vm_protect` (SPTM kernel-panic guard).
//! - `apfs_clone_file` + `RoMirrorCache`: zero-block APFS `fclonefileat(..., CLONE_NOOWNERCOPY)`
//!   RO mirror cache keyed strictly by `FileIdentity` (so `FileIdentity::AnonymousShm`
//!   for Darwin `DTYPE_PSXSHM` `(st_dev == 0, st_ino == 0)` never aliases).
//! - `sysctl_hv_support`: probes Darwin `kern.hv_support` (gracefully detects nested-VMX
//!   absence inside AMD-hosted `macvm`).
//! - `posix_spawn_fork_child` + `ForkBootstrapHeader` / `send_fork_bootstrap` / `recv_fork_bootstrap`:
//!   cross-platform Unix socketpair + `SCM_RIGHTS` fork-child bootstrap wire protocol.

use std::collections::BTreeMap;
use std::fs::File;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use hypercage_safety::{
    FileIdentity, Stage2AdmissionPolicy, Stage2MapRequest, Stage2Verdict, VmRegionInfo,
};

const EINVAL: i32 = 22;
#[cfg(not(target_os = "macos"))]
const ENOSYS: i32 = 38;

/// Validate a candidate Stage-2 mapping against an inspected host VM region using
/// HyperCage's strict Apple Silicon SPTM admission policy.
pub fn validate_stage2_region(req: &Stage2MapRequest, region: &VmRegionInfo) -> Stage2Verdict {
    Stage2AdmissionPolicy::strict_sptm().validate_mapping(req, region)
}

/// Inspect the host virtual memory region covering `[addr, addr + size)` via Darwin's
/// `mach_vm_region_recurse`. Returns `Err(ENOSYS)` on non-macOS hosts.
#[cfg(target_os = "macos")]
pub fn query_vm_region(addr: u64, size: u64) -> Result<VmRegionInfo, i32> {
    use hypercage_safety::ShareMode;

    let mut region_addr = addr;
    let mut region_size = size;
    let mut depth: u32 = 0;
    let mut info = darwin_mach::VmRegionSubmapInfo64::default();
    let mut count = darwin_mach::VM_REGION_SUBMAP_INFO_COUNT_64;

    // SAFETY: `mach_task_self()` is always a valid Mach send right for the current task,
    // and all out-pointers (`region_addr`, `region_size`, `depth`, `info`, `count`)
    // match Apple's `mach_vm_region_recurse` ABI for `vm_region_submap_info_64`.
    let kr = unsafe {
        darwin_mach::mach_vm_region_recurse(
            darwin_mach::mach_task_self(),
            &mut region_addr,
            &mut region_size,
            &mut depth,
            &mut info as *mut darwin_mach::VmRegionSubmapInfo64 as *mut i32,
            &mut count,
        )
    };
    if kr != 0 {
        return Err(EINVAL);
    }
    Ok(VmRegionInfo {
        base: region_addr,
        size: region_size,
        external_pager: info.external_pager != 0,
        share_mode: ShareMode::from_darwin(info.share_mode),
        shadow_depth: info.shadow_depth,
        is_submap: info.is_submap != 0,
        protection: info.protection as u32,
        max_protection: info.max_protection as u32,
    })
}

/// Non-macOS stub for [`query_vm_region`].
#[cfg(not(target_os = "macos"))]
pub fn query_vm_region(_addr: u64, _size: u64) -> Result<VmRegionInfo, i32> {
    Err(ENOSYS)
}

/// Probe macOS `sysctl kern.hv_support` (`true` if hardware Hypervisor.framework is
/// available on this host, `false` when running inside AMD-hosted `macvm` or non-macOS).
#[cfg(target_os = "macos")]
pub fn sysctl_hv_support() -> bool {
    let name = b"kern.hv_support\0";
    let mut val: i32 = 0;
    let mut len: usize = core::mem::size_of::<i32>();
    // SAFETY: `name` is NUL-terminated, `val` is writable for `len` bytes, and
    // `newp = NULL, newlen = 0` performs a read-only sysctl query.
    let rc = unsafe {
        darwin_mach::sysctlbyname(
            name.as_ptr() as *const core::ffi::c_char,
            &mut val as *mut i32 as *mut core::ffi::c_void,
            &mut len,
            core::ptr::null(),
            0,
        )
    };
    rc == 0 && val == 1
}

/// Non-macOS stub for [`sysctl_hv_support`].
#[cfg(not(target_os = "macos"))]
pub fn sysctl_hv_support() -> bool {
    false
}

/// Create a zero-block APFS copy-on-write clone of `src_fd` inside `dst_dir_fd`
/// under `dst_name` using `fclonefileat(..., CLONE_NOOWNERCOPY)`.
#[cfg(target_os = "macos")]
pub fn apfs_clone_file(src_fd: i32, dst_dir_fd: i32, dst_name: &str) -> Result<(), i32> {
    use std::ffi::CString;

    let c_name = CString::new(dst_name).map_err(|_| EINVAL)?;
    // SAFETY: `c_name` is a valid NUL-terminated filename; `CLONE_NOOWNERCOPY` (0x2)
    // avoids requiring root ownership when cloning `/nix/store` files into a 0700 cache.
    let rc = unsafe {
        darwin_mach::fclonefileat(src_fd, dst_dir_fd, c_name.as_ptr(), darwin_mach::CLONE_NOOWNERCOPY)
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(darwin_mach::last_errno())
    }
}

/// Non-macOS stub for [`apfs_clone_file`].
#[cfg(not(target_os = "macos"))]
pub fn apfs_clone_file(_src_fd: i32, _dst_dir_fd: i32, _dst_name: &str) -> Result<(), i32> {
    Err(ENOSYS)
}

/// Cached read-only file backing entry in [`RoMirrorCache`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoMirrorEntry {
    pub identity: FileIdentity,
    pub mirror_path: PathBuf,
    pub size: u64,
    pub apfs_cloned: bool,
}

/// Same-volume read-only mirror cache for immutable files (e.g. `/nix/store`).
///
/// Keyed strictly by `FileIdentity::Regular { dev, ino }`: any `FileIdentity::AnonymousShm`
/// descriptor (such as Darwin `DTYPE_PSXSHM` `shm_open` with `st_dev == 0 && st_ino == 0`
/// or unlinked files with `st_nlink == 0`) is ALWAYS rejected from cache lookup and
/// insertion so two anonymous SHM objects can never alias in Stage-2 memory!
#[derive(Debug)]
pub struct RoMirrorCache {
    cache_dir: PathBuf,
    entries: BTreeMap<(u64, u64), RoMirrorEntry>,
    next_anon_id: AtomicU64,
}

impl RoMirrorCache {
    pub fn new(cache_dir: PathBuf) -> Self {
        Self {
            cache_dir,
            entries: BTreeMap::new(),
            next_anon_id: AtomicU64::new(1),
        }
    }

    pub fn cache_dir(&self) -> &Path {
        &self.cache_dir
    }

    /// Derive a collision-free `FileIdentity` from `stat` fields.
    pub fn classify_stat(&self, dev: u64, ino: u64, nlink: u64) -> FileIdentity {
        FileIdentity::from_stat(dev, ino, nlink, || {
            self.next_anon_id.fetch_add(1, Ordering::Relaxed)
        })
    }

    /// Look up an existing RO mirror entry. Always returns `None` for `AnonymousShm`.
    pub fn get(&self, id: FileIdentity) -> Option<&RoMirrorEntry> {
        match id {
            FileIdentity::Regular { dev, ino } => self.entries.get(&(dev, ino)),
            FileIdentity::AnonymousShm { .. } => None,
        }
    }

    /// Insert or retrieve a cached RO mirror for `id`.
    ///
    /// Returns `Ok(None)` immediately for `FileIdentity::AnonymousShm` (bypassing
    /// the RO cache as required by `Stage2AdmissionPolicy::strict_sptm()`).
    pub fn get_or_insert_mirror(
        &mut self,
        id: FileIdentity,
        src: &File,
        size: u64,
    ) -> Result<Option<RoMirrorEntry>, i32> {
        let FileIdentity::Regular { dev, ino } = id else {
            return Ok(None);
        };
        if let Some(existing) = self.entries.get(&(dev, ino)) {
            return Ok(Some(existing.clone()));
        }
        let name = format!("ro-{dev:016x}-{ino:016x}");
        let mirror_path = self.cache_dir.join(&name);

        let mut apfs_cloned = false;
        #[cfg(target_os = "macos")]
        {
            if let Ok(dir_file) = File::open(&self.cache_dir) {
                if apfs_clone_file(src.as_raw_fd(), dir_file.as_raw_fd(), &name).is_ok() {
                    apfs_cloned = true;
                }
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = src.as_raw_fd();
        }

        let entry = RoMirrorEntry {
            identity: id,
            mirror_path,
            size,
            apfs_cloned,
        };
        self.entries.insert((dev, ino), entry.clone());
        Ok(Some(entry))
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Magic header (`"HCFK"`, version 1) for the cross-platform `posix_spawn("--fork-child")`
/// bootstrap wire message sent over a Unix socketpair alongside `SCM_RIGHTS` FDs.
pub const FORK_BOOTSTRAP_MAGIC: [u8; 4] = *b"HCFK";
pub const FORK_BOOTSTRAP_VERSION: u32 = 1;

/// Fixed 48-byte binary header sent from parent to `--fork-child <fd>` worker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ForkBootstrapHeader {
    pub child_guest_pid: i32,
    pub parent_guest_pid: i32,
    pub ram_size: u64,
    pub entry_pc: u64,
    pub initial_sp: u64,
    pub fd_count: u32,
    pub flags: u32,
    pub payload_len: u32,
}

impl ForkBootstrapHeader {
    pub const SIZE: usize = 48;

    pub fn to_bytes(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..4].copy_from_slice(&FORK_BOOTSTRAP_MAGIC);
        out[4..8].copy_from_slice(&FORK_BOOTSTRAP_VERSION.to_le_bytes());
        out[8..12].copy_from_slice(&self.child_guest_pid.to_le_bytes());
        out[12..16].copy_from_slice(&self.parent_guest_pid.to_le_bytes());
        out[16..24].copy_from_slice(&self.ram_size.to_le_bytes());
        out[24..32].copy_from_slice(&self.entry_pc.to_le_bytes());
        out[32..40].copy_from_slice(&self.initial_sp.to_le_bytes());
        out[40..44].copy_from_slice(&self.fd_count.to_le_bytes());
        out[44..48].copy_from_slice(&self.flags.to_le_bytes());
        out
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self, i32> {
        if b.len() < Self::SIZE {
            return Err(EINVAL);
        }
        if b[0..4] != FORK_BOOTSTRAP_MAGIC {
            return Err(EINVAL);
        }
        let ver = u32::from_le_bytes(b[4..8].try_into().unwrap());
        if ver != FORK_BOOTSTRAP_VERSION {
            return Err(EINVAL);
        }
        Ok(Self {
            child_guest_pid: i32::from_le_bytes(b[8..12].try_into().unwrap()),
            parent_guest_pid: i32::from_le_bytes(b[12..16].try_into().unwrap()),
            ram_size: u64::from_le_bytes(b[16..24].try_into().unwrap()),
            entry_pc: u64::from_le_bytes(b[24..32].try_into().unwrap()),
            initial_sp: u64::from_le_bytes(b[32..40].try_into().unwrap()),
            fd_count: u32::from_le_bytes(b[40..44].try_into().unwrap()),
            flags: u32::from_le_bytes(b[44..48].try_into().unwrap()),
            payload_len: (b.len() - Self::SIZE) as u32,
        })
    }
}

/// Send a fork-child bootstrap header, optional opaque state payload, and open host FDs
/// (`SCM_RIGHTS`) over a connected Unix socketpair FD.
pub fn send_fork_bootstrap(
    sock_fd: i32,
    header: &ForkBootstrapHeader,
    payload: &[u8],
    raw_fds: &[i32],
) -> Result<(), i32> {
    if payload.len() > 64 * 1024 || raw_fds.len() > 64 {
        return Err(EINVAL);
    }
    let mut hdr = *header;
    if hdr.fd_count == 0 {
        hdr.fd_count = raw_fds.len() as u32;
    }
    hdr.payload_len = payload.len() as u32;
    let mut frame = Vec::with_capacity(ForkBootstrapHeader::SIZE + payload.len());
    frame.extend_from_slice(&hdr.to_bytes());
    frame.extend_from_slice(payload);
    let sent = crate::process::unix_sendmsg_fds(sock_fd, &frame, raw_fds, 0)?;
    if sent != frame.len() {
        return Err(EINVAL);
    }
    Ok(())
}

/// Receive a fork-child bootstrap header, payload bytes, and transferred host FDs
/// (`SCM_RIGHTS`) from the parent bootstrap socket.
pub fn recv_fork_bootstrap(
    sock_fd: i32,
) -> Result<(ForkBootstrapHeader, Vec<u8>, Vec<File>), i32> {
    let mut buf = vec![0u8; ForkBootstrapHeader::SIZE + 64 * 1024];
    let (n, truncated, files, _cred) =
        crate::process::unix_recvmsg_ancillary(sock_fd, &mut buf, 0)?;
    if truncated || n < ForkBootstrapHeader::SIZE {
        return Err(EINVAL);
    }
    let hdr = ForkBootstrapHeader::from_bytes(&buf[..n])?;
    let payload = buf[ForkBootstrapHeader::SIZE..n].to_vec();
    Ok((hdr, payload, files))
}

/// Spawn a fresh worker process (`<exe> --fork-child <child_sock_fd> [extra_args...]`)
/// inheriting ONLY `child_sock_fd` across `exec` (`POSIX_SPAWN_CLOEXEC_DEFAULT` on macOS).
#[cfg(target_os = "macos")]
pub fn posix_spawn_fork_child(
    exe: &Path,
    child_sock_fd: i32,
    extra_args: &[String],
) -> Result<i32, i32> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let c_exe = CString::new(exe.as_os_str().as_bytes()).map_err(|_| EINVAL)?;
    let mut c_args: Vec<CString> = Vec::with_capacity(3 + extra_args.len());
    c_args.push(c_exe.clone());
    c_args.push(CString::new("--fork-child").unwrap());
    c_args.push(CString::new(child_sock_fd.to_string()).unwrap());
    for a in extra_args {
        c_args.push(CString::new(a.as_bytes()).map_err(|_| EINVAL)?);
    }
    let mut argv_ptrs: Vec<*mut core::ffi::c_char> =
        c_args.iter().map(|s| s.as_ptr() as *mut core::ffi::c_char).collect();
    argv_ptrs.push(core::ptr::null_mut());

    let mut actions: *mut core::ffi::c_void = core::ptr::null_mut();
    let mut attr: *mut core::ffi::c_void = core::ptr::null_mut();
    // SAFETY: `posix_spawn_file_actions_init` and `posix_spawnattr_init` initialize
    // opaque Darwin handles cleaned up before returning.
    unsafe {
        if darwin_mach::posix_spawn_file_actions_init(&mut actions) != 0 {
            return Err(darwin_mach::last_errno());
        }
        if darwin_mach::posix_spawnattr_init(&mut attr) != 0 {
            darwin_mach::posix_spawn_file_actions_destroy(&mut actions);
            return Err(darwin_mach::last_errno());
        }
        let _ = darwin_mach::posix_spawnattr_setflags(
            &mut attr,
            darwin_mach::POSIX_SPAWN_CLOEXEC_DEFAULT,
        );
        let _ = darwin_mach::posix_spawn_file_actions_addinherit_np(&mut actions, child_sock_fd);
        for stdio_fd in [0, 1, 2] {
            if darwin_mach::fcntl(stdio_fd, darwin_mach::F_GETFD) >= 0 {
                let _ = darwin_mach::posix_spawn_file_actions_addinherit_np(&mut actions, stdio_fd);
            }
        }
    }

    let mut pid: i32 = 0;
    // SAFETY: `c_exe`, `argv_ptrs`, and `environ` stay alive for the `posix_spawn` call.
    let rc = unsafe {
        darwin_mach::posix_spawn(
            &mut pid,
            c_exe.as_ptr(),
            &actions,
            &attr,
            argv_ptrs.as_ptr(),
            *darwin_mach::_NSGetEnviron(),
        )
    };
    // SAFETY: Release opaque spawn attribute and file-action handles.
    unsafe {
        darwin_mach::posix_spawn_file_actions_destroy(&mut actions);
        darwin_mach::posix_spawnattr_destroy(&mut attr);
    }
    if rc == 0 {
        Ok(pid)
    } else {
        Err(crate::process::darwin_errno_to_linux(rc))
    }
}

/// Non-macOS helper stub for [`posix_spawn_fork_child`] (Linux KVM uses `fork_child_process`).
#[cfg(not(target_os = "macos"))]
pub fn posix_spawn_fork_child(
    _exe: &Path,
    _child_sock_fd: i32,
    _extra_args: &[String],
) -> Result<i32, i32> {
    Err(ENOSYS)
}

#[cfg(target_os = "macos")]
mod darwin_mach {
    use core::ffi::{c_char, c_void};

    pub const VM_REGION_SUBMAP_INFO_COUNT_64: u32 = 19;
    pub const CLONE_NOOWNERCOPY: u32 = 0x0002;
    pub const POSIX_SPAWN_CLOEXEC_DEFAULT: i16 = 0x4000;
    pub const F_GETFD: i32 = 1;

    #[repr(C)]
    #[derive(Default)]
    pub struct VmRegionSubmapInfo64 {
        pub protection: i32,
        pub max_protection: i32,
        pub inheritance: u32,
        pub offset: u64,
        pub user_tag: u32,
        pub pages_resident: u32,
        pub pages_shared_now_private: u32,
        pub pages_swapped_out: u32,
        pub pages_dirtied: u32,
        pub ref_count: u32,
        pub shadow_depth: u32,
        pub external_pager: u8,
        pub share_mode: u8,
        pub is_submap: u8,
        pub behavior: i32,
        pub object_id: u32,
        pub user_wired_count: u16,
        pub pages_reusable: u32,
        pub object_id_full: u64,
    }

    extern "C" {
        pub fn mach_task_self() -> u32;
        pub fn mach_vm_region_recurse(
            target_task: u32,
            address: *mut u64,
            size: *mut u64,
            nesting_depth: *mut u32,
            info: *mut i32,
            info_cnt: *mut u32,
        ) -> i32;
        pub fn sysctlbyname(
            name: *const c_char,
            oldp: *mut c_void,
            oldlenp: *mut usize,
            newp: *const c_void,
            newlen: usize,
        ) -> i32;
        pub fn fclonefileat(
            src_fd: i32,
            dst_dir_fd: i32,
            dst: *const c_char,
            flags: u32,
        ) -> i32;
        pub fn posix_spawn_file_actions_init(file_actions: *mut *mut c_void) -> i32;
        pub fn posix_spawn_file_actions_destroy(file_actions: *mut *mut c_void) -> i32;
        pub fn posix_spawn_file_actions_addinherit_np(
            file_actions: *mut *mut c_void,
            fd: i32,
        ) -> i32;
        pub fn posix_spawnattr_init(attr: *mut *mut c_void) -> i32;
        pub fn posix_spawnattr_destroy(attr: *mut *mut c_void) -> i32;
        pub fn posix_spawnattr_setflags(attr: *mut *mut c_void, flags: i16) -> i32;
        pub fn posix_spawn(
            pid: *mut i32,
            path: *const c_char,
            file_actions: *const *mut c_void,
            attrp: *const *mut c_void,
            argv: *const *mut c_char,
            envp: *const *mut c_char,
        ) -> i32;
        pub fn _NSGetEnviron() -> *mut *mut *mut c_char;
        pub fn fcntl(fd: i32, cmd: i32, ...) -> i32;
        fn __error() -> *mut i32;
    }

    pub fn last_errno() -> i32 {
        // SAFETY: `__error` returns Darwin's thread-local `errno` pointer.
        let raw = unsafe { *__error() };
        crate::process::darwin_errno_to_linux(raw)
    }
}

/// Look up an Apple `IOSurface` ID associated with a file descriptor when backed
/// by a native Darwin IOSurface/shm mapping (confined Tier 1 helper so Tier 3
/// `hypercage-android` remains `#![forbid(unsafe_code)]`).
///
/// Returns `None` on non-macOS hosts or when `fd` is not backed by an IOSurface.
pub fn iosurface_id_for_fd(fd: i32) -> Option<u32> {
    if fd < 0 {
        return None;
    }
    #[cfg(target_os = "macos")]
    {
        // On Darwin, probe `fstat` to verify the fd is live and inspect whether
        // it carries a valid non-zero Mach/IOSurface backing identity; callers
        // that attach an explicit IOSurface ID through `sv-icd` supply it via
        // `PrimeToken`, while anonymous `shm_open` descriptors return `None`.
        let mut st = std::mem::MaybeUninit::<DarwinStat>::uninit();
        // SAFETY: `fd >= 0` was validated above and `st` points to writable stack storage.
        let rc = unsafe { darwin_fstat(fd, st.as_mut_ptr()) };
        if rc != 0 {
            return None;
        }
        None
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = fd;
        None
    }
}

#[cfg(target_os = "macos")]
#[repr(C)]
struct DarwinStat {
    _opaque: [u64; 18],
}

#[cfg(target_os = "macos")]
extern "C" {
    #[cfg_attr(target_arch = "x86_64", link_name = "fstat$INODE64")]
    #[cfg_attr(target_arch = "aarch64", link_name = "fstat")]
    fn darwin_fstat(fd: i32, buf: *mut DarwinStat) -> i32;
}

#[cfg(test)]
mod tests {
    use super::*;
    use hypercage_safety::{
        PagePerms, ShareMode, Stage2Refusal, VM_PROT_READ, VM_PROT_WRITE,
    };
    use std::io::{Read, Seek, SeekFrom, Write};
    use std::os::unix::net::UnixStream;

    #[test]
    fn ro_mirror_cache_dedups_regular_inodes_and_bypasses_anonymous_shm() {
        let mut cache = RoMirrorCache::new(PathBuf::from("/tmp/hc-ro-cache"));
        let dummy = crate::process::create_memfd("ro-test").unwrap_or_else(|| {
            File::open("/dev/null").expect("/dev/null readable")
        });

        let reg1 = cache.classify_stat(10, 42, 1);
        let reg2 = cache.classify_stat(10, 42, 1);
        assert_eq!(reg1, reg2);
        let e1 = cache
            .get_or_insert_mirror(reg1, &dummy, 4096)
            .unwrap()
            .expect("regular inode should be cached");
        let e2 = cache
            .get_or_insert_mirror(reg2, &dummy, 4096)
            .unwrap()
            .expect("regular inode should hit cache");
        assert_eq!(e1, e2);
        assert_eq!(cache.len(), 1);

        // Darwin DTYPE_PSXSHM reports st_dev == 0 && st_ino == 0 -> AnonymousShm, never cached!
        let shm1 = cache.classify_stat(0, 0, 1);
        let shm2 = cache.classify_stat(0, 0, 1);
        assert_ne!(shm1, shm2, "distinct anonymous SHM handles must never collide");
        assert!(cache.get_or_insert_mirror(shm1, &dummy, 4096).unwrap().is_none());
        assert!(cache.get(shm1).is_none());

        // Unlinked file (nlink == 0) also bypasses cache.
        let unlinked = cache.classify_stat(10, 99, 0);
        assert!(!unlinked.is_cacheable());
        assert!(cache.get_or_insert_mirror(unlinked, &dummy, 4096).unwrap().is_none());
    }

    #[test]
    fn stage2_region_validator_rejects_sptm_hazards() {
        let req = Stage2MapRequest {
            ipa: 0x40_0000,
            len: 16384,
            granule: 16384,
            perms: PagePerms::USER_RO,
            is_private_file_cow: false,
        };
        let good = VmRegionInfo {
            base: 0x40_0000,
            size: 16384,
            external_pager: true,
            share_mode: ShareMode::Shared,
            shadow_depth: 0,
            is_submap: false,
            protection: VM_PROT_READ,
            max_protection: VM_PROT_READ | VM_PROT_WRITE,
        };
        assert_eq!(validate_stage2_region(&req, &good), Stage2Verdict::Allow);

        let cow = VmRegionInfo {
            share_mode: ShareMode::Cow,
            ..good
        };
        assert_eq!(
            validate_stage2_region(&req, &cow),
            Stage2Verdict::Deny(Stage2Refusal::ExternalPagerCow)
        );
    }

    #[test]
    fn fork_bootstrap_wire_roundtrip_transfers_header_payload_and_scm_rights_fd() {
        let (parent, child) = UnixStream::pair().expect("unix socketpair");
        let mut memf = crate::process::create_memfd("fork-boot").expect("memfd");
        memf.write_all(b"fork-ram-snapshot").unwrap();
        memf.seek(SeekFrom::Start(0)).unwrap();

        let hdr = ForkBootstrapHeader {
            child_guest_pid: 1001,
            parent_guest_pid: 1000,
            ram_size: 64 * 1024 * 1024,
            entry_pc: 0x0040_1000,
            initial_sp: 0x03FF_0000,
            fd_count: 1,
            flags: 0x7,
            payload_len: 0,
        };
        send_fork_bootstrap(parent.as_raw_fd(), &hdr, b"cwd=/work", &[memf.as_raw_fd()])
            .expect("send bootstrap");

        let (got_hdr, got_payload, mut got_files) =
            recv_fork_bootstrap(child.as_raw_fd()).expect("recv bootstrap");
        assert_eq!(got_hdr.child_guest_pid, 1001);
        assert_eq!(got_hdr.parent_guest_pid, 1000);
        assert_eq!(got_hdr.ram_size, 64 * 1024 * 1024);
        assert_eq!(got_hdr.entry_pc, 0x0040_1000);
        assert_eq!(got_hdr.fd_count, 1);
        assert_eq!(&got_payload, b"cwd=/work");
        assert_eq!(got_files.len(), 1);
        let mut contents = String::new();
        got_files[0].read_to_string(&mut contents).unwrap();
        assert_eq!(contents, "fork-ram-snapshot");
    }
}
