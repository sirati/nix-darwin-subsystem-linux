//! Simulated Linux namespaces, capabilities, virtual mount table, container
//! process table (including `PR_SET_CHILD_SUBREAPER` and orphan reparenting),
//! and `/proc` synthesis.
//!
//! All state lives in the native Rust container manager daemon (`wc-hl-manager`),
//! with one daemon per isolated container.

use std::collections::{BTreeMap, BTreeSet};

use crate::cgroup::{CgroupEventChange, CgroupTree, VfsDirEntry, VfsEntryKind, VfsStat};
use crate::host_exec::{
    HostExecConfig, HostExecDecision, HostExecPolicy, HostExecRequest, SeccompHostRestrictions,
    WC_HL_CAP_MACOS_EXEC, check_host_exec_policy, evaluate_host_exec,
};

pub const CLONE_VM: u64 = 0x0000_0100;
pub const CLONE_FS: u64 = 0x0000_0200;
pub const CLONE_FILES: u64 = 0x0000_0400;
pub const CLONE_SIGHAND: u64 = 0x0000_0800;
pub const CLONE_VFORK: u64 = 0x0000_4000;
pub const CLONE_PARENT: u64 = 0x0000_8000;
pub const CLONE_THREAD: u64 = 0x0001_0000;
pub const CLONE_NEWNS: u64 = 0x0002_0000;
pub const CLONE_NEWCGROUP: u64 = 0x0200_0000;
pub const CLONE_NEWUTS: u64 = 0x0400_0000;
pub const CLONE_NEWIPC: u64 = 0x0800_0000;
pub const CLONE_NEWUSER: u64 = 0x1000_0000;
pub const CLONE_NEWPID: u64 = 0x2000_0000;
pub const CLONE_NEWNET: u64 = 0x4000_0000;

pub const CLONE_NEWNS_ANY: u64 = CLONE_NEWNS
    | CLONE_NEWCGROUP
    | CLONE_NEWUTS
    | CLONE_NEWIPC
    | CLONE_NEWUSER
    | CLONE_NEWPID
    | CLONE_NEWNET;

pub const CAP_KILL: u32 = 5;
pub const CAP_SETGID: u32 = 6;
pub const CAP_SETUID: u32 = 7;
pub const CAP_NET_ADMIN: u32 = 12;
pub const CAP_SYS_CHROOT: u32 = 18;
pub const CAP_SYS_PTRACE: u32 = 19;
pub const CAP_SYS_ADMIN: u32 = 21;
pub const CAP_SYS_RESOURCE: u32 = 24;
pub const CAP_LAST_CAP: u32 = 40;
pub const CAP_FULL: u64 = (1u64 << (CAP_LAST_CAP + 1)) - 1;
pub const OVERFLOW_ID: u32 = 65534;

/// Maximum mount entries permitted inside a single mount namespace.
pub const MAX_MOUNTS_PER_NS: usize = 256;
/// Maximum live namespaces of each tracked type (`mnt_ns`, `uts_ns`, `user_ns`).
pub const MAX_NAMESPACES: usize = 256;
/// Maximum total process entries (running + unreaped zombies) tracked per container.
pub const MAX_TOTAL_PROCS: usize = 4096;
/// Process table slots reserved exclusively for initial-userns root and external
/// host registrations so an unprivileged unreaped-zombie flood cannot starve root.
pub const ROOT_RESERVED_PROC_SLOTS: usize = 64;
/// Maximum total non-leader thread entries tracked across a container.
pub const MAX_THREAD_GROUPS: usize = 8192;
/// Maximum non-leader threads tracked per single thread-group leader.
pub const MAX_THREADS_PER_PROC: usize = 1024;

/// Base virtual PID offset for synthetic host macOS GUI applications surfaced
/// inside `/proc/<vpid>` and `/sys/fs/cgroup/user.slice/.../app.slice/` so
/// KDE Plasma System Monitor's Applications tab displays both Linux and macOS apps.
pub const MACOS_PROC_VPID_BASE: i32 = 900_000;

/// On-demand snapshot of host GPU telemetry exposed through standard Linux DRM
/// sysfs nodes (`/sys/class/drm/card0/device/{gpu_busy_percent,mem_info_vram_used,
/// mem_info_vram_total,product_name}`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostGpuStats {
    pub busy_percent: u32,
    pub vram_used_bytes: u64,
    pub vram_total_bytes: u64,
    pub product_name: String,
}

/// On-demand snapshot of host block-device I/O counters for `/proc/diskstats`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HostDiskIoStats {
    pub reads_completed: u64,
    pub sectors_read: u64,
    pub read_time_ms: u64,
    pub writes_completed: u64,
    pub sectors_written: u64,
    pub write_time_ms: u64,
}

/// On-demand host process CPU/memory metrics for `/proc/<pid>/{stat,statm,status}`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HostProcMetrics {
    pub utime_ticks: u64,
    pub stime_ticks: u64,
    pub vsize_bytes: u64,
    pub rss_bytes: u64,
    pub comm: Option<String>,
    pub exe: Option<String>,
}

#[cfg(target_os = "macos")]
mod macos_telemetry {
    use super::{HostDiskIoStats, HostGpuStats, HostProcMetrics};
    use std::ffi::{CStr, c_char, c_int, c_void};
    use std::mem;
    use std::ptr;
    use std::sync::OnceLock;

    const PROC_PIDTASKINFO: c_int = 4;
    const PROC_PIDPATHINFO_MAXSIZE: u32 = 4096;
    const K_CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;
    const K_CF_NUMBER_SINT64_TYPE: isize = 4;
    const K_CF_NUMBER_FLOAT64_TYPE: isize = 6;

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct ProcTaskInfo {
        pti_virtual_size: u64,
        pti_resident_size: u64,
        pti_total_user: u64,
        pti_total_system: u64,
        pti_threads_user: u64,
        pti_threads_system: u64,
        pti_policy: i32,
        pti_faults: i32,
        pti_pageins: i32,
        pti_cow_faults: i32,
        pti_messages_sent: i32,
        pti_messages_received: i32,
        pti_syscalls_mach: i32,
        pti_syscalls_unix: i32,
        pti_csw: i32,
        pti_threadnum: i32,
        pti_numrunning: i32,
        pti_priority: i32,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct MachTimebaseInfo {
        numer: u32,
        denom: u32,
    }

    unsafe extern "C" {
        fn proc_pidinfo(
            pid: c_int,
            flavor: c_int,
            arg: u64,
            buffer: *mut c_void,
            buffersize: c_int,
        ) -> c_int;
        fn proc_pidpath(pid: c_int, buffer: *mut c_void, buffersize: u32) -> c_int;
        fn mach_timebase_info(info: *mut MachTimebaseInfo) -> c_int;
        fn sysctlbyname(
            name: *const c_char,
            oldp: *mut c_void,
            oldlenp: *mut usize,
            newp: *mut c_void,
            newlen: usize,
        ) -> c_int;
    }

    type IoMatchingFn = unsafe extern "C" fn(*const c_char) -> *mut c_void;
    type IoGetServicesFn = unsafe extern "C" fn(u32, *mut c_void, *mut u32) -> i32;
    type IoIterNextFn = unsafe extern "C" fn(u32) -> u32;
    type IoReleaseFn = unsafe extern "C" fn(u32) -> i32;
    type IoCreatePropsFn =
        unsafe extern "C" fn(u32, *mut *mut c_void, *const c_void, u32) -> i32;
    type CfStringCreateFn =
        unsafe extern "C" fn(*const c_void, *const c_char, u32) -> *const c_void;
    type CfDictGetValueFn = unsafe extern "C" fn(*const c_void, *const c_void) -> *const c_void;
    type CfGetTypeIdFn = unsafe extern "C" fn(*const c_void) -> usize;
    type CfTypeIdFn = unsafe extern "C" fn() -> usize;
    type CfNumberGetValueFn = unsafe extern "C" fn(*const c_void, isize, *mut c_void) -> u8;
    type CfStringGetCStringFn =
        unsafe extern "C" fn(*const c_void, *mut c_char, isize, u32) -> u8;
    type CfReleaseFn = unsafe extern "C" fn(*const c_void);

    struct IoKitFns {
        io_matching: Option<IoMatchingFn>,
        io_get_services: Option<IoGetServicesFn>,
        io_iter_next: Option<IoIterNextFn>,
        io_release: Option<IoReleaseFn>,
        io_create_props: Option<IoCreatePropsFn>,
        cf_string_create: Option<CfStringCreateFn>,
        cf_dict_get_value: Option<CfDictGetValueFn>,
        cf_get_type_id: Option<CfGetTypeIdFn>,
        cf_dict_type_id: Option<CfTypeIdFn>,
        cf_number_type_id: Option<CfTypeIdFn>,
        cf_string_type_id: Option<CfTypeIdFn>,
        cf_number_get_value: Option<CfNumberGetValueFn>,
        cf_string_get_cstr: Option<CfStringGetCStringFn>,
        cf_release: Option<CfReleaseFn>,
    }

    unsafe impl Send for IoKitFns {}
    unsafe impl Sync for IoKitFns {}

    fn open_lib(path: &[u8]) -> *mut c_void {
        // SAFETY: `path` is NUL-terminated.
        unsafe { libc::dlopen(path.as_ptr().cast::<c_char>(), libc::RTLD_LAZY | libc::RTLD_LOCAL) }
    }

    unsafe fn sym<T: Copy>(lib: *mut c_void, name: &[u8]) -> Option<T> {
        if lib.is_null() {
            return None;
        }
        // SAFETY: `name` is NUL-terminated; caller ensures `T` matches symbol ABI.
        let p = unsafe { libc::dlsym(lib, name.as_ptr().cast::<c_char>()) };
        if p.is_null() {
            None
        } else {
            Some(unsafe { mem::transmute_copy(&p) })
        }
    }

    fn iokit() -> &'static IoKitFns {
        static FNS: OnceLock<IoKitFns> = OnceLock::new();
        FNS.get_or_init(|| {
            let io = open_lib(b"/System/Library/Frameworks/IOKit.framework/IOKit\0");
            let cf = open_lib(
                b"/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation\0",
            );
            // SAFETY: Standard IOKit and CoreFoundation exported C functions.
            unsafe {
                IoKitFns {
                    io_matching: sym(io, b"IOServiceMatching\0"),
                    io_get_services: sym(io, b"IOServiceGetMatchingServices\0"),
                    io_iter_next: sym(io, b"IOIteratorNext\0"),
                    io_release: sym(io, b"IOObjectRelease\0"),
                    io_create_props: sym(io, b"IORegistryEntryCreateCFProperties\0"),
                    cf_string_create: sym(cf, b"CFStringCreateWithCString\0"),
                    cf_dict_get_value: sym(cf, b"CFDictionaryGetValue\0"),
                    cf_get_type_id: sym(cf, b"CFGetTypeID\0"),
                    cf_dict_type_id: sym(cf, b"CFDictionaryGetTypeID\0"),
                    cf_number_type_id: sym(cf, b"CFNumberGetTypeID\0"),
                    cf_string_type_id: sym(cf, b"CFStringGetTypeID\0"),
                    cf_number_get_value: sym(cf, b"CFNumberGetValue\0"),
                    cf_string_get_cstr: sym(cf, b"CFStringGetCString\0"),
                    cf_release: sym(cf, b"CFRelease\0"),
                }
            }
        })
    }

    fn cf_dict_get(fns: &IoKitFns, dict: *const c_void, key_cstr: &[u8]) -> Option<*const c_void> {
        let (cf_str, dict_get, cf_rel) =
            (fns.cf_string_create?, fns.cf_dict_get_value?, fns.cf_release?);
        if dict.is_null() {
            return None;
        }
        // SAFETY: `key_cstr` is NUL-terminated UTF-8.
        unsafe {
            let key = cf_str(
                ptr::null(),
                key_cstr.as_ptr().cast::<c_char>(),
                K_CF_STRING_ENCODING_UTF8,
            );
            if key.is_null() {
                return None;
            }
            let val = dict_get(dict, key);
            cf_rel(key);
            if val.is_null() { None } else { Some(val) }
        }
    }

    fn cf_number_u64(fns: &IoKitFns, val: *const c_void) -> Option<u64> {
        let (get_tid, num_tid, get_val) =
            (fns.cf_get_type_id?, fns.cf_number_type_id?, fns.cf_number_get_value?);
        if val.is_null() {
            return None;
        }
        // SAFETY: Type-checked against CFNumberGetTypeID before extracting value.
        unsafe {
            if get_tid(val) != num_tid() {
                return None;
            }
            let mut iv: i64 = 0;
            if get_val(val, K_CF_NUMBER_SINT64_TYPE, (&mut iv as *mut i64).cast()) != 0 {
                return Some(iv.max(0) as u64);
            }
            let mut fv: f64 = 0.0;
            if get_val(val, K_CF_NUMBER_FLOAT64_TYPE, (&mut fv as *mut f64).cast()) != 0
                && fv.is_finite()
                && fv >= 0.0
            {
                return Some(fv as u64);
            }
            None
        }
    }

    fn cf_string_to_rust(fns: &IoKitFns, val: *const c_void) -> Option<String> {
        let (get_tid, str_tid, get_cstr) =
            (fns.cf_get_type_id?, fns.cf_string_type_id?, fns.cf_string_get_cstr?);
        if val.is_null() {
            return None;
        }
        // SAFETY: Type-checked against CFStringGetTypeID before copying UTF-8 bytes.
        unsafe {
            if get_tid(val) != str_tid() {
                return None;
            }
            let mut buf = [0 as c_char; 256];
            if get_cstr(
                val,
                buf.as_mut_ptr(),
                buf.len() as isize,
                K_CF_STRING_ENCODING_UTF8,
            ) == 0
            {
                return None;
            }
            let s = CStr::from_ptr(buf.as_ptr()).to_string_lossy().trim().to_string();
            if s.is_empty() { None } else { Some(s) }
        }
    }

    fn sysctl_u64(name: &[u8]) -> Option<u64> {
        let mut val: u64 = 0;
        let mut len = mem::size_of::<u64>();
        // SAFETY: `name` is NUL-terminated.
        let rc = unsafe {
            sysctlbyname(
                name.as_ptr().cast::<c_char>(),
                (&mut val as *mut u64).cast(),
                &mut len,
                ptr::null_mut(),
                0,
            )
        };
        (rc == 0 && len == mem::size_of::<u64>()).then_some(val)
    }

    fn sysctl_string(name: &[u8]) -> Option<String> {
        let mut buf = [0u8; 256];
        let mut len = buf.len();
        // SAFETY: `name` is NUL-terminated.
        let rc = unsafe {
            sysctlbyname(
                name.as_ptr().cast::<c_char>(),
                buf.as_mut_ptr().cast(),
                &mut len,
                ptr::null_mut(),
                0,
            )
        };
        if rc != 0 || len == 0 {
            return None;
        }
        let slice = &buf[..len.min(buf.len())];
        let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
        let s = String::from_utf8_lossy(&slice[..end]).trim().to_string();
        if s.is_empty() { None } else { Some(s) }
    }

    pub fn query_gpu_stats() -> HostGpuStats {
        let total_mem = sysctl_u64(b"hw.memsize\0").unwrap_or(8 * 1024 * 1024 * 1024);
        let fallback_name = sysctl_string(b"machdep.cpu.brand_string\0")
            .unwrap_or_else(|| "Apple Silicon GPU".to_string());
        let mut stats = HostGpuStats {
            busy_percent: 0,
            vram_used_bytes: 0,
            vram_total_bytes: total_mem,
            product_name: fallback_name,
        };

        let fns = iokit();
        let (Some(matching_fn), Some(get_services), Some(iter_next), Some(io_rel), Some(create_props), Some(get_tid), Some(dict_tid), Some(cf_rel)) = (
            fns.io_matching,
            fns.io_get_services,
            fns.io_iter_next,
            fns.io_release,
            fns.io_create_props,
            fns.cf_get_type_id,
            fns.cf_dict_type_id,
            fns.cf_release,
        ) else {
            return stats;
        };

        // SAFETY: Standard IOKit IOAccelerator property lookup, strictly on demand.
        unsafe {
            let matching = matching_fn(b"IOAccelerator\0".as_ptr().cast::<c_char>());
            if matching.is_null() {
                return stats;
            }
            let mut iter: u32 = 0;
            if get_services(0, matching, &mut iter) != 0 || iter == 0 {
                return stats;
            }
            loop {
                let svc = iter_next(iter);
                if svc == 0 {
                    break;
                }
                let mut props: *mut c_void = ptr::null_mut();
                if create_props(svc, &mut props, ptr::null(), 0) == 0 && !props.is_null() {
                    if let Some(model_val) = cf_dict_get(fns, props, b"model\0")
                        && let Some(model) = cf_string_to_rust(fns, model_val)
                    {
                        stats.product_name = model;
                    }
                    if let Some(perf) = cf_dict_get(fns, props, b"PerformanceStatistics\0")
                        && get_tid(perf) == dict_tid()
                    {
                        if let Some(util) = cf_dict_get(fns, perf, b"Device Utilization %\0")
                            .and_then(|v| cf_number_u64(fns, v))
                        {
                            stats.busy_percent = (util.min(100)) as u32;
                        } else if let Some(util) =
                            cf_dict_get(fns, perf, b"GPU Activity(%)\0")
                                .and_then(|v| cf_number_u64(fns, v))
                        {
                            stats.busy_percent = (util.min(100)) as u32;
                        }
                        if let Some(used) = cf_dict_get(fns, perf, b"In use system memory\0")
                            .and_then(|v| cf_number_u64(fns, v))
                            .or_else(|| {
                                cf_dict_get(fns, perf, b"Alloc system memory\0")
                                    .and_then(|v| cf_number_u64(fns, v))
                            })
                        {
                            stats.vram_used_bytes = used;
                        }
                    }
                    cf_rel(props);
                    io_rel(svc);
                    break;
                }
                io_rel(svc);
            }
            io_rel(iter);
        }
        stats
    }

    pub fn query_disk_io_stats() -> HostDiskIoStats {
        let mut out = HostDiskIoStats::default();
        let fns = iokit();
        let (Some(matching_fn), Some(get_services), Some(iter_next), Some(io_rel), Some(create_props), Some(get_tid), Some(dict_tid), Some(cf_rel)) = (
            fns.io_matching,
            fns.io_get_services,
            fns.io_iter_next,
            fns.io_release,
            fns.io_create_props,
            fns.cf_get_type_id,
            fns.cf_dict_type_id,
            fns.cf_release,
        ) else {
            return out;
        };

        // SAFETY: Standard IOKit IOBlockStorageDriver statistics lookup, on demand.
        unsafe {
            let matching = matching_fn(b"IOBlockStorageDriver\0".as_ptr().cast::<c_char>());
            if matching.is_null() {
                return out;
            }
            let mut iter: u32 = 0;
            if get_services(0, matching, &mut iter) != 0 || iter == 0 {
                return out;
            }
            loop {
                let svc = iter_next(iter);
                if svc == 0 {
                    break;
                }
                let mut props: *mut c_void = ptr::null_mut();
                if create_props(svc, &mut props, ptr::null(), 0) == 0 && !props.is_null() {
                    if let Some(st) = cf_dict_get(fns, props, b"Statistics\0")
                        && get_tid(st) == dict_tid()
                    {
                        out.reads_completed = out.reads_completed.saturating_add(
                            cf_dict_get(fns, st, b"Operations (Read)\0")
                                .and_then(|v| cf_number_u64(fns, v))
                                .unwrap_or(0),
                        );
                        out.sectors_read = out.sectors_read.saturating_add(
                            cf_dict_get(fns, st, b"Bytes (Read)\0")
                                .and_then(|v| cf_number_u64(fns, v))
                                .unwrap_or(0)
                                / 512,
                        );
                        out.read_time_ms = out.read_time_ms.saturating_add(
                            cf_dict_get(fns, st, b"Total Time (Read)\0")
                                .and_then(|v| cf_number_u64(fns, v))
                                .unwrap_or(0)
                                / 1_000_000,
                        );
                        out.writes_completed = out.writes_completed.saturating_add(
                            cf_dict_get(fns, st, b"Operations (Write)\0")
                                .and_then(|v| cf_number_u64(fns, v))
                                .unwrap_or(0),
                        );
                        out.sectors_written = out.sectors_written.saturating_add(
                            cf_dict_get(fns, st, b"Bytes (Write)\0")
                                .and_then(|v| cf_number_u64(fns, v))
                                .unwrap_or(0)
                                / 512,
                        );
                        out.write_time_ms = out.write_time_ms.saturating_add(
                            cf_dict_get(fns, st, b"Total Time (Write)\0")
                                .and_then(|v| cf_number_u64(fns, v))
                                .unwrap_or(0)
                                / 1_000_000,
                        );
                    }
                    cf_rel(props);
                }
                io_rel(svc);
            }
            io_rel(iter);
        }
        out
    }

    pub fn query_proc_metrics(host_pid: i32) -> Option<HostProcMetrics> {
        if host_pid <= 0 {
            return None;
        }
        let mut info = ProcTaskInfo::default();
        let expected = mem::size_of::<ProcTaskInfo>() as c_int;
        // SAFETY: Valid pid and properly sized ProcTaskInfo output buffer.
        let got = unsafe {
            proc_pidinfo(
                host_pid as c_int,
                PROC_PIDTASKINFO,
                0,
                (&mut info as *mut ProcTaskInfo).cast(),
                expected,
            )
        };
        if got < expected {
            return None;
        }
        let mut tb = MachTimebaseInfo { numer: 1, denom: 1 };
        // SAFETY: Valid MachTimebaseInfo output buffer.
        let _ = unsafe { mach_timebase_info(&mut tb) };
        let denom = u128::from(tb.denom.max(1));
        let numer = u128::from(tb.numer.max(1));
        let user_ns = (u128::from(info.pti_total_user).saturating_mul(numer)) / denom;
        let sys_ns = (u128::from(info.pti_total_system).saturating_mul(numer)) / denom;
        // Linux USER_HZ = 100 Hz -> 10_000_000 ns per tick.
        let utime_ticks = (user_ns / 10_000_000) as u64;
        let stime_ticks = (sys_ns / 10_000_000) as u64;

        let mut path_buf = [0u8; PROC_PIDPATHINFO_MAXSIZE as usize];
        // SAFETY: Valid buffer of PROC_PIDPATHINFO_MAXSIZE bytes.
        let plen = unsafe {
            proc_pidpath(
                host_pid as c_int,
                path_buf.as_mut_ptr().cast(),
                PROC_PIDPATHINFO_MAXSIZE,
            )
        };
        let exe = if plen > 0 {
            let n = (plen as usize).min(path_buf.len());
            let s = String::from_utf8_lossy(&path_buf[..n]).to_string();
            if s.is_empty() { None } else { Some(s) }
        } else {
            None
        };
        let comm = exe.as_deref().and_then(|p| {
            let base = p.rsplit('/').next().unwrap_or(p);
            if base.is_empty() {
                None
            } else {
                Some(base.chars().take(15).collect())
            }
        });
        Some(HostProcMetrics {
            utime_ticks,
            stime_ticks,
            vsize_bytes: info.pti_virtual_size,
            rss_bytes: info.pti_resident_size,
            comm,
            exe,
        })
    }
}

/// Query live host GPU statistics on demand (0% idle CPU).
pub fn query_host_gpu_stats() -> HostGpuStats {
    #[cfg(target_os = "macos")]
    {
        macos_telemetry::query_gpu_stats()
    }
    #[cfg(not(target_os = "macos"))]
    {
        HostGpuStats {
            busy_percent: 0,
            vram_used_bytes: 0,
            vram_total_bytes: 4 * 1024 * 1024 * 1024,
            product_name: "Virtual GPU".to_string(),
        }
    }
}

/// Query live host disk I/O counters on demand (0% idle CPU).
pub fn query_host_disk_io_stats() -> HostDiskIoStats {
    #[cfg(target_os = "macos")]
    {
        macos_telemetry::query_disk_io_stats()
    }
    #[cfg(not(target_os = "macos"))]
    {
        HostDiskIoStats::default()
    }
}

/// Query live host process metrics for `host_pid` on demand (0% idle CPU).
pub fn query_host_proc_metrics(host_pid: i32) -> Option<HostProcMetrics> {
    #[cfg(target_os = "macos")]
    {
        macos_telemetry::query_proc_metrics(host_pid)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = host_pid;
        None
    }
}

/// Format the systemd scope unit name for a running host macOS GUI application
/// under `/user.slice/user-<uid>.slice/user@<uid>.service/app.slice/` so KDE
/// `KSysGuard::ApplicationDataModel` matches `macos-<sanitized_bundle_id>.desktop`.
pub fn macos_app_scope_name(sanitized_bundle_id: &str, host_pid: i32) -> String {
    // systemd unit escaping encodes `-` as `\x2d` so ApplicationDataModel's
    // regex extracts desktop ID `macos-<sanitized_bundle_id>` cleanly.
    let escaped = format!("macos-{sanitized_bundle_id}").replace('-', "\\x2d");
    format!("app-macos-{escaped}-{host_pid}.scope")
}

/// Extract a readable fallback command name from a macOS app scope cgroup path.
fn comm_from_macos_scope_path(cg_path: &str) -> String {
    let leaf = cg_path.rsplit('/').next().unwrap_or("macos-app");
    let stripped = leaf
        .strip_prefix("app-macos-")
        .unwrap_or(leaf)
        .strip_suffix(".scope")
        .unwrap_or(leaf);
    let without_pid = stripped.rsplit_once('-').map_or(stripped, |(prefix, _)| prefix);
    let unescaped = without_pid.replace("\\x2d", "-");
    let app_part = unescaped.strip_prefix("macos-").unwrap_or(&unescaped);
    let short = app_part.rsplit('.').next().unwrap_or(app_part);
    let clean: String = short.chars().take(15).collect();
    if clean.is_empty() {
        "macos-app".to_string()
    } else {
        clean
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IdExtent {
    pub inside: u32,
    pub outside: u32,
    pub length: u32,
}

#[derive(Clone, Debug)]
pub struct UserNs {
    pub id: u64,
    pub parent: Option<u64>,
    pub owner_uid: u32,
    pub owner_gid: u32,
    pub uid_map: Option<Vec<IdExtent>>,
    pub gid_map: Option<Vec<IdExtent>>,
    pub setgroups_denied: bool,
}

impl UserNs {
    pub fn initial(native_uid: u32, native_gid: u32) -> Self {
        Self {
            id: 0xF000_0001,
            parent: None,
            owner_uid: native_uid,
            owner_gid: native_gid,
            uid_map: Some(vec![IdExtent {
                inside: 0,
                outside: 0,
                length: u32::MAX,
            }]),
            gid_map: Some(vec![IdExtent {
                inside: 0,
                outside: 0,
                length: u32::MAX,
            }]),
            setgroups_denied: false,
        }
    }

    pub fn map_from_native(extents: Option<&[IdExtent]>, native: u32) -> u32 {
        let Some(extents) = extents else {
            return OVERFLOW_ID;
        };
        for e in extents {
            if native >= e.outside && (native - e.outside) < e.length {
                return e.inside + (native - e.outside);
            }
        }
        OVERFLOW_ID
    }

    pub fn map_to_native(extents: Option<&[IdExtent]>, guest: u32) -> Option<u32> {
        let extents = extents?;
        for e in extents {
            if guest >= e.inside && (guest - e.inside) < e.length {
                return Some(e.outside + (guest - e.inside));
            }
        }
        None
    }

    pub fn format_map(extents: Option<&[IdExtent]>) -> String {
        let Some(extents) = extents else {
            return String::new();
        };
        let mut s = String::new();
        for e in extents {
            s.push_str(&format!("{:10} {:10} {:10}\n", e.inside, e.outside, e.length));
        }
        s
    }

    pub fn parse_map(text: &str) -> Result<Vec<IdExtent>, i32> {
        let mut extents = Vec::new();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            if extents.len() >= 5 {
                return Err(-libc::EINVAL);
            }
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() != 3 {
                return Err(-libc::EINVAL);
            }
            let inside: u32 = parts[0].parse().map_err(|_| -libc::EINVAL)?;
            let outside: u32 = parts[1].parse().map_err(|_| -libc::EINVAL)?;
            let length: u32 = parts[2].parse().map_err(|_| -libc::EINVAL)?;
            if length == 0
                || inside.checked_add(length).is_none()
                || outside.checked_add(length).is_none()
            {
                return Err(-libc::EINVAL);
            }
            // Reject overlapping ranges.
            for prev in &extents {
                let prev: &IdExtent = prev;
                let in_overlap =
                    inside < prev.inside + prev.length && prev.inside < inside + length;
                let out_overlap =
                    outside < prev.outside + prev.length && prev.outside < outside + length;
                if in_overlap || out_overlap {
                    return Err(-libc::EINVAL);
                }
            }
            extents.push(IdExtent {
                inside,
                outside,
                length,
            });
        }
        if extents.is_empty() {
            return Err(-libc::EINVAL);
        }
        Ok(extents)
    }
}

#[derive(Clone, Debug)]
pub struct UtsNs {
    pub id: u64,
    pub owner_user_ns: u64,
    pub nodename: String,
    pub domainname: String,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MountPropagation {
    #[default]
    Private,
    Shared(u32),
    Slave(u32),
    Unbindable,
}

#[derive(Clone, Debug)]
pub struct MountEntry {
    pub mount_id: u32,
    pub source: String,
    pub target: String,
    pub fstype: String,
    pub options: String,
    pub host_path: Option<String>,
    pub propagation: MountPropagation,
}

#[derive(Clone, Debug)]
pub struct MountNs {
    pub id: u64,
    pub owner_user_ns: u64,
    pub root: String,
    pub mounts: Vec<MountEntry>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MountPropKind {
    Private,
    Shared,
    Slave,
    Unbindable,
}

fn parse_mount_propagation(options: &str) -> Option<(MountPropKind, bool)> {
    match options.trim().to_ascii_lowercase().as_str() {
        "private" => Some((MountPropKind::Private, false)),
        "rprivate" => Some((MountPropKind::Private, true)),
        "shared" => Some((MountPropKind::Shared, false)),
        "rshared" => Some((MountPropKind::Shared, true)),
        "slave" => Some((MountPropKind::Slave, false)),
        "rslave" => Some((MountPropKind::Slave, true)),
        "unbindable" => Some((MountPropKind::Unbindable, false)),
        "runbindable" => Some((MountPropKind::Unbindable, true)),
        _ => None,
    }
}

fn mangle_mount_field(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            ' ' => out.push_str("\\040"),
            '\t' => out.push_str("\\011"),
            '\n' => out.push_str("\\012"),
            '\r' => out.push_str("\\015"),
            '\\' => out.push_str("\\134"),
            other => out.push(other),
        }
    }
    out
}

fn is_forbidden_host_bind_path(path: &str) -> bool {
    let trimmed = if path.len() > 1 {
        path.trim_end_matches('/')
    } else {
        path
    };
    if trimmed == "/" {
        return true;
    }
    const FORBIDDEN: &[&str] = &[
        "/etc",
        "/private/etc",
        "/root",
        "/boot",
        "/proc",
        "/sys",
        "/dev",
        "/sbin",
        "/usr/sbin",
        "/System",
        "/Library",
        "/private/var/db",
    ];
    FORBIDDEN
        .iter()
        .any(|prefix| trimmed == *prefix || trimmed.starts_with(&format!("{prefix}/")))
}

fn is_allowed_hl_backing_path(path: &str) -> bool {
    if path.starts_with("/tmp/hl-") || path.starts_with("/private/tmp/hl-") {
        return true;
    }
    if let Ok(tmpdir) = std::env::var("TMPDIR") {
        let trimmed = tmpdir.trim_end_matches('/');
        if !trimmed.is_empty() && trimmed.starts_with('/') {
            let prefix = format!("{trimmed}/hl-");
            if path.starts_with(&prefix) {
                return true;
            }
            if let Ok(canon) = std::fs::canonicalize(trimmed) {
                let cprefix = format!("{}/hl-", canon.to_string_lossy().trim_end_matches('/'));
                if path.starts_with(&cprefix) {
                    return true;
                }
            }
        }
    }
    false
}

fn path_within_root(candidate: &std::path::Path, root: &std::path::Path) -> bool {
    candidate == root || candidate.starts_with(root)
}

/// Resolve an absolute host path component-by-component, following symlinks
/// across existing ancestors as well as dangling final symlinks (up to 40 hops),
/// while preserving any remaining non-existent suffix components cleanly.
fn resolve_host_path_with_ancestors(path: &std::path::Path) -> Result<std::path::PathBuf, i32> {
    use std::collections::VecDeque;
    use std::ffi::OsString;
    use std::path::{Component, PathBuf};

    const MAX_SYMLINK_HOPS: usize = 40;

    if !path.is_absolute() {
        return Err(-libc::EINVAL);
    }

    let mut pending: VecDeque<OsString> = VecDeque::new();
    for comp in path.components() {
        match comp {
            Component::RootDir | Component::CurDir => {}
            Component::ParentDir => pending.push_back(OsString::from("..")),
            Component::Normal(seg) => pending.push_back(seg.to_os_string()),
            Component::Prefix(_) => return Err(-libc::EINVAL),
        }
    }

    let mut resolved = PathBuf::from("/");
    let mut hops = 0usize;

    while let Some(seg) = pending.pop_front() {
        if seg == "." {
            continue;
        }
        if seg == ".." {
            resolved.pop();
            continue;
        }
        resolved.push(&seg);
        match std::fs::symlink_metadata(&resolved) {
            Ok(meta) if meta.file_type().is_symlink() => {
                hops += 1;
                if hops > MAX_SYMLINK_HOPS {
                    return Err(-libc::ELOOP);
                }
                let target = std::fs::read_link(&resolved)
                    .map_err(|e| -e.raw_os_error().unwrap_or(libc::EIO))?;
                resolved.pop();
                if target.is_absolute() {
                    resolved = PathBuf::from("/");
                }
                let mut target_comps: Vec<OsString> = Vec::new();
                for comp in target.components() {
                    match comp {
                        Component::RootDir | Component::CurDir => {}
                        Component::ParentDir => target_comps.push(OsString::from("..")),
                        Component::Normal(s) => target_comps.push(s.to_os_string()),
                        Component::Prefix(_) => return Err(-libc::EINVAL),
                    }
                }
                for comp in target_comps.into_iter().rev() {
                    pending.push_front(comp);
                }
            }
            Ok(_) => {}
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                ) => {}
            Err(e) => {
                return Err(-e.raw_os_error().unwrap_or(libc::EACCES));
            }
        }
    }

    Ok(resolved)
}

impl MountNs {
    pub fn initial(id: u64, owner_user_ns: u64) -> Self {
        Self {
            id,
            owner_user_ns,
            root: "/".to_string(),
            mounts: vec![
                MountEntry {
                    mount_id: 1,
                    source: "rootfs".to_string(),
                    target: "/".to_string(),
                    fstype: "ext4".to_string(),
                    options: "rw,relatime".to_string(),
                    host_path: None,
                    propagation: MountPropagation::Private,
                },
                MountEntry {
                    mount_id: 2,
                    source: "proc".to_string(),
                    target: "/proc".to_string(),
                    fstype: "proc".to_string(),
                    options: "rw,nosuid,nodev,noexec,relatime".to_string(),
                    host_path: None,
                    propagation: MountPropagation::Private,
                },
                MountEntry {
                    mount_id: 3,
                    source: "sysfs".to_string(),
                    target: "/sys".to_string(),
                    fstype: "sysfs".to_string(),
                    options: "rw,nosuid,nodev,noexec,relatime".to_string(),
                    host_path: None,
                    propagation: MountPropagation::Private,
                },
                MountEntry {
                    mount_id: 4,
                    source: "cgroup2".to_string(),
                    target: "/sys/fs/cgroup".to_string(),
                    fstype: "cgroup2".to_string(),
                    options: "rw,nosuid,nodev,noexec,relatime,nsdelegate".to_string(),
                    host_path: None,
                    propagation: MountPropagation::Private,
                },
                MountEntry {
                    mount_id: 5,
                    source: "tmpfs".to_string(),
                    target: "/run".to_string(),
                    fstype: "tmpfs".to_string(),
                    options: "rw,nosuid,nodev,mode=755".to_string(),
                    host_path: None,
                    propagation: MountPropagation::Private,
                },
                MountEntry {
                    mount_id: 6,
                    source: "devtmpfs".to_string(),
                    target: "/dev".to_string(),
                    fstype: "devtmpfs".to_string(),
                    options: "rw,nosuid,mode=755".to_string(),
                    host_path: None,
                    propagation: MountPropagation::Private,
                },
                MountEntry {
                    mount_id: 7,
                    source: "tmpfs".to_string(),
                    target: "/dev/shm".to_string(),
                    fstype: "tmpfs".to_string(),
                    options: "rw,nosuid,nodev".to_string(),
                    host_path: None,
                    propagation: MountPropagation::Private,
                },
            ],
        }
    }

    pub fn format_mounts(&self) -> String {
        let mut s = String::new();
        for m in &self.mounts {
            s.push_str(&format!(
                "{} {} {} {} 0 0\n",
                mangle_mount_field(&m.source),
                mangle_mount_field(&m.target),
                mangle_mount_field(&m.fstype),
                mangle_mount_field(&m.options),
            ));
        }
        s
    }

    pub fn format_mountinfo(&self) -> String {
        let mut s = String::new();
        for m in &self.mounts {
            let parent = if m.mount_id == 1 { 0 } else { 1 };
            let opt_field = match m.propagation {
                MountPropagation::Private => String::new(),
                MountPropagation::Shared(id) => format!("shared:{id} "),
                MountPropagation::Slave(id) => format!("master:{id} "),
                MountPropagation::Unbindable => "unbindable ".to_string(),
            };
            s.push_str(&format!(
                "{} {} 0:{} / {} {} {}- {} {} rw\n",
                m.mount_id,
                parent,
                m.mount_id,
                mangle_mount_field(&m.target),
                mangle_mount_field(&m.options),
                opt_field,
                mangle_mount_field(&m.fstype),
                mangle_mount_field(&m.source),
            ));
        }
        s
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Caps {
    pub effective: u64,
    pub permitted: u64,
    pub inheritable: u64,
    pub bounding: u64,
    pub ambient: u64,
}

impl Caps {
    pub fn full() -> Self {
        Self {
            effective: CAP_FULL,
            permitted: CAP_FULL,
            inheritable: 0,
            bounding: CAP_FULL,
            ambient: 0,
        }
    }

    pub fn empty() -> Self {
        Self {
            effective: 0,
            permitted: 0,
            inheritable: 0,
            bounding: 0,
            ambient: 0,
        }
    }

    pub fn has_effective(&self, cap: u32) -> bool {
        cap <= CAP_LAST_CAP && (self.effective & (1u64 << cap)) != 0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NsSet {
    pub user: u64,
    pub pid: u64,
    pub pid_for_children: u64,
    pub mnt: u64,
    pub uts: u64,
    pub ipc: u64,
    pub net: u64,
    pub cgroup: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProcState {
    Running,
    Zombie(i32),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VirtualCred {
    pub ruid: u32,
    pub euid: u32,
    pub suid: u32,
    pub rgid: u32,
    pub egid: u32,
    pub sgid: u32,
}

#[derive(Clone, Debug)]
pub struct ProcessEntry {
    pub vpid: i32,
    pub vppid: i32,
    pub pgid: i32,
    pub sid: i32,
    pub host_pid: i32,
    pub native_uid: u32,
    pub native_gid: u32,
    pub vcred: Option<VirtualCred>,
    pub comm: String,
    pub exe: String,
    pub cmdline: Vec<String>,
    pub is_subreaper: bool,
    pub state: ProcState,
    pub ns: NsSet,
    pub caps: Caps,
    pub no_new_privs: bool,
    pub seccomp_mode: u8,
    pub seccomp_filters: u32,
    pub host_exec_caps: u64,
    pub is_native_child: bool,
    /// True only when this process was originally registered as a direct child
    /// of initial-userns root `vpid 1` (never set when `process_exit` reparents
    /// orphans to `vpid 1` or via `CLONE_PARENT`), or directly at container
    /// start (`parent_vpid == None`) with a canonical service-manager binary.
    pub born_from_init: bool,
    /// Monotonic latch for Android Binder service-manager `AID_SYSTEM` (uid 1000)
    /// privilege: granted only at `OP_REGISTER` time for an `init`-spawned child
    /// (pre-exec `init` clone or direct canonical service-manager binary), locked
    /// on its first canonical `OP_EXEC`, and permanently cleared on any other
    /// `OP_EXEC`, non-{0,1000} `set_cred`, or `CLONE_NEWUSER`.
    pub init_spawned_service_mgr_eligible: bool,
    /// Whether this process has already completed its initial post-`init`-fork
    /// `OP_EXEC` transition into a canonical Android service manager binary.
    pub service_mgr_exec_done: bool,
    pub oom_score_adj: i16,
    pub oom_score_adj_min: i16,
}

/// True when `exe` normalizes to one of the 9 exact canonical read-only
/// Android Binder service-manager binary paths.
pub fn is_canonical_android_service_manager_exe(exe: &str) -> bool {
    let trimmed = exe.trim_start_matches('/');
    let mut normalized = String::with_capacity(trimmed.len() + 1);
    normalized.push('/');
    let mut prev_slash = true;
    for ch in trimmed.chars() {
        if ch == '/' {
            if !prev_slash {
                normalized.push('/');
                prev_slash = true;
            }
        } else {
            normalized.push(ch);
            prev_slash = false;
        }
    }
    matches!(
        normalized.as_str(),
        "/system/bin/servicemanager"
            | "/system/bin/hwservicemanager"
            | "/system/bin/vndservicemanager"
            | "/vendor/bin/servicemanager"
            | "/vendor/bin/hwservicemanager"
            | "/vendor/bin/vndservicemanager"
            | "/system_ext/bin/servicemanager"
            | "/system_ext/bin/hwservicemanager"
            | "/system_ext/bin/vndservicemanager"
    )
}

fn is_sensitive_proc_read_leaf(rest: &str) -> bool {
    matches!(rest, "environ" | "maps" | "smaps" | "mem" | "fd") || rest.starts_with("fd/")
}

fn is_sensitive_proc_readlink_leaf(rest: &str) -> bool {
    matches!(rest, "exe" | "root" | "cwd") || rest.starts_with("fd/") || rest.starts_with("ns/")
}

/// Complete per-container kernel simulation state owned by `wc-hl-manager`.
pub struct ContainerState {
    pub container_id: String,
    pub boot_id: String,
    pub native_uid: u32,
    pub native_gid: u32,
    pub cgroups: CgroupTree,
    pub procs: BTreeMap<i32, ProcessEntry>,
    // Non-leader TIDs share the PID allocator but are never waitable children.
    thread_groups: BTreeMap<i32, i32>,
    pub host_to_vpid: BTreeMap<i32, i32>,
    pub user_ns: BTreeMap<u64, UserNs>,
    pub uts_ns: BTreeMap<u64, UtsNs>,
    pub mnt_ns: BTreeMap<u64, MountNs>,
    pub net_ns_owners: BTreeMap<u64, u64>,
    pub pid_ns_owners: BTreeMap<u64, u64>,
    pub pid_ns_parents: BTreeMap<u64, u64>,
    pub ipc_ns_owners: BTreeMap<u64, u64>,
    pub next_vpid: i32,
    pub next_ns_id: u64,
    pub next_mount_id: u32,
    pub next_peer_group_id: u32,
    pub initial_ns: NsSet,
    pub host_exec: HostExecConfig,
    pub allowed_bind_roots: Vec<std::path::PathBuf>,
    rfkill_state_file: Option<std::path::PathBuf>,
}

impl ContainerState {
    pub fn new(container_id: String, native_uid: u32, native_gid: u32) -> Self {
        let u0 = UserNs::initial(native_uid, native_gid);
        let init_ns = NsSet {
            user: u0.id,
            pid: 0xF000_0002,
            pid_for_children: 0xF000_0002,
            mnt: 0xF000_0003,
            uts: 0xF000_0004,
            ipc: 0xF000_0005,
            net: 0xF000_0006,
            cgroup: 0xF000_0007,
        };
        let mut user_ns = BTreeMap::new();
        user_ns.insert(u0.id, u0);

        let mut uts_ns = BTreeMap::new();
        uts_ns.insert(
            init_ns.uts,
            UtsNs {
                id: init_ns.uts,
                owner_user_ns: init_ns.user,
                nodename: "hyperlinux".to_string(),
                domainname: "(none)".to_string(),
            },
        );

        let mut mnt_ns = BTreeMap::new();
        mnt_ns.insert(init_ns.mnt, MountNs::initial(init_ns.mnt, init_ns.user));

        let mut net_ns_owners = BTreeMap::new();
        net_ns_owners.insert(init_ns.net, init_ns.user);
        let mut pid_ns_owners = BTreeMap::new();
        pid_ns_owners.insert(init_ns.pid, init_ns.user);
        let mut ipc_ns_owners = BTreeMap::new();
        ipc_ns_owners.insert(init_ns.ipc, init_ns.user);

        let mut cgroups = CgroupTree::new();
        cgroups.set_root_user_ns(init_ns.user);

        Self {
            container_id,
            boot_id: "00000000-0000-4000-8000-000000000001".to_string(),
            native_uid,
            native_gid,
            cgroups,
            procs: BTreeMap::new(),
            thread_groups: BTreeMap::new(),
            host_to_vpid: BTreeMap::new(),
            user_ns,
            uts_ns,
            mnt_ns,
            net_ns_owners,
            pid_ns_owners,
            pid_ns_parents: BTreeMap::new(),
            ipc_ns_owners,
            next_vpid: 1,
            next_ns_id: 0xF000_0100,
            next_mount_id: 100,
            next_peer_group_id: 1,
            initial_ns: init_ns,
            host_exec: HostExecConfig::default(),
            allowed_bind_roots: Vec::new(),
            rfkill_state_file: None,
        }
    }

    #[cfg(test)]
    pub fn set_rfkill_state_file(&mut self, path: std::path::PathBuf) {
        self.rfkill_state_file = Some(path);
    }

    pub fn add_allowed_bind_root(&mut self, root: std::path::PathBuf) {
        let canon = resolve_host_path_with_ancestors(&root)
            .ok()
            .unwrap_or(root);
        let s = canon.to_string_lossy();
        let trimmed = s.trim_end_matches('/');
        if trimmed.is_empty()
            || matches!(
                trimmed,
                "/" | "/tmp" | "/private/tmp" | "/var/tmp" | "/private/var/tmp"
            )
            || is_forbidden_host_bind_path(trimmed)
        {
            return;
        }
        if !self.allowed_bind_roots.contains(&canon) {
            self.allowed_bind_roots.push(canon);
        }
    }

    /// Return true if `ancestor_user_ns` is a strict ancestor of `target_user_ns`.
    pub fn is_user_ns_ancestor(&self, ancestor_user_ns: u64, target_user_ns: u64) -> bool {
        let mut cur = self.user_ns.get(&target_user_ns).and_then(|u| u.parent);
        let mut depth = 0usize;
        while let Some(id) = cur {
            if id == ancestor_user_ns {
                return true;
            }
            depth += 1;
            if depth > MAX_NAMESPACES {
                break;
            }
            cur = self.user_ns.get(&id).and_then(|u| u.parent);
        }
        false
    }

    /// Return true if `ancestor_user_ns` is equal to or an ancestor of `target_user_ns`.
    pub fn is_user_ns_same_or_ancestor(&self, ancestor_user_ns: u64, target_user_ns: u64) -> bool {
        ancestor_user_ns == target_user_ns
            || self.is_user_ns_ancestor(ancestor_user_ns, target_user_ns)
    }

    /// Walk `user_ns` parent pointers up to the highest non-initial `user_ns`
    /// (the direct child of `self.initial_ns.user`), or return
    /// `self.initial_ns.user` if `user_ns == self.initial_ns.user`.
    pub fn top_non_init_user_ns(&self, user_ns: u64) -> u64 {
        if user_ns == self.initial_ns.user {
            return self.initial_ns.user;
        }
        let mut cur = user_ns;
        for _ in 0..MAX_NAMESPACES {
            match self.user_ns.get(&cur).and_then(|u| u.parent) {
                Some(parent) if parent != self.initial_ns.user => cur = parent,
                _ => break,
            }
        }
        cur
    }

    /// Linux `ns_capable(proc, target_owner_user_ns, cap)`: a process holds
    /// capability `cap` over a resource/namespace owned by `target_owner_user_ns`
    /// only if its own `user_ns` is `target_owner_user_ns` or an ancestor of it,
    /// AND `cap` is set in its effective capability set.
    pub fn ns_capable(&self, proc: &ProcessEntry, target_owner_user_ns: u64, cap: u32) -> bool {
        (proc.ns.user == target_owner_user_ns
            || self.is_user_ns_ancestor(proc.ns.user, target_owner_user_ns))
            && proc.caps.has_effective(cap)
    }

    /// Return `true` if `target_pid_ns` is equal to `viewer_pid_ns` or a
    /// descendant PID namespace of `viewer_pid_ns` (never an outer or sibling
    /// PID namespace).
    pub fn is_pid_ns_visible(&self, viewer_pid_ns: u64, target_pid_ns: u64) -> bool {
        if viewer_pid_ns == target_pid_ns {
            return true;
        }
        let mut cur = self.pid_ns_parents.get(&target_pid_ns).copied();
        let mut depth = 0usize;
        while let Some(parent) = cur {
            if parent == viewer_pid_ns {
                return true;
            }
            depth += 1;
            if depth > MAX_NAMESPACES {
                break;
            }
            cur = self.pid_ns_parents.get(&parent).copied();
        }
        false
    }

    /// Return `true` if `target_vpid` is visible from `viewer_pid_ns`.
    pub fn is_vpid_visible_to(&self, viewer_pid_ns: u64, target_vpid: i32) -> bool {
        if target_vpid >= MACOS_PROC_VPID_BASE {
            return viewer_pid_ns == self.initial_ns.pid && self.is_active_macos_vpid(target_vpid);
        }
        let tgid = self
            .thread_groups
            .get(&target_vpid)
            .copied()
            .unwrap_or(target_vpid);
        let Some(proc) = self.procs.get(&tgid) else {
            return false;
        };
        self.is_pid_ns_visible(viewer_pid_ns, proc.ns.pid)
    }

    /// Linux `ptrace_may_access(caller, target, PTRACE_MODE_READ_FSCREDS)`:
    /// grants access to sensitive `/proc/<pid>` entries (`/environ`, `/exe`,
    /// `/maps`, `/smaps`, `/fd/*`, `/mem`, `/root`, `/cwd`, `/ns/*`) only if
    /// `caller` is the same process, shares the exact effective/real/saved UID
    /// & GID in the same `user_ns`, or holds `CAP_SYS_PTRACE` over `target`'s
    /// `user_ns` (including initial-userns root).
    pub fn ptrace_may_access(&self, caller_vpid: i32, target_vpid: i32) -> bool {
        let caller_tgid = self
            .thread_groups
            .get(&caller_vpid)
            .copied()
            .unwrap_or(caller_vpid);
        let Some(caller) = self.procs.get(&caller_tgid) else {
            return false;
        };
        if caller.state != ProcState::Running {
            return false;
        }
        if target_vpid >= MACOS_PROC_VPID_BASE {
            if !self.is_active_macos_vpid(target_vpid) {
                return false;
            }
            if self.ns_capable(caller, self.initial_ns.user, CAP_SYS_PTRACE) {
                return true;
            }
            let ck = Self::effective_kcred(caller);
            return caller.ns.user == self.initial_ns.user
                && ck.euid == self.native_uid
                && ck.egid == self.native_gid;
        }
        let target_tgid = self
            .thread_groups
            .get(&target_vpid)
            .copied()
            .unwrap_or(target_vpid);
        if caller_tgid == target_tgid {
            return true;
        }
        let Some(target) = self.procs.get(&target_tgid) else {
            return false;
        };
        if self.ns_capable(caller, target.ns.user, CAP_SYS_PTRACE) {
            return true;
        }
        let ck = Self::effective_kcred(caller);
        let tk = Self::effective_kcred(target);
        caller.ns.user == target.ns.user
            && ck.euid == tk.ruid
            && ck.euid == tk.euid
            && ck.euid == tk.suid
            && ck.egid == tk.rgid
            && ck.egid == tk.egid
            && ck.egid == tk.sgid
    }

    /// Linux POSIX `check_kill_permission(caller, target)` plus PID-namespace
    /// visibility: allows signaling/resolving `target` iff `target` is visible
    /// in `caller`'s PID namespace AND either:
    /// - `caller` is the same thread group as `target`,
    /// - `caller` holds `CAP_KILL`, `CAP_SYS_PTRACE`, or `CAP_SYS_ADMIN` over
    ///   `target`'s owning `user_ns` (including initial-userns root), or
    /// - `caller`'s real or effective `kuid` matches `target`'s real or saved
    ///   `kuid` (with virtual-root `vcred == None` treated as `kuid 0`).
    pub fn can_signal_process(&self, caller_vpid: i32, target_vpid: i32) -> bool {
        let caller_tgid = self
            .thread_groups
            .get(&caller_vpid)
            .copied()
            .unwrap_or(caller_vpid);
        let target_tgid = self
            .thread_groups
            .get(&target_vpid)
            .copied()
            .unwrap_or(target_vpid);
        let Some(caller) = self.procs.get(&caller_tgid) else {
            return false;
        };
        if caller.state != ProcState::Running {
            return false;
        }
        let Some(target) = self.procs.get(&target_tgid) else {
            return false;
        };
        if !self.is_pid_ns_visible(caller.ns.pid, target.ns.pid) {
            return false;
        }
        if caller_tgid == target_tgid {
            return true;
        }
        if self.ns_capable(caller, target.ns.user, CAP_KILL)
            || self.ns_capable(caller, target.ns.user, CAP_SYS_PTRACE)
            || self.ns_capable(caller, target.ns.user, CAP_SYS_ADMIN)
        {
            return true;
        }
        let caller_kuid_cred = Self::effective_kcred(caller);
        let target_kuid_cred = Self::effective_kcred(target);
        caller_kuid_cred.euid == target_kuid_cred.ruid
            || caller_kuid_cred.euid == target_kuid_cred.suid
            || caller_kuid_cred.ruid == target_kuid_cred.ruid
            || caller_kuid_cred.ruid == target_kuid_cred.suid
    }

    /// Return initial-userns `kuid`/`kgid` credentials for authorization checks,
    /// mapping virtual-root (`vcred == None`) to `uid 0` so an unprivileged
    /// process that dropped to `uid == native_uid` (e.g. `uid 1000` on a Linux
    /// host where `geteuid() == 1000`) never matches container root.
    pub(crate) fn effective_kcred(proc: &ProcessEntry) -> VirtualCred {
        proc.vcred.unwrap_or(VirtualCred {
            ruid: 0,
            euid: 0,
            suid: 0,
            rgid: 0,
            egid: 0,
            sgid: 0,
        })
    }

    /// Return the process's initial-userns (`kuid`/`kgid`) credentials.
    pub(crate) fn proc_kcred(proc: &ProcessEntry) -> VirtualCred {
        proc.vcred.unwrap_or(VirtualCred {
            ruid: proc.native_uid,
            euid: proc.native_uid,
            suid: proc.native_uid,
            rgid: proc.native_gid,
            egid: proc.native_gid,
            sgid: proc.native_gid,
        })
    }

    /// Map an initial-userns `kuid` down into `user_ns_id`.
    pub fn map_kuid_to_ns(&self, user_ns_id: u64, kuid: u32) -> u32 {
        if user_ns_id == self.initial_ns.user {
            return kuid;
        }
        let mut chain = Vec::new();
        let mut cur = user_ns_id;
        while cur != self.initial_ns.user {
            let Some(u) = self.user_ns.get(&cur) else {
                return OVERFLOW_ID;
            };
            chain.push(cur);
            if chain.len() > MAX_NAMESPACES {
                return OVERFLOW_ID;
            }
            let Some(parent) = u.parent else {
                break;
            };
            cur = parent;
        }
        let mut id = kuid;
        for ns_id in chain.into_iter().rev() {
            let Some(u) = self.user_ns.get(&ns_id) else {
                return OVERFLOW_ID;
            };
            let mapped = UserNs::map_from_native(u.uid_map.as_deref(), id);
            if mapped == OVERFLOW_ID && UserNs::map_to_native(u.uid_map.as_deref(), OVERFLOW_ID) != Some(id) {
                return OVERFLOW_ID;
            }
            id = mapped;
        }
        id
    }

    /// Map an initial-userns `kgid` down into `user_ns_id`.
    pub fn map_kgid_to_ns(&self, user_ns_id: u64, kgid: u32) -> u32 {
        if user_ns_id == self.initial_ns.user {
            return kgid;
        }
        let mut chain = Vec::new();
        let mut cur = user_ns_id;
        while cur != self.initial_ns.user {
            let Some(u) = self.user_ns.get(&cur) else {
                return OVERFLOW_ID;
            };
            chain.push(cur);
            if chain.len() > MAX_NAMESPACES {
                return OVERFLOW_ID;
            }
            let Some(parent) = u.parent else {
                break;
            };
            cur = parent;
        }
        let mut id = kgid;
        for ns_id in chain.into_iter().rev() {
            let Some(u) = self.user_ns.get(&ns_id) else {
                return OVERFLOW_ID;
            };
            let mapped = UserNs::map_from_native(u.gid_map.as_deref(), id);
            if mapped == OVERFLOW_ID && UserNs::map_to_native(u.gid_map.as_deref(), OVERFLOW_ID) != Some(id) {
                return OVERFLOW_ID;
            }
            id = mapped;
        }
        id
    }

    /// Map an inside-namespace UID in `user_ns_id` up to its initial-userns `kuid`.
    pub fn map_ns_uid_to_kuid(&self, user_ns_id: u64, ns_uid: u32) -> Option<u32> {
        let mut id = ns_uid;
        let mut cur = user_ns_id;
        let mut depth = 0usize;
        while cur != self.initial_ns.user {
            let u = self.user_ns.get(&cur)?;
            id = UserNs::map_to_native(u.uid_map.as_deref(), id)?;
            depth += 1;
            if depth > MAX_NAMESPACES {
                return None;
            }
            cur = u.parent?;
        }
        Some(id)
    }

    /// Map an inside-namespace GID in `user_ns_id` up to its initial-userns `kgid`.
    pub fn map_ns_gid_to_kgid(&self, user_ns_id: u64, ns_gid: u32) -> Option<u32> {
        let mut id = ns_gid;
        let mut cur = user_ns_id;
        let mut depth = 0usize;
        while cur != self.initial_ns.user {
            let u = self.user_ns.get(&cur)?;
            id = UserNs::map_to_native(u.gid_map.as_deref(), id)?;
            depth += 1;
            if depth > MAX_NAMESPACES {
                return None;
            }
            cur = u.parent?;
        }
        Some(id)
    }

    /// Return the process's effective UID in the initial user namespace (`kuid`),
    /// used for host-level / Binder `sender_uid` authorization so entering a
    /// child `user_ns` can never spoof initial-userns `uid=0`.
    pub fn effective_uid(&self, vpid: i32) -> Option<u32> {
        let tgid = self.thread_group_of(vpid).unwrap_or(vpid);
        let proc = self.procs.get(&tgid)?;
        Some(Self::proc_kcred(proc).euid)
    }

    pub fn thread_group_entries(&self) -> Vec<(i32, i32)> {
        self.thread_groups.iter().map(|(&t, &g)| (t, g)).collect()
    }

    fn alloc_ns_id(&mut self) -> u64 {
        let id = self.next_ns_id;
        self.next_ns_id += 1;
        id
    }

    fn alloc_vpid(&mut self) -> i32 {
        let pid = self.next_vpid;
        self.next_vpid += 1;
        pid
    }

    /// Returns true if `proc` is a running process in the initial user
    /// namespace with effective root (or `CAP_SYS_ADMIN` in the initial userns).
    pub fn is_proc_initial_userns_root(&self, proc: &ProcessEntry) -> bool {
        proc.state == ProcState::Running
            && proc.ns.user == self.initial_ns.user
            && (proc.vcred.is_none_or(|vc| vc.euid == 0)
                || self.ns_capable(proc, self.initial_ns.user, CAP_SYS_ADMIN))
    }

    /// Register a new root or child process inside the container.
    pub fn register_process(
        &mut self,
        host_pid: i32,
        parent_vpid: Option<i32>,
        comm: String,
        exe: String,
        cmdline: Vec<String>,
        clone_flags: u64,
    ) -> Result<(i32, Vec<CgroupEventChange>), i32> {
        if host_pid <= 0 {
            return Err(-libc::EINVAL);
        }
        if clone_flags & CLONE_THREAD != 0 {
            let raw_parent = parent_vpid.ok_or(-libc::ESRCH)?;
            let tgid = self.thread_group_of(raw_parent).unwrap_or(raw_parent);
            let (is_priv, leader_cg) = {
                let leader = self.procs.get(&tgid).ok_or(-libc::ESRCH)?;
                if leader.state != ProcState::Running || leader.host_pid != host_pid {
                    return Err(-libc::ESRCH);
                }
                (
                    self.is_proc_initial_userns_root(leader),
                    self.cgroups.cgroup_of_pid(tgid).to_string(),
                )
            };
            if self.thread_groups.len() >= MAX_THREAD_GROUPS {
                return Err(-libc::EAGAIN);
            }
            let per_leader = self.thread_groups.values().filter(|&&g| g == tgid).count();
            if per_leader >= MAX_THREADS_PER_PROC {
                return Err(-libc::EAGAIN);
            }
            let tid = self.alloc_vpid();
            let events = self
                .cgroups
                .move_thread_with_privilege(tid, &leader_cg, is_priv)?;
            self.thread_groups.insert(tid, tgid);
            return Ok((tid, events));
        }
        // If the parent pre-registered this child's host PID before returning
        // from clone/fork, reuse that exact vpid when the child connects.
        if host_pid > 0
            && let Some(&existing_vpid) = self.host_to_vpid.get(&host_pid)
            && self
                .procs
                .get(&existing_vpid)
                .is_some_and(|p| p.state == ProcState::Running)
        {
            return Ok((existing_vpid, Vec::new()));
        }
        // Validate parent state before capacity checks or vpid allocation so
        // an exited zombie (whose `ns` was reset to `initial_ns`) can never be
        // used as a registration parent, and so root vs unprivileged slot limits
        // are computed accurately.
        let parent_entry = if let Some(ppid) = parent_vpid {
            let parent_tgid = self.thread_group_of(ppid).unwrap_or(ppid);
            let p = self.procs.get(&parent_tgid).ok_or(-libc::ESRCH)?.clone();
            if p.state != ProcState::Running {
                return Err(-libc::ESRCH);
            }
            Some((parent_tgid, p))
        } else {
            None
        };
        let is_init_root_or_external = match &parent_entry {
            Some((_, p)) => {
                (clone_flags & CLONE_NEWUSER) == 0 && self.is_proc_initial_userns_root(p)
            }
            None => true,
        };
        let proc_limit = if is_init_root_or_external {
            MAX_TOTAL_PROCS
        } else {
            MAX_TOTAL_PROCS.saturating_sub(ROOT_RESERVED_PROC_SLOTS)
        };
        if self.procs.len() >= proc_limit {
            return Err(-libc::EAGAIN);
        }
        let vpid = self.alloc_vpid();
        let (
            vppid,
            pgid,
            sid,
            mut ns,
            caps,
            nnp,
            smode,
            sfilt,
            host_exec_caps,
            cgroup_path,
            vcred,
            oom_score_adj,
            oom_score_adj_min,
            born_from_init,
            init_spawned_service_mgr_eligible,
            service_mgr_exec_done,
        ) = if let Some((ppid, p)) = parent_entry {
            let mut child_ns = p.ns;
            child_ns.pid = child_ns.pid_for_children;
            let effective_ppid = if (clone_flags & CLONE_PARENT) != 0 {
                p.vppid
            } else {
                ppid
            };
            let parent_is_init_root = ppid == 1
                && (clone_flags & CLONE_PARENT) == 0
                && (clone_flags & CLONE_NEWUSER) == 0
                && p.state == ProcState::Running
                && p.ns.user == self.initial_ns.user
                && (p.vcred.is_none_or(|vc| vc.euid == 0)
                    || self.ns_capable(&p, self.initial_ns.user, CAP_SYS_ADMIN));
            let is_canonical_sm = is_canonical_android_service_manager_exe(&exe);
            let is_pre_exec_init_clone = !exe.is_empty() && exe == p.exe;
            let sm_eligible =
                parent_is_init_root && (is_canonical_sm || is_pre_exec_init_clone);
            let sm_exec_done = !sm_eligible || is_canonical_sm;
            (
                effective_ppid,
                p.pgid,
                p.sid,
                child_ns,
                p.caps,
                p.no_new_privs,
                p.seccomp_mode,
                p.seccomp_filters,
                p.host_exec_caps,
                self.cgroups.cgroup_of_pid(ppid).to_string(),
                p.vcred,
                p.oom_score_adj,
                p.oom_score_adj_min,
                parent_is_init_root,
                sm_eligible,
                sm_exec_done,
            )
        } else {
            let direct_canonical_sm =
                (clone_flags & CLONE_NEWUSER) == 0 && is_canonical_android_service_manager_exe(&exe);
            (
                0,
                vpid,
                vpid,
                self.initial_ns,
                Caps::full(),
                false,
                0,
                0,
                WC_HL_CAP_MACOS_EXEC,
                "/".to_string(),
                None,
                0,
                0,
                direct_canonical_sm,
                direct_canonical_sm,
                true,
            )
        };

        let need_admin = (clone_flags & (CLONE_NEWNS_ANY & !CLONE_NEWUSER)) != 0;
        if parent_vpid.is_some()
            && need_admin
            && (clone_flags & CLONE_NEWUSER) == 0
            && !caps.has_effective(CAP_SYS_ADMIN)
        {
            return Err(-libc::EPERM);
        }

        let owner_uid = vcred.map_or(self.native_uid, |vc| vc.euid);
        let owner_gid = vcred.map_or(self.native_gid, |vc| vc.egid);
        if (clone_flags & CLONE_NEWNS_ANY) != 0 {
            self.apply_new_namespaces(&mut ns, clone_flags, true, owner_uid, owner_gid)?;
        }

        let entry = ProcessEntry {
            vpid,
            vppid,
            pgid,
            sid,
            host_pid,
            native_uid: self.native_uid,
            native_gid: self.native_gid,
            vcred,
            comm,
            exe,
            cmdline,
            is_subreaper: vpid == 1,
            state: ProcState::Running,
            ns,
            caps: if (clone_flags & CLONE_NEWUSER) != 0 {
                Caps::full()
            } else {
                caps
            },
            no_new_privs: nnp,
            seccomp_mode: smode,
            seccomp_filters: sfilt,
            // Entering CLONE_NEWUSER never re-grants host-exec capability.
            host_exec_caps,
            is_native_child: false,
            born_from_init,
            init_spawned_service_mgr_eligible,
            service_mgr_exec_done,
            oom_score_adj,
            oom_score_adj_min,
        };

        self.procs.insert(vpid, entry);
        let prev_host_mapping = self.host_to_vpid.insert(host_pid, vpid);
        let events = match self
            .cgroups
            .move_pid_with_privilege(vpid, &cgroup_path, is_init_root_or_external)
        {
            Ok(ev) => ev,
            Err(err) => {
                self.procs.remove(&vpid);
                if let Some(prev) = prev_host_mapping {
                    self.host_to_vpid.insert(host_pid, prev);
                } else {
                    self.host_to_vpid.remove(&host_pid);
                }
                return Err(err);
            }
        };
        Ok((vpid, events))
    }

    /// Garbage-collect unreferenced `mnt_ns`, `uts_ns`, `user_ns`, and owner tables.
    pub fn gc_namespaces(&mut self) {
        let mut live_mnt = BTreeSet::new();
        let mut live_uts = BTreeSet::new();
        let mut live_user = BTreeSet::new();
        let mut live_net = BTreeSet::new();
        let mut live_pid = BTreeSet::new();
        let mut live_ipc = BTreeSet::new();
        live_mnt.insert(self.initial_ns.mnt);
        live_uts.insert(self.initial_ns.uts);
        live_user.insert(self.initial_ns.user);
        live_net.insert(self.initial_ns.net);
        live_pid.insert(self.initial_ns.pid);
        live_ipc.insert(self.initial_ns.ipc);
        for proc in self.procs.values() {
            live_mnt.insert(proc.ns.mnt);
            live_uts.insert(proc.ns.uts);
            live_net.insert(proc.ns.net);
            live_pid.insert(proc.ns.pid);
            live_pid.insert(proc.ns.pid_for_children);
            for start_pid_ns in [proc.ns.pid, proc.ns.pid_for_children] {
                let mut cur = self.pid_ns_parents.get(&start_pid_ns).copied();
                let mut depth = 0usize;
                while let Some(parent) = cur {
                    if !live_pid.insert(parent) {
                        break;
                    }
                    depth += 1;
                    if depth > MAX_NAMESPACES {
                        break;
                    }
                    cur = self.pid_ns_parents.get(&parent).copied();
                }
            }
            live_ipc.insert(proc.ns.ipc);
            let mut uid = Some(proc.ns.user);
            while let Some(id) = uid {
                if !live_user.insert(id) {
                    break;
                }
                uid = self.user_ns.get(&id).and_then(|u| u.parent);
            }
        }
        // Keep user_ns entries that still own a live mount/UTS/net/pid/ipc namespace.
        let mut owner_seeds: Vec<u64> = Vec::new();
        for m in self.mnt_ns.values() {
            if live_mnt.contains(&m.id) {
                owner_seeds.push(m.owner_user_ns);
            }
        }
        for u in self.uts_ns.values() {
            if live_uts.contains(&u.id) {
                owner_seeds.push(u.owner_user_ns);
            }
        }
        for (&nid, &owner) in &self.net_ns_owners {
            if live_net.contains(&nid) {
                owner_seeds.push(owner);
            }
        }
        for (&pid_id, &owner) in &self.pid_ns_owners {
            if live_pid.contains(&pid_id) {
                owner_seeds.push(owner);
            }
        }
        for (&ipc_id, &owner) in &self.ipc_ns_owners {
            if live_ipc.contains(&ipc_id) {
                owner_seeds.push(owner);
            }
        }
        for seed in owner_seeds {
            let mut uid = Some(seed);
            while let Some(id) = uid {
                if !live_user.insert(id) {
                    break;
                }
                uid = self.user_ns.get(&id).and_then(|u| u.parent);
            }
        }
        self.mnt_ns.retain(|id, _| live_mnt.contains(id));
        self.uts_ns.retain(|id, _| live_uts.contains(id));
        self.user_ns.retain(|id, _| live_user.contains(id));
        self.net_ns_owners.retain(|id, _| live_net.contains(id));
        self.pid_ns_owners.retain(|id, _| live_pid.contains(id));
        self.pid_ns_parents.retain(|id, _| live_pid.contains(id));
        self.ipc_ns_owners.retain(|id, _| live_ipc.contains(id));
    }

    /// Return true if `ancestor_vpid` equals `target_vpid` or is an ancestor
    /// of `target_vpid` in the container process tree.
    pub fn is_ancestor_or_same(&self, ancestor_vpid: i32, target_vpid: i32) -> bool {
        let anc = self.thread_groups.get(&ancestor_vpid).copied().unwrap_or(ancestor_vpid);
        let mut cur = self.thread_groups.get(&target_vpid).copied().unwrap_or(target_vpid);
        if anc == cur {
            return true;
        }
        let mut visited = BTreeSet::new();
        while cur > 0 && visited.insert(cur) {
            let Some(p) = self.procs.get(&cur) else {
                break;
            };
            if p.vppid == anc {
                return true;
            }
            cur = p.vppid;
        }
        false
    }

    fn apply_new_namespaces(
        &mut self,
        ns: &mut NsSet,
        flags: u64,
        is_clone: bool,
        owner_uid: u32,
        owner_gid: u32,
    ) -> Result<(), i32> {
        if ((flags & CLONE_NEWUSER) != 0 && self.user_ns.len() >= MAX_NAMESPACES)
            || ((flags & CLONE_NEWUTS) != 0 && self.uts_ns.len() >= MAX_NAMESPACES)
            || ((flags & CLONE_NEWNS) != 0 && self.mnt_ns.len() >= MAX_NAMESPACES)
        {
            self.gc_namespaces();
        }
        if ((flags & CLONE_NEWUSER) != 0 && self.user_ns.len() >= MAX_NAMESPACES)
            || ((flags & CLONE_NEWUTS) != 0 && self.uts_ns.len() >= MAX_NAMESPACES)
            || ((flags & CLONE_NEWNS) != 0 && self.mnt_ns.len() >= MAX_NAMESPACES)
        {
            return Err(-libc::ENOSPC);
        }
        if (flags & CLONE_NEWUSER) != 0 {
            let id = self.alloc_ns_id();
            self.user_ns.insert(
                id,
                UserNs {
                    id,
                    parent: Some(ns.user),
                    owner_uid,
                    owner_gid,
                    uid_map: None,
                    gid_map: None,
                    setgroups_denied: false,
                },
            );
            ns.user = id;
        }
        if (flags & CLONE_NEWPID) != 0 {
            let id = self.alloc_ns_id();
            self.pid_ns_owners.insert(id, ns.user);
            self.pid_ns_parents.insert(id, ns.pid);
            ns.pid_for_children = id;
            if is_clone {
                ns.pid = id;
            }
        }
        if (flags & CLONE_NEWUTS) != 0 {
            let id = self.alloc_ns_id();
            let prev = self.uts_ns.get(&ns.uts).cloned().unwrap_or(UtsNs {
                id,
                owner_user_ns: ns.user,
                nodename: "hyperlinux".to_string(),
                domainname: "(none)".to_string(),
            });
            self.uts_ns.insert(
                id,
                UtsNs {
                    id,
                    owner_user_ns: ns.user,
                    nodename: prev.nodename,
                    domainname: prev.domainname,
                },
            );
            ns.uts = id;
        }
        if (flags & CLONE_NEWNS) != 0 {
            let id = self.alloc_ns_id();
            let prev = self
                .mnt_ns
                .get(&ns.mnt)
                .cloned()
                .unwrap_or_else(|| MountNs::initial(id, ns.user));
            self.mnt_ns.insert(
                id,
                MountNs {
                    id,
                    owner_user_ns: ns.user,
                    root: prev.root,
                    mounts: prev.mounts,
                },
            );
            ns.mnt = id;
        }
        if (flags & CLONE_NEWIPC) != 0 {
            let id = self.alloc_ns_id();
            self.ipc_ns_owners.insert(id, ns.user);
            ns.ipc = id;
        }
        if (flags & CLONE_NEWNET) != 0 {
            let id = self.alloc_ns_id();
            self.net_ns_owners.insert(id, ns.user);
            ns.net = id;
        }
        if (flags & CLONE_NEWCGROUP) != 0 {
            ns.cgroup = self.alloc_ns_id();
        }
        Ok(())
    }

    pub fn unshare(&mut self, vpid: i32, flags: u64) -> Result<(), i32> {
        let tgid = self.thread_group_of(vpid).unwrap_or(vpid);
        let proc = self.procs.get(&tgid).ok_or(-libc::ESRCH)?;
        if proc.state != ProcState::Running {
            return Err(-libc::ESRCH);
        }
        let need_admin = (flags & (CLONE_NEWNS_ANY & !CLONE_NEWUSER)) != 0;
        if need_admin && (flags & CLONE_NEWUSER) == 0 && !proc.caps.has_effective(CAP_SYS_ADMIN) {
            return Err(-libc::EPERM);
        }
        let mut ns = proc.ns;
        let kcred = Self::proc_kcred(proc);
        self.apply_new_namespaces(&mut ns, flags, false, kcred.euid, kcred.egid)?;
        let proc = self.procs.get_mut(&tgid).ok_or(-libc::ESRCH)?;
        proc.ns = ns;
        if (flags & CLONE_NEWUSER) != 0 {
            proc.caps = Caps::full();
            proc.init_spawned_service_mgr_eligible = false;
            proc.service_mgr_exec_done = true;
        }
        self.gc_namespaces();
        Ok(())
    }

    pub fn set_subreaper(&mut self, vpid: i32, enable: bool) -> Result<(), i32> {
        let tgid = self.thread_group_of(vpid).unwrap_or(vpid);
        let proc = self.procs.get_mut(&tgid).ok_or(-libc::ESRCH)?;
        if proc.state != ProcState::Running {
            return Err(-libc::ESRCH);
        }
        proc.is_subreaper = enable;
        Ok(())
    }

    pub fn get_subreaper(&self, vpid: i32) -> Result<bool, i32> {
        let tgid = self.thread_group_of(vpid).unwrap_or(vpid);
        let proc = self.procs.get(&tgid).ok_or(-libc::ESRCH)?;
        if proc.state != ProcState::Running {
            return Err(-libc::ESRCH);
        }
        Ok(proc.is_subreaper)
    }

    pub fn update_exec(
        &mut self,
        vpid: i32,
        comm: String,
        exe: String,
        cmdline: Vec<String>,
    ) -> Result<(), i32> {
        let tgid = self.thread_group_of(vpid).unwrap_or(vpid);
        let proc = self.procs.get_mut(&tgid).ok_or(-libc::ESRCH)?;
        if proc.state != ProcState::Running {
            return Err(-libc::ESRCH);
        }
        let dead_tids: Vec<i32> = self
            .thread_groups
            .iter()
            .filter_map(|(&tid, &group)| (group == tgid).then_some(tid))
            .collect();
        self.thread_groups.retain(|_, group| *group != tgid);
        for tid in dead_tids {
            let _ = self.cgroups.remove_thread(tid);
        }
        if proc.init_spawned_service_mgr_eligible {
            if !proc.service_mgr_exec_done && is_canonical_android_service_manager_exe(&exe) {
                proc.service_mgr_exec_done = true;
            } else {
                proc.init_spawned_service_mgr_eligible = false;
                proc.service_mgr_exec_done = true;
            }
        }
        proc.comm = comm;
        proc.exe = exe;
        proc.cmdline = cmdline;
        Ok(())
    }

    pub fn update_seccomp_meta(
        &mut self,
        vpid: i32,
        no_new_privs: bool,
        seccomp_mode: u8,
        seccomp_filters: u32,
    ) -> Result<(), i32> {
        if seccomp_mode > 2 || (seccomp_mode == 0 && seccomp_filters > 0) {
            return Err(-libc::EINVAL);
        }
        let tgid = self.thread_group_of(vpid).unwrap_or(vpid);
        let proc = self.procs.get_mut(&tgid).ok_or(-libc::ESRCH)?;
        if proc.state != ProcState::Running {
            return Err(-libc::ESRCH);
        }
        // Enforce Linux monotonicity: NoNewPrivs can never revert true -> false,
        // Seccomp mode can never decrease or switch once enabled, and filter
        // count can never decrease.
        if proc.no_new_privs && !no_new_privs {
            return Err(-libc::EPERM);
        }
        if proc.seccomp_mode != 0 && seccomp_mode != proc.seccomp_mode {
            return Err(-libc::EPERM);
        }
        if seccomp_filters < proc.seccomp_filters {
            return Err(-libc::EPERM);
        }
        proc.no_new_privs = no_new_privs;
        proc.seccomp_mode = seccomp_mode;
        proc.seccomp_filters = seccomp_filters;
        Ok(())
    }

    pub fn set_host_exec_config(&mut self, config: HostExecConfig) {
        self.host_exec = config;
    }

    pub fn host_exec_config(&self) -> &HostExecConfig {
        &self.host_exec
    }

    /// Irreversibly drop `WC_HL_CAP_MACOS_EXEC` on `vpid` (and all future
    /// children forked from it).
    pub fn drop_host_exec_cap(&mut self, vpid: i32) -> Result<(), i32> {
        let tgid = self.thread_group_of(vpid).unwrap_or(vpid);
        let proc = self.procs.get_mut(&tgid).ok_or(-libc::ESRCH)?;
        if proc.state != ProcState::Running {
            return Err(-libc::ESRCH);
        }
        proc.host_exec_caps &= !WC_HL_CAP_MACOS_EXEC;
        Ok(())
    }

    pub fn has_host_exec_cap(&self, vpid: i32) -> Result<bool, i32> {
        let tgid = self.thread_group_of(vpid).unwrap_or(vpid);
        let proc = self.procs.get(&tgid).ok_or(-libc::ESRCH)?;
        if proc.state != ProcState::Running {
            return Err(-libc::ESRCH);
        }
        Ok(self.host_exec.allow_host_exec && (proc.host_exec_caps & WC_HL_CAP_MACOS_EXEC) != 0)
    }

    pub fn is_process_restricted(&self, vpid: i32) -> Result<bool, i32> {
        let tgid = self.thread_group_of(vpid).unwrap_or(vpid);
        let proc = self.procs.get(&tgid).ok_or(-libc::ESRCH)?;
        let non_initial_ns = proc.ns.user != self.initial_ns.user
            || proc.ns.pid != self.initial_ns.pid
            || proc.ns.mnt != self.initial_ns.mnt
            || proc.ns.uts != self.initial_ns.uts
            || proc.ns.ipc != self.initial_ns.ipc
            || proc.ns.net != self.initial_ns.net
            || proc.ns.cgroup != self.initial_ns.cgroup;
        let seccomp_active = proc.seccomp_mode != 0 || proc.seccomp_filters > 0;
        let cap_dropped = !self.host_exec.allow_host_exec
            || (proc.host_exec_caps & WC_HL_CAP_MACOS_EXEC) == 0;
        Ok(non_initial_ns || seccomp_active || proc.no_new_privs || cap_dropped)
    }

    pub fn build_host_exec_request(
        &self,
        vpid: i32,
        target_binary: Option<String>,
    ) -> Result<HostExecRequest, i32> {
        let tgid = self.thread_group_of(vpid).unwrap_or(vpid);
        let proc = self.procs.get(&tgid).ok_or(-libc::ESRCH)?;
        if proc.state != ProcState::Running {
            return Err(-libc::ESRCH);
        }
        let in_non_initial_ns = proc.ns.user != self.initial_ns.user
            || proc.ns.pid != self.initial_ns.pid
            || proc.ns.mnt != self.initial_ns.mnt
            || proc.ns.uts != self.initial_ns.uts
            || proc.ns.ipc != self.initial_ns.ipc
            || proc.ns.net != self.initial_ns.net
            || proc.ns.cgroup != self.initial_ns.cgroup;
        let network_isolated =
            self.host_exec.network_isolated || proc.ns.net != self.initial_ns.net;
        let seccomp_active = proc.seccomp_mode != 0 || proc.seccomp_filters > 0;
        let allow_host_exec =
            self.host_exec.allow_host_exec && (proc.host_exec_caps & WC_HL_CAP_MACOS_EXEC) != 0;

        Ok(HostExecRequest {
            policy: self.host_exec.policy,
            allow_host_exec,
            in_non_initial_ns,
            network_isolated,
            seccomp: SeccompHostRestrictions {
                seccomp_active,
                no_new_privs: proc.no_new_privs,
                deny_fork: false,
                deny_exec_other: false,
                deny_network: false,
                deny_ptrace: true,
            },
            target_binary,
            bind_mounts: self.host_exec.bind_mounts.clone(),
            allowed_unix_sockets: self.host_exec.allowed_unix_sockets.clone(),
            allowed_mach_service_prefixes: self.host_exec.allowed_mach_service_prefixes.clone(),
            rlimits: self.host_exec.rlimits,
        })
    }

    pub fn check_host_exec(
        &self,
        vpid: i32,
        target_binary: Option<&str>,
    ) -> Result<HostExecPolicy, i32> {
        let req = self.build_host_exec_request(vpid, target_binary.map(str::to_string))?;
        check_host_exec_policy(&req)
    }

    pub fn evaluate_host_exec(
        &self,
        vpid: i32,
        target_binary: Option<&str>,
    ) -> Result<HostExecDecision, i32> {
        let req = self.build_host_exec_request(vpid, target_binary.map(str::to_string))?;
        evaluate_host_exec(&req)
    }

    /// Register a native macOS Mach-O child process launched from `parent_vpid`
    /// so `wc-hl-manager` tracks its host PID in the parent's cgroup and
    /// `cgroup.kill` terminates it alongside Linux guest processes.
    pub fn register_native_child(
        &mut self,
        parent_vpid: i32,
        child_host_pid: i32,
        comm: String,
        exe: String,
    ) -> Result<(i32, Vec<CgroupEventChange>), i32> {
        if child_host_pid <= 0 {
            return Err(-libc::EINVAL);
        }
        let (vpid, events) = self.register_process(
            child_host_pid,
            Some(parent_vpid),
            comm,
            exe.clone(),
            vec![exe],
            0,
        )?;
        if let Some(proc) = self.procs.get_mut(&vpid) {
            proc.is_native_child = true;
            proc.init_spawned_service_mgr_eligible = false;
            proc.service_mgr_exec_done = true;
        }
        Ok((vpid, events))
    }

    /// Find the nearest living ancestor with `is_subreaper == true`, or PID 1.
    fn find_reaper(&self, exiting_vpid: i32) -> i32 {
        let mut cur = self.procs.get(&exiting_vpid).map_or(0, |p| p.vppid);
        let mut visited = BTreeSet::new();
        while cur > 0 && visited.insert(cur) {
            if let Some(anc) = self.procs.get(&cur) {
                if anc.state == ProcState::Running && anc.is_subreaper {
                    return cur;
                }
                cur = anc.vppid;
            } else {
                break;
            }
        }
        if exiting_vpid != 1
            && self
                .procs
                .get(&1)
                .is_some_and(|p| p.state == ProcState::Running)
        {
            1
        } else {
            0
        }
    }

    /// Mark a process exited, reparent any living/zombie children to the
    /// nearest subreaper (or PID 1), remove from its cgroup, and return
    /// `(reparented_to_vpid, cgroup_event_changes)`.
    pub fn process_exit(
        &mut self,
        vpid: i32,
        wait_status: i32,
    ) -> Result<(i32, Vec<CgroupEventChange>), i32> {
        if let Some(tgid) = self.thread_groups.remove(&vpid) {
            let events = self.cgroups.remove_thread(vpid);
            return Ok((tgid, events));
        }
        if let Some(existing) = self.procs.get(&vpid)
            && matches!(existing.state, ProcState::Zombie(_))
        {
            return Ok((existing.vppid, Vec::new()));
        }
        let dead_tids: Vec<i32> = self
            .thread_groups
            .iter()
            .filter_map(|(&tid, &group)| (group == vpid).then_some(tid))
            .collect();
        self.thread_groups.retain(|_, group| *group != vpid);
        let reaper = self.find_reaper(vpid);
        let children: Vec<i32> = self
            .procs
            .values()
            .filter(|p| p.vppid == vpid)
            .map(|p| p.vpid)
            .collect();
        for c in children {
            let orphan_zombie = if let Some(child) = self.procs.get_mut(&c) {
                child.vppid = reaper;
                reaper == 0 && matches!(child.state, ProcState::Zombie(_))
            } else {
                false
            };
            if orphan_zombie {
                self.procs.remove(&c);
            }
        }
        let parent_to_notify = {
            let init_ns = self.initial_ns;
            let proc = self.procs.get_mut(&vpid).ok_or(-libc::ESRCH)?;
            proc.state = ProcState::Zombie(wait_status);
            // Exiting tasks drop their mount/UTS/user namespace references
            // (matching Linux `exit_task_namespaces`) so zombies cannot pin
            // large unshared namespaces permanently. Clear all capabilities
            // and host-exec bits as defense-in-depth so a zombie whose `ns`
            // was reset to `init_ns` never retains elevated privileges.
            proc.ns = init_ns;
            proc.caps = Caps::empty();
            proc.host_exec_caps = 0;
            self.host_to_vpid.remove(&proc.host_pid);
            proc.vppid
        };
        // Auto-reap exited processes with no live parent/reaper (`vppid == 0`
        // or parent already gone/zombie) so orphaned zombies cannot accumulate
        // permanently in `self.procs`.
        let parent_can_wait = parent_to_notify > 0
            && self
                .procs
                .get(&parent_to_notify)
                .is_some_and(|p| p.state == ProcState::Running);
        if !parent_can_wait {
            self.procs.remove(&vpid);
        }
        self.gc_namespaces();
        let mut events = Vec::new();
        for tid in dead_tids {
            events.extend(self.cgroups.remove_thread(tid));
        }
        events.extend(self.cgroups.remove_pid(vpid));
        Ok((parent_to_notify, events))
    }

    /// Reap a zombie child of `caller_vpid` matching POSIX `target`:
    /// `-1` = any child, `> 0` = specific vpid, `0` = caller's process group,
    /// `< -1` = process group `-target`.
    pub fn wait_child(&mut self, caller_vpid: i32, target: i32) -> Result<Option<(i32, i32)>, i32> {
        let caller_tgid = self.thread_group_of(caller_vpid).unwrap_or(caller_vpid);
        let caller_proc = self.procs.get(&caller_tgid).ok_or(-libc::ESRCH)?;
        if caller_proc.state != ProcState::Running {
            return Err(-libc::ESRCH);
        }
        let caller_pgid = caller_proc.pgid;
        let mut has_any_child = false;
        let mut found: Option<(i32, i32)> = None;
        for proc in self.procs.values() {
            if proc.vppid != caller_tgid {
                continue;
            }
            let matches_target = if target == -1 {
                true
            } else if target > 0 {
                proc.vpid == target
            } else if target == 0 {
                proc.pgid == caller_pgid
            } else {
                proc.pgid == target.saturating_neg()
            };
            if !matches_target {
                continue;
            }
            has_any_child = true;
            if let ProcState::Zombie(status) = proc.state {
                found = Some((proc.vpid, status));
                break;
            }
        }
        if let Some((zpid, status)) = found {
            self.procs.remove(&zpid);
            self.gc_namespaces();
            return Ok(Some((zpid, status)));
        }
        if !has_any_child {
            return Err(-libc::ECHILD);
        }
        Ok(None)
    }

    /// Return the thread-group leader vpid (`tgid`) if `tid` is a registered
    /// non-leader thread.
    pub fn thread_group_of(&self, tid: i32) -> Option<i32> {
        self.thread_groups.get(&tid).copied()
    }

    /// Return all registered live non-leader thread TIDs belonging to `tgid`.
    pub fn sibling_threads_of(&self, tgid: i32) -> Vec<i32> {
        self.thread_groups
            .iter()
            .filter_map(|(&tid, &group)| (group == tgid).then_some(tid))
            .collect()
    }

    /// Resolve a virtual PID (or `CLONE_THREAD` TID) to its native host PID for signal delivery.
    pub fn resolve_host_pid(&self, vpid: i32) -> Result<i32, i32> {
        let tgid = self.thread_group_of(vpid).unwrap_or(vpid);
        let proc = self.procs.get(&tgid).ok_or(-libc::ESRCH)?;
        if proc.state != ProcState::Running {
            return Err(-libc::ESRCH);
        }
        Ok(proc.host_pid)
    }

    /// Return all native host PIDs currently tracked as running in this container.
    pub fn live_host_pids(&self) -> Vec<i32> {
        self.procs
            .values()
            .filter(|p| p.state == ProcState::Running && p.host_pid > 1)
            .map(|p| p.host_pid)
            .collect()
    }

    pub fn sethostname(&mut self, vpid: i32, name: String) -> Result<(), i32> {
        if name.len() > 64 {
            return Err(-libc::EINVAL);
        }
        let tgid = self.thread_group_of(vpid).unwrap_or(vpid);
        let proc = self.procs.get(&tgid).ok_or(-libc::ESRCH)?;
        if proc.state != ProcState::Running {
            return Err(-libc::ESRCH);
        }
        let uts_id = proc.ns.uts;
        let uts_owner = self
            .uts_ns
            .get(&uts_id)
            .ok_or(-libc::EINVAL)?
            .owner_user_ns;
        if !self.ns_capable(proc, uts_owner, CAP_SYS_ADMIN) {
            return Err(-libc::EPERM);
        }
        if let Some(uts) = self.uts_ns.get_mut(&uts_id) {
            uts.nodename = name;
        }
        Ok(())
    }

    pub fn mount(
        &mut self,
        vpid: i32,
        source: String,
        target: String,
        fstype: String,
        options: String,
    ) -> Result<(), i32> {
        self.mount_checked(vpid, source, target, fstype, options, false)
    }

    pub fn mount_checked(
        &mut self,
        vpid: i32,
        source: String,
        target: String,
        fstype: String,
        options: String,
        enforce_bind_roots: bool,
    ) -> Result<(), i32> {
        let has_bad_chars = |s: &str| {
            s.as_bytes().contains(&0)
                || s.contains('\n')
                || s.contains('\r')
                || s.chars().any(char::is_control)
        };
        let is_propagation =
            fstype == "propagation" || (fstype.is_empty() && parse_mount_propagation(&options).is_some());
        if has_bad_chars(&source)
            || has_bad_chars(&target)
            || has_bad_chars(&fstype)
            || has_bad_chars(&options)
            || target.is_empty()
            || !target.starts_with('/')
            || target.split('/').any(|seg| seg == "..")
            || (!is_propagation && (fstype.is_empty() || fstype.chars().any(char::is_whitespace)))
        {
            return Err(-libc::EINVAL);
        }
        let tgid = self.proc_tgid(vpid)?;
        let proc = self.procs.get(&tgid).ok_or(-libc::ESRCH)?;
        if proc.state != ProcState::Running {
            return Err(-libc::ESRCH);
        }
        let mnt_id = proc.ns.mnt;
        let mnt_owner = self
            .mnt_ns
            .get(&mnt_id)
            .ok_or(-libc::EINVAL)?
            .owner_user_ns;
        if !self.ns_capable(proc, mnt_owner, CAP_SYS_ADMIN) {
            return Err(-libc::EPERM);
        }
        let target = CgroupTree::normalize(&target)?;
        if is_propagation {
            let Some((prop_kind, recursive)) = parse_mount_propagation(&options) else {
                return Err(-libc::EINVAL);
            };
            let next_group = if matches!(prop_kind, MountPropKind::Shared | MountPropKind::Slave) {
                let g = self.next_peer_group_id;
                self.next_peer_group_id = self.next_peer_group_id.saturating_add(1).max(1);
                g
            } else {
                0
            };
            let mns = self.mnt_ns.get_mut(&mnt_id).ok_or(-libc::EINVAL)?;
            for m in &mut mns.mounts {
                let matched = m.target == target
                    || (recursive
                        && (target == "/"
                            || m.target
                                .strip_prefix(target.as_str())
                                .is_some_and(|rest| rest.starts_with('/'))));
                if matched {
                    m.propagation = match prop_kind {
                        MountPropKind::Private => MountPropagation::Private,
                        MountPropKind::Shared => match m.propagation {
                            MountPropagation::Shared(existing) => MountPropagation::Shared(existing),
                            _ => MountPropagation::Shared(next_group),
                        },
                        MountPropKind::Slave => match m.propagation {
                            MountPropagation::Shared(existing) | MountPropagation::Slave(existing) => {
                                MountPropagation::Slave(existing)
                            }
                            _ => MountPropagation::Slave(next_group),
                        },
                        MountPropKind::Unbindable => MountPropagation::Unbindable,
                    };
                }
            }
            return Ok(());
        }
        if target == "/" {
            return Err(-libc::EBUSY);
        }
        let (host_path, mount_options) = if fstype == "bind" && options.starts_with('/') {
            let norm_host = crate::host_exec::validate_absolute_host_path(&options)?;
            let effective_path =
                resolve_host_path_with_ancestors(std::path::Path::new(&norm_host))?;
            let effective_str = effective_path.to_string_lossy().into_owned();
            if is_forbidden_host_bind_path(&norm_host)
                || is_forbidden_host_bind_path(&effective_str)
            {
                return Err(-libc::EPERM);
            }
            if enforce_bind_roots || !self.host_exec.bind_mounts.is_empty() {
                let under_configured_bind = self.host_exec.bind_mounts.iter().any(|b| {
                    let root =
                        resolve_host_path_with_ancestors(std::path::Path::new(&b.host_path))
                            .unwrap_or_else(|_| std::path::PathBuf::from(&b.host_path));
                    path_within_root(&effective_path, &root)
                });
                let under_allowed_root = self
                    .allowed_bind_roots
                    .iter()
                    .any(|root| path_within_root(&effective_path, root));
                let is_backing_dir = self.allowed_bind_roots.is_empty()
                    && self.host_exec.bind_mounts.is_empty()
                    && is_allowed_hl_backing_path(&effective_str);
                if !(under_configured_bind || under_allowed_root || is_backing_dir) {
                    return Err(-libc::EPERM);
                }
            }
            (Some(effective_str), "rw,bind".to_string())
        } else {
            (None, options)
        };
        let mount_id = self.next_mount_id;
        self.next_mount_id += 1;
        let mns = self.mnt_ns.get_mut(&mnt_id).ok_or(-libc::EINVAL)?;
        let replacing = mns.mounts.iter().any(|m| m.target == target);
        if !replacing && mns.mounts.len() >= MAX_MOUNTS_PER_NS {
            return Err(-libc::ENOSPC);
        }
        mns.mounts.retain(|m| m.target != target);
        mns.mounts.push(MountEntry {
            mount_id,
            source,
            target,
            fstype,
            options: mount_options,
            host_path,
            propagation: MountPropagation::Private,
        });
        Ok(())
    }

    pub fn list_binds(&self, vpid: i32) -> Result<Vec<(String, String)>, i32> {
        let mnt_id = if vpid > 0 {
            let tgid = self.thread_group_of(vpid).unwrap_or(vpid);
            let proc = self.procs.get(&tgid).ok_or(-libc::ESRCH)?;
            if proc.state != ProcState::Running {
                return Err(-libc::ESRCH);
            }
            proc.ns.mnt
        } else {
            self.initial_ns.mnt
        };
        let mns = self.mnt_ns.get(&mnt_id).ok_or(-libc::EINVAL)?;
        let mut out = Vec::new();
        for m in &mns.mounts {
            if let Some(hp) = &m.host_path {
                out.push((m.target.clone(), hp.clone()));
            }
        }
        Ok(out)
    }

    pub fn set_cred(&mut self, vpid: i32, cred: VirtualCred) -> Result<(), i32> {
        let tgid = self.proc_tgid(vpid)?;
        let (user_ns_id, caps, prev_vcred, cur_kcred) = {
            let proc = self.procs.get(&tgid).ok_or(-libc::ESRCH)?;
            if proc.state != ProcState::Running {
                return Err(-libc::ESRCH);
            }
            (proc.ns.user, proc.caps, proc.vcred, Self::proc_kcred(proc))
        };
        let in_initial_user_ns = user_ns_id == self.initial_ns.user;

        // Translate requested inside-namespace UIDs/GIDs to initial-userns
        // kuids/kgids. Unmapped IDs in a child user_ns fail with -EPERM so
        // entering CLONE_NEWUSER can never jump to initial-userns uid 0.
        let new_kcred = if in_initial_user_ns {
            cred
        } else {
            VirtualCred {
                ruid: self
                    .map_ns_uid_to_kuid(user_ns_id, cred.ruid)
                    .ok_or(-libc::EPERM)?,
                euid: self
                    .map_ns_uid_to_kuid(user_ns_id, cred.euid)
                    .ok_or(-libc::EPERM)?,
                suid: self
                    .map_ns_uid_to_kuid(user_ns_id, cred.suid)
                    .ok_or(-libc::EPERM)?,
                rgid: self
                    .map_ns_gid_to_kgid(user_ns_id, cred.rgid)
                    .ok_or(-libc::EPERM)?,
                egid: self
                    .map_ns_gid_to_kgid(user_ns_id, cred.egid)
                    .ok_or(-libc::EPERM)?,
                sgid: self
                    .map_ns_gid_to_kgid(user_ns_id, cred.sgid)
                    .ok_or(-libc::EPERM)?,
            }
        };

        let cur_ns = VirtualCred {
            ruid: self.map_kuid_to_ns(user_ns_id, cur_kcred.ruid),
            euid: self.map_kuid_to_ns(user_ns_id, cur_kcred.euid),
            suid: self.map_kuid_to_ns(user_ns_id, cur_kcred.suid),
            rgid: self.map_kgid_to_ns(user_ns_id, cur_kcred.rgid),
            egid: self.map_kgid_to_ns(user_ns_id, cur_kcred.egid),
            sgid: self.map_kgid_to_ns(user_ns_id, cur_kcred.sgid),
        };
        if !caps.has_effective(CAP_SETUID) {
            let allowed_uids = [cur_ns.ruid, cur_ns.euid, cur_ns.suid];
            if !allowed_uids.contains(&cred.ruid)
                || !allowed_uids.contains(&cred.euid)
                || !allowed_uids.contains(&cred.suid)
            {
                return Err(-libc::EPERM);
            }
        }
        if !caps.has_effective(CAP_SETGID) {
            let allowed_gids = [cur_ns.rgid, cur_ns.egid, cur_ns.sgid];
            if !allowed_gids.contains(&cred.rgid)
                || !allowed_gids.contains(&cred.egid)
                || !allowed_gids.contains(&cred.sgid)
            {
                return Err(-libc::EPERM);
            }
        }
        let prev_had_zero = if in_initial_user_ns {
            prev_vcred.is_none_or(|vc| vc.ruid == 0 || vc.euid == 0 || vc.suid == 0)
        } else {
            cur_ns.ruid == 0 || cur_ns.euid == 0 || cur_ns.suid == 0
        };
        let prev_euid_zero = if in_initial_user_ns {
            prev_vcred.is_none_or(|vc| vc.euid == 0)
        } else {
            cur_ns.euid == 0
        };
        let new_all_nonzero = cred.ruid != 0 && cred.euid != 0 && cred.suid != 0;

        let proc = self.procs.get_mut(&tgid).ok_or(-libc::ESRCH)?;
        if prev_had_zero && new_all_nonzero {
            proc.caps.permitted = 0;
            proc.caps.effective = 0;
            proc.caps.ambient = 0;
        } else if prev_euid_zero && cred.euid != 0 {
            proc.caps.effective = 0;
        } else if !prev_euid_zero && cred.euid == 0 {
            proc.caps.effective = proc.caps.permitted;
        }
        if !in_initial_user_ns || (cred.euid != 0 && cred.euid != 1000) {
            proc.init_spawned_service_mgr_eligible = false;
            proc.service_mgr_exec_done = true;
        }
        proc.vcred = Some(new_kcred);
        Ok(())
    }

    pub fn get_peer_cred(&self, host_pid: i32) -> Result<(i32, u32, u32), i32> {
        let &vpid = self.host_to_vpid.get(&host_pid).ok_or(-libc::ESRCH)?;
        let proc = self.procs.get(&vpid).ok_or(-libc::ESRCH)?;
        let kcred = Self::proc_kcred(proc);
        Ok((proc.vpid, kcred.euid, kcred.egid))
    }

    pub fn umount(&mut self, vpid: i32, target: &str) -> Result<(), i32> {
        let tgid = self.thread_group_of(vpid).unwrap_or(vpid);
        let proc = self.procs.get(&tgid).ok_or(-libc::ESRCH)?;
        if proc.state != ProcState::Running {
            return Err(-libc::ESRCH);
        }
        let mnt_id = proc.ns.mnt;
        let mnt_owner = self
            .mnt_ns
            .get(&mnt_id)
            .ok_or(-libc::EINVAL)?
            .owner_user_ns;
        if !self.ns_capable(proc, mnt_owner, CAP_SYS_ADMIN) {
            return Err(-libc::EPERM);
        }
        if target.is_empty() {
            return Err(-libc::EINVAL);
        }
        let norm = CgroupTree::normalize(target)?;
        if norm == "/" {
            return Err(-libc::EBUSY);
        }
        let mns = self.mnt_ns.get_mut(&mnt_id).ok_or(-libc::EINVAL)?;
        let before = mns.mounts.len();
        mns.mounts.retain(|m| m.target != norm);
        if mns.mounts.len() == before {
            return Err(-libc::EINVAL);
        }
        Ok(())
    }

    /// Synthesize standard Linux DRM sysfs telemetry files for `/sys/class/drm/card0/device/*`
    /// and its canonical PCI device path `/sys/devices/pci0000:00/0000:00:02.0/*`.
    pub fn sysfs_drm_read(&self, norm: &str) -> Option<Vec<u8>> {
        let leaf = norm
            .strip_prefix("/sys/class/drm/card0/device/")
            .or_else(|| norm.strip_prefix("/sys/devices/pci0000:00/0000:00:02.0/"))?;
        match leaf {
            "gpu_busy_percent" => {
                let stats = query_host_gpu_stats();
                Some(format!("{}\n", stats.busy_percent.min(100)).into_bytes())
            }
            "mem_info_vram_used" => {
                let stats = query_host_gpu_stats();
                Some(format!("{}\n", stats.vram_used_bytes).into_bytes())
            }
            "mem_info_vram_total" => {
                let stats = query_host_gpu_stats();
                Some(format!("{}\n", stats.vram_total_bytes).into_bytes())
            }
            "product_name" => {
                let stats = query_host_gpu_stats();
                Some(format!("{}\n", stats.product_name).into_bytes())
            }
            _ => None,
        }
    }

    fn rfkill_state_file_path(&self) -> std::path::PathBuf {
        if let Some(ref p) = self.rfkill_state_file {
            return p.clone();
        }
        if let Ok(p) = std::env::var("WC_RFKILL_STATE_FILE")
            && !p.trim().is_empty()
        {
            return std::path::PathBuf::from(p);
        }
        if let Ok(dir) = std::env::var("XDG_RUNTIME_DIR")
            && !dir.trim().is_empty()
        {
            return std::path::PathBuf::from(dir).join("waycompose-rfkill.json");
        }
        std::path::PathBuf::from("/run/waycompose-rfkill.json")
    }

    fn parse_rfkill_bool(text: &str, key: &str) -> Option<bool> {
        let needle = format!("\"{key}\"");
        let idx = text.find(&needle)?;
        let rest = &text[idx + needle.len()..];
        let colon = rest.find(':')?;
        let val = rest[colon + 1..].trim_start();
        if val.starts_with("true") {
            Some(true)
        } else if val.starts_with("false") {
            Some(false)
        } else {
            None
        }
    }

    fn read_rfkill_state(&self) -> (bool, bool) {
        let path = self.rfkill_state_file_path();
        let Ok(text) = std::fs::read_to_string(&path) else {
            return (false, false);
        };
        let wifi = Self::parse_rfkill_bool(&text, "wifi_soft_blocked").unwrap_or(false);
        let bt = Self::parse_rfkill_bool(&text, "bluetooth_soft_blocked").unwrap_or(false);
        (wifi, bt)
    }

    fn write_rfkill_state(&self, wifi_soft: bool, bt_soft: bool) -> Result<(), i32> {
        use std::io::Write;
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

        let path = self.rfkill_state_file_path();
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            if !parent.exists() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| -e.raw_os_error().unwrap_or(libc::EIO))?;
            }
            let parent_meta = std::fs::metadata(parent)
                .map_err(|e| -e.raw_os_error().unwrap_or(libc::EIO))?;
            if !parent_meta.is_dir() || parent_meta.uid() != wc_unix_ipc::current_euid() {
                return Err(-libc::EPERM);
            }
        }
        if let Ok(meta) = std::fs::symlink_metadata(&path)
            && meta.file_type().is_symlink()
        {
            return Err(-libc::ELOOP);
        }
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0u128, |d| d.as_millis());
        let json = format!(
            "{{\"wifi_soft_blocked\":{wifi_soft},\"bluetooth_soft_blocked\":{bt_soft},\"updated_ms\":{now_ms}}}\n"
        );
        let pid = std::process::id();
        let nonce = crate::drm::random_transfer_nonce();
        let rand_u64 = u64::from_le_bytes([
            nonce[0], nonce[1], nonce[2], nonce[3], nonce[4], nonce[5], nonce[6], nonce[7],
        ]);
        let mut tmp = path.as_os_str().to_os_string();
        tmp.push(format!(".tmp.{pid}.{rand_u64:016x}"));
        let tmp_path = std::path::PathBuf::from(tmp);
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&tmp_path)
            .map_err(|e| -e.raw_os_error().unwrap_or(libc::EIO))?;
        if let Err(e) = file.write_all(json.as_bytes()).and_then(|()| file.flush()) {
            drop(file);
            let _ = std::fs::remove_file(&tmp_path);
            return Err(-e.raw_os_error().unwrap_or(libc::EIO));
        }
        drop(file);
        std::fs::rename(&tmp_path, &path).map_err(|e| {
            let _ = std::fs::remove_file(&tmp_path);
            -e.raw_os_error().unwrap_or(libc::EIO)
        })
    }

    /// Synthesize `/sys/class/rfkill/rfkill{0,1}/{type,name,soft,hard,state}`
    /// backed by the shared persistent JSON state file `$WC_RFKILL_STATE_FILE`.
    pub fn sysfs_rfkill_read(&self, norm: &str) -> Option<Vec<u8>> {
        let rel = norm.strip_prefix("/sys/class/rfkill/")?;
        let (idx, leaf) = if let Some(l) = rel.strip_prefix("rfkill0/") {
            (0usize, l)
        } else {
            let l = rel.strip_prefix("rfkill1/")?;
            (1usize, l)
        };
        let (wifi_soft, bt_soft) = self.read_rfkill_state();
        let soft = if idx == 0 { wifi_soft } else { bt_soft };
        match leaf {
            "type" => Some(if idx == 0 { b"wlan\n".to_vec() } else { b"bluetooth\n".to_vec() }),
            "name" => Some(if idx == 0 { b"phy0\n".to_vec() } else { b"hci0\n".to_vec() }),
            "hard" => Some(b"0\n".to_vec()),
            "soft" => Some(if soft { b"1\n".to_vec() } else { b"0\n".to_vec() }),
            // Linux rfkill sysfs state: 0 = soft blocked, 1 = unblocked, 2 = hard blocked.
            "state" => Some(if soft { b"0\n".to_vec() } else { b"1\n".to_vec() }),
            _ => None,
        }
    }

    pub fn sysfs_rfkill_write(
        &self,
        caller_vpid: i32,
        norm: &str,
        data: &[u8],
    ) -> Option<Result<(), i32>> {
        let rel = norm.strip_prefix("/sys/class/rfkill/")?;
        let (idx, leaf) = if let Some(l) = rel.strip_prefix("rfkill0/") {
            (0usize, l)
        } else {
            let l = rel.strip_prefix("rfkill1/")?;
            (1usize, l)
        };
        match leaf {
            "soft" | "state" => {}
            "type" | "name" | "hard" => return Some(Err(-libc::EACCES)),
            _ => return None,
        }
        let caller_tgid = match self.proc_tgid(caller_vpid) {
            Ok(tgid) => tgid,
            Err(e) => return Some(Err(e)),
        };
        let Some(caller) = self.procs.get(&caller_tgid) else {
            return Some(Err(-libc::ESRCH));
        };
        let in_initial_user = caller.ns.user == self.initial_ns.user;
        let in_initial_net = caller.ns.net == self.initial_ns.net;
        let is_root_euid = caller.vcred.is_none_or(|vc| vc.euid == 0);
        let has_admin_cap = self.ns_capable(caller, self.initial_ns.user, CAP_NET_ADMIN)
            || self.ns_capable(caller, self.initial_ns.user, CAP_SYS_ADMIN);
        if caller.state != ProcState::Running
            || !in_initial_user
            || !in_initial_net
            || !is_root_euid
            || !has_admin_cap
        {
            return Some(Err(-libc::EPERM));
        }
        let text = match std::str::from_utf8(data) {
            Ok(s) => s.trim(),
            Err(_) => return Some(Err(-libc::EINVAL)),
        };
        let val: i32 = match text.parse() {
            Ok(v) => v,
            Err(_) => return Some(Err(-libc::EINVAL)),
        };
        let new_soft = match leaf {
            "soft" => match val {
                0 => false,
                1 => true,
                _ => return Some(Err(-libc::EINVAL)),
            },
            "state" => match val {
                0 => true,
                1 => false,
                _ => return Some(Err(-libc::EINVAL)),
            },
            _ => return None,
        };
        let (mut wifi_soft, mut bt_soft) = self.read_rfkill_state();
        if idx == 0 {
            wifi_soft = new_soft;
        } else {
            bt_soft = new_soft;
        }
        Some(self.write_rfkill_state(wifi_soft, bt_soft))
    }

    fn synthetic_macos_app_vpids(&self) -> Vec<i32> {
        let app_slice = format!(
            "/user.slice/user-{}.slice/user@{}.service/app.slice",
            self.native_uid, self.native_uid
        );
        let Ok(entries) = self.cgroups.readdir(&app_slice) else {
            return Vec::new();
        };
        let mut out = BTreeSet::new();
        for entry in entries {
            if entry.kind != VfsEntryKind::Dir || !entry.name.starts_with("app-macos-") {
                continue;
            }
            let procs_path = format!("{app_slice}/{}/cgroup.procs", entry.name);
            if let Ok(bytes) = self.cgroups.read_file(&procs_path)
                && let Ok(text) = std::str::from_utf8(&bytes)
            {
                for line in text.lines() {
                    if let Ok(vpid) = line.trim().parse::<i32>()
                        && vpid >= MACOS_PROC_VPID_BASE
                    {
                        out.insert(vpid);
                    }
                }
            }
        }
        out.into_iter().collect()
    }

    pub fn is_active_macos_vpid(&self, vpid: i32) -> bool {
        if vpid < MACOS_PROC_VPID_BASE {
            return false;
        }
        let cg = self.cgroups.cgroup_of_pid(vpid);
        cg != "/" && cg.contains("/app-macos-")
    }

    fn proc_read_macos_vpid(&self, vpid: i32, rest: &str) -> Result<Vec<u8>, i32> {
        if !self.is_active_macos_vpid(vpid) {
            return Err(-libc::ENOENT);
        }
        let cg = self.cgroups.cgroup_of_pid(vpid);
        let mac_pid = vpid - MACOS_PROC_VPID_BASE;
        let metrics = query_host_proc_metrics(mac_pid);
        let fallback_comm = comm_from_macos_scope_path(cg);
        let comm = metrics
            .as_ref()
            .and_then(|m| m.comm.clone())
            .unwrap_or(fallback_comm);
        let exe = metrics
            .as_ref()
            .and_then(|m| m.exe.clone())
            .unwrap_or_else(|| format!("/Applications/{comm}"));
        let utime = metrics.as_ref().map_or(0, |m| m.utime_ticks);
        let stime = metrics.as_ref().map_or(0, |m| m.stime_ticks);
        let vsize = metrics.as_ref().map_or(0, |m| m.vsize_bytes);
        let rss_bytes = metrics.as_ref().map_or(0, |m| m.rss_bytes);
        let rss_pages = rss_bytes / 4096;
        let vsize_pages = vsize / 4096;
        let rss_kb = rss_bytes / 1024;
        let vsize_kb = vsize / 1024;
        let uid = self.native_uid;
        let gid = self.native_gid;

        match rest {
            "cgroup" => Ok(format!("0::{cg}\n").into_bytes()),
            "comm" => Ok(format!("{comm}\n").into_bytes()),
            "cmdline" => {
                let mut out = exe.into_bytes();
                out.push(0);
                Ok(out)
            }
            "statm" => Ok(format!("{vsize_pages} {rss_pages} 0 0 0 0 0\n").into_bytes()),
            "io" => Ok(b"rchar: 0\nwchar: 0\nsyscr: 0\nsyscw: 0\nread_bytes: 0\nwrite_bytes: 0\ncancelled_write_bytes: 0\n".to_vec()),
            "stat" => Ok(format!(
                "{vpid} ({comm}) S 1 {vpid} {vpid} 0 -1 4194304 0 0 0 0 {utime} {stime} 0 0 20 0 1 0 1 {vsize} {rss_pages} 18446744073709551615 0 0 0 0 0 0 0 0 0 0 0 0 0 17 0 0 0 0 0 0 0 0 0 0 0 0 0\n"
            )
            .into_bytes()),
            "status" => Ok(format!(
                "Name:\t{comm}\nState:\tS (sleeping)\nTgid:\t{vpid}\nPid:\t{vpid}\nPPid:\t1\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\nGid:\t{gid}\t{gid}\t{gid}\t{gid}\nNSpid:\t{vpid}\nVmPeak:\t{vsize_kb} kB\nVmSize:\t{vsize_kb} kB\nVmRSS:\t{rss_kb} kB\nThreads:\t1\nCapInh:\t0000000000000000\nCapPrm:\t0000000000000000\nCapEff:\t0000000000000000\nCapBnd:\t0000000000000000\nCapAmb:\t0000000000000000\nNoNewPrivs:\t0\nSeccomp:\t0\nSeccomp_filters:\t0\n"
            )
            .into_bytes()),
            "environ" => Ok(b"container=macos-host\0".to_vec()),
            "loginuid" => Ok(format!("{uid}\n").into_bytes()),
            "sessionid" => Ok(b"1\n".to_vec()),
            "oom_score_adj" => Ok(b"0\n".to_vec()),
            "sched" => Ok(format!("{comm} ({vpid}, #threads: 1)\n").into_bytes()),
            "mounts" => {
                let mns = self.mnt_ns.get(&self.initial_ns.mnt).ok_or(-libc::ENOENT)?;
                Ok(mns.format_mounts().into_bytes())
            }
            "mountinfo" => {
                let mns = self.mnt_ns.get(&self.initial_ns.mnt).ok_or(-libc::ENOENT)?;
                Ok(mns.format_mountinfo().into_bytes())
            }
            _ => Err(-libc::ENOENT),
        }
    }

    /// Synthesize `/proc` files (and standard Linux DRM sysfs telemetry nodes)
    /// for any process inside the container.
    pub fn proc_read(&self, caller_vpid: i32, path: &str) -> Result<Vec<u8>, i32> {
        let norm = CgroupTree::normalize(path)?;
        if let Some(bytes) = self.sysfs_drm_read(&norm) {
            return Ok(bytes);
        }
        if let Some(bytes) = self.sysfs_rfkill_read(&norm) {
            return Ok(bytes);
        }
        let rel = norm.strip_prefix("/proc").ok_or(-libc::ENOENT)?;
        let rel = rel.trim_start_matches('/');
        if rel.is_empty() {
            return Err(-libc::EISDIR);
        }
        match rel {
            "diskstats" => {
                let io = query_host_disk_io_stats();
                return Ok(format!(
                    "   8       1 disk0s1 {} 0 {} {} {} 0 {} {} 0 0 0 0 0 0 0\n",
                    io.reads_completed,
                    io.sectors_read,
                    io.read_time_ms,
                    io.writes_completed,
                    io.sectors_written,
                    io.write_time_ms,
                )
                .into_bytes());
            }
            "filesystems" => {
                return Ok(
                    b"nodev\tproc\nnodev\tsysfs\nnodev\ttmpfs\nnodev\tdevtmpfs\nnodev\tcgroup2\nnodev\tbinder\n\text4\n"
                        .to_vec(),
                );
            }
            "cgroups" => {
                return Ok(
                    b"#subsys_name\thierarchy\tnum_cgroups\tenabled\ncpu\t0\t1\t1\nio\t0\t1\t1\nmemory\t0\t1\t1\npids\t0\t1\t1\n"
                        .to_vec(),
                );
            }
            "cmdline" => {
                return Ok(b"root=/dev/vda rw systemd.unified_cgroup_hierarchy=1\n".to_vec());
            }
            "sys/kernel/random/boot_id" => {
                return Ok(format!("{}\n", self.boot_id).into_bytes());
            }
            "sys/kernel/pid_max" => {
                return Ok(b"4194304\n".to_vec());
            }
            "sys/fs/nr_open" => {
                return Ok(b"1048576\n".to_vec());
            }
            "sys/fs/pipe-max-size" => {
                return Ok(b"1048576\n".to_vec());
            }
            "sys/fs/inotify/max_queued_events" => {
                return Ok(b"16384\n".to_vec());
            }
            "sys/kernel/core_pattern" => {
                return Ok(b"core\n".to_vec());
            }
            "sys/kernel/shmmax" => {
                return Ok(b"1073741824\n".to_vec());
            }
            "sysvipc/shm" => {
                return Ok(
                    b"       key      shmid perms                  size  cpid  lpid nattch   uid   gid  cuid  cgid      atime      dtime      ctime        rss       swap\n"
                        .to_vec(),
                );
            }
            "sys/kernel/osrelease" => {
                return Ok(b"6.12.0-waycompose\n".to_vec());
            }
            "sys/kernel/tainted" => {
                return Ok(b"0\n".to_vec());
            }
            "sys/kernel/hostname" => {
                let name = self
                    .procs
                    .get(&caller_vpid)
                    .and_then(|p| self.uts_ns.get(&p.ns.uts))
                    .map_or("hyperlinux", |u| u.nodename.as_str());
                return Ok(format!("{name}\n").into_bytes());
            }
            "sys/kernel/domainname" => {
                let name = self
                    .procs
                    .get(&caller_vpid)
                    .and_then(|p| self.uts_ns.get(&p.ns.uts))
                    .map_or("(none)", |u| u.domainname.as_str());
                return Ok(format!("{name}\n").into_bytes());
            }
            "mounts" => {
                let proc = self.procs.get(&caller_vpid).ok_or(-libc::ESRCH)?;
                let mns = self.mnt_ns.get(&proc.ns.mnt).ok_or(-libc::ENOENT)?;
                return Ok(mns.format_mounts().into_bytes());
            }
            _ => {}
        }

        let mut parts = rel.splitn(2, '/');
        let first = parts.next().unwrap_or("");
        let rest = parts.next().unwrap_or("");
        let is_self = first == "self" || first == "thread-self";
        let target_vpid = if is_self {
            caller_vpid
        } else {
            first.parse::<i32>().map_err(|_| -libc::ENOENT)?
        };
        let caller_tgid = self
            .thread_groups
            .get(&caller_vpid)
            .copied()
            .unwrap_or(caller_vpid);
        let caller_pid_ns = self
            .procs
            .get(&caller_tgid)
            .map_or(self.initial_ns.pid, |p| p.ns.pid);
        if !is_self && !self.is_vpid_visible_to(caller_pid_ns, target_vpid) {
            return Err(-libc::ENOENT);
        }

        let mut tid = target_vpid;
        if target_vpid >= MACOS_PROC_VPID_BASE {
            let leaf = if let Some(after_task) = rest.strip_prefix("task/") {
                let mut tparts = after_task.splitn(2, '/');
                let task_tid: i32 = tparts.next().unwrap_or("").parse().map_err(|_| -libc::ENOENT)?;
                if task_tid != target_vpid {
                    return Err(-libc::ENOENT);
                }
                tparts.next().unwrap_or("")
            } else {
                rest
            };
            if !is_self
                && is_sensitive_proc_read_leaf(leaf)
                && !self.ptrace_may_access(caller_vpid, target_vpid)
            {
                return Err(-libc::EACCES);
            }
            return self.proc_read_macos_vpid(target_vpid, leaf);
        }
        let target_vpid = self.proc_tgid(tid)?;
        let proc = self.procs.get(&target_vpid).ok_or(-libc::ESRCH)?;
        let user_ns = self.user_ns.get(&proc.ns.user);
        let kcred = Self::proc_kcred(proc);
        let ruid = self.map_kuid_to_ns(proc.ns.user, kcred.ruid);
        let euid = self.map_kuid_to_ns(proc.ns.user, kcred.euid);
        let suid = self.map_kuid_to_ns(proc.ns.user, kcred.suid);
        let rgid = self.map_kgid_to_ns(proc.ns.user, kcred.rgid);
        let egid = self.map_kgid_to_ns(proc.ns.user, kcred.egid);
        let sgid = self.map_kgid_to_ns(proc.ns.user, kcred.sgid);

        let rest = if let Some(after_task) = rest.strip_prefix("task/") {
            let mut tparts = after_task.splitn(2, '/');
            tid = tparts.next().unwrap_or("").parse().map_err(|_| -libc::ENOENT)?;
            if self.proc_tgid(tid)? != target_vpid {
                return Err(-libc::ENOENT);
            }
            tparts.next().unwrap_or("")
        } else {
            rest
        };

        if !is_self
            && is_sensitive_proc_read_leaf(rest)
            && !self.ptrace_may_access(caller_vpid, target_vpid)
        {
            return Err(-libc::EACCES);
        }

        let thread_count = || {
            1 + self.thread_groups.values().filter(|&&group| group == target_vpid).count()
        };
        let live_metrics = || -> (u64, u64, u64, u64) {
            if proc.state == ProcState::Running
                && let Some(m) = query_host_proc_metrics(proc.host_pid)
            {
                (m.utime_ticks, m.stime_ticks, m.vsize_bytes, m.rss_bytes)
            } else {
                (0, 0, 0, 0)
            }
        };
        match rest {
            "cgroup" => {
                let cg = self.cgroups.cgroup_of_pid(target_vpid);
                Ok(format!("0::{cg}\n").into_bytes())
            }
            "comm" => Ok(format!("{}\n", proc.comm).into_bytes()),
            "cmdline" => {
                let mut out = Vec::new();
                for arg in &proc.cmdline {
                    out.extend_from_slice(arg.as_bytes());
                    out.push(0);
                }
                Ok(out)
            }
            "statm" => {
                let (_, _, vsize, rss) = live_metrics();
                Ok(format!("{} {} 0 0 0 0 0\n", vsize / 4096, rss / 4096).into_bytes())
            }
            "io" => Ok(b"rchar: 0\nwchar: 0\nsyscr: 0\nsyscw: 0\nread_bytes: 0\nwrite_bytes: 0\ncancelled_write_bytes: 0\n".to_vec()),
            "stat" => {
                let state_ch = match proc.state {
                    ProcState::Running => 'S',
                    ProcState::Zombie(_) => 'Z',
                };
                let (utime, stime, vsize, rss) = live_metrics();
                Ok(format!(
                    "{} ({}) {} {} {} {} 0 -1 4194304 0 0 0 0 {} {} 0 0 20 0 {} 0 1 {} {} 0 0 0 0 0 0 0 0 0 0 0 0 0 17 0 0 0 0 0 0 0 0 0 0 0 0 0\n",
                    tid,
                    proc.comm,
                    state_ch,
                    proc.vppid,
                    proc.pgid,
                    proc.sid,
                    utime,
                    stime,
                    thread_count(),
                    vsize,
                    rss / 4096
                )
                .into_bytes())
            }
            "status" => {
                let state_str = match proc.state {
                    ProcState::Running => "S (sleeping)",
                    ProcState::Zombie(_) => "Z (zombie)",
                };
                let (_, _, vsize, rss) = live_metrics();
                let vsize_kb = vsize / 1024;
                let rss_kb = rss / 1024;
                let (ruid, euid, suid, fsuid, rgid, egid, sgid, fsgid) =
                    (ruid, euid, suid, euid, rgid, egid, sgid, egid);
                let s = format!(
                    "Name:\t{}\nState:\t{}\nTgid:\t{}\nPid:\t{}\nPPid:\t{}\nUid:\t{ruid}\t{euid}\t{suid}\t{fsuid}\nGid:\t{rgid}\t{egid}\t{sgid}\t{fsgid}\nNSpid:\t{}\nVmPeak:\t{vsize_kb} kB\nVmSize:\t{vsize_kb} kB\nVmRSS:\t{rss_kb} kB\nThreads:\t{}\nCapInh:\t{:016x}\nCapPrm:\t{:016x}\nCapEff:\t{:016x}\nCapBnd:\t{:016x}\nCapAmb:\t{:016x}\nNoNewPrivs:\t{}\nSeccomp:\t{}\nSeccomp_filters:\t{}\n",
                    proc.comm,
                    state_str,
                    proc.vpid,
                    tid,
                    proc.vppid,
                    tid,
                    thread_count(),
                    proc.caps.inheritable,
                    proc.caps.permitted,
                    proc.caps.effective,
                    proc.caps.bounding,
                    proc.caps.ambient,
                    u8::from(proc.no_new_privs),
                    proc.seccomp_mode,
                    proc.seccomp_filters,
                );
                Ok(s.into_bytes())
            }
            "mountinfo" => {
                let mns = self.mnt_ns.get(&proc.ns.mnt).ok_or(-libc::ENOENT)?;
                Ok(mns.format_mountinfo().into_bytes())
            }
            "mounts" => {
                let mns = self.mnt_ns.get(&proc.ns.mnt).ok_or(-libc::ENOENT)?;
                Ok(mns.format_mounts().into_bytes())
            }
            "uid_map" => Ok(UserNs::format_map(
                user_ns.and_then(|u| u.uid_map.as_deref()),
            )
            .into_bytes()),
            "gid_map" => Ok(UserNs::format_map(
                user_ns.and_then(|u| u.gid_map.as_deref()),
            )
            .into_bytes()),
            "environ" => Ok(b"container=waycompose\0PATH=/usr/bin:/bin\0".to_vec()),
            "loginuid" => Ok(b"4294967295\n".to_vec()),
            "sessionid" => Ok(b"4294967295\n".to_vec()),
            "oom_score_adj" => Ok(format!("{}\n", proc.oom_score_adj).into_bytes()),
            "sched" => Ok(format!("{} ({}, #threads: {})\n", proc.comm, tid, thread_count()).into_bytes()),
            "setgroups" => {
                let denied = user_ns.is_some_and(|u| u.setgroups_denied);
                Ok(if denied { b"deny\n".to_vec() } else { b"allow\n".to_vec() })
            }
            _ => Err(-libc::ENOENT),
        }
    }

    /// Verify that the entire half-open interval `[start, start + length)` is
    /// contiguously covered by `user_ns_id`'s mapped inner IDs (no unmapped holes).
    fn is_id_range_mapped_in_ns(
        &self,
        user_ns_id: u64,
        start: u32,
        length: u32,
        is_gid: bool,
    ) -> bool {
        if length == 0 {
            return false;
        }
        let target_start = u64::from(start);
        let Some(target_end) = target_start.checked_add(u64::from(length)) else {
            return false;
        };
        if user_ns_id == self.initial_ns.user {
            return target_end <= u64::from(u32::MAX);
        }
        let Some(u) = self.user_ns.get(&user_ns_id) else {
            return false;
        };
        let extents = if is_gid {
            u.gid_map.as_deref()
        } else {
            u.uid_map.as_deref()
        };
        let Some(extents) = extents else {
            return false;
        };
        let mut intervals: Vec<(u64, u64)> = extents
            .iter()
            .filter_map(|e| {
                let s = u64::from(e.inside);
                let end = s.checked_add(u64::from(e.length))?;
                Some((s, end))
            })
            .collect();
        intervals.sort_unstable_by_key(|&(s, _)| s);
        let mut covered_until = target_start;
        for (s, end) in intervals {
            if end <= covered_until {
                continue;
            }
            if s > covered_until {
                return false;
            }
            if end >= target_end {
                return true;
            }
            covered_until = end;
        }
        covered_until >= target_end
    }

    pub fn proc_write(&mut self, caller_vpid: i32, path: &str, data: &[u8]) -> Result<(), i32> {
        let norm = CgroupTree::normalize(path)?;
        if let Some(res) = self.sysfs_rfkill_write(caller_vpid, &norm, data) {
            return res;
        }
        let rel = norm.strip_prefix("/proc").ok_or(-libc::ENOENT)?.trim_start_matches('/');
        let mut parts = rel.splitn(2, '/');
        let first = parts.next().unwrap_or("");
        let rest = parts.next().unwrap_or("");
        let target_vpid = if first == "self" || first == "thread-self" {
            caller_vpid
        } else {
            first.parse::<i32>().map_err(|_| -libc::ENOENT)?
        };
        let target_vpid = self.proc_tgid(target_vpid)?;
        let rest = if let Some(after_task) = rest.strip_prefix("task/") {
            let mut tparts = after_task.splitn(2, '/');
            let tid: i32 = tparts.next().unwrap_or("").parse().map_err(|_| -libc::ENOENT)?;
            if self.proc_tgid(tid)? != target_vpid {
                return Err(-libc::ENOENT);
            }
            tparts.next().unwrap_or("")
        } else {
            rest
        };
        let text = std::str::from_utf8(data).map_err(|_| -libc::EINVAL)?.trim();
        if rest == "oom_score_adj" {
            let val: i32 = text.parse().map_err(|_| -libc::EINVAL)?;
            if !(-1000..=1000).contains(&val) {
                return Err(-libc::EINVAL);
            }
            let val = val as i16;
            let caller_tgid = self.proc_tgid(caller_vpid)?;
            let caller = self.procs.get(&caller_tgid).ok_or(-libc::ESRCH)?;
            if caller.state != ProcState::Running {
                return Err(-libc::ESRCH);
            }
            let privileged = self.ns_capable(caller, self.initial_ns.user, CAP_SYS_RESOURCE)
                && caller.vcred.is_none_or(|vc| vc.euid == 0);
            let target = self.procs.get_mut(&target_vpid).ok_or(-libc::ENOENT)?;
            if val < target.oom_score_adj_min && !privileged {
                return Err(-libc::EACCES);
            }
            target.oom_score_adj = val;
            if privileged {
                target.oom_score_adj_min = val;
            }
            return Ok(());
        }
        let caller_tgid = self.proc_tgid(caller_vpid)?;
        let caller = self.procs.get(&caller_tgid).ok_or(-libc::ESRCH)?.clone();
        if caller.state != ProcState::Running {
            return Err(-libc::ESRCH);
        }
        let caller_kcred = Self::proc_kcred(&caller);
        let user_ns_id = self.procs.get(&target_vpid).ok_or(-libc::ENOENT)?.ns.user;
        match rest {
            "loginuid" => Ok(()),
            "uid_map" => {
                let u_snapshot = self.user_ns.get(&user_ns_id).ok_or(-libc::ENOENT)?.clone();
                if u_snapshot.uid_map.is_some() {
                    return Err(-libc::EPERM);
                }
                let extents = UserNs::parse_map(text)?;
                let parent_ns_id = u_snapshot.parent.ok_or(-libc::EPERM)?;
                let has_parent_cap = self.ns_capable(&caller, parent_ns_id, CAP_SETUID);
                if has_parent_cap {
                    // Every outer extent [e.outside, e.outside + e.length) must
                    // be contiguously mapped in the parent user_ns with no holes.
                    for e in &extents {
                        if !self.is_id_range_mapped_in_ns(parent_ns_id, e.outside, e.length, false)
                        {
                            return Err(-libc::EPERM);
                        }
                    }
                } else {
                    // Linux user_namespaces(7) unprivileged single-line rule:
                    // without CAP_SETUID in the parent user_ns, a process may
                    // map only its own effective UID (count == 1).
                    if extents.len() != 1 || extents[0].length != 1 {
                        return Err(-libc::EPERM);
                    }
                    let mapped_outer_kuid = self
                        .map_ns_uid_to_kuid(parent_ns_id, extents[0].outside)
                        .ok_or(-libc::EPERM)?;
                    if mapped_outer_kuid != caller_kcred.euid
                        || caller_kcred.euid != u_snapshot.owner_uid
                    {
                        return Err(-libc::EPERM);
                    }
                }
                let u = self.user_ns.get_mut(&user_ns_id).ok_or(-libc::ENOENT)?;
                u.uid_map = Some(extents);
                Ok(())
            }
            "gid_map" => {
                let u_snapshot = self.user_ns.get(&user_ns_id).ok_or(-libc::ENOENT)?.clone();
                if u_snapshot.gid_map.is_some() {
                    return Err(-libc::EPERM);
                }
                let extents = UserNs::parse_map(text)?;
                let parent_ns_id = u_snapshot.parent.ok_or(-libc::EPERM)?;
                let has_parent_cap = self.ns_capable(&caller, parent_ns_id, CAP_SETGID);
                if has_parent_cap {
                    for e in &extents {
                        if !self.is_id_range_mapped_in_ns(parent_ns_id, e.outside, e.length, true)
                        {
                            return Err(-libc::EPERM);
                        }
                    }
                } else {
                    if !u_snapshot.setgroups_denied {
                        return Err(-libc::EPERM);
                    }
                    if extents.len() != 1 || extents[0].length != 1 {
                        return Err(-libc::EPERM);
                    }
                    let mapped_outer_kgid = self
                        .map_ns_gid_to_kgid(parent_ns_id, extents[0].outside)
                        .ok_or(-libc::EPERM)?;
                    if mapped_outer_kgid != caller_kcred.egid
                        || caller_kcred.egid != u_snapshot.owner_gid
                    {
                        return Err(-libc::EPERM);
                    }
                }
                let u = self.user_ns.get_mut(&user_ns_id).ok_or(-libc::ENOENT)?;
                u.gid_map = Some(extents);
                Ok(())
            }
            "setgroups" => {
                let u = self.user_ns.get_mut(&user_ns_id).ok_or(-libc::ENOENT)?;
                if u.gid_map.is_some() {
                    return Err(-libc::EPERM);
                }
                match text {
                    "deny" => {
                        u.setgroups_denied = true;
                        Ok(())
                    }
                    "allow" => {
                        if u.setgroups_denied {
                            Err(-libc::EPERM)
                        } else {
                            Ok(())
                        }
                    }
                    _ => Err(-libc::EINVAL),
                }
            }
            _ => Err(-libc::EACCES),
        }
    }

    pub fn proc_readlink(&self, caller_vpid: i32, path: &str) -> Result<String, i32> {
        let norm = CgroupTree::normalize(path)?;
        let rel = norm.strip_prefix("/proc").ok_or(-libc::ENOENT)?.trim_start_matches('/');
        if rel == "self" || rel == "thread-self" {
            return Ok(caller_vpid.to_string());
        }
        let mut parts = rel.splitn(2, '/');
        let first = parts.next().unwrap_or("");
        let rest = parts.next().unwrap_or("");
        let is_self = first == "self" || first == "thread-self";
        let target_vpid = if is_self {
            caller_vpid
        } else {
            first.parse::<i32>().map_err(|_| -libc::ENOENT)?
        };
        let caller_tgid = self
            .thread_groups
            .get(&caller_vpid)
            .copied()
            .unwrap_or(caller_vpid);
        let caller_pid_ns = self
            .procs
            .get(&caller_tgid)
            .map_or(self.initial_ns.pid, |p| p.ns.pid);
        if !is_self && !self.is_vpid_visible_to(caller_pid_ns, target_vpid) {
            return Err(-libc::ENOENT);
        }
        if !is_self
            && is_sensitive_proc_readlink_leaf(rest)
            && !self.ptrace_may_access(caller_vpid, target_vpid)
        {
            return Err(-libc::EACCES);
        }
        if target_vpid >= MACOS_PROC_VPID_BASE {
            if !self.is_active_macos_vpid(target_vpid) {
                return Err(-libc::ENOENT);
            }
            let cg = self.cgroups.cgroup_of_pid(target_vpid);
            let mac_pid = target_vpid - MACOS_PROC_VPID_BASE;
            return match rest {
                "exe" => Ok(query_host_proc_metrics(mac_pid)
                    .and_then(|m| m.exe)
                    .unwrap_or_else(|| format!("/Applications/{}", comm_from_macos_scope_path(cg)))),
                "ns/user" => Ok(format!("user:[{}]", self.initial_ns.user)),
                "ns/pid" => Ok(format!("pid:[{}]", self.initial_ns.pid)),
                "ns/pid_for_children" => Ok(format!("pid:[{}]", self.initial_ns.pid_for_children)),
                "ns/mnt" => Ok(format!("mnt:[{}]", self.initial_ns.mnt)),
                "ns/uts" => Ok(format!("uts:[{}]", self.initial_ns.uts)),
                "ns/ipc" => Ok(format!("ipc:[{}]", self.initial_ns.ipc)),
                "ns/net" => Ok(format!("net:[{}]", self.initial_ns.net)),
                "ns/cgroup" => Ok(format!("cgroup:[{}]", self.initial_ns.cgroup)),
                _ => Err(-libc::ENOENT),
            };
        }
        let target_tgid = self.proc_tgid(target_vpid)?;
        let proc = self.procs.get(&target_tgid).ok_or(-libc::ENOENT)?;
        match rest {
            "exe" => Ok(proc.exe.clone()),
            "ns/user" => Ok(format!("user:[{}]", proc.ns.user)),
            "ns/pid" => Ok(format!("pid:[{}]", proc.ns.pid)),
            "ns/pid_for_children" => Ok(format!("pid:[{}]", proc.ns.pid_for_children)),
            "ns/mnt" => Ok(format!("mnt:[{}]", proc.ns.mnt)),
            "ns/uts" => Ok(format!("uts:[{}]", proc.ns.uts)),
            "ns/ipc" => Ok(format!("ipc:[{}]", proc.ns.ipc)),
            "ns/net" => Ok(format!("net:[{}]", proc.ns.net)),
            "ns/cgroup" => Ok(format!("cgroup:[{}]", proc.ns.cgroup)),
            _ => Err(-libc::ENOENT),
        }
    }

    fn proc_tgid(&self, tid: i32) -> Result<i32, i32> {
        let tgid = self.thread_groups.get(&tid).copied().unwrap_or(tid);
        self.procs.contains_key(&tgid).then_some(tgid).ok_or(-libc::ENOENT)
    }

    pub fn proc_readdir(&self, path: &str) -> Result<Vec<VfsDirEntry>, i32> {
        self.proc_readdir_for(self.initial_ns.pid, None, path)
    }

    pub fn proc_readdir_for(
        &self,
        viewer_pid_ns: u64,
        viewer_vpid: Option<i32>,
        path: &str,
    ) -> Result<Vec<VfsDirEntry>, i32> {
        let norm = CgroupTree::normalize(path)?;
        if norm == "/sys/class/rfkill" {
            return Ok(vec![
                VfsDirEntry {
                    name: "rfkill0".to_string(),
                    ino: 0x5400_0010,
                    kind: VfsEntryKind::Dir,
                },
                VfsDirEntry {
                    name: "rfkill1".to_string(),
                    ino: 0x5400_0020,
                    kind: VfsEntryKind::Dir,
                },
            ]);
        }
        if norm == "/sys/class/rfkill/rfkill0" || norm == "/sys/class/rfkill/rfkill1" {
            let base = if norm.ends_with("0") {
                0x5400_0010u64
            } else {
                0x5400_0020u64
            };
            return Ok(vec![
                VfsDirEntry {
                    name: "type".to_string(),
                    ino: base + 1,
                    kind: VfsEntryKind::File,
                },
                VfsDirEntry {
                    name: "name".to_string(),
                    ino: base + 2,
                    kind: VfsEntryKind::File,
                },
                VfsDirEntry {
                    name: "soft".to_string(),
                    ino: base + 3,
                    kind: VfsEntryKind::File,
                },
                VfsDirEntry {
                    name: "hard".to_string(),
                    ino: base + 4,
                    kind: VfsEntryKind::File,
                },
                VfsDirEntry {
                    name: "state".to_string(),
                    ino: base + 5,
                    kind: VfsEntryKind::File,
                },
            ]);
        }
        if norm == "/proc" {
            let static_entries = [
                ("self", 0x1000_0001u64),
                ("stat", 0x1000_0002u64),
                ("meminfo", 0x1000_0003u64),
                ("uptime", 0x1000_0004u64),
                ("loadavg", 0x1000_0005u64),
                ("cpuinfo", 0x1000_0006u64),
                ("cmdline", 0x1000_0007u64),
                ("mounts", 0x1000_0008u64),
                ("filesystems", 0x1000_0009u64),
                ("cgroups", 0x1000_000au64),
                ("version", 0x1000_000bu64),
                ("diskstats", 0x1000_000cu64),
            ];
            let macos_vpids = if viewer_pid_ns == self.initial_ns.pid {
                self.synthetic_macos_app_vpids()
            } else {
                Vec::new()
            };
            let mut entries =
                Vec::with_capacity(static_entries.len() + self.procs.len() + macos_vpids.len());
            for (name, ino) in static_entries {
                entries.push(VfsDirEntry {
                    name: name.to_string(),
                    ino,
                    kind: VfsEntryKind::File,
                });
            }
            for (&vpid, proc) in &self.procs {
                if self.is_pid_ns_visible(viewer_pid_ns, proc.ns.pid) {
                    entries.push(VfsDirEntry {
                        name: vpid.to_string(),
                        ino: 0x2000_0000 + (vpid as u64),
                        kind: VfsEntryKind::Dir,
                    });
                }
            }
            for vpid in macos_vpids {
                if !self.procs.contains_key(&vpid) {
                    entries.push(VfsDirEntry {
                        name: vpid.to_string(),
                        ino: 0x2000_0000 + (vpid as u64),
                        kind: VfsEntryKind::Dir,
                    });
                }
            }
            return Ok(entries);
        }
        if let Some(rel) = norm.strip_prefix("/proc/") {
            if let Some(pid_str) = rel.strip_suffix("/task") {
                if pid_str == "self" || pid_str == "thread-self" {
                    let tgid = viewer_vpid
                        .and_then(|v| self.proc_tgid(v).ok())
                        .or_else(|| {
                            self.procs
                                .iter()
                                .find(|(_, p)| self.is_pid_ns_visible(viewer_pid_ns, p.ns.pid))
                                .map(|(&vp, _)| vp)
                        })
                        .unwrap_or(1);
                    let workers = self.thread_groups.iter().filter_map(|(&tid, &group)| {
                        (group == tgid).then_some(tid)
                    });
                    return Ok(std::iter::once(tgid)
                        .chain(workers)
                        .map(|tid| VfsDirEntry {
                            name: tid.to_string(),
                            ino: 0x2800_0000 + (tid as u64),
                            kind: VfsEntryKind::Dir,
                        })
                        .collect());
                }
                let tid = pid_str.parse::<i32>().map_err(|_| -libc::ENOENT)?;
                if !self.is_vpid_visible_to(viewer_pid_ns, tid) {
                    return Err(-libc::ENOENT);
                }
                if tid >= MACOS_PROC_VPID_BASE {
                    return Ok(vec![VfsDirEntry {
                        name: tid.to_string(),
                        ino: 0x2800_0000 + (tid as u64),
                        kind: VfsEntryKind::Dir,
                    }]);
                }
                let tgid = self.proc_tgid(tid)?;
                let workers = self.thread_groups.iter().filter_map(|(&tid, &group)| {
                    (group == tgid).then_some(tid)
                });
                return Ok(std::iter::once(tgid)
                    .chain(workers)
                    .map(|tid| VfsDirEntry {
                        name: tid.to_string(),
                        ino: 0x2800_0000 + (tid as u64),
                        kind: VfsEntryKind::Dir,
                    })
                    .collect());
            }
            if !rel.contains('/') {
                let base_ino = if rel == "self" || rel == "thread-self" {
                    0x2400_0000u64
                } else {
                    let vpid = rel.parse::<i32>().map_err(|_| -libc::ENOENT)?;
                    if !self.is_vpid_visible_to(viewer_pid_ns, vpid) {
                        return Err(-libc::ENOENT);
                    }
                    0x2400_0000 + ((vpid as u64) << 8)
                };
                let pid_entries = [
                    ("stat", VfsEntryKind::File),
                    ("status", VfsEntryKind::File),
                    ("cmdline", VfsEntryKind::File),
                    ("comm", VfsEntryKind::File),
                    ("statm", VfsEntryKind::File),
                    ("io", VfsEntryKind::File),
                    ("cgroup", VfsEntryKind::File),
                    ("environ", VfsEntryKind::File),
                    ("mounts", VfsEntryKind::File),
                    ("mountinfo", VfsEntryKind::File),
                    ("exe", VfsEntryKind::File),
                    ("fd", VfsEntryKind::Dir),
                    ("task", VfsEntryKind::Dir),
                ];
                return Ok(pid_entries
                    .iter()
                    .enumerate()
                    .map(|(i, (name, kind))| VfsDirEntry {
                        name: (*name).to_string(),
                        ino: base_ino + (i as u64) + 1,
                        kind: kind.clone(),
                    })
                    .collect());
            }
        }
        Err(-libc::ENOENT)
    }

    /// Unified virtual filesystem stat for `/sys/fs/cgroup/...` and `/proc/...`.
    pub fn vfs_stat(&self, caller_vpid: i32, path: &str) -> Result<VfsStat, i32> {
        let norm = CgroupTree::normalize(path)?;
        if let Some(sub) = norm.strip_prefix("/sys/fs/cgroup") {
            let rel = if sub.is_empty() { "/" } else { sub };
            return self.cgroups.stat(rel);
        }
        if norm == "/sys/class/rfkill" {
            return Ok(VfsStat {
                ino: 0x5400_0001,
                kind: VfsEntryKind::Dir,
                mode: 0o040_555,
                size: 0,
                nlink: 4,
            });
        }
        if norm == "/sys/class/rfkill/rfkill0" || norm == "/sys/class/rfkill/rfkill1" {
            return Ok(VfsStat {
                ino: if norm.ends_with("0") { 0x5400_0010 } else { 0x5400_0020 },
                kind: VfsEntryKind::Dir,
                mode: 0o040_555,
                size: 0,
                nlink: 2,
            });
        }
        if let Some(bytes) = self.sysfs_rfkill_read(&norm) {
            let writable = norm.ends_with("/soft") || norm.ends_with("/state");
            return Ok(VfsStat {
                ino: 0x5400_0100,
                kind: VfsEntryKind::File,
                mode: if writable { 0o100_644 } else { 0o100_444 },
                size: bytes.len() as u64,
                nlink: 1,
            });
        }
        if norm == "/proc" {
            return Ok(VfsStat {
                ino: 1,
                kind: VfsEntryKind::Dir,
                mode: 0o040_555,
                size: 0,
                nlink: 2 + self.procs.len() as u64,
            });
        }
        if let Some(rel) = norm.strip_prefix("/proc/") {
            let mut parts = rel.split('/');
            let first = parts.next().unwrap_or("");
            let second = parts.next();
            let third = parts.next();
            let fourth = parts.next();
            let resolved_vpid = if first == "self" || first == "thread-self" {
                Some(caller_vpid.max(1))
            } else if let Ok(vpid) = first.parse::<i32>() {
                let exists = if vpid >= MACOS_PROC_VPID_BASE {
                    self.is_active_macos_vpid(vpid)
                } else {
                    self.proc_tgid(vpid).is_ok()
                };
                exists.then_some(vpid)
            } else {
                None
            };
            if let Some(vpid) = resolved_vpid {
                match (second, third, fourth) {
                    (None, None, None) => {
                        return Ok(VfsStat {
                            ino: 0x2000_0000 + (vpid as u64),
                            kind: VfsEntryKind::Dir,
                            mode: 0o040_555,
                            size: 0,
                            nlink: 4,
                        });
                    }
                    (Some("task"), None, None) => {
                        return Ok(VfsStat {
                            ino: 0x2800_0000 + (vpid as u64),
                            kind: VfsEntryKind::Dir,
                            mode: 0o040_555,
                            size: 0,
                            nlink: 3,
                        });
                    }
                    (Some("task"), Some(tid_str), None) => {
                        if let Ok(tid) = tid_str.parse::<i32>() {
                            let valid = if tid >= MACOS_PROC_VPID_BASE {
                                self.is_active_macos_vpid(tid)
                            } else {
                                self.proc_tgid(tid).is_ok()
                            };
                            if valid {
                                return Ok(VfsStat {
                                    ino: 0x2800_0000 + (tid as u64),
                                    kind: VfsEntryKind::Dir,
                                    mode: 0o040_555,
                                    size: 0,
                                    nlink: 2,
                                });
                            }
                        }
                    }
                    (Some("fd"), None, None) | (Some("fdinfo"), None, None) => {
                        return Ok(VfsStat {
                            ino: 0x2900_0000 + (vpid as u64),
                            kind: VfsEntryKind::Dir,
                            mode: 0o040_500,
                            size: 0,
                            nlink: 2,
                        });
                    }
                    _ => {}
                }
            }
        }
        if let Ok(bytes) = self.proc_read(caller_vpid, &norm) {
            return Ok(VfsStat {
                ino: 0x3000_0000,
                kind: VfsEntryKind::File,
                mode: 0o100_444,
                size: bytes.len() as u64,
                nlink: 1,
            });
        }
        Err(-libc::ENOENT)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subreaper_reparents_orphans_and_updates_proc_cgroup() {
        let mut st = ContainerState::new("c1".into(), 501, 20);
        let (p1, _) = st
            .register_process(1001, None, "systemd".into(), "/sbin/init".into(), vec!["/sbin/init".into()], 0)
            .unwrap();
        assert_eq!(p1, 1);

        st.cgroups.mkdir("/system.slice").unwrap();
        st.cgroups.mkdir("/system.slice/demo.service").unwrap();

        let (p2, _) = st
            .register_process(1002, Some(1), "launcher".into(), "/bin/sh".into(), vec!["/bin/sh".into()], 0)
            .unwrap();
        st.cgroups.move_pid(p2, "/system.slice/demo.service").unwrap();
        st.set_subreaper(p2, false).unwrap();

        let (p3, _) = st
            .register_process(1003, Some(p2), "worker".into(), "/bin/worker".into(), vec!["worker".into()], 0)
            .unwrap();
        assert_eq!(
            String::from_utf8(st.proc_read(1, &format!("/proc/{p3}/cgroup")).unwrap()).unwrap(),
            "0::/system.slice/demo.service\n"
        );

        // Launcher exits; worker reparents to PID 1 (systemd), cgroup stays populated.
        let (notify_parent, ev_p2) = st.process_exit(p2, 0).unwrap();
        assert_eq!(notify_parent, 1);
        assert!(ev_p2.is_empty());
        assert_eq!(st.procs.get(&p3).unwrap().vppid, 1);

        // PID 1 reaps launcher.
        assert_eq!(st.wait_child(1, p2).unwrap(), Some((p2, 0)));

        // Worker exits; cgroup populated transitions to 0 and PID 1 can reap it.
        let (notify_p3, ev_p3) = st.process_exit(p3, 0x0200).unwrap();
        assert_eq!(notify_p3, 1);
        assert!(ev_p3
            .iter()
            .any(|e| e.cgroup_path == "/system.slice/demo.service" && !e.populated));
        assert_eq!(st.wait_child(1, -1).unwrap(), Some((p3, 0x0200)));
    }

    #[test]
    fn non_pid1_subreaper_reparents_grandchild_updates_proc_and_reaps() {
        let mut st = ContainerState::new("c-sr".into(), 501, 20);
        let (p1, _) = st
            .register_process(1001, None, "init".into(), "/sbin/init".into(), vec![], 0)
            .unwrap();
        assert_eq!(p1, 1);

        // systemd --user (vpid 2, non-PID-1) enables PR_SET_CHILD_SUBREAPER.
        let (sr, _) = st
            .register_process(
                1002,
                None,
                "systemd".into(),
                "/usr/lib/systemd/systemd".into(),
                vec!["systemd".into(), "--user".into()],
                0,
            )
            .unwrap();
        assert_eq!(sr, 2);
        assert!(!st.get_subreaper(sr).unwrap());
        st.set_subreaper(sr, true).unwrap();
        assert!(st.get_subreaper(sr).unwrap());

        // subreaper -> intermediate -> grandchild (does not inherit subreaper).
        let (mid, _) = st
            .register_process(1003, Some(sr), "wrapper".into(), "/bin/sh".into(), vec![], 0)
            .unwrap();
        assert!(!st.get_subreaper(mid).unwrap());
        let (gc, _) = st
            .register_process(
                1004,
                Some(mid),
                "kwin_wayland".into(),
                "/usr/bin/kwin_wayland".into(),
                vec![],
                0,
            )
            .unwrap();
        assert_eq!(st.procs.get(&gc).unwrap().vppid, mid);
        let stat_before =
            String::from_utf8(st.proc_read(sr, &format!("/proc/{gc}/stat")).unwrap()).unwrap();
        let ppid_before: i32 = stat_before
            .rsplit_once(')')
            .unwrap()
            .1
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        assert_eq!(ppid_before, mid);

        // Intermediate exits; grandchild reparents to non-PID-1 subreaper (NOT PID 1).
        let (notify_mid, _) = st.process_exit(mid, 0).unwrap();
        assert_eq!(notify_mid, sr);
        assert_eq!(st.procs.get(&gc).unwrap().vppid, sr);

        // /proc/<gc>/stat and /proc/<gc>/status immediately show subreaper as PPid.
        let stat_after =
            String::from_utf8(st.proc_read(sr, &format!("/proc/{gc}/stat")).unwrap()).unwrap();
        let ppid_after: i32 = stat_after
            .rsplit_once(')')
            .unwrap()
            .1
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        assert_eq!(ppid_after, sr);
        let status_after =
            String::from_utf8(st.proc_read(sr, &format!("/proc/{gc}/status")).unwrap()).unwrap();
        assert!(status_after.contains(&format!("PPid:\t{sr}\n")));

        // Subreaper reaps intermediate; grandchild is still live (None, not ECHILD).
        assert_eq!(st.wait_child(sr, mid).unwrap(), Some((mid, 0)));
        assert_eq!(st.wait_child(sr, -1).unwrap(), None);
        assert_eq!(st.wait_child(sr, gc).unwrap(), None);
        assert_eq!(st.wait_child(sr, 0).unwrap(), None);
        assert_eq!(st.wait_child(sr, -sr).unwrap(), None);
        assert_eq!(st.wait_child(sr, -(sr + 99)), Err(-libc::ECHILD));

        // Grandchild exits; subreaper reaps it via PGID selector and PID 1 sees ECHILD.
        let (notify_gc, _) = st.process_exit(gc, 0x0700).unwrap();
        assert_eq!(notify_gc, sr);
        assert_eq!(st.wait_child(1, gc), Err(-libc::ECHILD));
        assert_eq!(st.wait_child(sr, -sr).unwrap(), Some((gc, 0x0700)));
        assert_eq!(st.wait_child(sr, -1), Err(-libc::ECHILD));
    }

    #[test]
    fn nested_subreaper_chain_and_double_exit_preserves_status() {
        let mut st = ContainerState::new("c-nest".into(), 501, 20);
        let (p1, _) = st
            .register_process(2001, None, "init".into(), "/sbin/init".into(), vec![], 0)
            .unwrap();
        let (outer, _) = st
            .register_process(2002, Some(p1), "outer".into(), "/bin/outer".into(), vec![], 0)
            .unwrap();
        st.set_subreaper(outer, true).unwrap();
        let (inner, _) = st
            .register_process(2003, Some(outer), "inner".into(), "/bin/inner".into(), vec![], 0)
            .unwrap();
        st.set_subreaper(inner, true).unwrap();
        let (mid, _) = st
            .register_process(2004, Some(inner), "mid".into(), "/bin/mid".into(), vec![], 0)
            .unwrap();
        let (leaf, _) = st
            .register_process(2005, Some(mid), "leaf".into(), "/bin/leaf".into(), vec![], 0)
            .unwrap();

        // mid exits -> leaf reparents to nearest living subreaper (inner).
        st.process_exit(mid, 0x0300).unwrap();
        assert_eq!(st.procs.get(&leaf).unwrap().vppid, inner);

        // Double exit on mid must NOT overwrite original wait status 0x0300 with 9.
        st.process_exit(mid, 9).unwrap();
        assert_eq!(st.wait_child(inner, mid).unwrap(), Some((mid, 0x0300)));

        // inner exits -> leaf reparents to outer subreaper.
        st.process_exit(inner, 0).unwrap();
        assert_eq!(st.procs.get(&leaf).unwrap().vppid, outer);

        // Disable outer subreaper and exit outer -> leaf falls back to PID 1.
        st.set_subreaper(outer, false).unwrap();
        st.process_exit(outer, 0).unwrap();
        assert_eq!(st.procs.get(&leaf).unwrap().vppid, p1);
    }

    #[test]
    fn user_namespace_uid_gid_mapping_and_setgroups_enforcement() {
        let mut st = ContainerState::new("c2".into(), 501, 20);
        let (p1, _) = st
            .register_process(2001, None, "init".into(), "/bin/init".into(), vec![], 0)
            .unwrap();
        st.unshare(p1, CLONE_NEWUSER | CLONE_NEWUTS).unwrap();
        // gid_map fails before setgroups=deny in non-initial userns.
        assert_eq!(st.proc_write(p1, "/proc/self/gid_map", b"0 20 1\n"), Err(-libc::EPERM));
        st.proc_write(p1, "/proc/self/setgroups", b"deny\n").unwrap();
        st.proc_write(p1, "/proc/self/uid_map", b"0 501 1\n").unwrap();
        st.proc_write(p1, "/proc/self/gid_map", b"0 20 1\n").unwrap();
        // Second write rejected.
        assert_eq!(st.proc_write(p1, "/proc/self/uid_map", b"0 501 1\n"), Err(-libc::EPERM));
        let status = String::from_utf8(st.proc_read(p1, "/proc/self/status").unwrap()).unwrap();
        assert!(status.contains("Uid:\t0\t0\t0\t0\n"));
        assert!(status.contains("Gid:\t0\t0\t0\t0\n"));
    }

    #[test]
    fn host_exec_gate_cap_drop_non_escalation_and_native_child_cgroup_kill() {
        use crate::host_exec::{HostBindMount, HostExecConfig, HostExecDecision, HostExecPolicy};

        let mut st = ContainerState::new("c-exec".into(), 501, 20);
        let (p1, _) = st
            .register_process(3001, None, "init".into(), "/sbin/init".into(), vec![], 0)
            .unwrap();

        // Safe default: Denied -> EPERM
        assert_eq!(st.evaluate_host_exec(p1, Some("/usr/bin/true")), Err(-libc::EPERM));

        // Opt-in Sandboxed with bind mount and runtime AF_UNIX socket
        st.set_host_exec_config(HostExecConfig {
            policy: HostExecPolicy::Sandboxed,
            allow_host_exec: true,
            bind_mounts: vec![HostBindMount {
                host_path: "/srv/workspace".into(),
                container_path: "/workspace".into(),
                read_only: false,
                no_exec: false,
            }],
            network_isolated: false,
            allowed_unix_sockets: vec!["/run/user/501/wayland-0".into()],
            allowed_mach_service_prefixes: vec!["org.waycompose.".into()],
            ..Default::default()
        });

        match st.evaluate_host_exec(p1, Some("/usr/bin/true")).unwrap() {
            HostExecDecision::AllowSandboxed { sbpl, .. } => {
                assert!(sbpl.contains("(allow file-read* file-write* (subpath \"/srv/workspace\"))"));
                assert!(sbpl.contains("path-literal \"/run/user/501/wayland-0\""));
                assert!(sbpl.contains("global-name-prefix \"org.waycompose.\""));
            }
            other => panic!("expected AllowSandboxed, got {other:?}"),
        }

        // Unsharing CLONE_NEWNET isolates network in generated SBPL automatically
        let (p_net, _) = st
            .register_process(
                3002,
                Some(p1),
                "netiso".into(),
                "/bin/sh".into(),
                vec![],
                CLONE_NEWNET,
            )
            .unwrap();
        assert!(st.is_process_restricted(p_net).unwrap());
        match st.evaluate_host_exec(p_net, Some("/usr/bin/true")).unwrap() {
            HostExecDecision::AllowSandboxed { sbpl, .. } => {
                assert!(sbpl.contains("(deny network*)"));
                assert!(!sbpl.contains("unix-socket"));
            }
            other => panic!("expected AllowSandboxed, got {other:?}"),
        }

        // Dropping WC_HL_CAP_MACOS_EXEC denies host exec and cannot be regained via CLONE_NEWUSER
        st.drop_host_exec_cap(p_net).unwrap();
        assert_eq!(st.evaluate_host_exec(p_net, Some("/usr/bin/true")), Err(-libc::EPERM));
        st.unshare(p_net, CLONE_NEWUSER).unwrap();
        assert_eq!(st.evaluate_host_exec(p_net, Some("/usr/bin/true")), Err(-libc::EPERM));
        let (p_child, _) = st
            .register_process(
                3003,
                Some(p_net),
                "sub".into(),
                "/bin/sh".into(),
                vec![],
                CLONE_NEWUSER,
            )
            .unwrap();
        assert_eq!(st.evaluate_host_exec(p_child, Some("/usr/bin/true")), Err(-libc::EPERM));

        // Registering a native Mach-O child places it in the caller's cgroup for cgroup.kill
        st.cgroups.mkdir("/app.slice").unwrap();
        st.cgroups.move_pid(p1, "/app.slice").unwrap();
        let (native_vpid, _) = st
            .register_native_child(p1, 9001, "macos-tool".into(), "/usr/bin/say".into())
            .unwrap();
        assert!(st.procs.get(&native_vpid).unwrap().is_native_child);
        let (_, kill_vpids) = st.cgroups.write_file("/app.slice/cgroup.kill", b"1", p1).unwrap();
        assert!(kill_vpids.contains(&native_vpid));
        assert_eq!(st.resolve_host_pid(native_vpid).unwrap(), 9001);
    }

    #[test]
    fn proc_task_from_non_leader_tracks_live_group() {
        let mut st = ContainerState::new("tasks".into(), 501, 20);
        let mut register = |host, parent, flags| {
            st.register_process(host, parent, "netd".into(), String::new(), vec![], flags)
                .unwrap().0
        };
        let leader = register(101, None, 0);
        let tid = register(101, Some(leader), CLONE_THREAD);
        let other = register(102, Some(leader), 0);
        let unrelated = register(102, Some(other), CLONE_THREAD);
        let sibling = register(101, Some(leader), CLONE_THREAD);
        let tasks = |st: &ContainerState, id| {
            st.proc_readdir(&format!("/proc/{id}/task")).map(|entries| {
                entries.into_iter().map(|e| e.name.parse::<i32>().unwrap()).collect::<Vec<_>>()
            })
        };
        assert_eq!(tasks(&st, tid), Ok(vec![leader, tid, sibling]));
        assert_eq!(tasks(&st, leader), tasks(&st, tid));
        assert!(st.proc_read(other, &format!("/proc/{tid}/comm")).is_ok());
        let status = st.proc_read(other, &format!("/proc/{tid}/task/{sibling}/status")).unwrap();
        let status = String::from_utf8(status).unwrap();
        assert!(status.contains(&format!("Tgid:\t{leader}\nPid:\t{sibling}\n")));
        assert!(status.contains("Threads:\t3\n"));
        assert!(!st.procs.contains_key(&tid));
        st.process_exit(sibling, 0).unwrap();
        assert_eq!(tasks(&st, sibling), Err(-libc::ENOENT));
        assert_eq!(tasks(&st, tid), Ok(vec![leader, tid]));
        st.update_exec(leader, "new".into(), String::new(), vec![]).unwrap();
        assert_eq!(tasks(&st, tid), Err(-libc::ENOENT));
        assert_eq!(tasks(&st, leader), Ok(vec![leader]));
        st.process_exit(other, 0).unwrap();
        assert_eq!(tasks(&st, unrelated), Err(-libc::ENOENT));
    }

    #[test]
    fn proc_readdir_and_pid_files() {
        let mut st = ContainerState::new("cproc".into(), 501, 20);
        let (p1, _) = st
            .register_process(1001, None, "init".into(), "/sbin/init".into(), vec!["/sbin/init".into()], 0)
            .unwrap();
        let (p2, _) = st
            .register_process(1002, Some(p1), "btop".into(), "/usr/bin/btop".into(), vec!["btop".into()], 0)
            .unwrap();

        let root_entries = st.proc_readdir("/proc").unwrap();
        let names: Vec<&str> = root_entries.iter().map(|e| e.name.as_str()).collect();
        for required in ["self", "stat", "meminfo", "uptime", "loadavg", "cpuinfo", "cmdline", "mounts", "filesystems", "cgroups", "1", "2"] {
            assert!(names.contains(&required), "missing /proc/{required} in {names:?}");
        }

        let pid_entries = st.proc_readdir(&format!("/proc/{p2}")).unwrap();
        assert!(pid_entries.iter().any(|e| e.name == "stat"));
        assert!(pid_entries.iter().any(|e| e.name == "statm"));
        assert!(pid_entries.iter().any(|e| e.name == "io"));
        assert!(pid_entries.iter().any(|e| e.name == "task" && e.kind == VfsEntryKind::Dir));

        let task_entries = st.proc_readdir(&format!("/proc/{p2}/task")).unwrap();
        assert_eq!(task_entries.len(), 1);
        assert_eq!(task_entries[0].name, p2.to_string());

        assert_eq!(
            String::from_utf8(st.proc_read(p1, &format!("/proc/{p2}/statm")).unwrap()).unwrap(),
            "0 0 0 0 0 0 0\n"
        );
        assert!(
            String::from_utf8(st.proc_read(p1, &format!("/proc/{p2}/io")).unwrap())
                .unwrap()
                .contains("read_bytes:")
        );
        assert!(
            String::from_utf8(st.proc_read(p1, &format!("/proc/{p2}/task/{p2}/stat")).unwrap())
                .unwrap()
                .starts_with(&format!("{p2} (btop)"))
        );
    }

    #[test]
    fn proc_oom_score_adj_persists_and_checks_privilege() {
        let mut st = ContainerState::new("oom".into(), 501, 20);
        let (p1, _) = st
            .register_process(2001, None, "init".into(), "/sbin/init".into(), vec![], 0)
            .unwrap();

        // Default value is 0.
        assert_eq!(st.proc_read(p1, "/proc/self/oom_score_adj").unwrap(), b"0\n");
        assert_eq!(
            st.proc_read(p1, &format!("/proc/{p1}/oom_score_adj")).unwrap(),
            b"0\n"
        );

        // Privileged process (CAP_SYS_RESOURCE + virtual root) can lower to -1000.
        st.proc_write(p1, "/proc/self/oom_score_adj", b"-1000\n").unwrap();
        assert_eq!(
            st.proc_read(p1, "/proc/self/oom_score_adj").unwrap(),
            b"-1000\n"
        );

        // Invalid values return -EINVAL without mutating state.
        assert_eq!(
            st.proc_write(p1, "/proc/self/oom_score_adj", b"-1001"),
            Err(-libc::EINVAL)
        );
        assert_eq!(
            st.proc_write(p1, "/proc/self/oom_score_adj", b"1001"),
            Err(-libc::EINVAL)
        );
        assert_eq!(
            st.proc_write(p1, "/proc/self/oom_score_adj", b"notanumber"),
            Err(-libc::EINVAL)
        );
        assert_eq!(
            st.proc_read(p1, "/proc/self/oom_score_adj").unwrap(),
            b"-1000\n"
        );

        // Reset to 0, spawn an unprivileged child (non-zero euid, no CAP_SYS_RESOURCE).
        st.proc_write(p1, "/proc/self/oom_score_adj", b"0").unwrap();
        let (p2, _) = st
            .register_process(2002, Some(p1), "ltp".into(), "/bin/ltp".into(), vec![], 0)
            .unwrap();
        st.set_cred(
            p2,
            VirtualCred {
                ruid: 1000,
                euid: 1000,
                suid: 1000,
                rgid: 1000,
                egid: 1000,
                sgid: 1000,
            },
        )
        .unwrap();
        st.procs.get_mut(&p2).unwrap().caps.effective &= !(1u64 << CAP_SYS_RESOURCE);

        // Unprivileged lowering below oom_score_adj_min (0) returns -EACCES.
        assert_eq!(
            st.proc_write(p2, "/proc/self/oom_score_adj", b"-1000"),
            Err(-libc::EACCES)
        );
        assert_eq!(st.proc_read(p2, "/proc/self/oom_score_adj").unwrap(), b"0\n");

        // Unprivileged raising toward 1000 succeeds and persists.
        st.proc_write(p2, "/proc/self/oom_score_adj", b"500\n").unwrap();
        assert_eq!(
            st.proc_read(p2, &format!("/proc/{p2}/oom_score_adj")).unwrap(),
            b"500\n"
        );
    }

    #[test]
    fn proc_sys_kernel_tainted_returns_zero() {
        let mut st = ContainerState::new("taint".into(), 501, 20);
        let (p1, _) = st
            .register_process(3001, None, "init".into(), "/sbin/init".into(), vec![], 0)
            .unwrap();
        assert_eq!(st.proc_read(p1, "/proc/sys/kernel/tainted").unwrap(), b"0\n");
        let stat = st.vfs_stat(p1, "/proc/sys/kernel/tainted").unwrap();
        assert_eq!(stat.kind, VfsEntryKind::File);
        assert_eq!(stat.size, 2);
    }

    #[test]
    fn proc_diskstats_and_drm_sysfs_telemetry_return_standard_linux_formats() {
        let mut st = ContainerState::new("sysmon".into(), 501, 20);
        let (p1, _) = st
            .register_process(4001, None, "init".into(), "/sbin/init".into(), vec![], 0)
            .unwrap();

        let diskstats =
            String::from_utf8(st.proc_read(p1, "/proc/diskstats").unwrap()).unwrap();
        let fields: Vec<&str> = diskstats.split_whitespace().collect();
        assert!(fields.len() >= 14, "diskstats line too short: {diskstats:?}");
        assert_eq!(fields[0], "8");
        assert_eq!(fields[1], "1");
        assert_eq!(fields[2], "disk0s1");

        let root_entries = st.proc_readdir("/proc").unwrap();
        assert!(root_entries.iter().any(|e| e.name == "diskstats"));

        for prefix in [
            "/sys/class/drm/card0/device",
            "/sys/devices/pci0000:00/0000:00:02.0",
        ] {
            let busy =
                String::from_utf8(st.proc_read(p1, &format!("{prefix}/gpu_busy_percent")).unwrap())
                    .unwrap();
            let busy_val: u32 = busy.trim().parse().unwrap();
            assert!(busy_val <= 100);

            let used =
                String::from_utf8(st.proc_read(p1, &format!("{prefix}/mem_info_vram_used")).unwrap())
                    .unwrap();
            let _: u64 = used.trim().parse().unwrap();

            let total = String::from_utf8(
                st.proc_read(p1, &format!("{prefix}/mem_info_vram_total"))
                    .unwrap(),
            )
            .unwrap();
            let total_val: u64 = total.trim().parse().unwrap();
            assert!(total_val > 0);

            let name =
                String::from_utf8(st.proc_read(p1, &format!("{prefix}/product_name")).unwrap())
                    .unwrap();
            assert!(!name.trim().is_empty());
        }
    }

    #[test]
    fn synthetic_macos_app_cgroup_scopes_and_proc_entries_work_for_system_monitor() {
        let mut st = ContainerState::new("macapps".into(), 501, 20);
        let (p1, _) = st
            .register_process(5001, None, "init".into(), "/sbin/init".into(), vec![], 0)
            .unwrap();

        st.cgroups.mkdir("/user.slice").unwrap();
        st.cgroups.mkdir("/user.slice/user-501.slice").unwrap();
        st.cgroups
            .mkdir("/user.slice/user-501.slice/user@501.service")
            .unwrap();
        st.cgroups
            .mkdir("/user.slice/user-501.slice/user@501.service/app.slice")
            .unwrap();

        let scope = macos_app_scope_name("com.apple.Safari", 4242);
        assert_eq!(scope, "app-macos-macos\\x2dcom.apple.Safari-4242.scope");
        let scope_path = format!("/user.slice/user-501.slice/user@501.service/app.slice/{scope}");
        st.cgroups.mkdir(&scope_path).unwrap();
        let vpid = MACOS_PROC_VPID_BASE + 4242;
        st.cgroups.move_pid(vpid, &scope_path).unwrap();

        let root_entries = st.proc_readdir("/proc").unwrap();
        assert!(root_entries.iter().any(|e| e.name == vpid.to_string()));

        let cg = String::from_utf8(st.proc_read(p1, &format!("/proc/{vpid}/cgroup")).unwrap())
            .unwrap();
        assert_eq!(cg, format!("0::{scope_path}\n"));

        let comm =
            String::from_utf8(st.proc_read(p1, &format!("/proc/{vpid}/comm")).unwrap()).unwrap();
        assert_eq!(comm, "Safari\n");

        let stat =
            String::from_utf8(st.proc_read(p1, &format!("/proc/{vpid}/stat")).unwrap()).unwrap();
        assert!(stat.starts_with(&format!("{vpid} (Safari) S 1 ")));

        let status =
            String::from_utf8(st.proc_read(p1, &format!("/proc/{vpid}/status")).unwrap()).unwrap();
        assert!(status.contains("Name:\tSafari\n"));
        assert!(status.contains("Uid:\t501\t501\t501\t501\n"));

        let pid_entries = st.proc_readdir(&format!("/proc/{vpid}")).unwrap();
        assert!(pid_entries.iter().any(|e| e.name == "cgroup"));
        let task_entries = st.proc_readdir(&format!("/proc/{vpid}/task")).unwrap();
        assert_eq!(task_entries.len(), 1);
        assert_eq!(task_entries[0].name, vpid.to_string());
    }

    #[test]
    fn sysfs_rfkill_and_proc_sysctl_entries_roundtrip() {
        let mut st = ContainerState::new("rfkill-test".into(), 501, 20);
        let (p1, _) = st
            .register_process(6001, None, "init".into(), "/sbin/init".into(), vec![], 0)
            .unwrap();

        assert_eq!(
            st.proc_read(p1, "/proc/sys/fs/pipe-max-size").unwrap(),
            b"1048576\n"
        );
        assert_eq!(
            st.proc_read(p1, "/proc/sys/kernel/core_pattern").unwrap(),
            b"core\n"
        );
        let shm_hdr = String::from_utf8(st.proc_read(p1, "/proc/sysvipc/shm").unwrap()).unwrap();
        assert!(shm_hdr.contains("shmid"));

        let tmp = std::env::temp_dir().join(format!(
            "wc-rfkill-test-{}.json",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&tmp);
        st.set_rfkill_state_file(tmp.clone());

        let dir = st.proc_readdir("/sys/class/rfkill").unwrap();
        assert_eq!(dir.len(), 2);
        assert_eq!(st.proc_read(p1, "/sys/class/rfkill/rfkill0/type").unwrap(), b"wlan\n");
        assert_eq!(st.proc_read(p1, "/sys/class/rfkill/rfkill1/type").unwrap(), b"bluetooth\n");
        assert_eq!(st.proc_read(p1, "/sys/class/rfkill/rfkill0/soft").unwrap(), b"0\n");
        assert_eq!(st.proc_read(p1, "/sys/class/rfkill/rfkill0/state").unwrap(), b"1\n");

        // Block wlan via `soft` = 1, verify `state` becomes 0 and bt stays unblocked.
        st.proc_write(p1, "/sys/class/rfkill/rfkill0/soft", b"1\n").unwrap();
        assert_eq!(st.proc_read(p1, "/sys/class/rfkill/rfkill0/soft").unwrap(), b"1\n");
        assert_eq!(st.proc_read(p1, "/sys/class/rfkill/rfkill0/state").unwrap(), b"0\n");
        assert_eq!(st.proc_read(p1, "/sys/class/rfkill/rfkill1/soft").unwrap(), b"0\n");

        // Block bluetooth via `state` = 0, verify `soft` becomes 1.
        st.proc_write(p1, "/sys/class/rfkill/rfkill1/state", b"0\n").unwrap();
        assert_eq!(st.proc_read(p1, "/sys/class/rfkill/rfkill1/soft").unwrap(), b"1\n");
        assert_eq!(st.proc_read(p1, "/sys/class/rfkill/rfkill1/state").unwrap(), b"0\n");

        let json = std::fs::read_to_string(&tmp).unwrap();
        assert!(json.contains("\"wifi_soft_blocked\":true"));
        assert!(json.contains("\"bluetooth_soft_blocked\":true"));

        let _ = std::fs::remove_file(&tmp);
    }

    #[test]
    fn proc_self_readdir_and_task_stat_succeed_for_procps() {
        let mut st = ContainerState::new("procps-test".into(), 501, 20);
        let (p1, _) = st
            .register_process(7001, None, "init".into(), "/sbin/init".into(), vec![], 0)
            .unwrap();
        let (p2, _) = st
            .register_process(7002, Some(p1), "ps".into(), "/bin/ps".into(), vec!["ps".into()], 0)
            .unwrap();

        let self_entries = st.proc_readdir("/proc/self").unwrap();
        assert!(self_entries.iter().any(|e| e.name == "stat"));
        assert!(self_entries.iter().any(|e| e.name == "task" && e.kind == VfsEntryKind::Dir));

        let thread_self_entries = st.proc_readdir("/proc/thread-self").unwrap();
        assert!(thread_self_entries.iter().any(|e| e.name == "status"));

        let self_stat = st.vfs_stat(p2, "/proc/self").unwrap();
        assert_eq!(self_stat.kind, VfsEntryKind::Dir);
        assert_eq!(self_stat.mode, 0o040_555);

        let self_task_stat = st.vfs_stat(p2, "/proc/self/task").unwrap();
        assert_eq!(self_task_stat.kind, VfsEntryKind::Dir);
        assert_eq!(self_task_stat.mode, 0o040_555);

        let pid_stat = st.vfs_stat(p2, &format!("/proc/{p2}")).unwrap();
        assert_eq!(pid_stat.kind, VfsEntryKind::Dir);
        let pid_task_stat = st.vfs_stat(p2, &format!("/proc/{p2}/task")).unwrap();
        assert_eq!(pid_task_stat.kind, VfsEntryKind::Dir);
        let tid_stat = st.vfs_stat(p2, &format!("/proc/{p2}/task/{p2}")).unwrap();
        assert_eq!(tid_stat.kind, VfsEntryKind::Dir);
    }

    #[test]
    fn register_process_rejects_nonpositive_host_pid_and_rolls_back_on_pids_max() {
        let mut st = ContainerState::new("reg-guard".into(), 501, 20);
        for bad_pid in [0, -1, -42, i32::MIN] {
            assert_eq!(
                st.register_process(bad_pid, None, "bad".into(), "/bin/bad".into(), vec![], 0),
                Err(-libc::EINVAL)
            );
        }
        assert!(st.live_host_pids().is_empty());

        let (p1, _) = st
            .register_process(8001, None, "init".into(), "/sbin/init".into(), vec![], 0)
            .unwrap();
        st.cgroups.mkdir("/capped.slice").unwrap();
        st.cgroups.move_pid(p1, "/capped.slice").unwrap();
        st.cgroups
            .write_file("/capped.slice/pids.max", b"1\n", p1)
            .unwrap();

        // Child registration hits pids.max -> -EAGAIN and must NOT leak a ghost process.
        assert_eq!(
            st.register_process(
                8002,
                Some(p1),
                "child".into(),
                "/bin/child".into(),
                vec![],
                0
            ),
            Err(-libc::EAGAIN)
        );
        assert_eq!(st.live_host_pids(), vec![8001]);
        assert!(st.get_peer_cred(8002).is_err());
    }

    #[test]
    fn repeated_unshare_and_exit_gc_namespaces_and_enforce_mount_and_ns_caps() {
        let mut st = ContainerState::new("ns-gc".into(), 1000, 1000);
        let (p1, _) = st
            .register_process(9001, None, "p1".into(), "/bin/p1".into(), vec![], 0)
            .unwrap();

        // Repeated unshare of mount + UTS namespaces must GC old unreferenced
        // namespaces immediately instead of leaking O(N) memory.
        for _ in 0..500 {
            st.unshare(p1, CLONE_NEWNS | CLONE_NEWUTS).unwrap();
        }
        assert!(st.mnt_ns.len() <= 2, "mnt_ns leaked: {}", st.mnt_ns.len());
        assert!(st.uts_ns.len() <= 2, "uts_ns leaked: {}", st.uts_ns.len());

        // Mount cap inside a single mount namespace.
        let initial_mounts = st.mnt_ns.get(&st.procs[&p1].ns.mnt).unwrap().mounts.len();
        for i in 0..(MAX_MOUNTS_PER_NS - initial_mounts) {
            st.mount(
                p1,
                "tmpfs".into(),
                format!("/mnt/m{i}"),
                "tmpfs".into(),
                "rw".into(),
            )
            .unwrap();
        }
        assert_eq!(
            st.mount(p1, "tmpfs".into(), "/mnt/overflow".into(), "tmpfs".into(), "rw".into()),
            Err(-libc::ENOSPC)
        );

        // Nested user_ns creations are capped at MAX_NAMESPACES and reclaimed on exit.
        for _ in 1..MAX_NAMESPACES {
            st.unshare(p1, CLONE_NEWUSER).unwrap();
        }
        assert_eq!(st.unshare(p1, CLONE_NEWUSER), Err(-libc::ENOSPC));

        // Process exit drops custom namespaces immediately (no permanent leak).
        st.process_exit(p1, 0).unwrap();
        assert_eq!(st.mnt_ns.len(), 1);
        assert_eq!(st.uts_ns.len(), 1);
        assert_eq!(st.user_ns.len(), 1);
        assert!(
            st.procs.is_empty(),
            "exited vppid==0 process must be auto-reaped immediately"
        );
    }

    #[test]
    fn thread_group_and_total_proc_caps_enforced_and_root_zombies_reaped() {
        let mut st = ContainerState::new("caps-r6".into(), 1000, 1000);
        let (leader, _) = st
            .register_process(10_001, None, "leader".into(), "/bin/leader".into(), vec![], 0)
            .unwrap();

        // Cap per-leader CLONE_THREAD registrations at MAX_THREADS_PER_PROC.
        for _ in 0..MAX_THREADS_PER_PROC {
            st.register_process(
                10_001,
                Some(leader),
                String::new(),
                String::new(),
                vec![],
                CLONE_THREAD,
            )
            .unwrap();
        }
        assert_eq!(
            st.register_process(
                10_001,
                Some(leader),
                String::new(),
                String::new(),
                vec![],
                CLONE_THREAD,
            ),
            Err(-libc::EAGAIN)
        );
        assert_eq!(st.thread_groups.len(), MAX_THREADS_PER_PROC);

        // Leader exit reaps all threads and removes the vppid==0 leader entry completely.
        st.process_exit(leader, 0).unwrap();
        assert!(st.thread_groups.is_empty());
        assert!(st.procs.is_empty());

        // Repeated register + exit of vppid==0 processes never accumulates zombies.
        for i in 0..500 {
            let (vp, _) = st
                .register_process(20_000 + i, None, "ephem".into(), "/bin/e".into(), vec![], 0)
                .unwrap();
            st.process_exit(vp, 0).unwrap();
        }
        assert!(st.procs.is_empty());
    }

    #[test]
    fn round7_set_cred_caps_mount_sanitization_and_resolve_thread_tid() {
        let mut st = ContainerState::new("r7-ns".into(), 1000, 1000);
        st.add_allowed_bind_root(std::path::PathBuf::from("/tmp/r7-container-root"));
        let (p1, _) = st
            .register_process(30_001, None, "init".into(), "/sbin/init".into(), vec![], 0)
            .unwrap();
        let (tid, _) = st
            .register_process(30_001, Some(p1), String::new(), String::new(), vec![], CLONE_THREAD)
            .unwrap();

        // Defect #11: resolve_host_pid succeeds on valid CLONE_THREAD tid.
        assert_eq!(st.resolve_host_pid(tid), Ok(30_001));

        // Defect #8: reject newline / control chars in mount fields and forbidden host paths.
        assert_eq!(
            st.mount_checked(p1, "a\nb".into(), "/mnt/a".into(), "tmpfs".into(), "rw".into(), true),
            Err(-libc::EINVAL)
        );
        assert_eq!(
            st.mount_checked(p1, "tmpfs".into(), "/mnt/a\r".into(), "tmpfs".into(), "rw".into(), true),
            Err(-libc::EINVAL)
        );
        assert_eq!(
            st.mount_checked(p1, "tmpfs".into(), "/mnt/a".into(), "tmpfs\0".into(), "rw".into(), true),
            Err(-libc::EINVAL)
        );
        assert_eq!(
            st.mount_checked(p1, "/x".into(), "/mnt/shadow".into(), "bind".into(), "/etc/shadow".into(), true),
            Err(-libc::EPERM)
        );
        assert_eq!(
            st.mount_checked(p1, "/x".into(), "/mnt/outside".into(), "bind".into(), "/var/secret".into(), true),
            Err(-libc::EPERM)
        );
        // Bind mount inside allowed container root succeeds.
        assert_eq!(
            st.mount_checked(
                p1,
                "/data".into(),
                "/mnt/data".into(),
                "bind".into(),
                "/tmp/r7-container-root/data".into(),
                true,
            ),
            Ok(())
        );

        // Defect #3: set_cred clears CapPrm/CapEff on 0 -> nonzero drop and blocks 1000 -> 0.
        let (p2, _) = st
            .register_process(30_002, Some(p1), "app".into(), "/bin/app".into(), vec![], 0)
            .unwrap();
        // Setuid-style transition keeping suid=0 drops CapEff but keeps CapPrm and allows regaining euid=0.
        st.set_cred(
            p2,
            VirtualCred {
                ruid: 1000,
                euid: 1000,
                suid: 0,
                rgid: 1000,
                egid: 1000,
                sgid: 0,
            },
        )
        .unwrap();
        assert_eq!(st.procs[&p2].caps.effective, 0);
        assert_eq!(st.procs[&p2].caps.permitted, CAP_FULL);
        st.set_cred(
            p2,
            VirtualCred {
                ruid: 1000,
                euid: 0,
                suid: 0,
                rgid: 1000,
                egid: 0,
                sgid: 0,
            },
        )
        .unwrap();
        assert_eq!(st.procs[&p2].caps.effective, CAP_FULL);

        // Dropping all UIDs to 1000 clears CapPrm and CapEff and forbids escalating back to 0.
        st.set_cred(
            p2,
            VirtualCred {
                ruid: 1000,
                euid: 1000,
                suid: 1000,
                rgid: 1000,
                egid: 1000,
                sgid: 1000,
            },
        )
        .unwrap();
        assert_eq!(st.procs[&p2].caps.permitted, 0);
        assert_eq!(st.procs[&p2].caps.effective, 0);
        let status = String::from_utf8(st.proc_read(p2, "/proc/self/status").unwrap()).unwrap();
        assert!(status.contains("CapPrm:\t0000000000000000\n"));
        assert!(status.contains("CapEff:\t0000000000000000\n"));
        assert_eq!(
            st.set_cred(
                p2,
                VirtualCred {
                    ruid: 0,
                    euid: 0,
                    suid: 0,
                    rgid: 0,
                    egid: 0,
                    sgid: 0,
                },
            ),
            Err(-libc::EPERM)
        );
        // Unprivileged process also lost CAP_SYS_ADMIN so mount fails with -EPERM.
        assert_eq!(
            st.mount(p2, "tmpfs".into(), "/mnt/nope".into(), "tmpfs".into(), "rw".into()),
            Err(-libc::EPERM)
        );
    }

    #[test]
    fn round8_clone_newuser_respects_ns_ownership_uid_map_set_cred_and_rootless_podman() {
        let mut st = ContainerState::new("r8-userns".into(), 1000, 1000);
        let (p1, _) = st
            .register_process(40_001, None, "init".into(), "/sbin/init".into(), vec![], 0)
            .unwrap();
        let (p2, _) = st
            .register_process(40_002, Some(p1), "unpriv".into(), "/bin/sh".into(), vec![], 0)
            .unwrap();
        // Drop p2 to unprivileged uid=1000, gid=1000 (0 caps in initial user_ns).
        st.set_cred(
            p2,
            VirtualCred {
                ruid: 1000,
                euid: 1000,
                suid: 1000,
                rgid: 1000,
                egid: 1000,
                sgid: 1000,
            },
        )
        .unwrap();
        assert_eq!(st.effective_uid(p2), Some(1000));

        // Unshare ONLY CLONE_NEWUSER: p2 still shares initial UTS, mount, and net namespaces!
        st.unshare(p2, CLONE_NEWUSER).unwrap();
        // Must have ZERO capabilities over initial UTS, mount, net, or initial user_ns.
        assert_eq!(st.sethostname(p2, "pwned".into()), Err(-libc::EPERM));
        assert_eq!(
            st.mount(p2, "tmpfs".into(), "/mnt/pwn".into(), "tmpfs".into(), "rw".into()),
            Err(-libc::EPERM)
        );
        assert_eq!(st.umount(p2, "/run"), Err(-libc::EPERM));
        assert_eq!(
            st.proc_write(p2, "/proc/self/oom_score_adj", b"-500"),
            Err(-libc::EACCES)
        );
        // Unmapped set_cred(0) fails with -EPERM and outer uid remains 1000.
        assert_eq!(
            st.set_cred(
                p2,
                VirtualCred {
                    ruid: 0,
                    euid: 0,
                    suid: 0,
                    rgid: 0,
                    egid: 0,
                    sgid: 0,
                },
            ),
            Err(-libc::EPERM)
        );
        assert_eq!(st.effective_uid(p2), Some(1000));
        // Forged multi-UID or root uid_map rejected with -EPERM.
        assert_eq!(
            st.proc_write(p2, "/proc/self/uid_map", b"0 0 1000\n"),
            Err(-libc::EPERM)
        );
        assert_eq!(
            st.proc_write(p2, "/proc/self/uid_map", b"0 0 1\n"),
            Err(-libc::EPERM)
        );

        // Also test clone/register_process with CLONE_NEWUSER from an unprivileged parent.
        let (p3, _) = st
            .register_process(40_003, Some(p1), "unpriv2".into(), "/bin/sh".into(), vec![], 0)
            .unwrap();
        st.set_cred(
            p3,
            VirtualCred {
                ruid: 1000,
                euid: 1000,
                suid: 1000,
                rgid: 1000,
                egid: 1000,
                sgid: 1000,
            },
        )
        .unwrap();
        let (p3_child, _) = st
            .register_process(
                40_004,
                Some(p3),
                "child".into(),
                "/bin/sh".into(),
                vec![],
                CLONE_NEWUSER,
            )
            .unwrap();
        assert_eq!(st.sethostname(p3_child, "pwn2".into()), Err(-libc::EPERM));
        assert_eq!(
            st.mount(p3_child, "tmpfs".into(), "/mnt/pwn2".into(), "tmpfs".into(), "rw".into()),
            Err(-libc::EPERM)
        );
        assert_eq!(st.umount(p3_child, "/run"), Err(-libc::EPERM));
        assert_eq!(st.effective_uid(p3_child), Some(1000));

        // Legitimate rootless Podman workflow: unshare(CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWUTS).
        let (pod, _) = st
            .register_process(40_005, Some(p1), "podman".into(), "/bin/podman".into(), vec![], 0)
            .unwrap();
        st.set_cred(
            pod,
            VirtualCred {
                ruid: 1000,
                euid: 1000,
                suid: 1000,
                rgid: 1000,
                egid: 1000,
                sgid: 1000,
            },
        )
        .unwrap();
        st.unshare(pod, CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWUTS)
            .unwrap();
        st.proc_write(pod, "/proc/self/setgroups", b"deny\n").unwrap();
        st.proc_write(pod, "/proc/self/uid_map", b"0 1000 1\n").unwrap();
        st.proc_write(pod, "/proc/self/gid_map", b"0 1000 1\n").unwrap();
        // Second write rejected (write-once).
        assert_eq!(
            st.proc_write(pod, "/proc/self/uid_map", b"0 1000 1\n"),
            Err(-libc::EPERM)
        );
        // Inside its own private UTS and mount namespaces, sethostname/mount/umount SUCCEED.
        st.sethostname(pod, "podman-box".into()).unwrap();
        assert_eq!(
            st.proc_read(pod, "/proc/sys/kernel/hostname").unwrap(),
            b"podman-box\n"
        );
        // PID 1's initial hostname is untouched.
        assert_eq!(
            st.proc_read(p1, "/proc/sys/kernel/hostname").unwrap(),
            b"hyperlinux\n"
        );
        st.mount(pod, "tmpfs".into(), "/mnt/pod".into(), "tmpfs".into(), "rw".into())
            .unwrap();
        st.umount(pod, "/mnt/pod").unwrap();
        // Calling set_cred(0) inside the mapped rootless user_ns succeeds, shows
        // Uid: 0 in /proc/self/status, yet preserves outer effective_uid == 1000!
        st.set_cred(
            pod,
            VirtualCred {
                ruid: 0,
                euid: 0,
                suid: 0,
                rgid: 0,
                egid: 0,
                sgid: 0,
            },
        )
        .unwrap();
        assert_eq!(st.effective_uid(pod), Some(1000));
        let status = String::from_utf8(st.proc_read(pod, "/proc/self/status").unwrap()).unwrap();
        assert!(status.contains("Uid:\t0\t0\t0\t0\n"));
        assert!(status.contains("Gid:\t0\t0\t0\t0\n"));
    }

    #[test]
    fn round8_mount_rejects_dangling_and_ancestor_symlinks_and_sibling_hl_dirs() {
        use std::os::unix::fs::symlink;

        let base = std::env::temp_dir().join(format!("hl-r8-mnt-{}", std::process::id()));
        let sibling = std::env::temp_dir().join(format!("hl-r8-sibling-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let _ = std::fs::remove_dir_all(&sibling);
        std::fs::create_dir_all(base.join("real_sub")).unwrap();
        std::fs::create_dir_all(&sibling).unwrap();

        let link_dangling = base.join("link_dangling");
        let link_etc_dir = base.join("link_etc_dir");
        let link_loop_a = base.join("loop_a");
        let link_loop_b = base.join("loop_b");
        let link_ok = base.join("link_ok");
        symlink("/etc/nonexistent", &link_dangling).unwrap();
        symlink("/etc", &link_etc_dir).unwrap();
        symlink(&link_loop_b, &link_loop_a).unwrap();
        symlink(&link_loop_a, &link_loop_b).unwrap();
        symlink(base.join("real_sub"), &link_ok).unwrap();

        let mut st = ContainerState::new("r8-mnt".into(), 1000, 1000);
        st.add_allowed_bind_root(base.clone());
        let (p1, _) = st
            .register_process(41_001, None, "init".into(), "/sbin/init".into(), vec![], 0)
            .unwrap();

        // Dangling symlink pointing into /etc must be rejected.
        assert_eq!(
            st.mount_checked(
                p1,
                "/src".into(),
                "/mnt/dangling".into(),
                "bind".into(),
                link_dangling.to_string_lossy().into_owned(),
                true,
            ),
            Err(-libc::EPERM)
        );
        // Symlinked directory pointing to /etc with a non-existent leaf must be rejected.
        assert_eq!(
            st.mount_checked(
                p1,
                "/src".into(),
                "/mnt/etc-leaf".into(),
                "bind".into(),
                link_etc_dir.join("nonexistent").to_string_lossy().into_owned(),
                true,
            ),
            Err(-libc::EPERM)
        );
        // Symlink loop returns -ELOOP.
        assert_eq!(
            st.mount_checked(
                p1,
                "/src".into(),
                "/mnt/loop".into(),
                "bind".into(),
                link_loop_a.to_string_lossy().into_owned(),
                true,
            ),
            Err(-libc::ELOOP)
        );
        // Sibling /tmp/hl-* directory outside configured allowed_bind_roots must be rejected.
        assert_eq!(
            st.mount_checked(
                p1,
                "/src".into(),
                "/mnt/sib".into(),
                "bind".into(),
                sibling.to_string_lossy().into_owned(),
                true,
            ),
            Err(-libc::EPERM)
        );
        // Symlink staying inside allowed_bind_roots succeeds AND stores canonical resolved path.
        st.mount_checked(
            p1,
            "/src".into(),
            "/mnt/ok".into(),
            "bind".into(),
            link_ok.to_string_lossy().into_owned(),
            true,
        )
        .unwrap();
        let binds = st.list_binds(p1).unwrap();
        let expected_canon = std::fs::canonicalize(base.join("real_sub"))
            .unwrap()
            .to_string_lossy()
            .into_owned();
        assert_eq!(binds, vec![("/mnt/ok".to_string(), expected_canon)]);

        let _ = std::fs::remove_dir_all(&base);
        let _ = std::fs::remove_dir_all(&sibling);
    }

    #[test]
    fn round9_sysfs_rfkill_write_requires_initial_user_and_net_ns_privilege() {
        let mut st = ContainerState::new("r9-rfkill".into(), 1000, 1000);
        let (p1, _) = st
            .register_process(42_001, None, "init".into(), "/sbin/init".into(), vec![], 0)
            .unwrap();
        let (p_unpriv, _) = st
            .register_process(42_002, Some(p1), "unpriv".into(), "/bin/sh".into(), vec![], 0)
            .unwrap();
        st.set_cred(
            p_unpriv,
            VirtualCred {
                ruid: 1000,
                euid: 1000,
                suid: 1000,
                rgid: 1000,
                egid: 1000,
                sgid: 1000,
            },
        )
        .unwrap();

        let (p_userns, _) = st
            .register_process(42_003, Some(p1), "userns".into(), "/bin/sh".into(), vec![], 0)
            .unwrap();
        st.set_cred(
            p_userns,
            VirtualCred {
                ruid: 1000,
                euid: 1000,
                suid: 1000,
                rgid: 1000,
                egid: 1000,
                sgid: 1000,
            },
        )
        .unwrap();
        st.unshare(p_userns, CLONE_NEWUSER | CLONE_NEWNET).unwrap();
        st.proc_write(p_userns, "/proc/self/setgroups", b"deny\n")
            .unwrap();
        st.proc_write(p_userns, "/proc/self/uid_map", b"0 1000 1\n")
            .unwrap();
        st.proc_write(p_userns, "/proc/self/gid_map", b"0 1000 1\n")
            .unwrap();
        st.set_cred(
            p_userns,
            VirtualCred {
                ruid: 0,
                euid: 0,
                suid: 0,
                rgid: 0,
                egid: 0,
                sgid: 0,
            },
        )
        .unwrap();

        let (p_netns, _) = st
            .register_process(42_004, Some(p1), "netns".into(), "/bin/sh".into(), vec![], 0)
            .unwrap();
        st.unshare(p_netns, CLONE_NEWNET).unwrap();

        let tmp = std::env::temp_dir().join(format!(
            "wc-r9-rfkill-{}.json",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&tmp);
        st.set_rfkill_state_file(tmp.clone());

        // Plain uid=1000, CLONE_NEWUSER|CLONE_NEWNET (even after mapping uid 0),
        // and root in non-initial net_ns must all be rejected with -EPERM and never touch file.
        for caller in [p_unpriv, p_userns, p_netns] {
            for path in [
                "/sys/class/rfkill/rfkill0/soft",
                "/sys/class/rfkill/rfkill0/state",
                "/sys/class/rfkill/rfkill1/soft",
                "/sys/class/rfkill/rfkill1/state",
            ] {
                assert_eq!(st.proc_write(caller, path, b"1\n"), Err(-libc::EPERM));
            }
        }
        assert!(
            !tmp.exists(),
            "unprivileged rfkill writes must not create or mutate WC_RFKILL_STATE_FILE"
        );

        // Initial user_ns + initial net_ns privileged root succeeds.
        st.proc_write(p1, "/sys/class/rfkill/rfkill0/soft", b"1\n")
            .unwrap();
        assert_eq!(
            st.proc_read(p1, "/sys/class/rfkill/rfkill0/soft").unwrap(),
            b"1\n"
        );

        let _ = std::fs::remove_file(&tmp);
    }

    #[test]
    fn round9_nested_user_ns_id_map_rejects_parent_holes_and_allows_contiguous_extents() {
        let mut st = ContainerState::new("r9-idmap".into(), 1000, 1000);
        let (p1, _) = st
            .register_process(43_001, None, "init".into(), "/sbin/init".into(), vec![], 0)
            .unwrap();

        // 1. Non-contiguous parent extents with hole [1, 10): 0->1000 (len 1), 10->2000 (len 1).
        let (mid_hole, _) = st
            .register_process(
                43_002,
                Some(p1),
                "mid-hole".into(),
                "/bin/sh".into(),
                vec![],
                CLONE_NEWUSER,
            )
            .unwrap();
        st.proc_write(
            p1,
            &format!("/proc/{mid_hole}/uid_map"),
            b"0 1000 1\n10 2000 1\n",
        )
        .unwrap();
        st.proc_write(
            p1,
            &format!("/proc/{mid_hole}/gid_map"),
            b"0 1000 1\n10 2000 1\n",
        )
        .unwrap();

        let (child_hole, _) = st
            .register_process(
                43_003,
                Some(mid_hole),
                "child-hole".into(),
                "/bin/sh".into(),
                vec![],
                CLONE_NEWUSER,
            )
            .unwrap();
        // Endpoints 0 and 10 are mapped, but [1, 10) is an unmapped hole -> must fail with -EPERM.
        assert_eq!(
            st.proc_write(mid_hole, &format!("/proc/{child_hole}/uid_map"), b"0 0 11\n"),
            Err(-libc::EPERM)
        );
        assert_eq!(
            st.proc_write(mid_hole, &format!("/proc/{child_hole}/gid_map"), b"0 0 11\n"),
            Err(-libc::EPERM)
        );
        // Valid disjoint extents avoiding the hole still succeed.
        st.proc_write(
            mid_hole,
            &format!("/proc/{child_hole}/uid_map"),
            b"0 0 1\n1 10 1\n",
        )
        .unwrap();
        st.proc_write(
            mid_hole,
            &format!("/proc/{child_hole}/gid_map"),
            b"0 0 1\n1 10 1\n",
        )
        .unwrap();
        let child_ns = st.procs[&child_hole].ns.user;
        assert_eq!(st.map_ns_uid_to_kuid(child_ns, 0), Some(1000));
        assert_eq!(st.map_ns_uid_to_kuid(child_ns, 1), Some(2000));
        assert_eq!(st.map_ns_uid_to_kuid(child_ns, 2), None);

        // 2. Contiguous multi-extent parent coverage (out-of-order): [5, 11) + [0, 5) == [0, 11).
        let (mid_contig, _) = st
            .register_process(
                43_004,
                Some(p1),
                "mid-contig".into(),
                "/bin/sh".into(),
                vec![],
                CLONE_NEWUSER,
            )
            .unwrap();
        st.proc_write(
            p1,
            &format!("/proc/{mid_contig}/uid_map"),
            b"5 2000 6\n0 1000 5\n",
        )
        .unwrap();
        st.proc_write(
            p1,
            &format!("/proc/{mid_contig}/gid_map"),
            b"5 2000 6\n0 1000 5\n",
        )
        .unwrap();
        let (child_contig, _) = st
            .register_process(
                43_005,
                Some(mid_contig),
                "child-contig".into(),
                "/bin/sh".into(),
                vec![],
                CLONE_NEWUSER,
            )
            .unwrap();
        // Exceeding [0, 11) by 1 fails.
        assert_eq!(
            st.proc_write(
                mid_contig,
                &format!("/proc/{child_contig}/uid_map"),
                b"0 0 12\n",
            ),
            Err(-libc::EPERM)
        );
        // Exact contiguous coverage [0, 11) succeeds across both parent extents.
        st.proc_write(
            mid_contig,
            &format!("/proc/{child_contig}/uid_map"),
            b"0 0 11\n",
        )
        .unwrap();
        st.proc_write(
            mid_contig,
            &format!("/proc/{child_contig}/gid_map"),
            b"0 0 11\n",
        )
        .unwrap();
        let contig_ns = st.procs[&child_contig].ns.user;
        assert_eq!(st.map_ns_uid_to_kuid(contig_ns, 0), Some(1000));
        assert_eq!(st.map_ns_uid_to_kuid(contig_ns, 4), Some(1004));
        assert_eq!(st.map_ns_uid_to_kuid(contig_ns, 5), Some(2000));
        assert_eq!(st.map_ns_uid_to_kuid(contig_ns, 10), Some(2005));
        assert_eq!(st.map_ns_gid_to_kgid(contig_ns, 10), Some(2005));
    }

    #[test]
    fn round9_umount_root_returns_ebusy_and_preserves_root_mount() {
        let mut st = ContainerState::new("r9-umount".into(), 1000, 1000);
        let (p1, _) = st
            .register_process(44_001, None, "init".into(), "/sbin/init".into(), vec![], 0)
            .unwrap();
        let (p2, _) = st
            .register_process(44_002, Some(p1), "unpriv".into(), "/bin/sh".into(), vec![], 0)
            .unwrap();
        st.set_cred(
            p2,
            VirtualCred {
                ruid: 1000,
                euid: 1000,
                suid: 1000,
                rgid: 1000,
                egid: 1000,
                sgid: 1000,
            },
        )
        .unwrap();

        assert_eq!(st.umount(p2, "/"), Err(-libc::EPERM));
        assert_eq!(st.umount(p1, "/"), Err(-libc::EBUSY));
        assert_eq!(st.umount(p1, "//"), Err(-libc::EBUSY));
        assert_eq!(st.umount(p1, "/run/.."), Err(-libc::EBUSY));
        assert_eq!(st.umount(p1, ""), Err(-libc::EINVAL));
        let mounts = String::from_utf8(st.proc_read(p1, "/proc/self/mounts").unwrap()).unwrap();
        assert!(mounts.contains("rootfs / ext4"));
    }

    #[test]
    fn round10_seccomp_meta_is_strictly_monotonic() {
        let mut st = ContainerState::new("r10-seccomp".into(), 1000, 1000);
        let (p1, _) = st
            .register_process(45_001, None, "init".into(), "/sbin/init".into(), vec![], 0)
            .unwrap();

        // Invalid mode or filters with mode=0 rejected with -EINVAL.
        assert_eq!(st.update_seccomp_meta(p1, false, 3, 0), Err(-libc::EINVAL));
        assert_eq!(st.update_seccomp_meta(p1, false, 0, 1), Err(-libc::EINVAL));

        // Monotonic enable: nnp=true, mode=2 (filter), filters=1 -> filters=2.
        st.update_seccomp_meta(p1, true, 2, 1).unwrap();
        st.update_seccomp_meta(p1, true, 2, 2).unwrap();

        // Attempting to clear NoNewPrivs, disable Seccomp, switch mode, or lower filters fails with -EPERM.
        assert_eq!(st.update_seccomp_meta(p1, false, 2, 2), Err(-libc::EPERM));
        assert_eq!(st.update_seccomp_meta(p1, true, 0, 0), Err(-libc::EPERM));
        assert_eq!(st.update_seccomp_meta(p1, true, 1, 2), Err(-libc::EPERM));
        assert_eq!(st.update_seccomp_meta(p1, true, 2, 1), Err(-libc::EPERM));

        // Stricter state remains intact after every rejected weakening attempt.
        let p = &st.procs[&p1];
        assert!(p.no_new_privs);
        assert_eq!(p.seccomp_mode, 2);
        assert_eq!(p.seccomp_filters, 2);
        assert!(st.is_process_restricted(p1).unwrap());
    }

    #[test]
    fn round10_proc_pid_ns_and_ptrace_isolation() {
        let mut st = ContainerState::new("r10-proc-iso".into(), 0, 0);
        let (p1, _) = st
            .register_process(46_001, None, "init".into(), "/sbin/init".into(), vec!["/sbin/init".into()], 0)
            .unwrap();
        let (u1000, _) = st
            .register_process(46_002, Some(p1), "u1000".into(), "/bin/app1".into(), vec!["app1".into()], 0)
            .unwrap();
        st.set_cred(
            u1000,
            VirtualCred {
                ruid: 1000,
                euid: 1000,
                suid: 1000,
                rgid: 1000,
                egid: 1000,
                sgid: 1000,
            },
        )
        .unwrap();
        let (u2000, _) = st
            .register_process(46_003, Some(p1), "u2000".into(), "/bin/app2".into(), vec!["app2".into()], 0)
            .unwrap();
        st.set_cred(
            u2000,
            VirtualCred {
                ruid: 2000,
                euid: 2000,
                suid: 2000,
                rgid: 2000,
                egid: 2000,
                sgid: 2000,
            },
        )
        .unwrap();
        let (child_pidns, _) = st
            .register_process(
                46_004,
                Some(u1000),
                "isolated".into(),
                "/bin/iso".into(),
                vec!["iso".into()],
                CLONE_NEWUSER | CLONE_NEWPID,
            )
            .unwrap();

        // Same pid_ns: u1000 can read world-readable comm/status/cmdline of u2000 and p1,
        // but CANNOT read sensitive /environ or /exe of u2000 or p1 (-EACCES).
        assert!(st.proc_read(u1000, &format!("/proc/{u2000}/comm")).is_ok());
        assert!(st.proc_read(u1000, &format!("/proc/{u2000}/status")).is_ok());
        assert!(st.proc_read(u1000, &format!("/proc/{u2000}/cmdline")).is_ok());
        assert!(st.proc_read(u1000, &format!("/proc/{p1}/stat")).is_ok());
        assert_eq!(
            st.proc_read(u1000, &format!("/proc/{u2000}/environ")),
            Err(-libc::EACCES)
        );
        assert_eq!(
            st.proc_read(u1000, &format!("/proc/{p1}/environ")),
            Err(-libc::EACCES)
        );
        assert_eq!(
            st.proc_readlink(u1000, &format!("/proc/{u2000}/exe")),
            Err(-libc::EACCES)
        );
        assert_eq!(
            st.proc_readlink(u1000, &format!("/proc/{p1}/exe")),
            Err(-libc::EACCES)
        );
        // Self access and initial-userns root access both succeed.
        assert!(st.proc_read(u1000, "/proc/self/environ").is_ok());
        assert!(st.proc_readlink(u1000, "/proc/self/exe").is_ok());
        assert!(st.proc_read(p1, &format!("/proc/{u2000}/environ")).is_ok());
        assert!(st.proc_readlink(p1, &format!("/proc/{u2000}/exe")).is_ok());

        // Child pid_ns: cannot see outer p1, u1000, or u2000 in /proc readdir, read, or readlink (-ENOENT).
        let iso_pid_ns = st.procs[&child_pidns].ns.pid;
        let iso_entries = st.proc_readdir_for(iso_pid_ns, Some(child_pidns), "/proc").unwrap();
        let iso_names: Vec<&str> = iso_entries.iter().map(|e| e.name.as_str()).collect();
        assert!(iso_names.contains(&child_pidns.to_string().as_str()));
        assert!(!iso_names.contains(&p1.to_string().as_str()));
        assert!(!iso_names.contains(&u1000.to_string().as_str()));
        assert!(!iso_names.contains(&u2000.to_string().as_str()));

        assert_eq!(
            st.proc_read(child_pidns, &format!("/proc/{p1}/status")),
            Err(-libc::ENOENT)
        );
        assert_eq!(
            st.proc_readlink(child_pidns, &format!("/proc/{p1}/exe")),
            Err(-libc::ENOENT)
        );
        assert_eq!(
            st.proc_readdir_for(iso_pid_ns, Some(child_pidns), &format!("/proc/{p1}")),
            Err(-libc::ENOENT)
        );
        // Outer pid_ns (p1) CAN see descendant child_pidns.
        assert!(st.proc_read(p1, &format!("/proc/{child_pidns}/status")).is_ok());
        assert!(st.proc_read(p1, &format!("/proc/{child_pidns}/environ")).is_ok());
    }

    #[test]
    fn mount_propagation_updates_mountinfo_and_enforces_cap_sys_admin() {
        let mut st = ContainerState::new("prop-test".into(), 1000, 1000);
        let base = std::env::temp_dir().join(format!("wc-ns-prop-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        st.add_allowed_bind_root(base.clone());

        let (p1, _) = st
            .register_process(61_001, None, "init".into(), "/sbin/init".into(), vec![], 0)
            .unwrap();
        let (unpriv, _) = st
            .register_process(61_002, Some(p1), "unpriv".into(), "/bin/sh".into(), vec![], 0)
            .unwrap();
        st.set_cred(
            unpriv,
            VirtualCred {
                ruid: 1000,
                euid: 1000,
                suid: 1000,
                rgid: 1000,
                egid: 1000,
                sgid: 1000,
            },
        )
        .unwrap();

        // Install a bind mount inside allowed_bind_roots first.
        st.mount_checked(
            p1,
            "/src".into(),
            "/mnt/data".into(),
            "bind".into(),
            base.to_string_lossy().into_owned(),
            true,
        )
        .unwrap();

        // Unprivileged process cannot change mount propagation (-EPERM).
        assert_eq!(
            st.mount_checked(unpriv, "".into(), "/".into(), "propagation".into(), "rprivate".into(), true),
            Err(-libc::EPERM)
        );
        assert_eq!(
            st.mount_checked(unpriv, "".into(), "/".into(), "".into(), "private".into(), true),
            Err(-libc::EPERM)
        );

        // CAP_SYS_ADMIN process can set shared, slave, private, and unbindable propagation
        // WITHOUT being rejected by allowed_bind_roots and WITHOUT clobbering "/" or "/mnt/data".
        st.mount_checked(p1, "".into(), "/".into(), "propagation".into(), "rshared".into(), true)
            .unwrap();
        let mi_shared = st.mnt_ns[&st.initial_ns.mnt].format_mountinfo();
        assert!(mi_shared.contains("shared:1 - ext4 rootfs"), "{mi_shared}");
        assert!(mi_shared.contains("shared:1 - bind /src"), "{mi_shared}");

        st.mount_checked(p1, "".into(), "/mnt/data".into(), "".into(), "private".into(), true)
            .unwrap();
        let mi_priv = st.mnt_ns[&st.initial_ns.mnt].format_mountinfo();
        assert!(mi_priv.contains("shared:1 - ext4 rootfs"), "{mi_priv}");
        assert!(!mi_priv.contains("shared:1 - bind /src"), "{mi_priv}");
        assert!(mi_priv.contains("/mnt/data rw,bind - bind /src"), "{mi_priv}");

        st.mount_checked(p1, "".into(), "/".into(), "propagation".into(), "rprivate".into(), true)
            .unwrap();
        let mi_rpriv = st.mnt_ns[&st.initial_ns.mnt].format_mountinfo();
        assert!(!mi_rpriv.contains("shared:"), "{mi_rpriv}");
        assert_eq!(st.list_binds(p1).unwrap().len(), 1);

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn can_signal_process_enforces_pid_ns_and_posix_rules() {
        let mut st = ContainerState::new("sig-test".into(), 1000, 1000);
        let (p1, _) = st
            .register_process(62_001, None, "init".into(), "/sbin/init".into(), vec![], 0)
            .unwrap();
        let (u1000_a, _) = st
            .register_process(62_002, Some(p1), "a".into(), "/bin/a".into(), vec![], 0)
            .unwrap();
        st.set_cred(
            u1000_a,
            VirtualCred {
                ruid: 1000,
                euid: 1000,
                suid: 1000,
                rgid: 1000,
                egid: 1000,
                sgid: 1000,
            },
        )
        .unwrap();
        let (u1000_b, _) = st
            .register_process(62_003, Some(p1), "b".into(), "/bin/b".into(), vec![], 0)
            .unwrap();
        st.set_cred(
            u1000_b,
            VirtualCred {
                ruid: 1000,
                euid: 1000,
                suid: 1000,
                rgid: 1000,
                egid: 1000,
                sgid: 1000,
            },
        )
        .unwrap();
        let (u2000, _) = st
            .register_process(62_004, Some(p1), "c".into(), "/bin/c".into(), vec![], 0)
            .unwrap();
        st.set_cred(
            u2000,
            VirtualCred {
                ruid: 2000,
                euid: 2000,
                suid: 2000,
                rgid: 2000,
                egid: 2000,
                sgid: 2000,
            },
        )
        .unwrap();
        let (iso, _) = st
            .register_process(62_005, Some(p1), "iso".into(), "/bin/iso".into(), vec![], CLONE_NEWPID)
            .unwrap();

        // Sibling same-UID can signal each other; root can signal anyone in same or child pid_ns.
        assert!(st.can_signal_process(u1000_a, u1000_b));
        assert!(st.can_signal_process(u1000_b, u1000_a));
        assert!(st.can_signal_process(p1, u1000_a));
        assert!(st.can_signal_process(p1, u2000));
        assert!(st.can_signal_process(p1, iso));

        // Unprivileged u1000 CANNOT signal virtual-root p1 (even when native_uid == 1000) or u2000.
        assert!(!st.can_signal_process(u1000_a, p1));
        assert!(!st.can_signal_process(u1000_a, u2000));
        // Child pid_ns cannot signal outer pid_ns even when root.
        assert!(!st.can_signal_process(iso, p1));
        assert!(!st.can_signal_process(iso, u1000_a));
    }

    #[test]
    fn write_rfkill_state_is_symlink_safe_and_0600() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let dir = std::env::temp_dir().join(format!("wc-ns-rfkill-safe-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let mut st = ContainerState::new("rfkill-safe".into(), 1000, 1000);
        let (p1, _) = st
            .register_process(63_001, None, "init".into(), "/sbin/init".into(), vec![], 0)
            .unwrap();

        // Symlinked destination must be rejected with -ELOOP without writing target.
        let victim = dir.join("victim.txt");
        std::fs::write(&victim, b"untouched").unwrap();
        let sym_dest = dir.join("rfkill-sym.json");
        symlink(&victim, &sym_dest).unwrap();
        st.set_rfkill_state_file(sym_dest.clone());
        assert_eq!(
            st.sysfs_rfkill_write(p1, "/sys/class/rfkill/rfkill0/soft", b"1\n"),
            Some(Err(-libc::ELOOP))
        );
        assert_eq!(std::fs::read(&victim).unwrap(), b"untouched");

        // Normal file write creates 0600 file atomically.
        let real_dest = dir.join("rfkill.json");
        st.set_rfkill_state_file(real_dest.clone());
        assert_eq!(
            st.sysfs_rfkill_write(p1, "/sys/class/rfkill/rfkill0/soft", b"1\n"),
            Some(Ok(()))
        );
        let mode = std::fs::metadata(&real_dest).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(
            st.sysfs_rfkill_read("/sys/class/rfkill/rfkill0/soft"),
            Some(b"1\n".to_vec())
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn round15_zombie_exit_clears_caps_and_register_rejects_zombie_parent() {
        let mut st = ContainerState::new("r15-zombie-parent".into(), 1000, 1000);
        let (init, _) = st
            .register_process(70_001, None, "init".into(), "/sbin/init".into(), vec![], 0)
            .unwrap();
        // Spawn a sandboxed process in a child user/pid/net/mnt namespace (which
        // receives Caps::full() inside its child userns).
        let (sandboxed, _) = st
            .register_process(
                70_002,
                Some(init),
                "sandbox".into(),
                "/bin/sh".into(),
                vec![],
                CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWNET | CLONE_NEWNS,
            )
            .unwrap();
        assert_eq!(st.procs.get(&sandboxed).unwrap().caps, Caps::full());
        assert_ne!(st.procs.get(&sandboxed).unwrap().ns.user, st.initial_ns.user);

        // Exit `sandboxed` without `init` reaping it -> transitions to Zombie.
        st.process_exit(sandboxed, 0).unwrap();
        let z = st.procs.get(&sandboxed).unwrap();
        assert_eq!(z.state, ProcState::Zombie(0));
        assert_eq!(z.caps, Caps::empty(), "zombie must clear all capabilities");
        assert_eq!(z.host_exec_caps, 0, "zombie must clear host_exec_caps");

        // Attempting to register a child under the zombie parent must fail with -ESRCH.
        assert_eq!(
            st.register_process(
                70_003,
                Some(sandboxed),
                "escape".into(),
                "/bin/sh".into(),
                vec![],
                0
            ),
            Err(-libc::ESRCH)
        );
        // Zombie itself cannot mutate namespaces, hostname, mounts, creds, or ptrace.
        assert_eq!(st.unshare(sandboxed, CLONE_NEWUSER), Err(-libc::ESRCH));
        assert_eq!(st.sethostname(sandboxed, "pwned".into()), Err(-libc::ESRCH));
        assert_eq!(
            st.mount(sandboxed, "tmpfs".into(), "/tmp/pwn".into(), "tmpfs".into(), "".into()),
            Err(-libc::ESRCH)
        );
        assert_eq!(st.build_host_exec_request(sandboxed, None), Err(-libc::ESRCH));
        assert!(!st.ptrace_may_access(sandboxed, init));
        assert!(!st.can_signal_process(sandboxed, init));
    }

    #[test]
    fn round15_unprivileged_zombie_flood_preserves_root_reserved_proc_slots() {
        let mut st = ContainerState::new("r15-proc-slots".into(), 1000, 1000);
        let (init, _) = st
            .register_process(71_000, None, "init".into(), "/sbin/init".into(), vec![], 0)
            .unwrap();
        let (unpriv, _) = st
            .register_process(
                71_001,
                Some(init),
                "unpriv".into(),
                "/bin/app".into(),
                vec![],
                0,
            )
            .unwrap();
        st.set_cred(
            unpriv,
            VirtualCred {
                ruid: 1000,
                euid: 1000,
                suid: 1000,
                rgid: 1000,
                egid: 1000,
                sgid: 1000,
            },
        )
        .unwrap();

        let unpriv_cap = MAX_TOTAL_PROCS - ROOT_RESERVED_PROC_SLOTS;
        let to_spawn = unpriv_cap - st.procs.len();
        for i in 0..to_spawn {
            let (child, _) = st
                .register_process(
                    80_000 + i as i32,
                    Some(unpriv),
                    "z".into(),
                    "/bin/true".into(),
                    vec![],
                    0,
                )
                .unwrap();
            // Exit without reaping so zombies accumulate in `st.procs`.
            st.process_exit(child, 0).unwrap();
        }
        assert_eq!(st.procs.len(), unpriv_cap);

        // Next unprivileged registration must be rejected with -EAGAIN.
        assert_eq!(
            st.register_process(
                90_000,
                Some(unpriv),
                "over".into(),
                "/bin/true".into(),
                vec![],
                0,
            ),
            Err(-libc::EAGAIN)
        );
        // Unprivileged CLONE_NEWUSER from init also counts against the unprivileged cap.
        assert_eq!(
            st.register_process(
                90_001,
                Some(init),
                "newuser".into(),
                "/bin/true".into(),
                vec![],
                CLONE_NEWUSER,
            ),
            Err(-libc::EAGAIN)
        );

        // All 64 reserved root slots remain usable by initial-userns root / external.
        for i in 0..ROOT_RESERVED_PROC_SLOTS {
            let parent = if i % 2 == 0 { Some(init) } else { None };
            st.register_process(
                91_000 + i as i32,
                parent,
                "root".into(),
                "/bin/root".into(),
                vec![],
                0,
            )
            .expect("reserved root proc slot must succeed");
        }
        assert_eq!(st.procs.len(), MAX_TOTAL_PROCS);
        // Slot 4097 fails with -EAGAIN even for root.
        assert_eq!(
            st.register_process(
                92_000,
                Some(init),
                "root-over".into(),
                "/bin/root".into(),
                vec![],
                0,
            ),
            Err(-libc::EAGAIN)
        );
    }

    #[test]
    fn round16_defect4_mount_normalizes_target_and_protects_rootfs() {
        let mut st = ContainerState::new("r16-d4-mount".into(), 1000, 1000);
        let (p1, _) = st
            .register_process(93_000, None, "init".into(), "/sbin/init".into(), vec![], 0)
            .unwrap();

        // Empty or non-absolute targets fail with -EINVAL.
        assert_eq!(
            st.mount(p1, "tmpfs".into(), "".into(), "tmpfs".into(), "rw".into()),
            Err(-libc::EINVAL)
        );
        assert_eq!(
            st.mount(p1, "tmpfs".into(), "rel/path".into(), "tmpfs".into(), "rw".into()),
            Err(-libc::EINVAL)
        );

        // Non-propagation mounts targeting "/", "///", or "/." must refuse overwriting
        // rootfs with -EBUSY and must preserve the existing rootfs "/" entry.
        for root_alias in ["/", "///", "/."] {
            assert_eq!(
                st.mount(
                    p1,
                    "tmpfs".into(),
                    root_alias.into(),
                    "tmpfs".into(),
                    "rw".into(),
                ),
                Err(-libc::EBUSY),
                "non-propagation mount on {root_alias} must return -EBUSY"
            );
        }
        let mns_mounts = &st.mnt_ns[&st.initial_ns.mnt].mounts;
        assert!(
            mns_mounts.iter().any(|m| m.target == "/" && m.fstype == "ext4"),
            "rootfs / entry must remain intact"
        );
        assert!(
            !mns_mounts.iter().any(|m| m.target.is_empty()),
            "no empty mount target may be inserted"
        );

        // Propagation mounts on "/" and "///" still succeed cleanly.
        st.mount(p1, "".into(), "///".into(), "propagation".into(), "rprivate".into())
            .unwrap();

        // Non-canonical targets like "//pin1" and "/mnt//sub/./a/" normalize cleanly
        // so subsequent mounts deduplicate and umount("/pin1") succeeds.
        st.mount(p1, "tmpfs".into(), "//pin1".into(), "tmpfs".into(), "rw".into())
            .unwrap();
        st.mount(
            p1,
            "tmpfs".into(),
            "/mnt//sub/./a/".into(),
            "tmpfs".into(),
            "rw".into(),
        )
        .unwrap();
        let mounts_after = &st.mnt_ns[&st.initial_ns.mnt].mounts;
        assert!(mounts_after.iter().any(|m| m.target == "/pin1"));
        assert!(!mounts_after.iter().any(|m| m.target == "//pin1"));
        assert!(mounts_after.iter().any(|m| m.target == "/mnt/sub/a"));

        // Re-mounting "/pin1" replaces the normalized entry instead of duplicating.
        let count_before = mounts_after.len();
        st.mount(p1, "tmpfs".into(), "/pin1/".into(), "tmpfs".into(), "ro".into())
            .unwrap();
        assert_eq!(st.mnt_ns[&st.initial_ns.mnt].mounts.len(), count_before);

        // Matching umount removes normalized targets cleanly.
        st.umount(p1, "//pin1").unwrap();
        st.umount(p1, "/mnt/sub/a").unwrap();
    }

    #[test]
    fn round18_defect6_clone_thread_charges_and_releases_hierarchical_pids_max() {
        let mut st = ContainerState::new("r18-pids-max-thread".into(), 1000, 1000);
        let (p1, _) = st
            .register_process(21_001, None, "leader".into(), "/bin/app".into(), vec![], 0)
            .unwrap();
        st.cgroups.mkdir("/lim").unwrap();
        st.cgroups.mkdir("/lim/sub").unwrap();
        st.cgroups.move_pid(p1, "/lim/sub").unwrap();

        // With ancestor /lim/pids.max = 1, CLONE_THREAD MUST fail with -EAGAIN.
        st.cgroups.write_file("/lim/pids.max", b"1\n", p1).unwrap();
        assert_eq!(
            st.register_process(
                21_001,
                Some(p1),
                String::new(),
                String::new(),
                vec![],
                CLONE_THREAD,
            ),
            Err(-libc::EAGAIN)
        );
        assert_eq!(st.cgroups.read_file("/lim/pids.current").unwrap(), b"1\n");

        // Raising /lim/pids.max = 2 allows 1 worker thread, blocks the 2nd (-EAGAIN).
        st.cgroups.write_file("/lim/pids.max", b"2\n", p1).unwrap();
        let (t1, _) = st
            .register_process(
                21_001,
                Some(p1),
                String::new(),
                String::new(),
                vec![],
                CLONE_THREAD,
            )
            .unwrap();
        assert_eq!(st.cgroups.read_file("/lim/pids.current").unwrap(), b"2\n");
        assert_eq!(
            st.register_process(
                21_001,
                Some(p1),
                String::new(),
                String::new(),
                vec![],
                CLONE_THREAD,
            ),
            Err(-libc::EAGAIN)
        );

        // Thread exit decrements pids.current back to 1 so a new thread succeeds.
        st.process_exit(t1, 0).unwrap();
        assert_eq!(st.cgroups.read_file("/lim/pids.current").unwrap(), b"1\n");
        let (t2, _) = st
            .register_process(
                21_001,
                Some(p1),
                String::new(),
                String::new(),
                vec![],
                CLONE_THREAD,
            )
            .unwrap();
        assert_eq!(st.cgroups.read_file("/lim/pids.current").unwrap(), b"2\n");

        // Exec clears all worker threads and decrements pids.current back to 1.
        st.update_exec(p1, "app2".into(), "/bin/app2".into(), vec![])
            .unwrap();
        assert!(st.thread_group_of(t2).is_none());
        assert_eq!(st.cgroups.read_file("/lim/pids.current").unwrap(), b"1\n");

        // Leader exit clears both leader and any remaining worker threads.
        let (_t3, _) = st
            .register_process(
                21_001,
                Some(p1),
                String::new(),
                String::new(),
                vec![],
                CLONE_THREAD,
            )
            .unwrap();
        assert_eq!(st.cgroups.read_file("/lim/pids.current").unwrap(), b"2\n");
        st.process_exit(p1, 0).unwrap();
        assert_eq!(st.cgroups.read_file("/lim/pids.current").unwrap(), b"0\n");
        st.cgroups.rmdir("/lim/sub").unwrap();
    }

    #[test]
    fn round19_defect3_and_6_native_uid_ptrace_isolation_and_top_non_init_user_ns() {
        // Host has native_uid=1000, native_gid=100.
        let mut st = ContainerState::new("r19-d3-d6".into(), 1000, 100);
        let (init_vpid, _) = st
            .register_process(
                31_001,
                None,
                "init".into(),
                "/sbin/init".into(),
                vec!["/sbin/init".into()],
                0,
            )
            .unwrap();
        let (u1000_a, _) = st
            .register_process(
                31_002,
                Some(init_vpid),
                "app-a".into(),
                "/bin/app-a".into(),
                vec!["/bin/app-a".into()],
                0,
            )
            .unwrap();
        let (u1000_b, _) = st
            .register_process(
                31_003,
                Some(init_vpid),
                "app-b".into(),
                "/bin/app-b".into(),
                vec!["/bin/app-b".into()],
                0,
            )
            .unwrap();
        // Drop both apps to uid=1000, gid=100 (matching host native_uid/native_gid!).
        let native_cred = VirtualCred {
            ruid: 1000,
            euid: 1000,
            suid: 1000,
            rgid: 100,
            egid: 100,
            sgid: 100,
        };
        st.set_cred(u1000_a, native_cred).unwrap();
        st.set_cred(u1000_b, native_cred).unwrap();

        // R19-3: Unprivileged uid == native_uid MUST NOT bypass ptrace_may_access against container root vpid=1!
        assert!(!st.ptrace_may_access(u1000_a, init_vpid));
        assert_eq!(
            st.proc_read(u1000_a, &format!("/proc/{init_vpid}/environ")),
            Err(-libc::EACCES)
        );
        assert_eq!(
            st.proc_readlink(u1000_a, &format!("/proc/{init_vpid}/exe")),
            Err(-libc::EACCES)
        );
        assert_eq!(
            st.proc_readlink(u1000_a, &format!("/proc/{init_vpid}/ns/user")),
            Err(-libc::EACCES)
        );
        // Root-on-unpriv and same-uid-on-same-uid remain allowed.
        assert!(st.ptrace_may_access(init_vpid, u1000_a));
        assert!(st.ptrace_may_access(u1000_a, u1000_b));

        // R19-6: top_non_init_user_ns collapses arbitrarily nested CLONE_NEWUSER chains.
        let (n1, _) = st
            .register_process(
                31_004,
                Some(u1000_a),
                "n1".into(),
                "/bin/n1".into(),
                vec![],
                CLONE_NEWUSER,
            )
            .unwrap();
        let (n2, _) = st
            .register_process(
                31_005,
                Some(n1),
                "n2".into(),
                "/bin/n2".into(),
                vec![],
                CLONE_NEWUSER,
            )
            .unwrap();
        let (n3, _) = st
            .register_process(
                31_006,
                Some(n2),
                "n3".into(),
                "/bin/n3".into(),
                vec![],
                CLONE_NEWUSER,
            )
            .unwrap();
        let uns_init = st.initial_ns.user;
        let uns_1 = st.procs[&n1].ns.user;
        let uns_2 = st.procs[&n2].ns.user;
        let uns_3 = st.procs[&n3].ns.user;
        assert_ne!(uns_1, uns_init);
        assert_ne!(uns_2, uns_1);
        assert_ne!(uns_3, uns_2);
        assert_eq!(st.top_non_init_user_ns(uns_init), uns_init);
        assert_eq!(st.top_non_init_user_ns(uns_1), uns_1);
        assert_eq!(st.top_non_init_user_ns(uns_2), uns_1);
        assert_eq!(st.top_non_init_user_ns(uns_3), uns_1);
    }
}
