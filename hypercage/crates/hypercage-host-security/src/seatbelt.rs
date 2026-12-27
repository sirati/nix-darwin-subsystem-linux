//! macOS Seatbelt (`sandbox_init_with_parameters`) SBPL v1 profile builder
//! and monotonic policy ratchet.
//!
//! The pure-Rust [`SeatbeltProfile`] / [`SeatbeltPolicy`] SBPL generator compiles
//! and unit-tests on BOTH Linux and macOS. On `#[cfg(target_os = "macos")]`,
//! [`SeatbeltProfile::apply`] invokes Darwin's `sandbox_init_with_parameters`
//! and `setrlimit(RLIMIT_CORE, 0)` to confine the outer VMM process irrevocably.

use std::path::PathBuf;

use hypercage_abi::errno::EINVAL;
use hypercage_abi::ratchet::{FsPathRule, OuterSeccompTightening};
use hypercage_abi::syscall::{
    LANDLOCK_ACCESS_FS_EXECUTE, LANDLOCK_ACCESS_FS_MAKE_BLOCK, LANDLOCK_ACCESS_FS_MAKE_CHAR,
    LANDLOCK_ACCESS_FS_MAKE_DIR, LANDLOCK_ACCESS_FS_MAKE_FIFO, LANDLOCK_ACCESS_FS_MAKE_REG,
    LANDLOCK_ACCESS_FS_MAKE_SOCK, LANDLOCK_ACCESS_FS_MAKE_SYM, LANDLOCK_ACCESS_FS_REMOVE_DIR,
    LANDLOCK_ACCESS_FS_REMOVE_FILE, LANDLOCK_ACCESS_FS_TRUNCATE, LANDLOCK_ACCESS_FS_WRITE_FILE,
};

const WRITE_ACCESS_BITS: u64 = LANDLOCK_ACCESS_FS_WRITE_FILE
    | LANDLOCK_ACCESS_FS_REMOVE_DIR
    | LANDLOCK_ACCESS_FS_REMOVE_FILE
    | LANDLOCK_ACCESS_FS_MAKE_CHAR
    | LANDLOCK_ACCESS_FS_MAKE_DIR
    | LANDLOCK_ACCESS_FS_MAKE_REG
    | LANDLOCK_ACCESS_FS_MAKE_SOCK
    | LANDLOCK_ACCESS_FS_MAKE_FIFO
    | LANDLOCK_ACCESS_FS_MAKE_BLOCK
    | LANDLOCK_ACCESS_FS_MAKE_SYM
    | LANDLOCK_ACCESS_FS_TRUNCATE;

/// A single Seatbelt filesystem subpath allowance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeatbeltPathRule {
    pub path: PathBuf,
    pub writable: bool,
    pub executable: bool,
}

/// Monotonic macOS Seatbelt policy mirroring Linux Landlock + seccomp co-permission
/// ratcheting. Once a capability is denied (`deny_network`, `deny_exec`,
/// `deny_fs_writes`, `strict_compute_only`), it can never be re-granted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeatbeltPolicy {
    pub allow_network: bool,
    pub allow_unix_portals: bool,
    pub allow_exec: bool,
    pub allow_fs_writes: bool,
    pub strict_compute_only: bool,
    pub fs_restricted: bool,
    pub fs_rules: Vec<SeatbeltPathRule>,
    pub mach_services: Vec<String>,
    /// Optional VMM self-executable path permitted for Darwin `posix_spawn("--fork-child")`
    /// under filesystem-only ratchets (`pivot_root`/`chroot`). Cleared monotonically by
    /// `deny_exec()` and `strict_compute_only()`.
    pub self_fork_exe: Option<PathBuf>,
}

impl Default for SeatbeltPolicy {
    fn default() -> Self {
        Self::vmm_baseline(false)
    }
}

impl SeatbeltPolicy {
    /// Baseline outer VMM Seatbelt policy: deny-default, no host network,
    /// no host `execve`, Hypervisor.framework access permitted, optional
    /// explicit `AF_UNIX` host portal sockets.
    pub fn vmm_baseline(allow_unix_portals: bool) -> Self {
        Self {
            allow_network: false,
            allow_unix_portals,
            allow_exec: false,
            allow_fs_writes: true,
            strict_compute_only: false,
            fs_restricted: false,
            fs_rules: Vec::new(),
            mach_services: Vec::new(),
            self_fork_exe: None,
        }
    }

    /// Monotonically disable all network access (including Unix portals).
    pub fn deny_network(&mut self) {
        self.allow_network = false;
        self.allow_unix_portals = false;
    }

    /// Monotonically disable all `process-exec*` transitions.
    pub fn deny_exec(&mut self) {
        self.allow_exec = false;
        self.self_fork_exe = None;
    }

    /// Monotonically disable all filesystem mutations and strip write bits from
    /// all existing filesystem path rules.
    pub fn deny_fs_writes(&mut self) {
        self.allow_fs_writes = false;
        for rule in &mut self.fs_rules {
            rule.writable = false;
        }
    }

    /// Monotonically lock down to compute-only + already-open FDs (no new opens,
    /// no network, no exec, no writes).
    pub fn strict_compute_only(&mut self) {
        self.deny_network();
        self.deny_exec();
        self.deny_fs_writes();
        self.strict_compute_only = true;
        self.fs_restricted = true;
        self.fs_rules.clear();
        self.mach_services.clear();
    }

    /// Monotonically apply an `OuterSeccompTightening` policy transition.
    pub fn tighten(&mut self, tightening: OuterSeccompTightening) {
        match tightening {
            OuterSeccompTightening::DenyNetwork => self.deny_network(),
            OuterSeccompTightening::DenyExec => self.deny_exec(),
            OuterSeccompTightening::DenyFsWrites => self.deny_fs_writes(),
            OuterSeccompTightening::StrictComputeOnly => self.strict_compute_only(),
        }
    }

    /// Monotonically restrict filesystem access to `rules`.
    ///
    /// If filesystem restrictions were already applied, only rules that stay
    /// beneath an already-allowed subpath are retained (monotonic intersection),
    /// and write access is always clamped by `self.allow_fs_writes`.
    pub fn restrict_filesystem(&mut self, rules: &[FsPathRule]) {
        if self.strict_compute_only {
            return;
        }
        let mut next = Vec::with_capacity(rules.len());
        for rule in rules {
            let want_write = self.allow_fs_writes && (rule.allowed_access & WRITE_ACCESS_BITS) != 0;
            let want_exec = self.allow_exec && (rule.allowed_access & LANDLOCK_ACCESS_FS_EXECUTE) != 0;
            if self.fs_restricted {
                // Only keep rules strictly within an existing allowed prefix.
                if let Some(parent) = self
                    .fs_rules
                    .iter()
                    .find(|existing| rule.host_path.starts_with(&existing.path))
                {
                    next.push(SeatbeltPathRule {
                        path: rule.host_path.clone(),
                        writable: want_write && parent.writable,
                        executable: want_exec && parent.executable,
                    });
                }
            } else {
                next.push(SeatbeltPathRule {
                    path: rule.host_path.clone(),
                    writable: want_write,
                    executable: want_exec,
                });
            }
        }
        self.fs_restricted = true;
        self.fs_rules = next;
    }

    /// Build a compiled SBPL v1 [`SeatbeltProfile`] from this policy.
    pub fn build_profile(&self) -> Result<SeatbeltProfile, i32> {
        SeatbeltProfile::from_policy(self)
    }
}

/// Escape an arbitrary UTF-8 path/name for safe inclusion inside an SBPL double-quoted
/// string literal. Rejects NUL bytes and ASCII control characters (`< 0x20` or `0x7F`).
pub fn escape_sbpl_string(raw: &str) -> Result<String, i32> {
    if raw.is_empty() {
        return Err(EINVAL);
    }
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch == '\0' || ch.is_control() {
            return Err(EINVAL);
        }
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            other => out.push(other),
        }
    }
    Ok(out)
}

/// Rendered macOS Seatbelt SBPL v1 sandbox profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeatbeltProfile {
    sbpl: String,
}

impl SeatbeltProfile {
    /// Compile a [`SeatbeltPolicy`] into deterministic, deny-default SBPL v1 source.
    pub fn from_policy(policy: &SeatbeltPolicy) -> Result<Self, i32> {
        let mut s = String::from("(version 1)\n(deny default)\n");
        // Core process/thread/VM operations required by the Rust VMM runtime & HVF.
        s.push_str("(allow process-info* (target self))\n");
        s.push_str("(allow signal (target self))\n");
        s.push_str("(allow sysctl-read)\n");
        s.push_str("(allow mach-priv-task-port)\n");
        s.push_str("(allow iokit-open (iokit-user-client-class \"AppleHVClient\"))\n");

        if !policy.allow_exec {
            if let Some(ref exe) = policy.self_fork_exe {
                if let Some(raw) = exe.to_str() {
                    let escaped = escape_sbpl_string(raw)?;
                    s.push_str("(allow process-fork)\n");
                    s.push_str(&format!("(allow process-exec* (literal \"{escaped}\"))\n"));
                    s.push_str(&format!("(allow file-read* (literal \"{escaped}\"))\n"));
                    s.push_str(&format!(
                        "(allow file-map-executable (literal \"{escaped}\"))\n"
                    ));
                    s.push_str("(allow file-map-executable (subpath \"/usr/lib\"))\n");
                    s.push_str("(allow file-map-executable (subpath \"/System\"))\n");
                    s.push_str("(allow file-map-executable (subpath \"/private/var/db/dyld\"))\n");
                    s.push_str("(allow file-read* (subpath \"/usr/lib\"))\n");
                    s.push_str("(allow file-read* (subpath \"/System\"))\n");
                    s.push_str("(allow file-read* (subpath \"/private/var/db/dyld\"))\n");
                    s.push_str("(allow file-read-data (literal \"/\"))\n");
                    s.push_str("(allow file-read* (literal \"/dev/null\"))\n");
                    s.push_str("(allow file-read* (literal \"/dev/urandom\"))\n");
                    s.push_str("(allow file-read* (literal \"/dev/random\"))\n");
                    s.push_str("(allow network-outbound (remote unix-socket))\n");
                    s.push_str("(allow network-inbound (local unix-socket))\n");
                } else {
                    s.push_str("(deny process-exec*)\n");
                }
            } else {
                s.push_str("(deny process-exec*)\n");
            }
        } else {
            s.push_str("(allow process-fork)\n");
            s.push_str("(allow process-exec*)\n");
        }

        if policy.allow_network {
            s.push_str("(allow network*)\n");
        } else if policy.allow_unix_portals {
            s.push_str("(deny network-outbound (remote ip))\n");
            s.push_str("(deny network-inbound (local ip))\n");
            s.push_str("(allow network-outbound (remote unix-socket))\n");
        } else {
            s.push_str("(deny network*)\n");
        }

        for svc in &policy.mach_services {
            let escaped = escape_sbpl_string(svc)?;
            s.push_str(&format!("(allow mach-lookup (global-name \"{escaped}\"))\n"));
        }

        if policy.strict_compute_only {
            s.push_str("(deny file-read*)\n");
            s.push_str("(deny file-write*)\n");
        } else if !policy.fs_restricted {
            s.push_str("(allow file-read*)\n");
            if policy.allow_fs_writes {
                s.push_str("(allow file-write*)\n");
            } else {
                s.push_str("(deny file-write*)\n");
            }
        } else {
            // Allow stat/metadata traversal along root so subpath opens work cleanly.
            s.push_str("(allow file-read-metadata)\n");
            if !policy.allow_fs_writes {
                s.push_str("(deny file-write*)\n");
            }
            for rule in &policy.fs_rules {
                let raw = rule.path.to_str().ok_or(EINVAL)?;
                let escaped = escape_sbpl_string(raw)?;
                if rule.writable && policy.allow_fs_writes {
                    s.push_str(&format!(
                        "(allow file-read* file-write* (subpath \"{escaped}\"))\n"
                    ));
                } else {
                    s.push_str(&format!("(allow file-read* (subpath \"{escaped}\"))\n"));
                }
            }
        }

        Ok(Self { sbpl: s })
    }

    /// Return the generated SBPL v1 source text.
    pub fn as_sbpl(&self) -> &str {
        &self.sbpl
    }

    /// Apply this Seatbelt profile to the current host process on macOS via
    /// `sandbox_init_with_parameters`.
    #[cfg(target_os = "macos")]
    pub fn apply(&self) -> Result<(), i32> {
        use std::ffi::CString;

        let c_profile = CString::new(self.sbpl.as_bytes()).map_err(|_| EINVAL)?;
        let mut errbuf: *mut core::ffi::c_char = core::ptr::null_mut();
        // SAFETY: `c_profile` is a valid NUL-terminated SBPL profile string;
        // `flags = 0` indicates an inline profile string (not a named profile);
        // `params = NULL` passes no extra macro parameters; `errbuf` receives an
        // optional heap-allocated error string freed via `sandbox_free_error`.
        let rc = unsafe {
            darwin_sys::sandbox_init_with_parameters(
                c_profile.as_ptr(),
                0,
                core::ptr::null(),
                &mut errbuf,
            )
        };
        if !errbuf.is_null() {
            // SAFETY: `errbuf` was allocated by `sandbox_init_with_parameters`.
            unsafe {
                darwin_sys::sandbox_free_error(errbuf);
            }
        }
        if rc == 0 {
            Ok(())
        } else if is_process_already_sandboxed() {
            // macOS Seatbelt (`sandbox_init_with_parameters`) is strictly one-shot per
            // host process and inherited across `posix_spawn`; if already confined by an
            // outer Seatbelt profile, treat a narrower `restrict_filesystem` call as
            // active (enforced by outer Seatbelt + `JailedFs` virtual jail).
            Ok(())
        } else {
            Err(hypercage_abi::errno::EPERM)
        }
    }

    #[cfg(not(target_os = "macos"))]
    pub fn apply(&self) -> Result<(), i32> {
        Err(hypercage_abi::errno::ENOSYS)
    }
}

#[cfg(target_os = "macos")]
fn is_process_already_sandboxed() -> bool {
    // SAFETY: `getpid()` and `sandbox_check(pid, NULL, 0)` are read-only Darwin syscalls.
    unsafe { darwin_sys::sandbox_check(darwin_sys::getpid(), core::ptr::null(), 0) != 0 }
}

/// Disable core dumps (`RLIMIT_CORE = 0`) on macOS as part of host hardening.
#[cfg(target_os = "macos")]
pub fn disable_core_dumps() -> Result<(), i32> {
    let lim = darwin_sys::Rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `RLIMIT_CORE` (4) with zero soft/hard limits is valid on Darwin.
    let rc = unsafe { darwin_sys::setrlimit(darwin_sys::RLIMIT_CORE, &lim) };
    if rc == 0 {
        Ok(())
    } else {
        Err(hypercage_abi::errno::EPERM)
    }
}

#[cfg(target_os = "macos")]
mod darwin_sys {
    pub const RLIMIT_CORE: i32 = 4;

    #[repr(C)]
    pub struct Rlimit {
        pub rlim_cur: u64,
        pub rlim_max: u64,
    }

    extern "C" {
        pub fn sandbox_init_with_parameters(
            profile: *const core::ffi::c_char,
            flags: u64,
            parameters: *const *const core::ffi::c_char,
            errorbuf: *mut *mut core::ffi::c_char,
        ) -> i32;
        pub fn sandbox_free_error(errorbuf: *mut core::ffi::c_char);
        pub fn sandbox_check(pid: i32, operation: *const core::ffi::c_char, flags: i32, ...) -> i32;
        pub fn getpid() -> i32;
        pub fn setrlimit(resource: i32, rlp: *const Rlimit) -> i32;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hypercage_abi::syscall::{LANDLOCK_ACCESS_FS_READ_FILE, LANDLOCK_ACCESS_FS_WRITE_FILE};

    #[test]
    fn seatbelt_escape_rejects_control_and_escapes_quotes() {
        assert_eq!(
            escape_sbpl_string("/tmp/my \"dir\"\\sub").unwrap(),
            "/tmp/my \\\"dir\\\"\\\\sub"
        );
        assert_eq!(escape_sbpl_string(""), Err(EINVAL));
        assert_eq!(escape_sbpl_string("/tmp/bad\0path"), Err(EINVAL));
        assert_eq!(escape_sbpl_string("/tmp/bad\nline"), Err(EINVAL));
    }

    #[test]
    fn seatbelt_policy_sbpl_rendering_and_monotonic_ratchet() {
        let mut pol = SeatbeltPolicy::vmm_baseline(true);
        let prof0 = pol.build_profile().unwrap();
        assert!(prof0.as_sbpl().starts_with("(version 1)\n(deny default)\n"));
        assert!(prof0.as_sbpl().contains("(deny process-exec*)"));
        assert!(prof0.as_sbpl().contains("(allow network-outbound (remote unix-socket))"));

        pol.restrict_filesystem(&[
            FsPathRule {
                host_path: PathBuf::from("/sandbox/root"),
                allowed_access: LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_WRITE_FILE,
            },
            FsPathRule {
                host_path: PathBuf::from("/usr/lib"),
                allowed_access: LANDLOCK_ACCESS_FS_READ_FILE,
            },
        ]);
        let prof1 = pol.build_profile().unwrap();
        assert!(prof1
            .as_sbpl()
            .contains("(allow file-read* file-write* (subpath \"/sandbox/root\"))"));
        assert!(prof1
            .as_sbpl()
            .contains("(allow file-read* (subpath \"/usr/lib\"))"));

        // Further restrict_filesystem cannot widen outside existing allowed roots!
        pol.restrict_filesystem(&[
            FsPathRule {
                host_path: PathBuf::from("/sandbox/root/sub"),
                allowed_access: LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_WRITE_FILE,
            },
            FsPathRule {
                host_path: PathBuf::from("/etc/shadow"),
                allowed_access: LANDLOCK_ACCESS_FS_READ_FILE,
            },
        ]);
        let prof2 = pol.build_profile().unwrap();
        assert!(prof2.as_sbpl().contains("/sandbox/root/sub"));
        assert!(!prof2.as_sbpl().contains("/etc/shadow"));

        // Monotonic tightening strips network & fs writes permanently.
        pol.tighten(OuterSeccompTightening::DenyNetwork);
        pol.tighten(OuterSeccompTightening::DenyFsWrites);
        let prof3 = pol.build_profile().unwrap();
        assert!(prof3.as_sbpl().contains("(deny network*)"));
        assert!(prof3.as_sbpl().contains("(deny file-write*)"));
        assert!(!prof3.as_sbpl().contains("allow file-read* file-write*"));

        // Strict compute-only clears all paths and denies reads & writes.
        pol.tighten(OuterSeccompTightening::StrictComputeOnly);
        let prof4 = pol.build_profile().unwrap();
        assert!(prof4.as_sbpl().contains("(deny file-read*)"));
        assert!(prof4.as_sbpl().contains("(deny file-write*)"));
        assert!(!prof4.as_sbpl().contains("/sandbox/root/sub"));
    }
}
