//! macOS Seatbelt (`sandbox_init_with_parameters`) SBPL v1 profile builder
//! and monotonic policy ratchet.
//!
//! The pure-Rust [`SeatbeltProfile`] / [`SeatbeltPolicy`] SBPL generator compiles
//! and unit-tests on BOTH Linux and macOS. On `#[cfg(target_os = "macos")]`,
//! [`SeatbeltProfile::apply`] invokes Darwin's `sandbox_init_with_parameters`
//! and `setrlimit(RLIMIT_CORE, 0)` to confine the outer VMM process irrevocably.

use std::path::{Path, PathBuf};

use hypercage_abi::errno::{EINVAL, ENOEXEC};
#[cfg(target_os = "macos")]
use hypercage_abi::errno::EINTR;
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
    /// Explicit host Unix-socket paths permitted for outbound `connect()` (e.g.,
    /// `--tcp-unix-proxy` targets, `HL_CONTAINER_SOCKET`, or portal sockets).
    pub unix_socket_connect_paths: Vec<PathBuf>,
    /// Explicit host directories permitted for `AF_UNIX` `bind()`, `listen()`, and
    /// `connect()` (e.g., cross-process `virt_net_bridge_dir` or FUSE daemon sockets).
    pub unix_socket_bind_dirs: Vec<PathBuf>,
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
            unix_socket_connect_paths: Vec::new(),
            unix_socket_bind_dirs: Vec::new(),
        }
    }

    /// Add an explicit host Unix-socket path permitted for outbound `connect()`.
    /// Ignored once `strict_compute_only` is active.
    pub fn allow_unix_socket_connect_path(&mut self, path: PathBuf) {
        if self.strict_compute_only {
            return;
        }
        let norm = normalize_sbpl_path(&path);
        if !self.unix_socket_connect_paths.contains(&norm) {
            self.unix_socket_connect_paths.push(norm);
        }
    }

    /// Add an explicit host directory permitted for `AF_UNIX` `bind()`/`connect()`.
    /// Ignored once `strict_compute_only` is active.
    pub fn allow_unix_socket_bind_dir(&mut self, dir: PathBuf) {
        if self.strict_compute_only {
            return;
        }
        let norm = normalize_sbpl_path(&dir);
        if !self.unix_socket_bind_dirs.contains(&norm) {
            self.unix_socket_bind_dirs.push(norm);
        }
    }

    /// Monotonically disable all network access (including Unix portals and
    /// path-scoped Unix sockets).
    pub fn deny_network(&mut self) {
        self.allow_network = false;
        self.allow_unix_portals = false;
        self.unix_socket_connect_paths.clear();
        self.unix_socket_bind_dirs.clear();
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
            // Lexically normalize `.` and `..` so traversal paths such as
            // `/sandbox/root/../../etc/shadow` can never pass `starts_with`.
            let norm_path = normalize_sbpl_path(&rule.host_path);
            let want_write = self.allow_fs_writes && (rule.allowed_access & WRITE_ACCESS_BITS) != 0;
            let want_exec = self.allow_exec && (rule.allowed_access & LANDLOCK_ACCESS_FS_EXECUTE) != 0;
            if self.fs_restricted {
                // Only keep rules strictly within an existing allowed prefix.
                if let Some(parent) = self
                    .fs_rules
                    .iter()
                    .find(|existing| norm_path.starts_with(&existing.path))
                {
                    next.push(SeatbeltPathRule {
                        path: norm_path,
                        writable: want_write && parent.writable,
                        executable: want_exec && parent.executable,
                    });
                }
            } else {
                next.push(SeatbeltPathRule {
                    path: norm_path,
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

    /// Encode this policy into a deterministic binary blob for cross-process
    /// `HvfForkSnapshot` propagation.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(256);
        out.extend_from_slice(b"SBP1");
        let flags = u8::from(self.allow_network)
            | (u8::from(self.allow_unix_portals) << 1)
            | (u8::from(self.allow_exec) << 2)
            | (u8::from(self.allow_fs_writes) << 3)
            | (u8::from(self.strict_compute_only) << 4)
            | (u8::from(self.fs_restricted) << 5)
            | (u8::from(self.self_fork_exe.is_some()) << 6);
        out.push(flags);

        let push_str = |dst: &mut Vec<u8>, s: &str| {
            let b = s.as_bytes();
            dst.extend_from_slice(&(b.len() as u32).to_le_bytes());
            dst.extend_from_slice(b);
        };

        out.extend_from_slice(&(self.fs_rules.len() as u32).to_le_bytes());
        for r in &self.fs_rules {
            push_str(&mut out, &r.path.to_string_lossy());
            out.push(u8::from(r.writable) | (u8::from(r.executable) << 1));
        }

        out.extend_from_slice(&(self.mach_services.len() as u32).to_le_bytes());
        for svc in &self.mach_services {
            push_str(&mut out, svc);
        }

        if let Some(ref exe) = self.self_fork_exe {
            push_str(&mut out, &exe.to_string_lossy());
        }

        out.extend_from_slice(&(self.unix_socket_connect_paths.len() as u32).to_le_bytes());
        for p in &self.unix_socket_connect_paths {
            push_str(&mut out, &p.to_string_lossy());
        }

        out.extend_from_slice(&(self.unix_socket_bind_dirs.len() as u32).to_le_bytes());
        for d in &self.unix_socket_bind_dirs {
            push_str(&mut out, &d.to_string_lossy());
        }

        out
    }

    /// Decode a binary blob produced by [`SeatbeltPolicy::encode`].
    pub fn decode(bytes: &[u8]) -> Result<Self, i32> {
        if bytes.len() < 5 || &bytes[..4] != b"SBP1" {
            return Err(EINVAL);
        }
        let mut cur = &bytes[4..];
        let read_u8 = |c: &mut &[u8]| -> Result<u8, i32> {
            let v = *c.first().ok_or(EINVAL)?;
            *c = &c[1..];
            Ok(v)
        };
        let read_u32 = |c: &mut &[u8]| -> Result<u32, i32> {
            if c.len() < 4 {
                return Err(EINVAL);
            }
            let v = u32::from_le_bytes(c[..4].try_into().unwrap());
            *c = &c[4..];
            Ok(v)
        };
        let read_str = |c: &mut &[u8]| -> Result<String, i32> {
            let len = read_u32(c)? as usize;
            if c.len() < len {
                return Err(EINVAL);
            }
            let s = std::str::from_utf8(&c[..len]).map_err(|_| EINVAL)?.to_string();
            *c = &c[len..];
            Ok(s)
        };

        let flags = read_u8(&mut cur)?;
        let n_fs = read_u32(&mut cur)? as usize;
        if n_fs > 4096 {
            return Err(EINVAL);
        }
        let mut fs_rules = Vec::with_capacity(n_fs);
        for _ in 0..n_fs {
            let path = PathBuf::from(read_str(&mut cur)?);
            let rf = read_u8(&mut cur)?;
            fs_rules.push(SeatbeltPathRule {
                path,
                writable: (rf & 1) != 0,
                executable: (rf & 2) != 0,
            });
        }

        let n_mach = read_u32(&mut cur)? as usize;
        if n_mach > 1024 {
            return Err(EINVAL);
        }
        let mut mach_services = Vec::with_capacity(n_mach);
        for _ in 0..n_mach {
            mach_services.push(read_str(&mut cur)?);
        }

        let self_fork_exe = if (flags & (1 << 6)) != 0 {
            Some(PathBuf::from(read_str(&mut cur)?))
        } else {
            None
        };

        let n_conn = read_u32(&mut cur)? as usize;
        if n_conn > 1024 {
            return Err(EINVAL);
        }
        let mut unix_socket_connect_paths = Vec::with_capacity(n_conn);
        for _ in 0..n_conn {
            unix_socket_connect_paths.push(PathBuf::from(read_str(&mut cur)?));
        }

        let n_bind = read_u32(&mut cur)? as usize;
        if n_bind > 1024 {
            return Err(EINVAL);
        }
        let mut unix_socket_bind_dirs = Vec::with_capacity(n_bind);
        for _ in 0..n_bind {
            unix_socket_bind_dirs.push(PathBuf::from(read_str(&mut cur)?));
        }

        Ok(Self {
            allow_network: (flags & (1 << 0)) != 0,
            allow_unix_portals: (flags & (1 << 1)) != 0,
            allow_exec: (flags & (1 << 2)) != 0,
            allow_fs_writes: (flags & (1 << 3)) != 0,
            strict_compute_only: (flags & (1 << 4)) != 0,
            fs_restricted: (flags & (1 << 5)) != 0,
            fs_rules,
            mach_services,
            self_fork_exe,
            unix_socket_connect_paths,
            unix_socket_bind_dirs,
        })
    }
}

/// Lexically normalize `.` and `..` components so relative traversal cannot escape
/// an existing allowed prefix in `SeatbeltPolicy::restrict_filesystem`.
fn normalize_sbpl_path(path: &std::path::Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                let _ = out.pop();
            }
            Component::Normal(seg) => out.push(seg),
        }
    }
    if out.as_os_str().is_empty() {
        PathBuf::from("/")
    } else {
        out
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
        } else {
            s.push_str("(deny network*)\n");
            if policy.allow_unix_portals {
                s.push_str("(allow network-outbound (remote unix-socket))\n");
            } else {
                for path in &policy.unix_socket_connect_paths {
                    let raw = path.to_str().ok_or(EINVAL)?;
                    let escaped = escape_sbpl_string(raw)?;
                    s.push_str(&format!(
                        "(allow network-outbound (remote unix-socket (path-literal \"{escaped}\")))\n"
                    ));
                }
            }
            for dir in &policy.unix_socket_bind_dirs {
                let raw = dir.to_str().ok_or(EINVAL)?;
                let escaped = escape_sbpl_string(raw)?;
                s.push_str(&format!(
                    "(allow network-outbound (remote unix-socket (subpath \"{escaped}\")))\n"
                ));
                s.push_str(&format!(
                    "(allow network-bind (local unix-socket (subpath \"{escaped}\")))\n"
                ));
                s.push_str(&format!(
                    "(allow network-inbound (local unix-socket (subpath \"{escaped}\")))\n"
                ));
            }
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
    /// `sandbox_init_with_parameters`, reporting whether XNU applied the profile
    /// or deferred it because this process was already sandboxed.
    #[cfg(target_os = "macos")]
    pub fn apply_report(&self) -> Result<SeatbeltApplyOutcome, i32> {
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
            Ok(SeatbeltApplyOutcome::Applied)
        } else if is_process_already_sandboxed() {
            // macOS Seatbelt (`sandbox_init_with_parameters`) is strictly one-shot per
            // host process and inherited across `posix_spawn`; report deferral so the
            // ratchet increments `deferred_tighten_count` accurately.
            Ok(SeatbeltApplyOutcome::AlreadySandboxedDeferred)
        } else {
            Err(hypercage_abi::errno::EPERM)
        }
    }

    /// Apply this Seatbelt profile to the current host process on macOS via
    /// `sandbox_init_with_parameters`.
    #[cfg(target_os = "macos")]
    pub fn apply(&self) -> Result<(), i32> {
        self.apply_report().map(|_| ())
    }

    #[cfg(not(target_os = "macos"))]
    pub fn apply_report(&self) -> Result<SeatbeltApplyOutcome, i32> {
        Err(hypercage_abi::errno::ENOSYS)
    }

    #[cfg(not(target_os = "macos"))]
    pub fn apply(&self) -> Result<(), i32> {
        Err(hypercage_abi::errno::ENOSYS)
    }
}

/// Outcome of attempting to install a Darwin Seatbelt profile in-process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeatbeltApplyOutcome {
    /// `sandbox_init_with_parameters` succeeded in XNU for this process.
    Applied,
    /// Process was already confined by an earlier one-shot Seatbelt profile;
    /// tightening was recorded for audit/child propagation.
    AlreadySandboxedDeferred,
}

/// Execute a host Mach-O binary on macOS confined by `profile` using `fork` +
/// `sandbox_init_with_parameters` + `execve` (without spawning `/usr/bin/sandbox-exec`
/// and without exposing SBPL text in process `argv`).
///
/// All `CString` buffers and pointer arrays are allocated prior to `fork()` so the
/// child executes strictly async-signal-safe operations before `execve`.
pub fn spawn_macho_sandboxed(
    profile: &SeatbeltProfile,
    host_path: &Path,
    argv: &[String],
    envp: &[String],
    cwd: Option<&Path>,
) -> Result<i32, i32> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let c_profile = CString::new(profile.as_sbpl().as_bytes()).map_err(|_| EINVAL)?;
    let c_path = CString::new(host_path.as_os_str().as_bytes()).map_err(|_| EINVAL)?;
    let c_cwd = match cwd {
        Some(dir) => Some(CString::new(dir.as_os_str().as_bytes()).map_err(|_| EINVAL)?),
        None => None,
    };

    let mut c_argv = Vec::with_capacity(argv.len().max(1));
    if argv.is_empty() {
        c_argv.push(c_path.clone());
    } else {
        for arg in argv {
            c_argv.push(CString::new(arg.as_bytes()).map_err(|_| EINVAL)?);
        }
    }
    let mut c_envp = Vec::with_capacity(envp.len());
    for entry in envp {
        c_envp.push(CString::new(entry.as_bytes()).map_err(|_| EINVAL)?);
    }

    #[cfg(target_os = "macos")]
    {
        let mut argv_ptrs: Vec<*const core::ffi::c_char> =
            c_argv.iter().map(|s| s.as_ptr()).collect();
        argv_ptrs.push(core::ptr::null());

        let mut envp_ptrs: Vec<*const core::ffi::c_char> =
            c_envp.iter().map(|s| s.as_ptr()).collect();
        envp_ptrs.push(core::ptr::null());

        // SAFETY: All `CString`s and pointer arrays are allocated above before `fork()`.
        // The child performs only `chdir`, `sandbox_init_with_parameters(..., null_mut())`,
        // `execve`, and `_exit(126)`, avoiding heap allocation after `fork()`.
        let pid = unsafe { darwin_sys::fork() };
        if pid < 0 {
            return Err(darwin_sys::last_errno());
        }
        if pid == 0 {
            if let Some(ref dir) = c_cwd {
                // SAFETY: `dir` is a valid NUL-terminated path allocated before `fork()`.
                if unsafe { darwin_sys::chdir(dir.as_ptr()) } != 0 {
                    // SAFETY: `_exit` terminates the forked child without running parent atexit handlers.
                    unsafe { darwin_sys::_exit(126) };
                }
            }
            // SAFETY: `c_profile` is a valid NUL-terminated SBPL profile string allocated
            // before `fork()`, and `errorbuf` is `NULL` so Seatbelt allocates nothing in the child.
            let rc = unsafe {
                darwin_sys::sandbox_init_with_parameters(
                    c_profile.as_ptr(),
                    0,
                    core::ptr::null(),
                    core::ptr::null_mut(),
                )
            };
            if rc != 0 && !is_process_already_sandboxed() {
                // SAFETY: `_exit` terminates the child immediately on sandbox failure.
                unsafe { darwin_sys::_exit(126) };
            }
            // SAFETY: `c_path`, `argv_ptrs`, and `envp_ptrs` are valid NUL-terminated arrays
            // allocated before `fork()`.
            unsafe {
                darwin_sys::execve(c_path.as_ptr(), argv_ptrs.as_ptr(), envp_ptrs.as_ptr());
                darwin_sys::_exit(126);
            }
        }

        let mut status: i32 = 0;
        loop {
            // SAFETY: `pid > 0` is our direct child process and `status` is a valid out pointer.
            let waited = unsafe { darwin_sys::waitpid(pid, &mut status, 0) };
            if waited < 0 {
                let err = darwin_sys::last_errno();
                if err == EINTR {
                    continue;
                }
                return Err(err);
            }
            break;
        }
        let sig = status & 0x7F;
        if sig == 0 {
            Ok((status >> 8) & 0xFF)
        } else if sig != 0x7F {
            Ok(128 + sig)
        } else {
            Ok(1)
        }
    }

    #[cfg(not(target_os = "macos"))]
    {
        let _ = (c_profile, c_path, c_cwd, c_argv, c_envp);
        Err(ENOEXEC)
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
        pub fn fork() -> i32;
        pub fn chdir(path: *const core::ffi::c_char) -> i32;
        pub fn execve(
            path: *const core::ffi::c_char,
            argv: *const *const core::ffi::c_char,
            envp: *const *const core::ffi::c_char,
        ) -> i32;
        pub fn _exit(status: i32) -> !;
        pub fn waitpid(pid: i32, stat_loc: *mut i32, options: i32) -> i32;
        pub fn __error() -> *mut i32;
    }

    pub fn last_errno() -> i32 {
        // SAFETY: `__error()` returns a valid thread-local pointer to `errno` on Darwin.
        unsafe { *__error() }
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

    #[test]
    fn self_fork_exe_never_emits_unconditional_unix_socket_rules() {
        let mut pol = SeatbeltPolicy::vmm_baseline(false);
        pol.self_fork_exe = Some(PathBuf::from("/nix/store/demo/bin/hl-rust"));
        let prof = pol.build_profile().unwrap();
        let sbpl = prof.as_sbpl();
        assert!(sbpl.contains("(deny network*)"));
        assert!(!sbpl.contains("unix-socket"));
        assert!(!sbpl.contains("network-inbound"));
        assert!(!sbpl.contains("network-outbound"));
    }

    #[test]
    fn path_scoped_unix_sockets_and_encode_decode_roundtrip() {
        let mut pol = SeatbeltPolicy::vmm_baseline(false);
        pol.self_fork_exe = Some(PathBuf::from("/usr/local/bin/hl-rust"));
        pol.allow_unix_socket_connect_path(PathBuf::from("/private/tmp/t3/proxy.sock"));
        pol.allow_unix_socket_connect_path(PathBuf::from("/private/tmp/hl-mgr.sock"));
        pol.allow_unix_socket_bind_dir(PathBuf::from("/private/tmp/hc-vnet-1"));
        pol.restrict_filesystem(&[FsPathRule {
            host_path: PathBuf::from("/sandbox/root"),
            allowed_access: LANDLOCK_ACCESS_FS_READ_FILE,
        }]);
        pol.tighten(OuterSeccompTightening::DenyFsWrites);

        let encoded = pol.encode();
        let decoded = SeatbeltPolicy::decode(&encoded).expect("decode SeatbeltPolicy");
        assert_eq!(decoded, pol);

        let sbpl = decoded.build_profile().unwrap().as_sbpl().to_string();
        assert!(sbpl.contains("(deny network*)"));
        assert!(sbpl.contains(
            "(allow network-outbound (remote unix-socket (path-literal \"/private/tmp/t3/proxy.sock\")))"
        ));
        assert!(sbpl.contains(
            "(allow network-outbound (remote unix-socket (path-literal \"/private/tmp/hl-mgr.sock\")))"
        ));
        assert!(sbpl.contains(
            "(allow network-bind (local unix-socket (subpath \"/private/tmp/hc-vnet-1\")))"
        ));
        assert!(sbpl.contains(
            "(allow network-inbound (local unix-socket (subpath \"/private/tmp/hc-vnet-1\")))"
        ));
        assert!(!sbpl.contains("(allow network-outbound (remote unix-socket))\n"));
        assert!(!sbpl.contains("(allow network-inbound (local unix-socket))\n"));

        // Monotonic DenyNetwork clears all path-scoped Unix socket rules.
        pol.tighten(OuterSeccompTightening::DenyNetwork);
        let denied_sbpl = pol.build_profile().unwrap().as_sbpl().to_string();
        assert!(denied_sbpl.contains("(deny network*)"));
        assert!(!denied_sbpl.contains("unix-socket"));
    }
}
