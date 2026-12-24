//! macOS native Mach-O host-exec confinement: strict Linux equivalence policy
//! gate, capability flag, and macOS Seatbelt (SBPL v1) profile generator.
//!
//! # Inheritance & non-interference
//!
//! Seatbelt is enforced by the XNU kernel and inherited across `fork`/`exec` by
//! all Mach-O descendants. `apply_seatbelt_pre_exec` MUST ONLY be called in the
//! forked Mach-O child path immediately before `execve` — NEVER on `hl` itself,
//! so Hypervisor.framework VMs, Linux guest execution, and Linux container
//! syscalls are never affected.

use std::collections::BTreeSet;
use std::fmt::Write as _;

/// Custom container capability bit (outside Linux's `0..=40` `CAP_*` range)
/// authorizing a process to request native macOS Mach-O execution.
///
/// Entering a new Linux user namespace (`CLONE_NEWUSER`) MUST NEVER re-grant
/// this bit once dropped.
pub const WC_HL_CAP_MACOS_EXEC: u64 = 1u64 << 63;

/// Restriction bitflags shared with the C FFI (`wc_hl_host_exec_spec.restriction_flags`).
pub const RESTRICT_NON_INITIAL_NS: u32 = 1 << 0;
pub const RESTRICT_SECCOMP_ACTIVE: u32 = 1 << 1;
pub const RESTRICT_NO_NEW_PRIVS: u32 = 1 << 2;
pub const RESTRICT_NET_ISOLATED: u32 = 1 << 3;
pub const RESTRICT_SECCOMP_NO_FORK: u32 = 1 << 4;
pub const RESTRICT_SECCOMP_NO_EXEC: u32 = 1 << 5;
pub const RESTRICT_SECCOMP_NO_NET: u32 = 1 << 6;

/// Policy controlling whether a Linux process running under Hyper Linux may
/// `execve` a native macOS Mach-O binary.
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum HostExecPolicy {
    /// Refuse native Mach-O execution (`-EPERM`). Safe default for restricted
    /// containers, providing strict Linux containerization equivalence.
    #[default]
    Denied = 0,
    /// Allow opt-in native Mach-O execution confined by a generated Seatbelt
    /// SBPL profile and resource limits derived from the container's active
    /// restrictions.
    Sandboxed = 1,
    /// Allow native Mach-O execution without Seatbelt confinement.
    Unrestricted = 2,
}

impl HostExecPolicy {
    pub fn from_u32(v: u32) -> Result<Self, i32> {
        match v {
            0 => Ok(Self::Denied),
            1 => Ok(Self::Sandboxed),
            2 => Ok(Self::Unrestricted),
            _ => Err(-libc::EINVAL),
        }
    }
}

/// Host directory or file bind-mounted into the container.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostBindMount {
    /// Canonical absolute path on the macOS host.
    pub host_path: String,
    /// Path inside the Linux container (informational / auditing).
    pub container_path: String,
    /// When `true`, Seatbelt grants read-only access and explicitly denies writes.
    pub read_only: bool,
    /// When `true`, Seatbelt denies executing binaries from this subtree.
    pub no_exec: bool,
}

/// Seccomp-derived process/exec restrictions translated into Seatbelt rules for
/// `HostExecPolicy::Sandboxed`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SeccompHostRestrictions {
    pub seccomp_active: bool,
    pub no_new_privs: bool,
    pub deny_fork: bool,
    pub deny_exec_other: bool,
    pub deny_network: bool,
    pub deny_ptrace: bool,
}

impl Default for SeccompHostRestrictions {
    fn default() -> Self {
        Self {
            seccomp_active: false,
            no_new_privs: false,
            deny_fork: false,
            deny_exec_other: false,
            deny_network: false,
            deny_ptrace: true,
        }
    }
}

/// Optional POSIX resource limits applied to a confined native Mach-O child
/// before `execve`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HostExecRlimits {
    pub max_open_files: Option<u64>,
    pub max_address_space: Option<u64>,
    pub max_processes: Option<u64>,
    pub max_cpu_seconds: Option<u64>,
    pub max_file_size: Option<u64>,
    pub max_core_size: Option<u64>,
}

/// Container-level host-exec configuration stored in `ContainerState`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostExecConfig {
    pub policy: HostExecPolicy,
    /// Container-level toggle corresponding to `WC_HL_CAP_MACOS_EXEC`.
    /// Defaults to `false` so restricted containers refuse Mach-O exec.
    pub allow_host_exec: bool,
    /// Explicit host bind mounts visible to confined Mach-O children.
    pub bind_mounts: Vec<HostBindMount>,
    /// True when the container is network-isolated (also inferred from
    /// non-initial `CLONE_NEWNET`).
    pub network_isolated: bool,
    /// Explicit container runtime AF_UNIX socket paths allowed when not
    /// network-isolated (e.g. Wayland, PipeWire, D-Bus sockets).
    pub allowed_unix_sockets: Vec<String>,
    /// Explicit host Mach service prefixes allowed for `mach-lookup` (empty by
    /// default: all arbitrary host Mach lookups denied).
    pub allowed_mach_service_prefixes: Vec<String>,
    /// Resource limits applied in the pre-exec child path.
    pub rlimits: HostExecRlimits,
}

impl Default for HostExecConfig {
    fn default() -> Self {
        Self {
            policy: HostExecPolicy::Denied,
            allow_host_exec: false,
            bind_mounts: Vec::new(),
            network_isolated: true,
            allowed_unix_sockets: Vec::new(),
            allowed_mach_service_prefixes: Vec::new(),
            rlimits: HostExecRlimits::default(),
        }
    }
}

/// Complete input for evaluating whether a Linux process may execute a native
/// macOS Mach-O binary and generating its Seatbelt profile if sandboxed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostExecRequest {
    pub policy: HostExecPolicy,
    /// Effective capability state: `true` iff `WC_HL_CAP_MACOS_EXEC` is held
    /// and neither the container nor the process has dropped `allow_host_exec`.
    pub allow_host_exec: bool,
    /// True if the process is in any non-initial namespace (user, pid, mnt,
    /// uts, ipc, net, or cgroup).
    pub in_non_initial_ns: bool,
    /// True if the process is network-isolated (`CLONE_NEWNET` or container policy).
    pub network_isolated: bool,
    /// Active seccomp / `no_new_privs` state.
    pub seccomp: SeccompHostRestrictions,
    /// Optional absolute host path of the Mach-O binary being executed.
    pub target_binary: Option<String>,
    /// Container host bind mounts (sole writable/readable host subtrees besides
    /// minimal dyld/system libraries).
    pub bind_mounts: Vec<HostBindMount>,
    /// Allowed container runtime AF_UNIX socket paths (ignored when
    /// `network_isolated` or `seccomp.deny_network` is true).
    pub allowed_unix_sockets: Vec<String>,
    /// Allowed Mach IPC service prefixes (empty => deny all `mach-lookup`).
    pub allowed_mach_service_prefixes: Vec<String>,
    /// Resource limits for the Mach-O child.
    pub rlimits: HostExecRlimits,
}

impl Default for HostExecRequest {
    fn default() -> Self {
        Self {
            policy: HostExecPolicy::Denied,
            allow_host_exec: false,
            in_non_initial_ns: false,
            network_isolated: false,
            seccomp: SeccompHostRestrictions::default(),
            target_binary: None,
            bind_mounts: Vec::new(),
            allowed_unix_sockets: Vec::new(),
            allowed_mach_service_prefixes: Vec::new(),
            rlimits: HostExecRlimits::default(),
        }
    }
}

impl HostExecRequest {
    /// Returns `true` if the process is subject to any container isolation or
    /// seccomp restriction.
    pub fn is_restricted(&self) -> bool {
        self.in_non_initial_ns
            || self.network_isolated
            || self.seccomp.seccomp_active
            || self.seccomp.no_new_privs
    }

    /// Construct from `RESTRICT_*` flags and capability mask (used by C FFI).
    pub fn from_flags(
        policy: HostExecPolicy,
        restriction_flags: u32,
        caps: u64,
        target_binary: Option<String>,
    ) -> Self {
        let seccomp_active = (restriction_flags & RESTRICT_SECCOMP_ACTIVE) != 0;
        let no_new_privs = (restriction_flags & RESTRICT_NO_NEW_PRIVS) != 0;
        let deny_fork = (restriction_flags & RESTRICT_SECCOMP_NO_FORK) != 0;
        let deny_exec_other = (restriction_flags & RESTRICT_SECCOMP_NO_EXEC) != 0;
        let deny_network = (restriction_flags & RESTRICT_SECCOMP_NO_NET) != 0;
        Self {
            policy,
            allow_host_exec: (caps & WC_HL_CAP_MACOS_EXEC) != 0,
            in_non_initial_ns: (restriction_flags & RESTRICT_NON_INITIAL_NS) != 0,
            network_isolated: (restriction_flags & RESTRICT_NET_ISOLATED) != 0,
            seccomp: SeccompHostRestrictions {
                seccomp_active,
                no_new_privs,
                deny_fork,
                deny_exec_other,
                deny_network,
                deny_ptrace: true,
            },
            target_binary,
            bind_mounts: Vec::new(),
            allowed_unix_sockets: Vec::new(),
            allowed_mach_service_prefixes: Vec::new(),
            rlimits: HostExecRlimits::default(),
        }
    }
}

/// Outcome of the host-exec policy gate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostExecDecision {
    /// Allowed without Seatbelt confinement.
    AllowUnrestricted,
    /// Allowed only after applying `sbpl` (and `rlimits`) in the pre-exec
    /// Mach-O child path.
    AllowSandboxed {
        sbpl: String,
        rlimits: HostExecRlimits,
    },
}

/// Hook signature invoked after launching a native macOS Mach-O child so
/// `wc-hl-manager` registers its host PID inside the caller's container and
/// cgroup (enabling `cgroup.kill` to terminate native children alongside Linux
/// guest processes).
pub type NativeChildRegisterHook =
    fn(parent_vpid: i32, child_host_pid: i32, comm: &str, exe: &str) -> Result<i32, i32>;

/// Register a newly forked native macOS Mach-O child with `wc-hl-manager` so
/// it inherits the parent's cgroup and is collected by `cgroup.kill`.
pub fn register_native_child_with_client(
    client: &mut crate::client::ContainerClient,
    parent_vpid: i32,
    child_host_pid: i32,
    comm: &str,
    exe: &str,
) -> Result<i32, i32> {
    client.register_native_child(parent_vpid, child_host_pid, comm, exe)
}

/// Evaluate the policy gate only (without generating SBPL).
///
/// Returns:
/// - `Err(-libc::EPERM)` if `policy == HostExecPolicy::Denied` or
///   `!req.allow_host_exec` (`WC_HL_CAP_MACOS_EXEC` dropped).
/// - `Ok(HostExecPolicy::Sandboxed)` or `Ok(HostExecPolicy::Unrestricted)` when
///   permitted.
pub fn check_host_exec_policy(req: &HostExecRequest) -> Result<HostExecPolicy, i32> {
    if !req.allow_host_exec {
        return Err(-libc::EPERM);
    }
    match req.policy {
        HostExecPolicy::Denied => Err(-libc::EPERM),
        HostExecPolicy::Sandboxed => Ok(HostExecPolicy::Sandboxed),
        HostExecPolicy::Unrestricted => Ok(HostExecPolicy::Unrestricted),
    }
}

/// Evaluate the host-exec policy gate and, for `HostExecPolicy::Sandboxed`,
/// generate the macOS Seatbelt SBPL profile.
pub fn evaluate_host_exec(req: &HostExecRequest) -> Result<HostExecDecision, i32> {
    match check_host_exec_policy(req)? {
        HostExecPolicy::Denied => Err(-libc::EPERM),
        HostExecPolicy::Unrestricted => Ok(HostExecDecision::AllowUnrestricted),
        HostExecPolicy::Sandboxed => {
            let sbpl = generate_sbpl(req)?;
            Ok(HostExecDecision::AllowSandboxed {
                sbpl,
                rlimits: req.rlimits,
            })
        }
    }
}

/// Escape an arbitrary string for inclusion inside an SBPL double-quoted
/// literal (`"..."`), preventing quote, backslash, control-character, and
/// S-expression parenthesis breakout injection.
///
/// Rejects strings containing NUL bytes (`\0`) with `-EINVAL`.
pub fn escape_sbpl_string(input: &str) -> Result<String, i32> {
    if input.as_bytes().contains(&0) {
        return Err(-libc::EINVAL);
    }
    let mut out = String::with_capacity(input.len() + 4);
    for ch in input.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 || c as u32 == 0x7f => return Err(-libc::EINVAL),
            c => out.push(c),
        }
    }
    Ok(out)
}

/// Escape and wrap `input` in SBPL double quotes (`"..."`).
pub fn quote_sbpl_string(input: &str) -> Result<String, i32> {
    let escaped = escape_sbpl_string(input)?;
    Ok(format!("\"{escaped}\""))
}

/// Validate and normalize an absolute host path before emitting it into SBPL.
///
/// Rejects empty paths, NUL bytes, relative paths, control characters, and
/// `..` parent-traversal segments.
pub fn validate_absolute_host_path(path: &str) -> Result<String, i32> {
    if path.is_empty() || path.as_bytes().contains(&0) || !path.starts_with('/') {
        return Err(-libc::EINVAL);
    }
    for seg in path.split('/') {
        if seg == ".." {
            return Err(-libc::EINVAL);
        }
    }
    // Trim redundant trailing slashes (preserve "/").
    let trimmed = if path.len() > 1 {
        path.trim_end_matches('/')
    } else {
        path
    };
    let normalized = if trimmed.is_empty() { "/" } else { trimmed };
    // Verify string is SBPL-escapable (no disallowed control chars).
    let _ = escape_sbpl_string(normalized)?;
    Ok(normalized.to_string())
}

/// Validate a Mach IPC service prefix (e.g. `org.waycompose.`).
///
/// Rejects empty prefixes, NUL bytes, whitespace, and control characters.
pub fn validate_mach_service_prefix(prefix: &str) -> Result<String, i32> {
    if prefix.is_empty() || prefix.as_bytes().contains(&0) {
        return Err(-libc::EINVAL);
    }
    if prefix
        .chars()
        .any(|c| c.is_whitespace() || (c as u32) < 0x20 || c as u32 == 0x7f)
    {
        return Err(-libc::EINVAL);
    }
    let _ = escape_sbpl_string(prefix)?;
    Ok(prefix.to_string())
}

fn path_depth(path: &str) -> usize {
    if path == "/" {
        0
    } else {
        path.split('/').filter(|s| !s.is_empty()).count()
    }
}

/// Format optional resource limits as an SBPL comment directive parsed by
/// `hl`'s `exec_native_macho()` pre-exec path before executing `sandbox-exec`.
/// Returns `None` when no limits are configured.
pub fn format_rlimit_comment(limits: &HostExecRlimits) -> Option<String> {
    let mut parts = Vec::new();
    if let Some(v) = limits.max_open_files {
        parts.push(format!("nofile={v}"));
    }
    if let Some(v) = limits.max_address_space {
        parts.push(format!("as={v}"));
    }
    if let Some(v) = limits.max_processes {
        parts.push(format!("nproc={v}"));
    }
    if let Some(v) = limits.max_cpu_seconds {
        parts.push(format!("cpu={v}"));
    }
    if let Some(v) = limits.max_file_size {
        parts.push(format!("fsize={v}"));
    }
    if let Some(v) = limits.max_core_size {
        parts.push(format!("core={v}"));
    }
    if parts.is_empty() {
        None
    } else {
        Some(format!("; wc-hl-rlimit: {}", parts.join(" ")))
    }
}

/// Generate a macOS Seatbelt (SBPL v1) profile from the container's active
/// restrictions.
///
/// # Security properties
/// - Default-deny baseline: `(version 1)` + `(deny default)`.
/// - Filesystem: ONLY the container's explicit host bind mounts (preserving
///   read-only vs read-write flags, sorted shallow-to-deep so nested read-only
///   mounts override parent read-write mounts under Seatbelt's last-match-wins
///   semantics) plus minimal dyld/system library read paths and `/dev/{null,zero,random,urandom}`.
/// - Network: `(deny network*)` always; when not network-isolated and not
///   blocked by seccomp, allows ONLY explicitly configured container runtime
///   AF_UNIX socket paths.
/// - Mach IPC: `(deny mach-lookup)` baseline; allows ONLY explicitly granted
///   `global-name-prefix` entries (if any).
/// - Process/exec: reflects seccomp restrictions (`deny_fork`,
///   `deny_exec_other`, `deny_ptrace`).
pub fn generate_sbpl(req: &HostExecRequest) -> Result<String, i32> {
    let mut sbpl = String::with_capacity(2048);

    sbpl.push_str("(version 1)\n");
    sbpl.push_str("(deny default)\n");
    sbpl.push_str("; Waycompose Hyper Linux Seatbelt profile for opt-in native Mach-O exec.\n");
    sbpl.push_str("; Inherited by XNU across fork/exec for all Mach-O descendants.\n");
    sbpl.push_str("; MUST ONLY be applied in the pre-exec Mach-O child path, NEVER on hl.\n");
    if let Some(rlim_line) = format_rlimit_comment(&req.rlimits) {
        sbpl.push_str(&rlim_line);
        sbpl.push('\n');
    }

    // Process & seccomp-derived restrictions
    sbpl.push_str("(allow process-info-pidinfo (target self))\n");
    sbpl.push_str("(allow signal (target self))\n");
    sbpl.push_str("(allow sysctl-read)\n");

    if req.seccomp.deny_fork {
        sbpl.push_str("(deny process-fork)\n");
    } else {
        sbpl.push_str("(allow process-fork)\n");
        sbpl.push_str("(allow signal (target same-sandbox))\n");
    }

    if req.seccomp.deny_ptrace || req.seccomp.seccomp_active || req.seccomp.no_new_privs {
        sbpl.push_str("(deny process-info-pidinfo (target others))\n");
    }

    // Minimal dyld / system library read paths needed for Mach-O startup
    sbpl.push_str("(allow file-read-metadata (literal \"/\"))\n");
    sbpl.push_str(
        "(allow file-read* file-map-executable\n\
         \x20 (subpath \"/usr/lib\")\n\
         \x20 (subpath \"/System/Library\")\n\
         \x20 (subpath \"/System/Volumes/Preboot/Cryptexes/OS/usr/lib\")\n\
         \x20 (subpath \"/System/Volumes/Preboot/Cryptexes/OS/System/Library\"))\n",
    );
    sbpl.push_str("(allow file-read* file-write* (literal \"/dev/null\"))\n");
    sbpl.push_str(
        "(allow file-read*\n\
         \x20 (literal \"/dev/zero\")\n\
         \x20 (literal \"/dev/random\")\n\
         \x20 (literal \"/dev/urandom\"))\n",
    );

    // Target binary literal (required for initial execve even when deny_exec_other is set)
    if let Some(ref target) = req.target_binary {
        let norm_target = validate_absolute_host_path(target)?;
        let q = quote_sbpl_string(&norm_target)?;
        let _ = writeln!(sbpl, "(allow file-read* file-map-executable (literal {q}))");
        let _ = writeln!(sbpl, "(allow process-exec (literal {q}))");
    }

    // Host bind mounts sorted shallow-to-deep so nested rules win under Seatbelt
    // last-match-wins evaluation (e.g. RO mount inside RW mount).
    let mut normalized_mounts: Vec<(usize, String, bool, bool)> =
        Vec::with_capacity(req.bind_mounts.len());
    for m in &req.bind_mounts {
        let norm = validate_absolute_host_path(&m.host_path)?;
        normalized_mounts.push((path_depth(&norm), norm, m.read_only, m.no_exec));
    }
    normalized_mounts.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

    for (_, host_path, read_only, no_exec) in normalized_mounts {
        let q = quote_sbpl_string(&host_path)?;
        if read_only {
            let _ = writeln!(sbpl, "(allow file-read* (subpath {q}))");
            let _ = writeln!(sbpl, "(deny file-write* (subpath {q}))");
        } else {
            let _ = writeln!(sbpl, "(allow file-read* file-write* (subpath {q}))");
        }
        if no_exec {
            let _ = writeln!(sbpl, "(deny process-exec (subpath {q}))");
        } else {
            let _ = writeln!(sbpl, "(allow file-map-executable (subpath {q}))");
            if !req.seccomp.deny_exec_other {
                let _ = writeln!(sbpl, "(allow process-exec (subpath {q}))");
            }
        }
    }

    // Network rules: deny all networking by default; if not network-isolated
    // and not blocked by seccomp, allow ONLY configured AF_UNIX runtime sockets.
    sbpl.push_str("(deny network*)\n");
    if !req.network_isolated && !req.seccomp.deny_network {
        let mut seen_socks = BTreeSet::new();
        for sock in &req.allowed_unix_sockets {
            let norm = validate_absolute_host_path(sock)?;
            if !seen_socks.insert(norm.clone()) {
                continue;
            }
            let q = quote_sbpl_string(&norm)?;
            let _ = writeln!(
                sbpl,
                "(allow network-outbound (remote unix-socket (path-literal {q})))"
            );
            let _ = writeln!(
                sbpl,
                "(allow network-bind (local unix-socket (path-literal {q})))"
            );
            let _ = writeln!(sbpl, "(allow file-read* file-write* (literal {q}))");
        }
    }

    // Mach IPC rules: deny arbitrary host Mach lookups; allow only explicitly
    // granted prefixes.
    sbpl.push_str("(deny mach-lookup)\n");
    let mut seen_prefixes = BTreeSet::new();
    for prefix in &req.allowed_mach_service_prefixes {
        let valid = validate_mach_service_prefix(prefix)?;
        if !seen_prefixes.insert(valid.clone()) {
            continue;
        }
        let q = quote_sbpl_string(&valid)?;
        let _ = writeln!(sbpl, "(allow mach-lookup (global-name-prefix {q}))");
    }

    Ok(sbpl)
}

#[cfg(target_os = "macos")]
unsafe extern "C" {
    fn sandbox_init_with_parameters(
        profile: *const libc::c_char,
        flags: u64,
        parameters: *const *const libc::c_char,
        errorbuf: *mut *mut libc::c_char,
    ) -> libc::c_int;
    fn sandbox_free_error(errorbuf: *mut libc::c_char);
}

#[cfg(target_os = "macos")]
fn set_one_rlimit(resource: libc::c_int, limit: u64) -> Result<(), i32> {
    set_one_rlimit_impl(resource, limit)
}

#[cfg(not(target_os = "macos"))]
fn set_one_rlimit(resource: libc::__rlimit_resource_t, limit: u64) -> Result<(), i32> {
    set_one_rlimit_impl(resource, limit)
}

fn set_one_rlimit_impl(
    #[cfg(target_os = "macos")] resource: libc::c_int,
    #[cfg(not(target_os = "macos"))] resource: libc::__rlimit_resource_t,
    limit: u64,
) -> Result<(), i32> {
    let mut cur = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: cur is writable rlimit storage for the selected resource.
    let clamped = if unsafe { libc::getrlimit(resource, &mut cur) } == 0 {
        (limit as libc::rlim_t).min(cur.rlim_max)
    } else {
        limit as libc::rlim_t
    };
    let rl = libc::rlimit {
        rlim_cur: clamped,
        rlim_max: clamped,
    };
    // SAFETY: rl is initialized and remains live through setrlimit.
    if unsafe { libc::setrlimit(resource, &rl) } != 0 {
        let err = std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EINVAL);
        return Err(-err);
    }
    Ok(())
}

/// Apply configured POSIX `setrlimit` caps in the pre-exec child path.
pub fn apply_rlimits(limits: &HostExecRlimits) -> Result<(), i32> {
    if let Some(v) = limits.max_open_files {
        set_one_rlimit(libc::RLIMIT_NOFILE, v)?;
    }
    if let Some(v) = limits.max_address_space {
        set_one_rlimit(libc::RLIMIT_AS, v)?;
    }
    if let Some(v) = limits.max_processes {
        set_one_rlimit(libc::RLIMIT_NPROC, v)?;
    }
    if let Some(v) = limits.max_cpu_seconds {
        set_one_rlimit(libc::RLIMIT_CPU, v)?;
    }
    if let Some(v) = limits.max_file_size {
        set_one_rlimit(libc::RLIMIT_FSIZE, v)?;
    }
    if let Some(v) = limits.max_core_size {
        set_one_rlimit(libc::RLIMIT_CORE, v)?;
    }
    Ok(())
}

/// Apply a generated Seatbelt SBPL profile and optional resource limits inside
/// the forked Mach-O child immediately prior to `execve`.
///
/// # Safety / operational invariant
/// MUST ONLY be called in the pre-`exec` Mach-O child process — NEVER on `hl`
/// itself! Seatbelt confinement is permanent for the calling process and
/// inherited by all its descendants across `fork`/`exec`.
#[cfg(target_os = "macos")]
pub fn apply_seatbelt_pre_exec(
    sbpl: &str,
    rlimits: Option<&HostExecRlimits>,
) -> Result<(), i32> {
    use std::ffi::CString;

    let c_profile = CString::new(sbpl).map_err(|_| -libc::EINVAL)?;
    let params: [*const libc::c_char; 1] = [std::ptr::null()];
    let mut errorbuf: *mut libc::c_char = std::ptr::null_mut();

    // SAFETY: c_profile is NUL-terminated; params is a NULL-terminated array;
    // errorbuf receives an optional sandbox-allocated diagnostic string.
    let rc = unsafe {
        sandbox_init_with_parameters(c_profile.as_ptr(), 0, params.as_ptr(), &mut errorbuf)
    };
    if !errorbuf.is_null() {
        // SAFETY: errorbuf was allocated by sandbox_init_with_parameters.
        unsafe {
            sandbox_free_error(errorbuf);
        }
    }
    if rc != 0 {
        return Err(-libc::EPERM);
    }

    if let Some(limits) = rlimits {
        apply_rlimits(limits)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Verify that S-expression parentheses are strictly balanced outside
    /// string literals and comments, proving no injected string can break out
    /// of `"..."` to introduce new SBPL directives.
    fn assert_balanced_sbpl(sbpl: &str) {
        let mut depth: i32 = 0;
        let mut in_string = false;
        let mut escaped = false;
        let mut in_comment = false;

        for ch in sbpl.chars() {
            if in_comment {
                if ch == '\n' {
                    in_comment = false;
                }
                continue;
            }
            if in_string {
                if escaped {
                    escaped = false;
                } else if ch == '\\' {
                    escaped = true;
                } else if ch == '"' {
                    in_string = false;
                }
                continue;
            }
            match ch {
                ';' => in_comment = true,
                '"' => in_string = true,
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    assert!(depth >= 0, "unexpected closing paren in SBPL:\n{sbpl}");
                }
                _ => {}
            }
        }
        assert!(!in_string, "unterminated string literal in SBPL:\n{sbpl}");
        assert_eq!(depth, 0, "unbalanced parens (depth={depth}) in SBPL:\n{sbpl}");
    }

    #[test]
    fn policy_denied_refuses_when_restricted_or_cap_dropped() {
        // Non-initial namespace under default Denied policy -> EPERM
        let mut req = HostExecRequest {
            policy: HostExecPolicy::Denied,
            allow_host_exec: true,
            in_non_initial_ns: true,
            ..Default::default()
        };
        assert!(req.is_restricted());
        assert_eq!(check_host_exec_policy(&req), Err(-libc::EPERM));
        assert_eq!(evaluate_host_exec(&req), Err(-libc::EPERM));

        // Active seccomp filter under Denied policy -> EPERM
        req.in_non_initial_ns = false;
        req.seccomp.seccomp_active = true;
        assert!(req.is_restricted());
        assert_eq!(evaluate_host_exec(&req), Err(-libc::EPERM));

        // allow_host_exec dropped under Denied, Sandboxed, and Unrestricted -> EPERM
        for policy in [
            HostExecPolicy::Denied,
            HostExecPolicy::Sandboxed,
            HostExecPolicy::Unrestricted,
        ] {
            let dropped = HostExecRequest {
                policy,
                allow_host_exec: false,
                ..Default::default()
            };
            assert_eq!(check_host_exec_policy(&dropped), Err(-libc::EPERM));
            assert_eq!(evaluate_host_exec(&dropped), Err(-libc::EPERM));
        }
    }

    #[test]
    fn policy_sandboxed_returns_sbpl_and_unrestricted_allows_without_sbpl() {
        let mut req = HostExecRequest {
            policy: HostExecPolicy::Sandboxed,
            allow_host_exec: true,
            in_non_initial_ns: true,
            network_isolated: true,
            target_binary: Some("/opt/homebrew/bin/demo".into()),
            ..Default::default()
        };
        let dec = evaluate_host_exec(&req).unwrap();
        match dec {
            HostExecDecision::AllowSandboxed { sbpl, .. } => {
                assert!(sbpl.starts_with("(version 1)\n(deny default)\n"));
                assert_balanced_sbpl(&sbpl);
            }
            other => panic!("expected AllowSandboxed, got {other:?}"),
        }

        req.policy = HostExecPolicy::Unrestricted;
        assert_eq!(
            evaluate_host_exec(&req).unwrap(),
            HostExecDecision::AllowUnrestricted
        );
    }

    #[test]
    fn sbpl_bind_mounts_preserve_ro_rw_nesting_and_noexec() {
        let req = HostExecRequest {
            policy: HostExecPolicy::Sandboxed,
            allow_host_exec: true,
            in_non_initial_ns: true,
            network_isolated: true,
            bind_mounts: vec![
                // Intentionally passed deeper child before shallower parent to verify sorting
                HostBindMount {
                    host_path: "/srv/container/work/secrets/".into(),
                    container_path: "/work/secrets".into(),
                    read_only: true,
                    no_exec: true,
                },
                HostBindMount {
                    host_path: "/srv/container/work".into(),
                    container_path: "/work".into(),
                    read_only: false,
                    no_exec: false,
                },
                HostBindMount {
                    host_path: "/srv/container/ro-tools".into(),
                    container_path: "/tools".into(),
                    read_only: true,
                    no_exec: false,
                },
            ],
            ..Default::default()
        };

        let sbpl = generate_sbpl(&req).unwrap();
        assert_balanced_sbpl(&sbpl);

        // Minimal dyld/system library read paths present, never writable
        assert!(sbpl.contains("(subpath \"/usr/lib\")"));
        assert!(sbpl.contains("(subpath \"/System/Library\")"));
        assert!(!sbpl.contains("file-write* (subpath \"/usr/lib\")"));
        assert!(!sbpl.contains("(subpath \"/Users\")"));

        // RW parent emitted before nested RO child so Seatbelt last-match-wins enforces RO
        let rw_pos = sbpl
            .find("(allow file-read* file-write* (subpath \"/srv/container/work\"))")
            .expect("missing rw mount rule");
        let ro_deny_pos = sbpl
            .find("(deny file-write* (subpath \"/srv/container/work/secrets\"))")
            .expect("missing nested ro deny-write rule");
        assert!(
            rw_pos < ro_deny_pos,
            "nested RO mount must appear after RW parent:\n{sbpl}"
        );

        // no_exec mount denies process-exec
        assert!(sbpl.contains("(deny process-exec (subpath \"/srv/container/work/secrets\"))"));
        // executable RO mount allows read + map-executable + exec, denies write
        assert!(sbpl.contains("(allow file-read* (subpath \"/srv/container/ro-tools\"))"));
        assert!(sbpl.contains("(deny file-write* (subpath \"/srv/container/ro-tools\"))"));
        assert!(sbpl.contains("(allow process-exec (subpath \"/srv/container/ro-tools\"))"));
    }

    #[test]
    fn sbpl_network_isolation_on_and_off() {
        let mut req = HostExecRequest {
            policy: HostExecPolicy::Sandboxed,
            allow_host_exec: true,
            network_isolated: true,
            allowed_unix_sockets: vec![
                "/tmp/wc-run/wayland-0".into(),
                "/tmp/wc-run/pipewire-0".into(),
            ],
            ..Default::default()
        };

        // Network-isolated: denies all network including AF_UNIX sockets
        let isolated_sbpl = generate_sbpl(&req).unwrap();
        assert_balanced_sbpl(&isolated_sbpl);
        assert!(isolated_sbpl.contains("(deny network*)"));
        assert!(!isolated_sbpl.contains("unix-socket"));
        assert!(!isolated_sbpl.contains("/tmp/wc-run/wayland-0"));

        // Not network-isolated: still denies IP via (deny network*), allows ONLY configured AF_UNIX sockets
        req.network_isolated = false;
        let unix_sbpl = generate_sbpl(&req).unwrap();
        assert_balanced_sbpl(&unix_sbpl);
        assert!(unix_sbpl.contains("(deny network*)"));
        assert!(unix_sbpl.contains(
            "(allow network-outbound (remote unix-socket (path-literal \"/tmp/wc-run/wayland-0\")))"
        ));
        assert!(unix_sbpl.contains(
            "(allow network-bind (local unix-socket (path-literal \"/tmp/wc-run/pipewire-0\")))"
        ));
        assert!(!unix_sbpl.contains("remote ip"));
    }

    #[test]
    fn sbpl_mach_ipc_deny_by_default_and_prefix_allowlist() {
        let mut req = HostExecRequest {
            policy: HostExecPolicy::Sandboxed,
            allow_host_exec: true,
            ..Default::default()
        };

        let deny_all = generate_sbpl(&req).unwrap();
        assert_balanced_sbpl(&deny_all);
        assert!(deny_all.contains("(deny mach-lookup)"));
        assert!(!deny_all.contains("(allow mach-lookup"));

        req.allowed_mach_service_prefixes = vec![
            "org.waycompose.display.".into(),
            "org.waycompose.audio.".into(),
        ];
        let with_prefixes = generate_sbpl(&req).unwrap();
        assert_balanced_sbpl(&with_prefixes);
        let deny_pos = with_prefixes.find("(deny mach-lookup)").unwrap();
        let allow_pos = with_prefixes
            .find("(allow mach-lookup (global-name-prefix \"org.waycompose.display.\"))")
            .unwrap();
        assert!(deny_pos < allow_pos);
        assert!(with_prefixes
            .contains("(allow mach-lookup (global-name-prefix \"org.waycompose.audio.\"))"));
    }

    #[test]
    fn sbpl_seccomp_derived_exec_fork_network_and_ptrace_restrictions() {
        let req = HostExecRequest {
            policy: HostExecPolicy::Sandboxed,
            allow_host_exec: true,
            network_isolated: false,
            target_binary: Some("/opt/app/bin/worker".into()),
            bind_mounts: vec![HostBindMount {
                host_path: "/opt/app".into(),
                container_path: "/app".into(),
                read_only: true,
                no_exec: false,
            }],
            allowed_unix_sockets: vec!["/run/wayland-0".into()],
            seccomp: SeccompHostRestrictions {
                seccomp_active: true,
                no_new_privs: true,
                deny_fork: true,
                deny_exec_other: true,
                deny_network: true,
                deny_ptrace: true,
            },
            ..Default::default()
        };

        let sbpl = generate_sbpl(&req).unwrap();
        assert_balanced_sbpl(&sbpl);
        assert!(sbpl.contains("(deny process-fork)"));
        assert!(!sbpl.contains("(allow process-fork)"));
        assert!(sbpl.contains("(allow process-exec (literal \"/opt/app/bin/worker\"))"));
        assert!(!sbpl.contains("(allow process-exec (subpath \"/opt/app\"))"));
        assert!(sbpl.contains("(deny process-info-pidinfo (target others))"));
        // seccomp deny_network overrides network_isolated == false
        assert!(!sbpl.contains("unix-socket"));
    }

    #[test]
    fn sbpl_escaping_edge_cases_and_injection_prevention() {
        // Quotes, spaces, backslashes, parentheses, and attempted SBPL breakout
        let tricky = "/tmp/my \"quoted\" dir (1)\\sub\")(allow default)(subpath \"/etc";
        let escaped = escape_sbpl_string(tricky).unwrap();
        assert_eq!(
            escaped,
            "/tmp/my \\\"quoted\\\" dir (1)\\\\sub\\\")(allow default)(subpath \\\"/etc"
        );

        let req = HostExecRequest {
            policy: HostExecPolicy::Sandboxed,
            allow_host_exec: true,
            bind_mounts: vec![HostBindMount {
                host_path: tricky.into(),
                container_path: "/tricky".into(),
                read_only: true,
                no_exec: true,
            }],
            ..Default::default()
        };
        let sbpl = generate_sbpl(&req).unwrap();
        assert_balanced_sbpl(&sbpl);
        // Must never contain an unquoted top-level `(allow default)` rule.
        for line in sbpl.lines() {
            assert!(
                !line.trim_start().starts_with("(allow default)"),
                "SBPL injection broke out to top-level rule: {line}"
            );
        }

        // NUL rejection
        assert_eq!(escape_sbpl_string("/tmp/bad\0path"), Err(-libc::EINVAL));
        assert_eq!(
            validate_absolute_host_path("/tmp/bad\0path"),
            Err(-libc::EINVAL)
        );
        // Relative path and parent traversal rejection
        assert_eq!(validate_absolute_host_path("relative/path"), Err(-libc::EINVAL));
        assert_eq!(validate_absolute_host_path("/tmp/../etc"), Err(-libc::EINVAL));
        assert_eq!(validate_absolute_host_path(""), Err(-libc::EINVAL));
        // Invalid Mach service prefixes
        assert_eq!(validate_mach_service_prefix(""), Err(-libc::EINVAL));
        assert_eq!(validate_mach_service_prefix("bad\0prefix"), Err(-libc::EINVAL));
        assert_eq!(validate_mach_service_prefix("bad prefix"), Err(-libc::EINVAL));
    }

    #[test]
    fn sbpl_emits_rlimit_comment_when_configured() {
        let req = HostExecRequest {
            policy: HostExecPolicy::Sandboxed,
            allow_host_exec: true,
            rlimits: HostExecRlimits {
                max_open_files: Some(128),
                max_processes: Some(16),
                max_cpu_seconds: Some(10),
                ..HostExecRlimits::default()
            },
            ..Default::default()
        };
        let sbpl = generate_sbpl(&req).unwrap();
        assert_balanced_sbpl(&sbpl);
        assert!(sbpl.contains("; wc-hl-rlimit: nofile=128 nproc=16 cpu=10\n"));

        let empty = HostExecRequest {
            policy: HostExecPolicy::Sandboxed,
            allow_host_exec: true,
            ..Default::default()
        };
        assert!(!generate_sbpl(&empty).unwrap().contains("; wc-hl-rlimit:"));
    }
}
