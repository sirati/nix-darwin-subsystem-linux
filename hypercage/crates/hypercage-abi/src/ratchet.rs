//! Co-permission dropping (monotonic privilege narrowing) trait boundary.
//!
//! `hypercage-kernel` (`#![forbid(unsafe_code)]`) calls into `PrivilegeRatchet`
//! whenever the guest drops privileges. `hypercage-host-security` implements this
//! trait by applying the corresponding irreversible restriction to the outer host
//! HyperCage VMM process via Linux `PR_SET_NO_NEW_PRIVS`, capabilities, Landlock,
//! and seccomp-bpf.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

/// A host path rule paired with Linux Landlock `LANDLOCK_ACCESS_FS_*` bits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FsPathRule {
    pub host_path: PathBuf,
    pub allowed_access: u64,
}

/// Outer host seccomp-bpf tightening classes triggered by guest privilege drops
/// or CLI hardening flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OuterSeccompTightening {
    /// Block network syscalls (`socket`, `connect`, `bind`, `listen`, `accept`, etc.).
    DenyNetwork,
    /// Block `execve` and `execveat`.
    DenyExec,
    /// Block write-capable filesystem syscalls (`openat` write flags, `unlink*`, `mkdir*`, `rename*`).
    DenyFsWrites,
    /// Lock outer VMM to strict compute + KVM execution + already-open FD I/O only.
    StrictComputeOnly,
}

/// Recorded co-permission drop event for audit logs and test assertions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RatchetEvent {
    NoNewPrivs,
    CapabilitiesDropped {
        effective: u64,
        permitted: u64,
        bounding_dropped: Vec<u32>,
    },
    FilesystemRestricted {
        handled_access: u64,
        rule_count: usize,
    },
    SeccompTightened(OuterSeccompTightening),
}

/// Snapshot of monotonic privilege drops enforced so far.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RatchetSnapshot {
    pub no_new_privs: bool,
    pub landlock_domains_applied: usize,
    pub seccomp_filters_applied: usize,
    pub cap_drops_applied: usize,
    /// Number of post-sandbox tightening transitions on one-shot outer sandboxes
    /// (such as macOS Seatbelt) that could not be re-applied in-process and were
    /// instead recorded for child propagation.
    pub deferred_tighten_count: u32,
    pub events: Vec<RatchetEvent>,
}

/// Safe interface for propagating guest privilege drops onto the outer host VMM.
pub trait PrivilegeRatchet {
    /// Enter staged initial-policy mode so startup confinement steps can be merged
    /// into a single kernel commit (required on one-shot sandboxes like macOS Seatbelt).
    fn begin_initial_policy_staging(&mut self) {}

    /// Register explicit host Unix-socket paths permitted for outbound `connect()`
    /// before committing the initial outer sandbox policy.
    fn add_unix_socket_connect_paths(&mut self, _paths: &[PathBuf]) {}

    /// Register explicit host directories permitted for `AF_UNIX` `bind()` and
    /// `connect()` before committing the initial outer sandbox policy.
    fn add_unix_socket_bind_dirs(&mut self, _dirs: &[PathBuf]) {}

    /// Install the outer VMM baseline seccomp-bpf allowlist (Linux) or Seatbelt
    /// baseline profile (macOS), optionally permitting broad outbound `AF_UNIX`
    /// host portal sockets.
    fn harden_vmm_baseline_with_portals(&mut self, _allow_unix_portals: bool) -> Result<(), i32> {
        Ok(())
    }

    /// Commit any staged initial confinement policy to the host kernel.
    /// No-op on platforms that stack filters incrementally (e.g. Linux).
    fn commit_initial_policy(&mut self) -> Result<(), i32> {
        Ok(())
    }

    /// Export the serialized outer sandbox policy (e.g. `SeatbeltPolicy`) for
    /// cross-process fork snapshot propagation.
    fn export_policy_bytes(&self) -> Option<Vec<u8>> {
        None
    }

    /// Irrevocably enable `PR_SET_NO_NEW_PRIVS` on the outer host VMM process.
    fn set_no_new_privs(&mut self) -> Result<(), i32>;

    /// Monotonically narrow capabilities on the outer host VMM process.
    fn drop_capabilities(
        &mut self,
        effective: u64,
        permitted: u64,
        inheritable: u64,
        drop_bounding: &[u32],
    ) -> Result<(), i32>;

    /// Irrevocably stack a Landlock filesystem restriction on the outer host VMM process.
    fn restrict_filesystem(&mut self, rules: &[FsPathRule], handled_access: u64) -> Result<(), i32>;

    /// Irrevocably stack a seccomp-bpf tightening filter on the outer host VMM process.
    fn tighten_seccomp(&mut self, policy: OuterSeccompTightening) -> Result<(), i32>;

    /// Inspect recorded privilege-drop events.
    fn snapshot(&self) -> RatchetSnapshot;

    /// Clone this ratchet handle for a peer guest vCPU thread (`clone(CLONE_THREAD)`)
    /// so every guest thread enforces live co-permission drops on the outer host VMM
    /// and records audit events into the same shared `RatchetSnapshot`.
    fn clone_for_thread(&self) -> Self
    where
        Self: Sized;
}

/// Recording-only implementation for unit tests that should not lock down the
/// test runner process itself.
#[derive(Debug, Default, Clone)]
pub struct NoopPrivilegeRatchet {
    state: Arc<Mutex<RatchetSnapshot>>,
}

impl PrivilegeRatchet for NoopPrivilegeRatchet {
    fn harden_vmm_baseline_with_portals(&mut self, _allow_unix_portals: bool) -> Result<(), i32> {
        let mut st = self.state.lock().unwrap();
        st.no_new_privs = true;
        st.seccomp_filters_applied += 1;
        Ok(())
    }

    fn set_no_new_privs(&mut self) -> Result<(), i32> {
        let mut st = self.state.lock().unwrap();
        st.no_new_privs = true;
        st.events.push(RatchetEvent::NoNewPrivs);
        Ok(())
    }

    fn drop_capabilities(
        &mut self,
        effective: u64,
        permitted: u64,
        _inheritable: u64,
        drop_bounding: &[u32],
    ) -> Result<(), i32> {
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
