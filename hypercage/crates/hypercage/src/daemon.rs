//! Local `hypercaged` authenticated warm-VM zygote daemon and asynchronous `vm_fd` reaper.
//!
//! Eliminates both cold KVM VM creation latency AND the ~18 ms Linux KVM
//! `kvm_destroy_vm()` / `synchronize_srcu()` teardown stall on one-shot CLI
//! invocations while enforcing strict process-level security isolation:
//! 1. Binds a `0o600` Unix domain socket inside a verified `0o700` UID-owned directory
//!    and enforces fail-closed `SO_PEERCRED` UID verification on every connection.
//! 2. Transfers caller-opened ELF descriptors via `SCM_RIGHTS` (never opening arbitrary
//!    `req.elf_path` strings inside the daemon or worker).
//! 3. Dispatches every client socket FD via `SCM_RIGHTS` to a pre-warmed
//!    `__daemon-worker` child process (spawned cleanly via `Command` / `posix_spawn`,
//!    never multi-threaded `fork()`), running each request with its own address space,
//!    per-request `FuseBroker`, and full `TSYNC` `HostPrivilegeRatchet::new()`.
//! 4. Recycles a worker only when zero host privilege drops / confinements occurred;
//!    any confined or tainted worker exits immediately after flushing the client
//!    response while a fresh replacement zygote spawns off the critical path.

use std::collections::VecDeque;
use std::fs::{DirBuilder, File, Permissions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use hypercage_abi::ratchet::PrivilegeRatchet;
use hypercage_fuse::FuseBroker;
use hypercage_host_security::HostPrivilegeRatchet;
use hypercage_kernel::{MountSpec, StdioMode};

use crate::{SandboxConfig, SandboxError, WarmVm};

const FRAME_MAGIC: [u8; 4] = *b"HCD1";
const MAX_FRAME_LEN: usize = 128 * 1024 * 1024;
const MAX_ELF_BYTES: usize = MAX_FRAME_LEN;
const MAX_DAEMON_RX_FDS: usize = 16;
const CLIENT_IO_TIMEOUT: Duration = Duration::from_secs(10);
const WORKER_READY_TIMEOUT: Duration = Duration::from_secs(15);

/// Configuration for the local `hypercaged` warm-VM daemon.
#[derive(Debug, Clone)]
pub struct DaemonConfig {
    pub socket_path: PathBuf,
    pub pool_size: usize,
    pub default_ram_size: u64,
}

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            socket_path: default_daemon_socket_path(),
            pool_size: 2,
            default_ram_size: 64 * 1024 * 1024,
        }
    }
}

/// Default UID-scoped `0o700` Unix domain socket path for `hypercage daemon` /
/// `hypercage run --daemon`. Never places the socket directly inside world-writable `/tmp`.
pub fn default_daemon_socket_path() -> PathBuf {
    if let Ok(dir) = std::env::var("XDG_RUNTIME_DIR") {
        let p = PathBuf::from(dir);
        if p.is_dir() {
            return p.join("hypercage").join("hypercaged.sock");
        }
    }
    let uid = hypercage_sys::host_euid_egid().0;
    std::env::temp_dir()
        .join(format!("hypercage-{uid}"))
        .join("hypercaged.sock")
}

/// Verify fail-closed `SO_PEERCRED` UID equality on an `AF_UNIX` stream socket.
fn verify_same_uid_peer(sock_fd: i32) -> io::Result<()> {
    let expected_uid = hypercage_sys::host_euid_egid().0;
    match hypercage_sys::unix_get_peercred(sock_fd) {
        Some((_pid, peer_uid, _gid)) if peer_uid == expected_uid => Ok(()),
        _ => Err(io::Error::from_raw_os_error(hypercage_abi::errno::EPERM)),
    }
}

/// Ensure `socket_path`'s parent directory is a non-symlink `0o700` directory
/// owned by `geteuid()`, bind the Unix listener, and lock socket permissions to `0o600`.
fn bind_authenticated_unix_listener(socket_path: &Path) -> Result<UnixListener, SandboxError> {
    let host_euid = hypercage_sys::host_euid_egid().0;
    let parent = socket_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| {
            SandboxError::Io(io::Error::new(
                io::ErrorKind::InvalidInput,
                "hypercaged socket path must have a parent directory",
            ))
        })?;

    // Reject binding directly inside shared world-writable system temp directories.
    if parent == Path::new("/tmp")
        || parent == Path::new("/var/tmp")
        || parent == Path::new("/private/tmp")
    {
        return Err(SandboxError::Io(io::Error::from_raw_os_error(
            hypercage_abi::errno::EPERM,
        )));
    }

    if !parent.exists() {
        DirBuilder::new()
            .mode(0o700)
            .recursive(true)
            .create(parent)?;
    }

    let meta = std::fs::symlink_metadata(parent)?;
    if meta.file_type().is_symlink() || !meta.is_dir() || meta.uid() != host_euid {
        return Err(SandboxError::Io(io::Error::from_raw_os_error(
            hypercage_abi::errno::EPERM,
        )));
    }
    if (meta.mode() & 0o077) != 0 {
        std::fs::set_permissions(parent, Permissions::from_mode(0o700))?;
        let recheck = std::fs::symlink_metadata(parent)?;
        if recheck.file_type().is_symlink()
            || !recheck.is_dir()
            || recheck.uid() != host_euid
            || (recheck.mode() & 0o077) != 0
        {
            return Err(SandboxError::Io(io::Error::from_raw_os_error(
                hypercage_abi::errno::EPERM,
            )));
        }
    }

    if let Ok(sm) = std::fs::symlink_metadata(socket_path) {
        if sm.file_type().is_symlink() || sm.uid() != host_euid {
            return Err(SandboxError::Io(io::Error::from_raw_os_error(
                hypercage_abi::errno::EPERM,
            )));
        }
        let _ = std::fs::remove_file(socket_path);
    }

    let listener = UnixListener::bind(socket_path)?;
    std::fs::set_permissions(socket_path, Permissions::from_mode(0o600))?;
    let sock_meta = std::fs::symlink_metadata(socket_path)?;
    if sock_meta.uid() != host_euid || (sock_meta.mode() & 0o077) != 0 {
        let _ = std::fs::remove_file(socket_path);
        return Err(SandboxError::Io(io::Error::from_raw_os_error(
            hypercage_abi::errno::EPERM,
        )));
    }
    Ok(listener)
}

/// Locate the `hypercage` CLI binary used to spawn `__daemon-worker` zygotes.
fn resolve_daemon_worker_exe() -> Result<PathBuf, SandboxError> {
    if let Some(explicit) = std::env::var_os("HYPERCAGE_WORKER_BIN") {
        let p = PathBuf::from(explicit);
        if p.is_file() {
            return Ok(p);
        }
    }
    if let Ok(cur) = std::env::current_exe() {
        let fname = cur.file_name().and_then(|s| s.to_str()).unwrap_or("");
        let parent_name = cur
            .parent()
            .and_then(|p| p.file_name())
            .and_then(|s| s.to_str())
            .unwrap_or("");
        if matches!(fname, "hypercage" | "hl" | "hl-rust")
            && parent_name != "tests"
            && parent_name != "deps"
        {
            return Ok(cur);
        }
        if let Some(parent) = cur.parent() {
            if let Some(grand) = parent.parent() {
                // Nix unit2nix test layout: `<out>/tests/<test>` -> `<out>/bin/hypercage`
                let nix_bin = grand.join("bin").join("hypercage");
                if nix_bin.is_file() {
                    return Ok(nix_bin);
                }
                // Cargo layout: `target/<profile>/deps/<test>` -> `target/<profile>/hypercage`
                let cargo_bin = grand.join("hypercage");
                if cargo_bin.is_file() {
                    return Ok(cargo_bin);
                }
            }
            let sibling = parent.join("hypercage");
            if sibling.is_file() && parent_name != "tests" && parent_name != "deps" {
                return Ok(sibling);
            }
        }
    }
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let cand = dir.join("hypercage");
            if cand.is_file() {
                return Ok(cand);
            }
        }
    }
    Err(SandboxError::Io(io::Error::new(
        io::ErrorKind::NotFound,
        "unable to locate `hypercage` binary for `__daemon-worker` zygote pool",
    )))
}

/// Asynchronous background reaper thread that absorbs `kvm_destroy_vm()` /
/// `synchronize_srcu()` teardown latency off the hot request path.
pub struct VmReaper {
    tx: Mutex<Option<mpsc::Sender<WarmVm>>>,
    handle: Mutex<Option<JoinHandle<()>>>,
}

impl Default for VmReaper {
    fn default() -> Self {
        Self::new()
    }
}

impl VmReaper {
    pub fn new() -> Self {
        let (tx, rx) = mpsc::channel::<WarmVm>();
        let handle = thread::Builder::new()
            .name("hypercaged-reaper".to_string())
            .spawn(move || {
                while let Ok(vm) = rx.recv() {
                    drop(vm);
                }
            })
            .ok();
        Self {
            tx: Mutex::new(Some(tx)),
            handle: Mutex::new(handle),
        }
    }

    /// Hand a discarded `WarmVm` to the background reaper thread without blocking.
    pub fn reap(&self, vm: WarmVm) {
        let guard = self.tx.lock().unwrap();
        if let Some(ref tx) = *guard {
            if let Err(mpsc::SendError(unsent)) = tx.send(vm) {
                drop(guard);
                drop(unsent);
            }
        } else {
            drop(guard);
            drop(vm);
        }
    }

    /// Close the reaper channel and wait until every queued `WarmVm` has been destroyed.
    pub fn drain_and_join(&self) {
        self.tx.lock().unwrap().take();
        if let Some(h) = self.handle.lock().unwrap().take() {
            let _ = h.join();
        }
    }
}

impl Drop for VmReaper {
    fn drop(&mut self) {
        self.drain_and_join();
    }
}

struct PoolState {
    vms: Vec<WarmVm>,
    in_flight: usize,
    shutdown: bool,
}

struct PoolInner {
    state: Mutex<PoolState>,
    cvar: Condvar,
    target_size: usize,
    default_ram_size: u64,
    reaper: Arc<VmReaper>,
}

/// RAII lease for a `WarmVm` acquired from `WarmVmPool`.
/// Guarantees the pool slot is ALWAYS returned or replenished even on errors,
/// timeouts, abrupt client disconnects, or panics.
pub struct PooledVm {
    vm: Option<WarmVm>,
    inner: Arc<PoolInner>,
    ram_size: u64,
    counted_slot: bool,
    tainted: bool,
}

impl PooledVm {
    pub fn as_mut(&mut self) -> &mut WarmVm {
        self.vm.as_mut().expect("PooledVm already taken")
    }

    pub fn take_vm(&mut self) -> WarmVm {
        self.vm.take().expect("PooledVm already taken")
    }

    pub fn put_back(&mut self, vm: WarmVm) {
        self.vm = Some(vm);
    }

    pub fn mark_tainted(&mut self) {
        self.tainted = true;
    }
}

impl Drop for PooledVm {
    fn drop(&mut self) {
        let maybe_vm = self.vm.take();
        if !self.counted_slot {
            if let Some(vm) = maybe_vm {
                self.inner.reaper.reap(vm);
            }
            return;
        }

        let Some(mut vm) = maybe_vm else {
            // Confined worker lost the VM (e.g., panic): release the slot count so
            // replenisher/waiters immediately replace it.
            let mut st = self.inner.state.lock().unwrap();
            st.in_flight = st.in_flight.saturating_sub(1);
            self.inner.cvar.notify_all();
            return;
        };

        let shutting_down = self.inner.state.lock().unwrap().shutdown;
        if self.tainted || shutting_down || self.ram_size != self.inner.default_ram_size {
            self.inner.reaper.reap(vm);
            let mut st = self.inner.state.lock().unwrap();
            st.in_flight = st.in_flight.saturating_sub(1);
            self.inner.cvar.notify_all();
            return;
        }

        // Reset in place off the client's critical path (after response was already flushed).
        if vm.reset_now().is_err() {
            self.inner.reaper.reap(vm);
            let mut st = self.inner.state.lock().unwrap();
            st.in_flight = st.in_flight.saturating_sub(1);
            self.inner.cvar.notify_all();
            return;
        }

        let mut st = self.inner.state.lock().unwrap();
        st.in_flight = st.in_flight.saturating_sub(1);
        if !st.shutdown && st.vms.len() < self.inner.target_size {
            st.vms.push(vm);
            self.inner.cvar.notify_one();
        } else {
            drop(st);
            self.inner.reaper.reap(vm);
            self.inner.cvar.notify_all();
        }
    }
}

/// Pool of pre-warmed `WarmVm` instances with bounded concurrency, background
/// replenishment, and async reaping.
pub struct WarmVmPool {
    inner: Arc<PoolInner>,
    replenisher: Mutex<Option<JoinHandle<()>>>,
}

impl WarmVmPool {
    pub fn new(pool_size: usize, default_ram_size: u64) -> Result<Self, SandboxError> {
        let target = pool_size.max(1);
        let mut initial = Vec::with_capacity(target);
        for _ in 0..target {
            initial.push(WarmVm::new(default_ram_size, None)?);
        }
        let reaper = Arc::new(VmReaper::new());
        let inner = Arc::new(PoolInner {
            state: Mutex::new(PoolState {
                vms: initial,
                in_flight: 0,
                shutdown: false,
            }),
            cvar: Condvar::new(),
            target_size: target,
            default_ram_size,
            reaper,
        });
        let bg = Arc::clone(&inner);
        let replenisher = thread::Builder::new()
            .name("hypercaged-pool".to_string())
            .spawn(move || loop {
                let need_one = {
                    let mut st = bg.state.lock().unwrap();
                    while !st.shutdown && st.vms.len() + st.in_flight >= bg.target_size {
                        st = bg.cvar.wait(st).unwrap();
                    }
                    if st.shutdown {
                        break;
                    }
                    st.vms.len() + st.in_flight < bg.target_size
                };
                if need_one {
                    if let Ok(vm) = WarmVm::new(bg.default_ram_size, None) {
                        let mut st = bg.state.lock().unwrap();
                        if !st.shutdown && st.vms.len() + st.in_flight < bg.target_size {
                            st.vms.push(vm);
                            bg.cvar.notify_one();
                        } else {
                            drop(st);
                            bg.reaper.reap(vm);
                        }
                    } else {
                        thread::sleep(Duration::from_millis(5));
                    }
                }
            })
            .ok();
        Ok(Self {
            inner,
            replenisher: Mutex::new(replenisher),
        })
    }

    /// Acquire a pre-warmed `WarmVm` lease. For `default_ram_size`, waits on the
    /// bounded pool so concurrent bursts reuse pre-warmed slots instead of
    /// thrashing cold KVM VMs.
    pub fn acquire_lease(&self, ram_size: u64) -> Result<PooledVm, SandboxError> {
        if ram_size != self.inner.default_ram_size {
            let vm = WarmVm::new(ram_size, None)?;
            return Ok(PooledVm {
                vm: Some(vm),
                inner: Arc::clone(&self.inner),
                ram_size,
                counted_slot: false,
                tainted: false,
            });
        }

        let mut st = self.inner.state.lock().unwrap();
        loop {
            if st.shutdown {
                return Err(SandboxError::Io(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "hypercaged pool is shutting down",
                )));
            }
            if let Some(vm) = st.vms.pop() {
                st.in_flight += 1;
                return Ok(PooledVm {
                    vm: Some(vm),
                    inner: Arc::clone(&self.inner),
                    ram_size,
                    counted_slot: true,
                    tainted: false,
                });
            }
            if st.in_flight < self.inner.target_size {
                // Slot available (e.g., previous VM was reaped); reserve slot and build replacement.
                st.in_flight += 1;
                drop(st);
                match WarmVm::new(ram_size, None) {
                    Ok(vm) => {
                        return Ok(PooledVm {
                            vm: Some(vm),
                            inner: Arc::clone(&self.inner),
                            ram_size,
                            counted_slot: true,
                            tainted: false,
                        });
                    }
                    Err(e) => {
                        let mut st = self.inner.state.lock().unwrap();
                        st.in_flight = st.in_flight.saturating_sub(1);
                        self.inner.cvar.notify_all();
                        return Err(e);
                    }
                }
            }
            st = self.inner.cvar.wait(st).unwrap();
        }
    }

    /// Acquire a pre-warmed `WarmVm` matching `ram_size` in sub-microsecond time if available.
    pub fn acquire(&self, ram_size: u64) -> Result<WarmVm, SandboxError> {
        if ram_size == self.inner.default_ram_size {
            let popped = {
                let mut st = self.inner.state.lock().unwrap();
                st.vms.pop()
            };
            if let Some(vm) = popped {
                self.inner.cvar.notify_one();
                return Ok(vm);
            }
        }
        WarmVm::new(ram_size, None)
    }

    /// Return a `WarmVm` to the pool (resetting it in place off the client's critical path),
    /// or hand it to the async `VmReaper` if the pool is already full or `ram_size` differs.
    pub fn release(&self, mut vm: WarmVm, ram_size: u64) {
        if ram_size != self.inner.default_ram_size || self.inner.state.lock().unwrap().shutdown {
            self.inner.reaper.reap(vm);
            return;
        }
        if vm.reset_now().is_err() {
            self.inner.reaper.reap(vm);
            return;
        }
        let mut st = self.inner.state.lock().unwrap();
        if st.vms.len() < self.inner.target_size && !st.shutdown {
            st.vms.push(vm);
            self.inner.cvar.notify_one();
        } else {
            drop(st);
            self.inner.reaper.reap(vm);
        }
    }

    /// Number of currently ready pre-warmed VMs in the pool.
    pub fn available(&self) -> usize {
        self.inner.state.lock().unwrap().vms.len()
    }

    /// Number of currently checked-out pool slots.
    pub fn in_flight(&self) -> usize {
        self.inner.state.lock().unwrap().in_flight
    }

    /// Configured target pool size.
    pub fn capacity(&self) -> usize {
        self.inner.target_size
    }

    fn shutdown_and_drain(&self) {
        {
            let mut st = self.inner.state.lock().unwrap();
            st.shutdown = true;
        }
        self.inner.cvar.notify_all();
        if let Some(h) = self.replenisher.lock().unwrap().take() {
            let _ = h.join();
        }
        let leftover: Vec<WarmVm> = {
            let mut st = self.inner.state.lock().unwrap();
            std::mem::take(&mut st.vms)
        };
        for vm in leftover {
            self.inner.reaper.reap(vm);
        }
        self.inner.reaper.drain_and_join();
    }
}

impl Drop for WarmVmPool {
    fn drop(&mut self) {
        self.shutdown_and_drain();
    }
}

/// Request sent from `hypercage run --daemon` (or `DaemonClient`) to `hypercaged`.
#[derive(Debug, Clone)]
pub struct DaemonRunRequest {
    pub root_dir: PathBuf,
    pub transparent_root: bool,
    pub initial_cwd: PathBuf,
    pub root_writable: bool,
    pub ro_binds: Vec<MountSpec>,
    pub no_net: bool,
    pub allow_vulkan_unsafe: bool,
    pub allow_audio: bool,
    pub allow_wayland: bool,
    pub allow_dbus: bool,
    pub drop_caps: bool,
    pub seccomp_vmm: bool,
    pub apply_initial_host_landlock: bool,
    pub ram_size: u64,
    pub exe_path: String,
    pub elf_path: Option<PathBuf>,
    pub elf_bytes: Vec<u8>,
    pub argv: Vec<String>,
    pub envp: Vec<String>,
    pub timeout: Option<Duration>,
}

/// Response returned from `hypercaged` to the CLI client.
#[derive(Debug, Clone)]
pub struct DaemonRunResponse {
    pub exit_code: i32,
    pub setup_duration: Duration,
    pub exec_duration: Duration,
    pub total_syscalls: u64,
    pub total_denied: u64,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

struct WorkerQueue {
    streams: Mutex<VecDeque<UnixStream>>,
    cvar: Condvar,
    shutdown: AtomicBool,
}

impl WorkerQueue {
    fn new() -> Self {
        Self {
            streams: Mutex::new(VecDeque::new()),
            cvar: Condvar::new(),
            shutdown: AtomicBool::new(false),
        }
    }

    fn push(&self, stream: UnixStream) {
        let mut q = self.streams.lock().unwrap();
        q.push_back(stream);
        self.cvar.notify_one();
    }

    fn pop(&self) -> Option<UnixStream> {
        let mut q = self.streams.lock().unwrap();
        loop {
            if let Some(s) = q.pop_front() {
                return Some(s);
            }
            if self.shutdown.load(Ordering::Acquire) {
                return None;
            }
            q = self.cvar.wait(q).unwrap();
        }
    }

    fn shutdown(&self) {
        self.shutdown.store(true, Ordering::Release);
        let _q = self.streams.lock().unwrap();
        self.cvar.notify_all();
    }
}

struct ZygoteWorker {
    ctrl: Option<UnixStream>,
    child: Child,
}

impl ZygoteWorker {
    fn spawn(worker_exe: &Path, default_ram_size: u64) -> Result<Self, SandboxError> {
        let (mut ctrl_parent, ctrl_child) = UnixStream::pair()?;
        let ctrl_child_w = ctrl_child.try_clone()?;
        let mut child = Command::new(worker_exe)
            .arg("__daemon-worker")
            .arg("--ram-bytes")
            .arg(default_ram_size.to_string())
            .stdin(Stdio::from(OwnedFd::from(ctrl_child)))
            .stdout(Stdio::from(OwnedFd::from(ctrl_child_w)))
            .stderr(Stdio::inherit())
            .spawn()?;

        let _ = ctrl_parent.set_read_timeout(Some(WORKER_READY_TIMEOUT));
        let mut ready = [0u8; 1];
        if let Err(e) = ctrl_parent.read_exact(&mut ready) {
            drop(ctrl_parent);
            let _ = child.kill();
            let _ = child.wait();
            return Err(SandboxError::Io(io::Error::new(
                e.kind(),
                format!("hypercaged zygote worker failed startup handshake: {e}"),
            )));
        }
        if ready[0] != b'R' {
            drop(ctrl_parent);
            let _ = child.kill();
            let _ = child.wait();
            return Err(SandboxError::Io(io::Error::other(
                "hypercaged zygote worker reported non-ready startup byte",
            )));
        }
        let _ = ctrl_parent.set_read_timeout(None);
        Ok(Self {
            ctrl: Some(ctrl_parent),
            child,
        })
    }

    fn ctrl_mut(&mut self) -> &mut UnixStream {
        self.ctrl.as_mut().expect("ZygoteWorker ctrl socket closed")
    }

    /// Close control socket so the worker exits cleanly on EOF and reap its PID.
    fn shutdown_and_reap(mut self) {
        self.ctrl.take();
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            match self.child.try_wait() {
                Ok(Some(_)) => return,
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = self.child.kill();
                        let _ = self.child.wait();
                        return;
                    }
                    thread::sleep(Duration::from_millis(2));
                }
                Err(_) => return,
            }
        }
    }
}

struct ZygotePoolState {
    idle: Vec<ZygoteWorker>,
    in_flight: usize,
    shutdown: bool,
}

struct ZygotePoolInner {
    state: Mutex<ZygotePoolState>,
    cvar: Condvar,
    target_size: usize,
    default_ram_size: u64,
    worker_exe: PathBuf,
}

struct ZygoteWorkerPool {
    inner: Arc<ZygotePoolInner>,
    replenisher: Mutex<Option<JoinHandle<()>>>,
}

impl ZygoteWorkerPool {
    fn new(pool_size: usize, default_ram_size: u64) -> Result<Self, SandboxError> {
        let target = pool_size.max(1);
        let worker_exe = resolve_daemon_worker_exe()?;

        // Spawn initial pre-warmed zygote worker processes in parallel.
        let mut spawn_handles = Vec::with_capacity(target);
        for _ in 0..target {
            let exe = worker_exe.clone();
            spawn_handles.push(thread::spawn(move || ZygoteWorker::spawn(&exe, default_ram_size)));
        }
        let mut initial = Vec::with_capacity(target);
        let mut first_err = None;
        for h in spawn_handles {
            match h.join() {
                Ok(Ok(w)) => initial.push(w),
                Ok(Err(e)) => {
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                }
                Err(_) => {
                    if first_err.is_none() {
                        first_err = Some(SandboxError::Io(io::Error::other(
                            "zygote spawn thread panicked",
                        )));
                    }
                }
            }
        }
        if let Some(err) = first_err {
            for w in initial {
                w.shutdown_and_reap();
            }
            return Err(err);
        }

        let inner = Arc::new(ZygotePoolInner {
            state: Mutex::new(ZygotePoolState {
                idle: initial,
                in_flight: 0,
                shutdown: false,
            }),
            cvar: Condvar::new(),
            target_size: target,
            default_ram_size,
            worker_exe,
        });

        let bg = Arc::clone(&inner);
        let replenisher = thread::Builder::new()
            .name("hypercaged-zpool".to_string())
            .spawn(move || loop {
                let need_one = {
                    let mut st = bg.state.lock().unwrap();
                    while !st.shutdown && st.idle.len() + st.in_flight >= bg.target_size {
                        st = bg.cvar.wait(st).unwrap();
                    }
                    if st.shutdown {
                        break;
                    }
                    st.idle.len() + st.in_flight < bg.target_size
                };
                if need_one {
                    match ZygoteWorker::spawn(&bg.worker_exe, bg.default_ram_size) {
                        Ok(w) => {
                            let mut st = bg.state.lock().unwrap();
                            if !st.shutdown && st.idle.len() + st.in_flight < bg.target_size {
                                st.idle.push(w);
                                bg.cvar.notify_one();
                            } else {
                                drop(st);
                                w.shutdown_and_reap();
                            }
                        }
                        Err(_) => {
                            thread::sleep(Duration::from_millis(5));
                        }
                    }
                }
            })
            .ok();

        Ok(Self {
            inner,
            replenisher: Mutex::new(replenisher),
        })
    }

    fn acquire(&self) -> Result<ZygoteWorker, SandboxError> {
        let mut st = self.inner.state.lock().unwrap();
        loop {
            if st.shutdown {
                return Err(SandboxError::Io(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "hypercaged zygote pool is shutting down",
                )));
            }
            if let Some(w) = st.idle.pop() {
                st.in_flight += 1;
                return Ok(w);
            }
            if st.in_flight < self.inner.target_size {
                st.in_flight += 1;
                drop(st);
                match ZygoteWorker::spawn(&self.inner.worker_exe, self.inner.default_ram_size) {
                    Ok(w) => return Ok(w),
                    Err(e) => {
                        let mut st = self.inner.state.lock().unwrap();
                        st.in_flight = st.in_flight.saturating_sub(1);
                        self.inner.cvar.notify_all();
                        return Err(e);
                    }
                }
            }
            st = self.inner.cvar.wait(st).unwrap();
        }
    }

    fn finish_worker(&self, worker: ZygoteWorker, reusable: bool) {
        if reusable {
            let mut st = self.inner.state.lock().unwrap();
            st.in_flight = st.in_flight.saturating_sub(1);
            if !st.shutdown && st.idle.len() < self.inner.target_size {
                st.idle.push(worker);
                self.inner.cvar.notify_one();
                return;
            }
            drop(st);
            worker.shutdown_and_reap();
            self.inner.cvar.notify_all();
        } else {
            worker.shutdown_and_reap();
            let mut st = self.inner.state.lock().unwrap();
            st.in_flight = st.in_flight.saturating_sub(1);
            self.inner.cvar.notify_all();
        }
    }

    fn dispatch_client(&self, client: UnixStream) {
        if verify_same_uid_peer(client.as_raw_fd()).is_err() {
            drop(client);
            return;
        }
        let Ok(mut worker) = self.acquire() else {
            drop(client);
            return;
        };

        // Hand off the authenticated client socket FD directly to the isolated
        // zygote worker process over SCM_RIGHTS, then drop the daemon's copy so
        // the worker exclusively owns the client connection.
        let send_res = hypercage_sys::unix_sendmsg_fds(
            worker.ctrl_mut().as_raw_fd(),
            b"J",
            &[client.as_raw_fd()],
            0,
        );
        drop(client);
        if send_res.is_err() {
            self.finish_worker(worker, false);
            return;
        }

        // Wait for the worker's post-response readiness status (`b'R'` = clean & reset,
        // `b'X'` or EOF = confined/tainted, exit & replace).
        let mut status = [0u8; 1];
        let reusable = matches!(worker.ctrl_mut().read_exact(&mut status), Ok(()) if status[0] == b'R');
        self.finish_worker(worker, reusable);
    }

    fn available(&self) -> usize {
        self.inner.state.lock().unwrap().idle.len()
    }

    fn in_flight(&self) -> usize {
        self.inner.state.lock().unwrap().in_flight
    }

    fn capacity(&self) -> usize {
        self.inner.target_size
    }

    fn shutdown_and_drain(&self) {
        {
            let mut st = self.inner.state.lock().unwrap();
            st.shutdown = true;
        }
        self.inner.cvar.notify_all();
        if let Some(h) = self.replenisher.lock().unwrap().take() {
            let _ = h.join();
        }
        let leftover: Vec<ZygoteWorker> = {
            let mut st = self.inner.state.lock().unwrap();
            std::mem::take(&mut st.idle)
        };
        for w in leftover {
            w.shutdown_and_reap();
        }
    }
}

impl Drop for ZygoteWorkerPool {
    fn drop(&mut self) {
        self.shutdown_and_drain();
    }
}

/// Running background `hypercaged` Unix-socket daemon handle.
pub struct HyperCageDaemon {
    socket_path: PathBuf,
    pool: Arc<ZygoteWorkerPool>,
    shutdown: Arc<AtomicBool>,
    worker_queue: Arc<WorkerQueue>,
    workers: Vec<JoinHandle<()>>,
    accept_thread: Option<JoinHandle<()>>,
}

impl HyperCageDaemon {
    /// Start a background `hypercaged` daemon listening on `config.socket_path`
    /// (`0o600` in a verified `0o700` UID-owned directory) backed by process-isolated
    /// `__daemon-worker` zygotes with full `TSYNC` `HostPrivilegeRatchet` enforcement.
    pub fn start(config: DaemonConfig) -> Result<Self, SandboxError> {
        let _ = hypercage_sys::raise_nofile_limit(65_536);
        let listener = bind_authenticated_unix_listener(&config.socket_path)?;
        let pool = Arc::new(ZygoteWorkerPool::new(
            config.pool_size,
            config.default_ram_size,
        )?);
        let shutdown = Arc::new(AtomicBool::new(false));
        let worker_queue = Arc::new(WorkerQueue::new());

        let worker_count = (config.pool_size.max(1) * 2).clamp(4, 16);
        let mut workers = Vec::with_capacity(worker_count);
        for idx in 0..worker_count {
            let q = Arc::clone(&worker_queue);
            let p = Arc::clone(&pool);
            let handle = thread::Builder::new()
                .name(format!("hypercaged-w{idx}"))
                .spawn(move || {
                    while let Some(stream) = q.pop() {
                        p.dispatch_client(stream);
                    }
                })?;
            workers.push(handle);
        }

        let shutdown_bg = Arc::clone(&shutdown);
        let queue_bg = Arc::clone(&worker_queue);
        let sock_bg = config.socket_path.clone();

        let accept_thread = thread::Builder::new()
            .name("hypercaged-accept".to_string())
            .spawn(move || {
                for incoming in listener.incoming() {
                    if shutdown_bg.load(Ordering::Acquire) {
                        break;
                    }
                    let Ok(stream) = incoming else {
                        if shutdown_bg.load(Ordering::Acquire) {
                            break;
                        }
                        continue;
                    };
                    if shutdown_bg.load(Ordering::Acquire) {
                        drop(stream);
                        break;
                    }
                    queue_bg.push(stream);
                }
                let _ = std::fs::remove_file(&sock_bg);
            })?;

        Ok(Self {
            socket_path: config.socket_path,
            pool,
            shutdown,
            worker_queue,
            workers,
            accept_thread: Some(accept_thread),
        })
    }

    /// Run `hypercaged` in the foreground (used by `hypercage daemon`).
    pub fn run_foreground(config: DaemonConfig) -> Result<(), SandboxError> {
        let _ = hypercage_sys::raise_nofile_limit(65_536);
        let listener = bind_authenticated_unix_listener(&config.socket_path)?;
        let pool = Arc::new(ZygoteWorkerPool::new(
            config.pool_size,
            config.default_ram_size,
        )?);
        let worker_queue = Arc::new(WorkerQueue::new());
        let worker_count = (config.pool_size.max(1) * 2).clamp(4, 16);
        for idx in 0..worker_count {
            let q = Arc::clone(&worker_queue);
            let p = Arc::clone(&pool);
            let _ = thread::Builder::new()
                .name(format!("hypercaged-w{idx}"))
                .spawn(move || {
                    while let Some(stream) = q.pop() {
                        p.dispatch_client(stream);
                    }
                });
        }
        eprintln!(
            "[hypercaged] listening on {} (pool_size={}, workers={}, ram_mb={})",
            config.socket_path.display(),
            config.pool_size,
            worker_count,
            config.default_ram_size / (1024 * 1024)
        );
        for stream in listener.incoming().flatten() {
            worker_queue.push(stream);
        }
        Ok(())
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub fn pool_available(&self) -> usize {
        self.pool.available()
    }

    pub fn pool_in_flight(&self) -> usize {
        self.pool.in_flight()
    }

    pub fn pool_capacity(&self) -> usize {
        self.pool.capacity()
    }
}

impl Drop for HyperCageDaemon {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        // Unblock `listener.incoming()` cleanly.
        let _ = UnixStream::connect(&self.socket_path);
        if let Some(h) = self.accept_thread.take() {
            let _ = h.join();
        }
        // Signal worker queue shutdown and join every dispatch thread cleanly.
        self.worker_queue.shutdown();
        for h in self.workers.drain(..) {
            let _ = h.join();
        }
        // Shutdown and reap all zygote worker processes cleanly (`STRAY_PROCS=0`).
        self.pool.shutdown_and_drain();
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

/// Client for sending one-shot execution requests to a running `hypercaged` daemon.
pub struct DaemonClient;

impl DaemonClient {
    pub fn run(
        socket_path: &Path,
        req: &DaemonRunRequest,
    ) -> Result<DaemonRunResponse, SandboxError> {
        let mut stream = UnixStream::connect(socket_path)?;
        verify_same_uid_peer(stream.as_raw_fd())?;

        // Open any `elf_path` in the CLIENT process under the caller's own credentials
        // and pass the read-only descriptor to the isolated zygote worker via SCM_RIGHTS.
        let elf_file = if req.elf_bytes.is_empty() {
            if let Some(ref path) = req.elf_path {
                Some(File::open(path)?)
            } else {
                None
            }
        } else {
            None
        };

        let payload = encode_request(req);
        if let Some(ref file) = elf_file {
            write_frame_with_fd(&mut stream, &payload, file.as_raw_fd())?;
        } else {
            write_frame(&mut stream, &payload)?;
        }
        stream.flush()?;
        drop(elf_file);

        let resp_bytes = read_frame(&mut stream)?;
        decode_response(&resp_bytes)
    }
}

/// Entry point for `<hypercage> __daemon-worker --ram-bytes <N>`.
///
/// Receives authenticated client `UnixStream` FDs over FD 0 (`stdin` control socket),
/// runs each request inside this isolated OS process with a per-request `FuseBroker`
/// and full `TSYNC` `HostPrivilegeRatchet::new()`, flushes the response to the client
/// before resetting, and exits immediately if any privilege drop / confinement occurred.
pub fn run_daemon_worker(default_ram_size: u64) -> Result<(), SandboxError> {
    let mut warm_vm = WarmVm::new(default_ram_size, None)?;
    let ctrl_in_fd = io::stdin().as_raw_fd();
    let mut ctrl_out = io::stdout();

    ctrl_out.write_all(b"R")?;
    ctrl_out.flush()?;

    let mut cmd = [0u8; 8];
    loop {
        let (n, _trunc, mut fds, _cred) =
            match hypercage_sys::unix_recvmsg_ancillary(ctrl_in_fd, &mut cmd, 0) {
                Ok(v) => v,
                Err(_) => break,
            };
        if n == 0 || cmd[0] != b'J' || fds.is_empty() {
            break;
        }
        let client_file = fds.remove(0);
        let client = UnixStream::from(OwnedFd::from(client_file));

        let reusable = execute_worker_client(client, &mut warm_vm, default_ram_size);
        if reusable {
            if ctrl_out.write_all(b"R").is_err() || ctrl_out.flush().is_err() {
                break;
            }
        } else {
            let _ = ctrl_out.write_all(b"X");
            let _ = ctrl_out.flush();
            // Exit immediately after notifying the daemon: confined/tainted workers
            // are never recycled and OS teardown reclaims VM/FDs cleanly even under
            // strict seccomp filters.
            std::process::exit(0);
        }
    }
    Ok(())
}

fn extract_and_validate_elf(
    req: &mut DaemonRunRequest,
    rx_fds: Vec<File>,
) -> Result<Vec<u8>, &'static str> {
    if !req.elf_bytes.is_empty() {
        if !rx_fds.is_empty() {
            drop(rx_fds);
            return Err("unexpected SCM_RIGHTS descriptors with inline ELF payload");
        }
        return Ok(std::mem::take(&mut req.elf_bytes));
    }
    if rx_fds.is_empty() {
        return Err(
            "missing ELF payload or SCM_RIGHTS ELF FD; server-side elf_path reads are disabled",
        );
    }
    if rx_fds.len() != 1 {
        drop(rx_fds);
        return Err("expected exactly one SCM_RIGHTS ELF descriptor");
    }
    let mut elf_file = rx_fds.into_iter().next().unwrap();
    let meta = elf_file
        .metadata()
        .map_err(|_| "failed to stat SCM_RIGHTS ELF descriptor")?;
    if !meta.is_file() {
        return Err("SCM_RIGHTS ELF descriptor must be a regular file");
    }
    if meta.len() > MAX_ELF_BYTES as u64 {
        return Err("SCM_RIGHTS ELF descriptor exceeds maximum size");
    }
    let mut buf = Vec::with_capacity((meta.len() as usize).min(64 * 1024));
    if elf_file.seek(SeekFrom::Start(0)).is_err()
        || (&mut elf_file)
            .take((MAX_ELF_BYTES as u64).saturating_add(1))
            .read_to_end(&mut buf)
            .is_err()
        || buf.len() > MAX_ELF_BYTES
    {
        return Err("failed to read SCM_RIGHTS ELF descriptor");
    }
    Ok(buf)
}

fn execute_worker_client(
    mut stream: UnixStream,
    warm_vm: &mut WarmVm,
    default_ram_size: u64,
) -> bool {
    let _ = stream.set_read_timeout(Some(CLIENT_IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(CLIENT_IO_TIMEOUT));

    let Ok((req_bytes, rx_fds)) = read_frame_with_fds(&mut stream) else {
        return true;
    };
    let mut req = match decode_request(&req_bytes) {
        Ok(r) => r,
        Err(msg) => {
            let _ = write_frame(&mut stream, &encode_err_response(&msg));
            let _ = stream.flush();
            return true;
        }
    };

    let elf_bytes: Vec<u8> = match extract_and_validate_elf(&mut req, rx_fds) {
        Ok(bytes) => bytes,
        Err(msg) => {
            let _ = write_frame(&mut stream, &encode_err_response(msg));
            let _ = stream.flush();
            return true;
        }
    };

    let mut cfg = if req.transparent_root {
        SandboxConfig::transparent()
    } else {
        SandboxConfig::new(req.root_dir.clone())
    };
    cfg.root_dir = req.root_dir;
    cfg.transparent_root = req.transparent_root;
    cfg.initial_cwd = req.initial_cwd;
    cfg.root_writable = req.root_writable;
    cfg.ro_binds = req.ro_binds;
    cfg.no_net = req.no_net;
    cfg.allow_vulkan_unsafe = req.allow_vulkan_unsafe;
    cfg.allow_audio = req.allow_audio;
    cfg.allow_wayland = req.allow_wayland;
    cfg.allow_dbus = req.allow_dbus;
    cfg.drop_caps = req.drop_caps;
    cfg.seccomp_vmm = req.seccomp_vmm;
    cfg.apply_initial_host_landlock = req.apply_initial_host_landlock;
    cfg.ram_size = req.ram_size;
    cfg.stdio = StdioMode::Capture;
    cfg.exe_path = Some(req.exe_path);
    cfg.timeout = req.timeout;
    // Per-request isolated `FuseBroker`: never shared across unrelated daemon clients.
    cfg.fuse_broker = Some(Arc::new(FuseBroker::new()));

    // Always run with a live full-TSYNC `HostPrivilegeRatchet::new()` inside this
    // isolated zygote worker process so dynamic guest privilege drops are enforced
    // in the host kernel even without `--seccomp-vmm`.
    let ratchet = HostPrivilegeRatchet::new();
    let ratchet_probe = ratchet.clone();

    let use_warm_vm = cfg.ram_size == default_ram_size;
    let run_result = if use_warm_vm {
        warm_vm.run_elf(&elf_bytes, &req.argv, &req.envp, &cfg, ratchet)
    } else {
        match WarmVm::new(cfg.ram_size, None) {
            Ok(mut custom_vm) => custom_vm.run_elf(&elf_bytes, &req.argv, &req.envp, &cfg, ratchet),
            Err(e) => Err(e),
        }
    };

    let mut tainted = !use_warm_vm
        || cfg.seccomp_vmm
        || cfg.apply_initial_host_landlock
        || cfg.drop_caps
        || matches!(
            run_result,
            Err(SandboxError::TimedOut | SandboxError::Kvm(_) | SandboxError::HostSecurity(_))
        );

    let snap = ratchet_probe.snapshot();
    if snap.no_new_privs
        || snap.landlock_domains_applied > 0
        || snap.seccomp_filters_applied > 0
        || snap.cap_drops_applied > 0
        || !snap.events.is_empty()
    {
        tainted = true;
    }

    let resp_frame = match run_result {
        Ok(report) => encode_ok_response(&DaemonRunResponse {
            exit_code: report.exit_code,
            setup_duration: report.setup_duration,
            exec_duration: report.exec_duration,
            total_syscalls: report.stats.total_syscalls,
            total_denied: report.stats.total_denied(),
            stdout: report.captured_stdout,
            stderr: report.captured_stderr,
        }),
        Err(e) => encode_err_response(&e.to_string()),
    };

    // CRITICAL FOR <1 ms ONE-SHOT LATENCY:
    // Flush the response and close the client stream BEFORE resetting `warm_vm`
    // or exiting a tainted worker!
    let _ = write_frame(&mut stream, &resp_frame);
    let _ = stream.flush();
    drop(stream);

    if tainted {
        return false;
    }
    warm_vm.reset_now().is_ok()
}

// ============================================================================
// Zero-dependency compact binary protocol codec
// ============================================================================

fn write_frame_with_fd(stream: &mut UnixStream, payload: &[u8], fd: i32) -> io::Result<()> {
    let mut hdr = [0u8; 8];
    hdr[0..4].copy_from_slice(&FRAME_MAGIC);
    hdr[4..8].copy_from_slice(&(payload.len() as u32).to_le_bytes());

    let sent = hypercage_sys::unix_sendmsg_fds(stream.as_raw_fd(), &hdr, &[fd], 0)
        .map_err(io::Error::from_raw_os_error)?;
    if sent == 0 {
        return Err(io::Error::from(io::ErrorKind::WriteZero));
    }
    if sent < hdr.len() {
        stream.write_all(&hdr[sent..])?;
    }
    stream.write_all(payload)
}

fn read_exact_bounded(r: &mut impl Read, len: usize) -> io::Result<Vec<u8>> {
    const CHUNK_BYTES: usize = 64 * 1024;
    let mut buf = Vec::with_capacity(len.min(CHUNK_BYTES));
    let mut chunk = [0u8; CHUNK_BYTES];
    let mut remaining = len;
    while remaining > 0 {
        let to_read = remaining.min(chunk.len());
        let n = r.read(&mut chunk[..to_read])?;
        if n == 0 {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
        }
        buf.extend_from_slice(&chunk[..n]);
        remaining -= n;
    }
    Ok(buf)
}

fn read_frame_with_fds(stream: &mut UnixStream) -> io::Result<(Vec<u8>, Vec<File>)> {
    let mut hdr = [0u8; 8];
    let mut fds = Vec::new();
    let mut off = 0usize;
    while off < hdr.len() {
        let (n, trunc, rx_fds, _cred) =
            hypercage_sys::unix_recvmsg_ancillary(stream.as_raw_fd(), &mut hdr[off..], 0)
                .map_err(io::Error::from_raw_os_error)?;
        if trunc {
            drop(rx_fds);
            drop(fds);
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ancillary control data truncated",
            ));
        }
        if n == 0 {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
        }
        if fds.len().saturating_add(rx_fds.len()) > MAX_DAEMON_RX_FDS {
            drop(rx_fds);
            drop(fds);
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "too many SCM_RIGHTS descriptors",
            ));
        }
        fds.extend(rx_fds);
        off += n;
    }
    if hdr[0..4] != FRAME_MAGIC {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "bad daemon magic"));
    }
    let len = u32::from_le_bytes(hdr[4..8].try_into().unwrap()) as usize;
    if len > MAX_FRAME_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "daemon frame too large",
        ));
    }
    let buf = read_exact_bounded(stream, len)?;
    Ok((buf, fds))
}

fn write_frame(w: &mut impl Write, payload: &[u8]) -> io::Result<()> {
    let mut buf = Vec::with_capacity(8 + payload.len());
    buf.extend_from_slice(&FRAME_MAGIC);
    buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    buf.extend_from_slice(payload);
    w.write_all(&buf)
}

fn read_frame(r: &mut impl Read) -> io::Result<Vec<u8>> {
    let mut hdr = [0u8; 8];
    r.read_exact(&mut hdr)?;
    if hdr[0..4] != FRAME_MAGIC {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "bad daemon magic"));
    }
    let len = u32::from_le_bytes(hdr[4..8].try_into().unwrap()) as usize;
    if len > MAX_FRAME_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "daemon frame too large",
        ));
    }
    read_exact_bounded(r, len)
}

fn push_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn push_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn push_bytes(out: &mut Vec<u8>, b: &[u8]) {
    push_u32(out, b.len() as u32);
    out.extend_from_slice(b);
}

fn push_str(out: &mut Vec<u8>, s: &str) {
    push_bytes(out, s.as_bytes());
}

fn push_str_vec(out: &mut Vec<u8>, list: &[String]) {
    push_u32(out, list.len() as u32);
    for s in list {
        push_str(out, s);
    }
}

struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn read_u8(&mut self) -> Result<u8, String> {
        let b = *self.buf.get(self.pos).ok_or("truncated u8")?;
        self.pos += 1;
        Ok(b)
    }

    fn read_u32(&mut self) -> Result<u32, String> {
        let end = self.pos.checked_add(4).ok_or("overflow")?;
        let s = self.buf.get(self.pos..end).ok_or("truncated u32")?;
        self.pos = end;
        Ok(u32::from_le_bytes(s.try_into().unwrap()))
    }

    fn read_i32(&mut self) -> Result<i32, String> {
        Ok(self.read_u32()? as i32)
    }

    fn read_u64(&mut self) -> Result<u64, String> {
        let end = self.pos.checked_add(8).ok_or("overflow")?;
        let s = self.buf.get(self.pos..end).ok_or("truncated u64")?;
        self.pos = end;
        Ok(u64::from_le_bytes(s.try_into().unwrap()))
    }

    fn read_bytes(&mut self) -> Result<Vec<u8>, String> {
        let len = self.read_u32()? as usize;
        let end = self.pos.checked_add(len).ok_or("overflow")?;
        let s = self.buf.get(self.pos..end).ok_or("truncated bytes")?;
        self.pos = end;
        Ok(s.to_vec())
    }

    fn read_str(&mut self) -> Result<String, String> {
        let bytes = self.read_bytes()?;
        String::from_utf8(bytes).map_err(|_| "invalid utf-8".to_string())
    }

    fn read_str_vec(&mut self) -> Result<Vec<String>, String> {
        let n = self.read_u32()? as usize;
        let mut out = Vec::with_capacity(n.min(1024));
        for _ in 0..n {
            out.push(self.read_str()?);
        }
        Ok(out)
    }
}

fn encode_request(req: &DaemonRunRequest) -> Vec<u8> {
    let mut out = Vec::with_capacity(512 + req.elf_bytes.len());
    let mut flags = 0u32;
    if req.transparent_root {
        flags |= 1 << 0;
    }
    if req.root_writable {
        flags |= 1 << 1;
    }
    if req.no_net {
        flags |= 1 << 2;
    }
    if req.allow_vulkan_unsafe {
        flags |= 1 << 3;
    }
    if req.seccomp_vmm {
        flags |= 1 << 4;
    }
    if req.apply_initial_host_landlock {
        flags |= 1 << 5;
    }
    if req.allow_audio {
        flags |= 1 << 6;
    }
    if req.allow_wayland {
        flags |= 1 << 7;
    }
    if req.allow_dbus {
        flags |= 1 << 8;
    }
    if req.drop_caps {
        flags |= 1 << 9;
    }
    if req.timeout.is_some() {
        flags |= 1 << 10;
    }
    push_u32(&mut out, flags);
    push_u64(&mut out, req.ram_size);
    push_str(&mut out, &req.root_dir.to_string_lossy());
    push_str(&mut out, &req.initial_cwd.to_string_lossy());
    push_str(&mut out, &req.exe_path);
    push_str(
        &mut out,
        req.elf_path
            .as_ref()
            .map(|p| p.to_string_lossy())
            .as_deref()
            .unwrap_or(""),
    );
    push_u32(&mut out, req.ro_binds.len() as u32);
    for b in &req.ro_binds {
        push_str(&mut out, &b.host_path.to_string_lossy());
        push_str(&mut out, &b.guest_path.to_string_lossy());
    }
    push_str_vec(&mut out, &req.argv);
    push_str_vec(&mut out, &req.envp);
    push_bytes(&mut out, &req.elf_bytes);
    if let Some(t) = req.timeout {
        push_u64(&mut out, t.as_nanos().min(u64::MAX as u128) as u64);
    }
    out
}

fn decode_request(buf: &[u8]) -> Result<DaemonRunRequest, String> {
    let mut c = Cursor::new(buf);
    let flags = c.read_u32()?;
    let ram_size = c.read_u64()?;
    let root_dir = PathBuf::from(c.read_str()?);
    let initial_cwd = PathBuf::from(c.read_str()?);
    let exe_path = c.read_str()?;
    let elf_path_str = c.read_str()?;
    let elf_path = if elf_path_str.is_empty() {
        None
    } else {
        Some(PathBuf::from(elf_path_str))
    };
    let n_binds = c.read_u32()? as usize;
    let mut ro_binds = Vec::with_capacity(n_binds.min(256));
    for _ in 0..n_binds {
        let host_path = PathBuf::from(c.read_str()?);
        let guest_path = PathBuf::from(c.read_str()?);
        ro_binds.push(MountSpec {
            host_path,
            guest_path,
        });
    }
    let argv = c.read_str_vec()?;
    let envp = c.read_str_vec()?;
    let elf_bytes = c.read_bytes()?;
    let timeout = if (flags & (1 << 10)) != 0 {
        Some(Duration::from_nanos(c.read_u64()?))
    } else {
        None
    };
    Ok(DaemonRunRequest {
        root_dir,
        transparent_root: (flags & (1 << 0)) != 0,
        initial_cwd,
        root_writable: (flags & (1 << 1)) != 0,
        ro_binds,
        no_net: (flags & (1 << 2)) != 0,
        allow_vulkan_unsafe: (flags & (1 << 3)) != 0,
        allow_audio: (flags & (1 << 6)) != 0,
        allow_wayland: (flags & (1 << 7)) != 0,
        allow_dbus: (flags & (1 << 8)) != 0,
        drop_caps: (flags & (1 << 9)) != 0,
        seccomp_vmm: (flags & (1 << 4)) != 0,
        apply_initial_host_landlock: (flags & (1 << 5)) != 0,
        ram_size,
        exe_path,
        elf_path,
        elf_bytes,
        argv,
        envp,
        timeout,
    })
}

fn encode_ok_response(resp: &DaemonRunResponse) -> Vec<u8> {
    let mut out = Vec::with_capacity(64 + resp.stdout.len() + resp.stderr.len());
    out.push(0);
    push_u32(&mut out, resp.exit_code as u32);
    push_u64(&mut out, resp.setup_duration.as_nanos() as u64);
    push_u64(&mut out, resp.exec_duration.as_nanos() as u64);
    push_u64(&mut out, resp.total_syscalls);
    push_u64(&mut out, resp.total_denied);
    push_bytes(&mut out, &resp.stdout);
    push_bytes(&mut out, &resp.stderr);
    out
}

fn encode_err_response(msg: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + msg.len());
    out.push(1);
    push_str(&mut out, msg);
    out
}

fn decode_response(buf: &[u8]) -> Result<DaemonRunResponse, SandboxError> {
    let mut c = Cursor::new(buf);
    let status = c
        .read_u8()
        .map_err(|e| SandboxError::Io(io::Error::new(io::ErrorKind::InvalidData, e)))?;
    if status != 0 {
        let msg = c
            .read_str()
            .unwrap_or_else(|_| "unknown daemon error".to_string());
        return Err(SandboxError::Io(io::Error::other(msg)));
    }
    let exit_code = c
        .read_i32()
        .map_err(|e| SandboxError::Io(io::Error::new(io::ErrorKind::InvalidData, e)))?;
    let setup_ns = c
        .read_u64()
        .map_err(|e| SandboxError::Io(io::Error::new(io::ErrorKind::InvalidData, e)))?;
    let exec_ns = c
        .read_u64()
        .map_err(|e| SandboxError::Io(io::Error::new(io::ErrorKind::InvalidData, e)))?;
    let total_syscalls = c
        .read_u64()
        .map_err(|e| SandboxError::Io(io::Error::new(io::ErrorKind::InvalidData, e)))?;
    let total_denied = c
        .read_u64()
        .map_err(|e| SandboxError::Io(io::Error::new(io::ErrorKind::InvalidData, e)))?;
    let stdout = c
        .read_bytes()
        .map_err(|e| SandboxError::Io(io::Error::new(io::ErrorKind::InvalidData, e)))?;
    let stderr = c
        .read_bytes()
        .map_err(|e| SandboxError::Io(io::Error::new(io::ErrorKind::InvalidData, e)))?;
    Ok(DaemonRunResponse {
        exit_code,
        setup_duration: Duration::from_nanos(setup_ns),
        exec_duration: Duration::from_nanos(exec_ns),
        total_syscalls,
        total_denied,
        stdout,
        stderr,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_req(inline_elf: Vec<u8>) -> DaemonRunRequest {
        DaemonRunRequest {
            root_dir: PathBuf::from("/"),
            transparent_root: true,
            initial_cwd: PathBuf::from("/"),
            root_writable: false,
            ro_binds: Vec::new(),
            no_net: true,
            allow_vulkan_unsafe: false,
            allow_audio: false,
            allow_wayland: false,
            allow_dbus: false,
            drop_caps: false,
            seccomp_vmm: false,
            apply_initial_host_landlock: false,
            ram_size: 64 * 1024 * 1024,
            exe_path: "/bin/test".to_string(),
            elf_path: None,
            elf_bytes: inline_elf,
            argv: vec!["/bin/test".to_string()],
            envp: Vec::new(),
            timeout: None,
        }
    }

    #[test]
    fn extract_and_validate_elf_rejects_dev_zero_dirs_and_extra_fds() {
        let tmp_path = std::env::temp_dir().join(format!(
            "hc_daemon_elf_val_{}.bin",
            std::process::id()
        ));
        std::fs::write(&tmp_path, b"\x7fELF_SAMPLE").unwrap();

        // 1. /dev/zero (seekable character device) must be rejected BEFORE reading a byte.
        let dev_zero = File::open("/dev/zero").expect("open /dev/zero");
        let mut req_zero = sample_req(Vec::new());
        let err_zero = extract_and_validate_elf(&mut req_zero, vec![dev_zero]).unwrap_err();
        assert!(
            err_zero.contains("regular file"),
            "unexpected error for /dev/zero: {err_zero}"
        );

        // 2. Directory FD must be rejected.
        let dir_fd = File::open("/tmp").expect("open /tmp");
        let mut req_dir = sample_req(Vec::new());
        assert!(extract_and_validate_elf(&mut req_dir, vec![dir_fd]).is_err());

        // 3. Multiple SCM_RIGHTS FDs must be rejected.
        let f1 = File::open(&tmp_path).unwrap();
        let f2 = File::open(&tmp_path).unwrap();
        let mut req_multi = sample_req(Vec::new());
        assert!(extract_and_validate_elf(&mut req_multi, vec![f1, f2]).is_err());

        // 4. Inline ELF + any SCM_RIGHTS FD must be rejected.
        let f3 = File::open(&tmp_path).unwrap();
        let mut req_inline_plus_fd = sample_req(b"\x7fELF".to_vec());
        assert!(extract_and_validate_elf(&mut req_inline_plus_fd, vec![f3]).is_err());

        // 5. Valid single regular-file FD succeeds.
        let f4 = File::open(&tmp_path).unwrap();
        let mut req_ok = sample_req(Vec::new());
        let bytes = extract_and_validate_elf(&mut req_ok, vec![f4]).unwrap();
        assert_eq!(bytes, b"\x7fELF_SAMPLE");

        // 6. Valid inline ELF with zero FDs succeeds.
        let mut req_inline = sample_req(b"\x7fELF_INLINE".to_vec());
        let inline_bytes = extract_and_validate_elf(&mut req_inline, Vec::new()).unwrap();
        assert_eq!(inline_bytes, b"\x7fELF_INLINE");

        let _ = std::fs::remove_file(&tmp_path);
    }

    #[test]
    fn read_frame_with_fds_avoids_eager_128mib_alloc_on_unbacked_header() {
        let (mut tx, mut rx) = UnixStream::pair().expect("unix pair");
        let sender = thread::spawn(move || {
            let mut hdr = [0u8; 8];
            hdr[0..4].copy_from_slice(&FRAME_MAGIC);
            // Claim full 128 MiB payload, send 16 bytes, then close immediately.
            hdr[4..8].copy_from_slice(&(MAX_FRAME_LEN as u32).to_le_bytes());
            tx.write_all(&hdr).unwrap();
            tx.write_all(&[0x42u8; 16]).unwrap();
        });
        let err = read_frame_with_fds(&mut rx).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
        sender.join().unwrap();
    }
}
