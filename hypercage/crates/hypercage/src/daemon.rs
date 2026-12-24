//! Local `hypercaged` warm-VM pool daemon and asynchronous `vm_fd` reaper.
//!
//! Eliminates both cold KVM VM creation latency AND the ~18 ms Linux KVM
//! `kvm_destroy_vm()` / `synchronize_srcu()` teardown stall on one-shot CLI
//! invocations by:
//! 1. Keeping pre-warmed `WarmVm` instances ready in a pool (`WarmVmPool`).
//! 2. Sending responses back to the CLI client BEFORE resetting/reaping the VM.
//! 3. Performing any `KvmVm` destruction asynchronously on a dedicated `VmReaper`
//!    background thread.

use std::io::{self, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use hypercage_abi::ratchet::NoopPrivilegeRatchet;
use hypercage_kernel::{MountSpec, StdioMode};

use crate::{SandboxConfig, SandboxError, WarmVm};

const FRAME_MAGIC: [u8; 4] = *b"HCD1";
const MAX_FRAME_LEN: usize = 128 * 1024 * 1024;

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

/// Default Unix domain socket path for `hypercage daemon` / `hypercage run --daemon`.
pub fn default_daemon_socket_path() -> PathBuf {
    if let Ok(dir) = std::env::var("XDG_RUNTIME_DIR") {
        let p = PathBuf::from(dir);
        if p.is_dir() {
            return p.join("hypercaged.sock");
        }
    }
    std::env::temp_dir().join("hypercaged.sock")
}

/// Asynchronous background reaper thread that absorbs `kvm_destroy_vm()` /
/// `synchronize_srcu()` teardown latency off the hot request path.
pub struct VmReaper {
    tx: Option<mpsc::Sender<WarmVm>>,
    handle: Option<JoinHandle<()>>,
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
            tx: Some(tx),
            handle,
        }
    }

    /// Hand a discarded `WarmVm` to the background reaper thread without blocking.
    pub fn reap(&self, vm: WarmVm) {
        if let Some(ref tx) = self.tx {
            let _ = tx.send(vm);
        }
    }
}

impl Drop for VmReaper {
    fn drop(&mut self) {
        self.tx.take();
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

struct PoolInner {
    vms: Mutex<Vec<WarmVm>>,
    cvar: Condvar,
    target_size: usize,
    default_ram_size: u64,
    shutdown: AtomicBool,
}

/// Pool of pre-warmed `WarmVm` instances with background replenishment and async reaping.
pub struct WarmVmPool {
    inner: Arc<PoolInner>,
    reaper: Arc<VmReaper>,
    replenisher: Option<JoinHandle<()>>,
}

impl WarmVmPool {
    pub fn new(pool_size: usize, default_ram_size: u64) -> Result<Self, SandboxError> {
        let target = pool_size.max(1);
        let mut initial = Vec::with_capacity(target);
        for _ in 0..target {
            initial.push(WarmVm::new(default_ram_size, None)?);
        }
        let inner = Arc::new(PoolInner {
            vms: Mutex::new(initial),
            cvar: Condvar::new(),
            target_size: target,
            default_ram_size,
            shutdown: AtomicBool::new(false),
        });
        let reaper = Arc::new(VmReaper::new());
        let bg = Arc::clone(&inner);
        let replenisher = thread::Builder::new()
            .name("hypercaged-pool".to_string())
            .spawn(move || loop {
                let need_one = {
                    let mut guard = bg.vms.lock().unwrap();
                    while !bg.shutdown.load(Ordering::Acquire) && guard.len() >= bg.target_size {
                        guard = bg.cvar.wait(guard).unwrap();
                    }
                    if bg.shutdown.load(Ordering::Acquire) {
                        break;
                    }
                    guard.len() < bg.target_size
                };
                if need_one {
                    if let Ok(vm) = WarmVm::new(bg.default_ram_size, None) {
                        let mut guard = bg.vms.lock().unwrap();
                        if !bg.shutdown.load(Ordering::Acquire) && guard.len() < bg.target_size {
                            guard.push(vm);
                        }
                    } else {
                        thread::sleep(Duration::from_millis(5));
                    }
                }
            })
            .ok();
        Ok(Self {
            inner,
            reaper,
            replenisher,
        })
    }

    /// Acquire a pre-warmed `WarmVm` matching `ram_size` in sub-microsecond time if available.
    pub fn acquire(&self, ram_size: u64) -> Result<WarmVm, SandboxError> {
        if ram_size == self.inner.default_ram_size {
            let popped = {
                let mut guard = self.inner.vms.lock().unwrap();
                guard.pop()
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
        if ram_size != self.inner.default_ram_size || self.inner.shutdown.load(Ordering::Acquire) {
            self.reaper.reap(vm);
            return;
        }
        if vm.reset_now().is_err() {
            self.reaper.reap(vm);
            return;
        }
        let mut guard = self.inner.vms.lock().unwrap();
        if guard.len() < self.inner.target_size && !self.inner.shutdown.load(Ordering::Acquire) {
            guard.push(vm);
        } else {
            drop(guard);
            self.reaper.reap(vm);
        }
    }

    /// Number of currently ready pre-warmed VMs in the pool.
    pub fn available(&self) -> usize {
        self.inner.vms.lock().unwrap().len()
    }
}

impl Drop for WarmVmPool {
    fn drop(&mut self) {
        self.inner.shutdown.store(true, Ordering::Release);
        self.inner.cvar.notify_all();
        if let Some(h) = self.replenisher.take() {
            let _ = h.join();
        }
        let leftover: Vec<WarmVm> = {
            let mut guard = self.inner.vms.lock().unwrap();
            std::mem::take(&mut *guard)
        };
        for vm in leftover {
            self.reaper.reap(vm);
        }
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

/// Running background `hypercaged` Unix-socket daemon handle.
pub struct HyperCageDaemon {
    socket_path: PathBuf,
    shutdown: Arc<AtomicBool>,
    accept_thread: Option<JoinHandle<()>>,
}

impl HyperCageDaemon {
    /// Start a background `hypercaged` daemon listening on `config.socket_path`
    /// with a pre-warmed `WarmVmPool` and async `VmReaper`.
    pub fn start(config: DaemonConfig) -> Result<Self, SandboxError> {
        let _ = std::fs::remove_file(&config.socket_path);
        let listener = UnixListener::bind(&config.socket_path)?;
        let pool = Arc::new(WarmVmPool::new(config.pool_size, config.default_ram_size)?);
        let shutdown = Arc::new(AtomicBool::new(false));
        let shutdown_bg = Arc::clone(&shutdown);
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
                        break;
                    }
                    handle_client_connection(stream, &pool);
                }
                let _ = std::fs::remove_file(&sock_bg);
            })?;

        Ok(Self {
            socket_path: config.socket_path,
            shutdown,
            accept_thread: Some(accept_thread),
        })
    }

    /// Run `hypercaged` in the foreground (used by `hypercage daemon`).
    pub fn run_foreground(config: DaemonConfig) -> Result<(), SandboxError> {
        let _ = std::fs::remove_file(&config.socket_path);
        let listener = UnixListener::bind(&config.socket_path)?;
        let pool = Arc::new(WarmVmPool::new(config.pool_size, config.default_ram_size)?);
        eprintln!(
            "[hypercaged] listening on {} (pool_size={}, ram_mb={})",
            config.socket_path.display(),
            config.pool_size,
            config.default_ram_size / (1024 * 1024)
        );
        for stream in listener.incoming().flatten() {
            handle_client_connection(stream, &pool);
        }
        Ok(())
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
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
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

/// Client for sending one-shot execution requests to a running `hypercaged` daemon.
pub struct DaemonClient;

impl DaemonClient {
    pub fn run(socket_path: &Path, req: &DaemonRunRequest) -> Result<DaemonRunResponse, SandboxError> {
        let mut stream = UnixStream::connect(socket_path)?;
        let payload = encode_request(req);
        write_frame(&mut stream, &payload)?;
        stream.flush()?;

        let resp_bytes = read_frame(&mut stream)?;
        decode_response(&resp_bytes)
    }
}

fn handle_client_connection(mut stream: UnixStream, pool: &Arc<WarmVmPool>) {
    let Ok(req_bytes) = read_frame(&mut stream) else {
        return;
    };
    let req = match decode_request(&req_bytes) {
        Ok(r) => r,
        Err(msg) => {
            let _ = write_frame(&mut stream, &encode_err_response(&msg));
            return;
        }
    };

    let t_total = Instant::now();
    let elf_bytes = if !req.elf_bytes.is_empty() {
        req.elf_bytes
    } else if let Some(ref path) = req.elf_path {
        match std::fs::read(path) {
            Ok(b) => b,
            Err(e) => {
                let _ = write_frame(
                    &mut stream,
                    &encode_err_response(&format!("failed to read '{}': {e}", path.display())),
                );
                return;
            }
        }
    } else {
        let _ = write_frame(&mut stream, &encode_err_response("missing ELF payload"));
        return;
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

    let mut warm_vm = Some(match pool.acquire(cfg.ram_size) {
        Ok(v) => v,
        Err(e) => {
            let _ = write_frame(&mut stream, &encode_err_response(&e.to_string()));
            return;
        }
    });

    // Execute directly on the warm VM. If outer host seccomp/Landlock was requested,
    // run on an isolated worker thread so irrevocable Linux per-thread LSM/seccomp
    // filters never confine the daemon's own accept/pool threads.
    let run_result = if cfg.seccomp_vmm || cfg.apply_initial_host_landlock {
        let argv = req.argv;
        let envp = req.envp;
        let cfg_clone = cfg.clone();
        let mut moved_vm = warm_vm.take().unwrap();
        let (tx, rx) = mpsc::channel();
        let spawn_res = thread::Builder::new()
            .name("hypercaged-confined-exec".to_string())
            .spawn(move || {
                let mut ratchet = hypercage_host_security::HostPrivilegeRatchet::new();
                if cfg_clone.seccomp_vmm {
                    if let Err(e) = ratchet.harden_vmm_baseline() {
                        let _ = tx.send((moved_vm, Err(SandboxError::HostSecurity(e))));
                        return;
                    }
                }
                let r = moved_vm.run_elf(&elf_bytes, &argv, &envp, &cfg_clone, ratchet);
                let _ = tx.send((moved_vm, r));
            });
        match spawn_res {
            Ok(h) => {
                let (returned_vm, res) = rx.recv().unwrap_or_else(|_| {
                    panic!("confined daemon worker channel closed unexpectedly")
                });
                let _ = h.join();
                warm_vm = Some(returned_vm);
                res
            }
            Err(e) => Err(SandboxError::Io(e)),
        }
    } else {
        warm_vm.as_mut().unwrap().run_elf(
            &elf_bytes,
            &req.argv,
            &req.envp,
            &cfg,
            NoopPrivilegeRatchet::default(),
        )
    };

    let resp_frame = match run_result {
        Ok(report) => {
            let _ = t_total;
            encode_ok_response(&DaemonRunResponse {
                exit_code: report.exit_code,
                setup_duration: report.setup_duration,
                exec_duration: report.exec_duration,
                total_syscalls: report.stats.total_syscalls,
                total_denied: report.stats.total_denied(),
                stdout: report.captured_stdout,
                stderr: report.captured_stderr,
            })
        }
        Err(e) => encode_err_response(&e.to_string()),
    };

    // CRITICAL FOR <1 ms ONE-SHOT LATENCY:
    // Flush the response and close the client stream BEFORE resetting or reaping `warm_vm`!
    let _ = write_frame(&mut stream, &resp_frame);
    let _ = stream.flush();
    drop(stream);

    // Reset and return to pool (or reap asynchronously off-thread).
    if let Some(vm) = warm_vm {
        let pool_clone = Arc::clone(pool);
        let ram_size = cfg.ram_size;
        pool_clone.release(vm, ram_size);
    }
}

// ============================================================================
// Zero-dependency compact binary protocol codec
// ============================================================================

fn write_frame(w: &mut impl Write, payload: &[u8]) -> io::Result<()> {
    let mut hdr = [0u8; 8];
    hdr[0..4].copy_from_slice(&FRAME_MAGIC);
    hdr[4..8].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    w.write_all(&hdr)?;
    w.write_all(payload)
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
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)?;
    Ok(buf)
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
