#![forbid(unsafe_code)]

//! Live `/dev/kvm` Phase 7 regression & stress suite:
//! 1. FUSE 7.48 `FUSE_OPEN_ATOMIC` `-ENOSYS` latch + transparent fallback & `FUSE_STATFS`
//!    end-to-end through `FuseBroker` inside a live `/dev/kvm` guest.
//! 2. Unmodified Node.js 26 with full V8 JIT enabled (NO `--jitless`), WebAssembly JIT,
//!    `Buffer`/`TypedArray`, `crypto`, `zlib`, `fs.promises`, `EventEmitter`, timers, and
//!    `worker_threads::Worker` on a peer KVM vCPU (100% Hardware W^X Page-Flipping).
//! 3. Live `/dev/kvm` `SIGSEGV` guard-page trap handler verifying `ucontext_t` (`cr2`/`err`/`trapno`),
//!    `siginfo_t.si_addr`, `sigaltstack` (`SA_ONSTACK`), `MADV_DONTNEED` zeroing, and `pkey_alloc -> -ENOSYS`.
//! 4. Unmodified `rustc` compiling & linking a multi-module Rust binary with `std` inside `/dev/kvm`
//!    and executing the compiled ELF natively inside `/dev/kvm`.
//! 5. Concurrent multi-subsystem stress: `io_uring` `SQPOLL` + `VirtNetNs` monotonic firewall
//!    tightening + `FUSE` 7.48 concurrent `-ENOSYS` `open_atomic` latch & `statfs` stress.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use hypercage::hypercage_fuse::abi::{
    FuseAttr, FuseAttrOut, FuseEntryOut, FuseInitOut, FuseKstatfs, FuseOpcode, FuseOpenOut,
    FuseOutHeader, FuseStatfsOut, FuseWriteOut, FUSE_KERNEL_MINOR_VERSION, FUSE_KERNEL_VERSION,
};
use hypercage::hypercage_fuse::cache::FuseCache;
use hypercage::hypercage_fuse::transport::FuseTransport;
use hypercage::hypercage_fuse::vfs::{FuseVfs, O_CREAT};
use hypercage::hypercage_fuse::FuseBroker;
use hypercage::hypercage_net::{
    DenyHostGateway, FirewallPolicy, SockDomain, SockType, VirtSocketRouter, VirtSwitch,
    INITIAL_NET_NS_ID,
};
use hypercage::hypercage_uring::{
    AtomicRingMemory, IoUringEngine, IoUringParams, IoUringSqe, PollSource, RingMemory,
    UringBackend, IORING_ENTER_GETEVENTS, IORING_OFF_CQ_RING, IORING_OFF_SQES, IORING_OFF_SQ_RING,
    IORING_OP_NOP, IORING_OP_POLL_ADD, IORING_OP_TIMEOUT, IORING_SETUP_SQPOLL, IOSQE_IO_LINK,
};
use hypercage::{
    run_elf_with_ratchet, KernelHostGateway, RunReport, SandboxConfig, VirtNetContext,
};
use hypercage_abi::ratchet::NoopPrivilegeRatchet;
use hypercage_abi::syscall::syscall_name;
use hypercage_kernel::StdioMode;

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let uniq = format!(
            "hypercage_p7_{tag}_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let path = std::env::temp_dir().join(uniq);
        std::fs::create_dir_all(&path).unwrap();
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn find_in_path(name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let cand = dir.join(name);
        if cand.is_file() {
            return Some(cand);
        }
    }
    None
}

fn find_nix_store_bin(substr: &str, bin_name: &str) -> Option<PathBuf> {
    if let Some(p) = find_in_path(bin_name) {
        return Some(p);
    }
    let Ok(entries) = std::fs::read_dir("/nix/store") else {
        return None;
    };
    let mut matches: Vec<PathBuf> = entries
        .flatten()
        .filter_map(|e| {
            let fname = e.file_name();
            let s = fname.to_string_lossy();
            if s.contains(substr)
                && !s.ends_with(".drv")
                && !s.contains("-env")
                && !s.contains("-source")
            {
                let cand = e.path().join("bin").join(bin_name);
                if cand.is_file() {
                    return Some(cand);
                }
            }
            None
        })
        .collect();
    matches.sort();
    matches.into_iter().next()
}

fn find_node() -> PathBuf {
    find_in_path("node")
        .or_else(|| find_nix_store_bin("-nodejs-", "node"))
        .expect("node binary not found in PATH or /nix/store")
}

fn find_rustc() -> PathBuf {
    find_in_path("rustc")
        .or_else(|| find_nix_store_bin("-rust-default-", "rustc"))
        .expect("rustc binary not found in PATH or /nix/store")
}

fn find_python3() -> PathBuf {
    let preferred = PathBuf::from(
        "/nix/store/0r6k8xa2kgqyp3r4v2w7yrb80ma2iawm-python3-3.13.12/bin/python3",
    );
    if preferred.is_file() {
        return preferred;
    }
    find_nix_store_bin("-python3-3.13", "python3")
        .or_else(|| find_nix_store_bin("-python3-", "python3"))
        .expect("python3 binary not found in PATH or /nix/store")
}

fn find_gcc() -> PathBuf {
    find_in_path("gcc")
        .or_else(|| find_in_path("cc"))
        .or_else(|| find_nix_store_bin("-gcc-wrapper-", "gcc"))
        .expect("gcc binary not found in PATH or /nix/store")
}

fn format_denied(rep: &RunReport) -> String {
    let mut items: Vec<String> = rep
        .stats
        .denied_syscalls
        .iter()
        .map(|(&nr, &cnt)| format!("{}({nr})={cnt}", syscall_name(nr)))
        .collect();
    items.sort();
    items.join(", ")
}

fn run_bin_in_kvm_with_cfg(
    bin_path: &Path,
    args: &[&str],
    cwd: &Path,
    extra_env: &[(&str, &str)],
    mut cfg: SandboxConfig,
) -> RunReport {
    let canonical = std::fs::canonicalize(bin_path).unwrap_or_else(|_| bin_path.to_path_buf());
    let elf_bytes = std::fs::read(&canonical).expect("read ELF binary");

    cfg.initial_cwd = cwd.to_path_buf();
    cfg.stdio = StdioMode::Capture;
    cfg.exe_path = Some(canonical.to_string_lossy().into_owned());

    let mut envp: Vec<String> = vec![
        format!(
            "PATH={}",
            std::env::var("PATH")
                .unwrap_or_else(|_| "/run/current-system/sw/bin:/bin:/usr/bin".to_string())
        ),
        format!("HOME={}", cwd.display()),
        format!("TMPDIR={}", cwd.display()),
        "LC_ALL=C".to_string(),
        "LANG=C".to_string(),
    ];
    for (k, v) in extra_env {
        envp.push(format!("{k}={v}"));
    }

    let mut argv = vec![canonical.to_string_lossy().into_owned()];
    for a in args {
        argv.push((*a).to_string());
    }

    run_elf_with_ratchet(&elf_bytes, &argv, &envp, &cfg, NoopPrivilegeRatchet::default())
        .unwrap_or_else(|e| panic!("KVM execution of {} failed: {e}", canonical.display()))
}

struct FuseSrvState {
    next_ino: u64,
    files: HashMap<String, (u64, Vec<u8>)>,
    open_atomic_reqs: usize,
    statfs_reqs: usize,
}

fn spawn_enosys_open_atomic_fuse_daemon(
    transport: Arc<FuseTransport>,
    stop: Arc<AtomicBool>,
) -> (Arc<Mutex<FuseSrvState>>, thread::JoinHandle<()>) {
    let state = Arc::new(Mutex::new(FuseSrvState {
        next_ino: 2,
        files: HashMap::new(),
        open_atomic_reqs: 0,
        statfs_reqs: 0,
    }));
    let st_srv = Arc::clone(&state);
    let handle = thread::spawn(move || {
        while !stop.load(Ordering::Acquire) {
            let Ok(req) = transport.dev_read_vec() else {
                break;
            };
            if req.len() < 40 {
                continue;
            }
            let opcode = u32::from_le_bytes(req[4..8].try_into().unwrap());
            let unique = u64::from_le_bytes(req[8..16].try_into().unwrap());
            let nodeid = u64::from_le_bytes(req[16..24].try_into().unwrap());
            let body = &req[40..];

            let mut payload = Vec::new();
            let mut err: i32 = 0;

            if opcode == FuseOpcode::Init as u32 {
                FuseInitOut {
                    major: FUSE_KERNEL_VERSION,
                    minor: FUSE_KERNEL_MINOR_VERSION, // 48 -> enables open_atomic initially
                    max_readahead: 131072,
                    flags: 0,
                    max_background: 16,
                    congestion_threshold: 12,
                    max_write: 131072,
                    time_gran: 1,
                    max_pages: 32,
                    map_alignment: 0,
                    flags2: 0,
                    max_stack_depth: 2,
                    request_timeout: 0,
                    unused: [0; 11],
                }
                .encode_into(&mut payload);
            } else if opcode == FuseOpcode::OpenAtomic as u32 {
                // Intentionally return -ENOSYS to exercise FuseVfs open_atomic_disabled latch!
                st_srv.lock().unwrap().open_atomic_reqs += 1;
                err = -38; // -ENOSYS
            } else if opcode == FuseOpcode::Statfs as u32 {
                st_srv.lock().unwrap().statfs_reqs += 1;
                FuseStatfsOut {
                    st: FuseKstatfs {
                        blocks: 8192,
                        bfree: 4096,
                        bavail: 3072,
                        files: 5000,
                        ffree: 4500,
                        bsize: 4096,
                        namelen: 255,
                        frsize: 4096,
                        padding: 0,
                        spare: [0; 6],
                    },
                }
                .encode_into(&mut payload);
            } else if opcode == FuseOpcode::Lookup as u32 {
                let name = body
                    .split(|&b| b == 0)
                    .next()
                    .map(|s| String::from_utf8_lossy(s).into_owned())
                    .unwrap_or_default();
                let g = st_srv.lock().unwrap();
                if let Some(&(ino, ref data)) = g.files.get(&name) {
                    FuseEntryOut {
                        nodeid: ino,
                        generation: 1,
                        entry_valid: 0,
                        attr_valid: 0,
                        entry_valid_nsec: 0,
                        attr_valid_nsec: 0,
                        attr: FuseAttr {
                            ino,
                            size: data.len() as u64,
                            mode: 0o100644,
                            nlink: 1,
                            ..Default::default()
                        },
                    }
                    .encode_into(&mut payload);
                } else {
                    err = -2; // -ENOENT
                }
            } else if opcode == FuseOpcode::Create as u32 {
                let name = if body.len() > 16 {
                    body[16..]
                        .split(|&b| b == 0)
                        .next()
                        .map(|s| String::from_utf8_lossy(s).into_owned())
                        .unwrap_or_default()
                } else {
                    String::new()
                };
                let mut g = st_srv.lock().unwrap();
                let ino = g.next_ino;
                g.next_ino += 1;
                g.files.insert(name, (ino, Vec::new()));
                FuseEntryOut {
                    nodeid: ino,
                    generation: 1,
                    entry_valid: 0,
                    attr_valid: 0,
                    entry_valid_nsec: 0,
                    attr_valid_nsec: 0,
                    attr: FuseAttr {
                        ino,
                        size: 0,
                        mode: 0o100644,
                        nlink: 1,
                        ..Default::default()
                    },
                }
                .encode_into(&mut payload);
                FuseOpenOut {
                    fh: ino,
                    open_flags: 0,
                    backing_id: 0,
                }
                .encode_into(&mut payload);
            } else if opcode == FuseOpcode::Open as u32 {
                FuseOpenOut {
                    fh: nodeid,
                    open_flags: 0,
                    backing_id: 0,
                }
                .encode_into(&mut payload);
            } else if opcode == FuseOpcode::Write as u32 {
                let off = u64::from_le_bytes(body[8..16].try_into().unwrap()) as usize;
                let size = u32::from_le_bytes(body[16..20].try_into().unwrap()) as usize;
                let data = &body[40..40 + size.min(body.len().saturating_sub(40))];
                let mut g = st_srv.lock().unwrap();
                if let Some((_, buf)) = g.files.values_mut().find(|(i, _)| *i == nodeid) {
                    if off + data.len() > buf.len() {
                        buf.resize(off + data.len(), 0);
                    }
                    buf[off..off + data.len()].copy_from_slice(data);
                    FuseWriteOut {
                        size: data.len() as u32,
                        padding: 0,
                    }
                    .encode_into(&mut payload);
                } else {
                    err = -2;
                }
            } else if opcode == FuseOpcode::Read as u32 {
                let off = u64::from_le_bytes(body[8..16].try_into().unwrap()) as usize;
                let size = u32::from_le_bytes(body[16..20].try_into().unwrap()) as usize;
                let g = st_srv.lock().unwrap();
                if let Some((_, buf)) = g.files.values().find(|(i, _)| *i == nodeid) {
                    let start = off.min(buf.len());
                    let end = (start + size).min(buf.len());
                    payload.extend_from_slice(&buf[start..end]);
                } else {
                    err = -2;
                }
            } else if opcode == FuseOpcode::Getattr as u32 {
                let g = st_srv.lock().unwrap();
                let size = g
                    .files
                    .values()
                    .find(|(i, _)| *i == nodeid)
                    .map_or(0, |(_, b)| b.len() as u64);
                let mode = if nodeid == 1 { 0o040755 } else { 0o100644 };
                FuseAttrOut {
                    attr_valid: 0,
                    attr_valid_nsec: 0,
                    dummy: 0,
                    attr: FuseAttr {
                        ino: nodeid,
                        size,
                        mode,
                        nlink: 1,
                        ..Default::default()
                    },
                }
                .encode_into(&mut payload);
            } else if opcode == FuseOpcode::Unlink as u32 {
                let name = body
                    .split(|&b| b == 0)
                    .next()
                    .map(|s| String::from_utf8_lossy(s).into_owned())
                    .unwrap_or_default();
                let mut g = st_srv.lock().unwrap();
                if g.files.remove(&name).is_none() {
                    err = -2;
                }
            } else if opcode == FuseOpcode::Rename as u32 || opcode == FuseOpcode::Rename2 as u32 {
                let hdr = if opcode == FuseOpcode::Rename2 as u32 {
                    16
                } else {
                    8
                };
                let mut parts = body[hdr..].split(|&b| b == 0);
                let old_n = parts
                    .next()
                    .map(|s| String::from_utf8_lossy(s).into_owned())
                    .unwrap_or_default();
                let new_n = parts
                    .next()
                    .map(|s| String::from_utf8_lossy(s).into_owned())
                    .unwrap_or_default();
                let mut g = st_srv.lock().unwrap();
                if let Some(v) = g.files.remove(&old_n) {
                    g.files.insert(new_n, v);
                } else {
                    err = -2;
                }
            }

            let mut reply = Vec::with_capacity(FuseOutHeader::SIZE + payload.len());
            FuseOutHeader {
                len: (FuseOutHeader::SIZE + payload.len()) as u32,
                error: err,
                unique,
            }
            .encode_into(&mut reply);
            reply.extend_from_slice(&payload);
            if transport.dev_write(&reply).is_err() {
                break;
            }
        }
    });
    (state, handle)
}

// ============================================================================
// 1. Live /dev/kvm FUSE 7.48 FUSE_OPEN_ATOMIC -ENOSYS fallback + FUSE_STATFS
// ============================================================================

#[test]
fn test_live_kvm_fuse748_open_atomic_enosys_fallback_and_statfs() {
    let tmp = TempDir::new("fuse_p7");
    let py = find_python3();

    let broker = Arc::new(FuseBroker::new());
    let transport = Arc::new(FuseTransport::new());
    let stop = Arc::new(AtomicBool::new(false));
    let (srv_state, daemon) =
        spawn_enosys_open_atomic_fuse_daemon(Arc::clone(&transport), Arc::clone(&stop));

    let vfs = Arc::new(FuseVfs::with_defaults(Arc::clone(&transport)));
    let session = vfs.init().expect("FUSE 7.48 init");
    assert_eq!(session.minor, 48);
    assert!(session.open_atomic);
    assert!(!vfs.is_open_atomic_disabled());
    broker.mount("/mnt/p7fuse", Arc::clone(&vfs)).unwrap();

    let script = r#"
import os

# 1. Create file -> hits FUSE_OPEN_ATOMIC -> daemon returns -ENOSYS -> latches disabled + falls back to FUSE_CREATE
with open("/mnt/p7fuse/alpha.txt", "wb") as f:
    f.write(b"open-atomic-fallback-payload")

# 2. Read existing file -> must NOT send OpenAtomic again, falls back to lookup+open
with open("/mnt/p7fuse/alpha.txt", "rb") as f:
    got = f.read()
assert got == b"open-atomic-fallback-payload", f"unexpected read: {got!r}"

# 3. Create second file -> must skip OpenAtomic completely
with open("/mnt/p7fuse/beta.txt", "wb") as f:
    f.write(b"second-file")
with open("/mnt/p7fuse/beta.txt", "rb") as f:
    assert f.read() == b"second-file"

# 4. Query statfs() and fstatfs() on the FUSE mount -> hits FUSE_STATFS!
st = os.statvfs("/mnt/p7fuse")
assert st.f_blocks == 8192, f"bad blocks: {st.f_blocks}"
assert st.f_bfree == 4096, f"bad bfree: {st.f_bfree}"
assert st.f_bavail == 3072, f"bad bavail: {st.f_bavail}"
assert st.f_files == 5000, f"bad files: {st.f_files}"
assert st.f_ffree == 4500, f"bad ffree: {st.f_ffree}"
assert st.f_bsize == 4096, f"bad bsize: {st.f_bsize}"

fd = os.open("/mnt/p7fuse/alpha.txt", os.O_RDONLY)
fst = os.fstatvfs(fd)
os.close(fd)
assert fst.f_blocks == 8192 and fst.f_ffree == 4500, f"bad fstatvfs: {fst}"

print("FUSE748-LIVE-KVM-OK")
"#;

    let mut cfg = SandboxConfig::transparent();
    cfg.ram_size = 256 * 1024 * 1024;
    cfg.fuse_broker = Some(Arc::clone(&broker));

    let rep = run_bin_in_kvm_with_cfg(&py, &["-c", script], tmp.path(), &[], cfg);
    let stdout = String::from_utf8_lossy(&rep.captured_stdout);
    let stderr = String::from_utf8_lossy(&rep.captured_stderr);

    assert!(vfs.is_open_atomic_disabled(), "open_atomic_disabled must latch true");
    let (oa_cnt, statfs_cnt) = {
        let g = srv_state.lock().unwrap();
        (g.open_atomic_reqs, g.statfs_reqs)
    };
    eprintln!(
        "[phase7-fuse] exit={} setup={:.2}ms exec={:.2}ms syscalls={} open_atomic_reqs={} statfs_reqs={}\nstdout={stdout}\nstderr={stderr}",
        rep.exit_code,
        rep.setup_duration.as_secs_f64() * 1000.0,
        rep.exec_duration.as_secs_f64() * 1000.0,
        rep.stats.total_syscalls,
        oa_cnt,
        statfs_cnt,
    );

    stop.store(true, Ordering::Release);
    transport.abort();
    daemon.join().unwrap();
    let _ = broker.unmount("/mnt/p7fuse");

    assert_eq!(rep.exit_code, 0, "live FUSE guest failed: stderr={stderr}");
    assert!(stdout.contains("FUSE748-LIVE-KVM-OK"), "unexpected stdout: {stdout}");
    assert_eq!(
        oa_cnt, 1,
        "FUSE_OPEN_ATOMIC must be sent at most once before latching disabled"
    );
    assert!(statfs_cnt >= 2, "expected statfs + fstatfs FUSE_STATFS calls, got {statfs_cnt}");
}

// ============================================================================
// 2. Unmodified Node.js 26 WITH FULL V8 JIT (NO --jitless!) inside /dev/kvm
// ============================================================================

#[test]
fn test_live_kvm_nodejs26_full_v8_jit_wasm_and_worker_threads() {
    let tmp = TempDir::new("node_jit");
    let node = find_node();

    let js = r#"
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const zlib = require('zlib');
const { EventEmitter } = require('events');
const { Worker } = require('worker_threads');

async function main() {
  // 1. Hot JIT-compiled JS benchmarks (Sparkplug -> Maglev -> TurboFan)
  function fib(n) { return n <= 1 ? n : fib(n - 1) + fib(n - 2); }
  function matMul(n) {
    const a = new Float64Array(n * n);
    const b = new Float64Array(n * n);
    const c = new Float64Array(n * n);
    for (let i = 0; i < n * n; i++) { a[i] = (i % 7) + 1; b[i] = (i % 5) + 1; }
    for (let i = 0; i < n; i++) {
      for (let k = 0; k < n; k++) {
        const aik = a[i * n + k];
        for (let j = 0; j < n; j++) c[i * n + j] += aik * b[k * n + j];
      }
    }
    return c[0] + c[n * n - 1];
  }
  let loopSum = 0;
  for (let i = 0; i < 200000; i++) loopSum += (i * 3) ^ (i >>> 1);
  const f24 = fib(24);
  const mm = matMul(48);
  if (f24 !== 46368 || mm !== 1140) throw new Error(`bad jit math: f24=${f24} mm=${mm}`);

  // 2. WebAssembly JIT native codegen & execution
  const wasmBytes = new Uint8Array([
    0x00,0x61,0x73,0x6d,0x01,0x00,0x00,0x00,
    0x01,0x07,0x01,0x60,0x02,0x7f,0x7f,0x01,0x7f,
    0x03,0x02,0x01,0x00,
    0x07,0x07,0x01,0x03,0x61,0x64,0x64,0x00,0x00,
    0x0a,0x09,0x01,0x07,0x00,0x20,0x00,0x20,0x01,0x6a,0x0b
  ]);
  const wasmInst = new WebAssembly.Instance(new WebAssembly.Module(wasmBytes));
  if (wasmInst.exports.add(19, 23) !== 42) throw new Error('wasm add mismatch');

  // 3. Buffer / TypedArray / crypto (AES-256-GCM + SHA-256) / zlib (gzip + brotli)
  const payload = Buffer.alloc(16384);
  for (let i = 0; i < payload.length; i++) payload[i] = (i * 31) & 0xff;
  const sha = crypto.createHash('sha256').update(payload).digest('hex');
  const key = crypto.randomBytes(32);
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const enc = Buffer.concat([cipher.update(payload), cipher.final()]);
  const tag = cipher.getAuthTag();
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAuthTag(tag);
  const dec = Buffer.concat([decipher.update(enc), decipher.final()]);
  if (!dec.equals(payload)) throw new Error('aes-gcm roundtrip mismatch');

  const gz = zlib.gzipSync(payload);
  if (!zlib.gunzipSync(gz).equals(payload)) throw new Error('gzip roundtrip mismatch');
  const br = zlib.brotliCompressSync(payload);
  if (!zlib.brotliDecompressSync(br).equals(payload)) throw new Error('brotli roundtrip mismatch');

  // 4. fs.promises + EventEmitter + Promise/timers
  const p = path.join(process.cwd(), 'v8_jit_io.bin');
  await fs.promises.writeFile(p, payload);
  const back = await fs.promises.readFile(p);
  if (!back.equals(payload)) throw new Error('fs roundtrip mismatch');
  await fs.promises.unlink(p);

  const ee = new EventEmitter();
  let evSum = 0;
  ee.on('tick', (v) => { evSum += v; });
  for (let i = 1; i <= 100; i++) ee.emit('tick', i);
  if (evSum !== 5050) throw new Error('EventEmitter mismatch');

  await new Promise((r) => setTimeout(r, 10));

  // 5. Worker thread (second full V8 JIT isolate running on peer KVM vCPU!)
  const workerRes = await new Promise((resolve, reject) => {
    const w = new Worker(`
      const { parentPort } = require('worker_threads');
      let acc = 0;
      for (let i = 1; i <= 100000; i++) acc += (i & 7);
      parentPort.postMessage({ acc });
    `, { eval: true });
    w.on('message', resolve);
    w.on('error', reject);
    w.on('exit', (code) => { if (code !== 0) reject(new Error('worker exit ' + code)); });
  });
  if (workerRes.acc !== 350000) throw new Error('worker acc mismatch: ' + workerRes.acc);

  console.log('NODE26-FULL-V8-JIT-OK', { v8: process.versions.v8, loopSum, f24, mm, sha: sha.slice(0, 12), workerAcc: workerRes.acc });
}
main().catch((e) => { console.error(e); process.exit(1); });
"#;

    let mut cfg = SandboxConfig::transparent();
    cfg.ram_size = 4 * 1024 * 1024 * 1024; // 4 GiB sparse VA for main + Wasm + Worker CodeRanges
    cfg.allow_jit_wx = true; // Hardware W^X Page-Flipping (zero RWX hardware PTEs!)

    // Explicitly NO --jitless!
    let rep = run_bin_in_kvm_with_cfg(&node, &["-e", js], tmp.path(), &[], cfg);
    let stdout = String::from_utf8_lossy(&rep.captured_stdout);
    let stderr = String::from_utf8_lossy(&rep.captured_stderr);
    eprintln!(
        "[phase7-node-jit] exit={} setup={:.2}ms exec={:.2}ms syscalls={} denied=[{}]\nstdout={stdout}\nstderr={stderr}",
        rep.exit_code,
        rep.setup_duration.as_secs_f64() * 1000.0,
        rep.exec_duration.as_secs_f64() * 1000.0,
        rep.stats.total_syscalls,
        format_denied(&rep),
    );
    assert_eq!(rep.exit_code, 0, "Node.js full V8 JIT failed: stderr={stderr}");
    assert!(
        stdout.contains("NODE26-FULL-V8-JIT-OK"),
        "missing NODE26-FULL-V8-JIT-OK: {stdout}"
    );
}

// ============================================================================
// 3. SIGSEGV Guard-Page Trap Handler (ucontext cr2/err/trapno + sigaltstack),
//    MADV_DONTNEED Zeroing, W^X RW->RX JIT Code Transition, and pkey_alloc -> ENOSYS
// ============================================================================

const JIT_SIGNAL_AND_MM_C: &str = r#"
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <ucontext.h>
#include <unistd.h>

static volatile int g_segv_hits = 0;
static volatile uintptr_t g_fault_si_addr = 0;
static volatile uint64_t g_fault_cr2 = 0;
static volatile uint64_t g_fault_err = 0;
static volatile uint64_t g_fault_trapno = 0;
static void *g_guard_page = NULL;

static void on_sigsegv(int sig, siginfo_t *si, void *uctx) {
    (void)sig;
    ucontext_t *uc = (ucontext_t *)uctx;
    g_segv_hits++;
    g_fault_si_addr = (uintptr_t)si->si_addr;
    g_fault_cr2 = (uint64_t)uc->uc_mcontext.gregs[REG_CR2];
    g_fault_err = (uint64_t)uc->uc_mcontext.gregs[REG_ERR];
    g_fault_trapno = (uint64_t)uc->uc_mcontext.gregs[REG_TRAPNO];
    // Unprotect the guard page inside the SIGSEGV handler so the faulting instruction succeeds on resume!
    mprotect(g_guard_page, 4096, PROT_READ | PROT_WRITE);
}

int main(void) {
    // 1. pkey_alloc -> -ENOSYS
    errno = 0;
    long pk = syscall(SYS_pkey_alloc, 0, 0);
    if (pk != -1 || errno != ENOSYS) {
        fprintf(stderr, "FAIL pkey_alloc: ret=%ld errno=%d\n", pk, errno);
        return 1;
    }

    // 2. MADV_DONTNEED zeros private anonymous pages
    unsigned char *anon = mmap(NULL, 8192, PROT_READ | PROT_WRITE,
                               MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (anon == MAP_FAILED) return 2;
    memset(anon, 0xA5, 8192);
    if (madvise(anon, 4096, MADV_DONTNEED) != 0) return 3;
    for (int i = 0; i < 4096; i++) {
        if (anon[i] != 0) {
            fprintf(stderr, "FAIL MADV_DONTNEED page0 byte %d = %02x\n", i, anon[i]);
            return 4;
        }
    }
    if (anon[4096] != 0xA5) {
        fprintf(stderr, "FAIL MADV_DONTNEED clobbered page1\n");
        return 5;
    }
    munmap(anon, 8192);

    // 3. W^X RW -> RX JIT transition: emit `lea eax, [rdi + rsi]; ret` and execute it!
    unsigned char *jit = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                              MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (jit == MAP_FAILED) return 6;
    // 8d 04 37 = lea eax, [rdi + rsi]; c3 = ret
    unsigned char code[] = { 0x8d, 0x04, 0x37, 0xc3 };
    memcpy(jit, code, sizeof(code));
    if (mprotect(jit, 4096, PROT_READ | PROT_EXEC) != 0) return 7;
    int (*fn)(int, int) = (int (*)(int, int))jit;
    int res = fn(17, 25);
    if (res != 42) {
        fprintf(stderr, "FAIL W^X RW->RX jit returned %d\n", res);
        return 8;
    }
    munmap(jit, 4096);

    // 4. SIGSEGV guard-page trap handler with sigaltstack + ucontext cr2/err/trapno + resume!
    void *alt = mmap(NULL, 16384, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (alt == MAP_FAILED) return 9;
    stack_t ss;
    ss.ss_sp = alt;
    ss.ss_size = 16384;
    ss.ss_flags = 0;
    if (sigaltstack(&ss, NULL) != 0) return 10;

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = on_sigsegv;
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK;
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGSEGV, &sa, NULL) != 0) return 11;

    g_guard_page = mmap(NULL, 4096, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (g_guard_page == MAP_FAILED) return 12;

    volatile uint32_t *target = (volatile uint32_t *)((uintptr_t)g_guard_page + 128);
    *target = 0x12345678U;
    uint32_t readback = *target;

    if (g_segv_hits != 1) {
        fprintf(stderr, "FAIL segv_hits=%d\n", g_segv_hits);
        return 13;
    }
    uintptr_t expect_addr = (uintptr_t)g_guard_page + 128;
    if (g_fault_si_addr != expect_addr || g_fault_cr2 != expect_addr) {
        fprintf(stderr, "FAIL addr mismatch got si=%lx cr2=%lx expect=%lx\n",
                (unsigned long)g_fault_si_addr, (unsigned long)g_fault_cr2,
                (unsigned long)expect_addr);
        return 14;
    }
    if (g_fault_trapno != 14 || (g_fault_err & 2) == 0) {
        fprintf(stderr, "FAIL trapno=%llu err=%llx\n",
                (unsigned long long)g_fault_trapno, (unsigned long long)g_fault_err);
        return 15;
    }
    if (readback != 0x12345678U) {
        fprintf(stderr, "FAIL post-SIGSEGV store value=%x\n", readback);
        return 16;
    }

    printf("SIGSEGV-GUARD-MADV-WX-OK hits=%d cr2=%lx err=%llx trap=%llu\n",
           g_segv_hits, (unsigned long)g_fault_cr2,
           (unsigned long long)g_fault_err, (unsigned long long)g_fault_trapno);
    return 0;
}
"#;

#[test]
fn test_live_kvm_sigsegv_guard_page_ucontext_madv_dontneed_and_wx_jit() {
    let tmp = TempDir::new("sigsegv_mm");
    let gcc = find_gcc();
    let src = tmp.path().join("mm_test.c");
    let bin = tmp.path().join("mm_test");
    std::fs::write(&src, JIT_SIGNAL_AND_MM_C).unwrap();

    let status = Command::new(&gcc)
        .args(["-O2", "-Wall", "-Wextra"])
        .arg(&src)
        .arg("-o")
        .arg(&bin)
        .status()
        .expect("compile mm_test.c");
    assert!(status.success(), "gcc failed compiling mm_test.c");

    let mut cfg = SandboxConfig::transparent();
    cfg.ram_size = 128 * 1024 * 1024;
    // Notice: works even with allow_jit_wx = false (strict RW->RX W^X)!
    let rep = run_bin_in_kvm_with_cfg(&bin, &[], tmp.path(), &[], cfg);
    let stdout = String::from_utf8_lossy(&rep.captured_stdout);
    let stderr = String::from_utf8_lossy(&rep.captured_stderr);
    eprintln!(
        "[phase7-sigsegv-mm] exit={} setup={:.2}ms exec={:.2}ms syscalls={}\nstdout={stdout}\nstderr={stderr}",
        rep.exit_code,
        rep.setup_duration.as_secs_f64() * 1000.0,
        rep.exec_duration.as_secs_f64() * 1000.0,
        rep.stats.total_syscalls,
    );
    assert_eq!(rep.exit_code, 0, "mm_test failed: stderr={stderr}");
    assert!(
        stdout.contains("SIGSEGV-GUARD-MADV-WX-OK hits=1"),
        "unexpected stdout: {stdout}"
    );
}

// ============================================================================
// 4. Unmodified `rustc` compiling & linking a multi-module Rust binary with `std`
//    AND executing the compiled ELF inside live `/dev/kvm`!
// ============================================================================

#[test]
fn test_live_kvm_unmodified_rustc_compile_link_and_run_rust_binary() {
    let tmp = TempDir::new("rustc_live");
    let rustc = find_rustc();

    let math_rs = r#"
pub fn fib(n: u64) -> u64 {
    let (mut a, mut b) = (0u64, 1u64);
    for _ in 0..n {
        let t = a + b;
        a = b;
        b = t;
    }
    a
}

pub fn primes_up_to(limit: usize) -> Vec<usize> {
    let mut sieve = vec![true; limit + 1];
    sieve[0] = false;
    sieve[1] = false;
    let mut p = 2;
    while p * p <= limit {
        if sieve[p] {
            let mut m = p * p;
            while m <= limit {
                sieve[m] = false;
                m += p;
            }
        }
        p += 1;
    }
    sieve
        .into_iter()
        .enumerate()
        .filter_map(|(i, ok)| ok.then_some(i))
        .collect()
}
"#;

    let main_rs = r#"
mod math;

use std::collections::BTreeMap;
use std::thread;

fn main() {
    let t1 = thread::spawn(|| math::fib(40));
    let t2 = thread::spawn(|| math::primes_up_to(200).len());
    let f40 = t1.join().unwrap();
    let prime_cnt = t2.join().unwrap();

    let mut map = BTreeMap::new();
    map.insert("fib40", f40);
    map.insert("primes200", prime_cnt as u64);
    println!(
        "RUSTC-COMPILED-STD-RUN-OK fib40={} primes200={}",
        map["fib40"], map["primes200"]
    );
}
"#;

    std::fs::write(tmp.path().join("math.rs"), math_rs).unwrap();
    let main_path = tmp.path().join("main.rs");
    let out_bin = tmp.path().join("compiled_rust_app");
    std::fs::write(&main_path, main_rs).unwrap();

    let mut compile_cfg = SandboxConfig::transparent();
    compile_cfg.ram_size = 1536 * 1024 * 1024;
    let main_str = main_path.to_string_lossy().into_owned();
    let out_str = out_bin.to_string_lossy().into_owned();

    let compile_rep = run_bin_in_kvm_with_cfg(
        &rustc,
        &["-O", &main_str, "-o", &out_str],
        tmp.path(),
        &[],
        compile_cfg,
    );
    let c_stdout = String::from_utf8_lossy(&compile_rep.captured_stdout);
    let c_stderr = String::from_utf8_lossy(&compile_rep.captured_stderr);
    eprintln!(
        "[phase7-rustc-compile] exit={} setup={:.2}ms exec={:.2}ms syscalls={} denied=[{}]\nstdout={c_stdout}\nstderr={c_stderr}",
        compile_rep.exit_code,
        compile_rep.setup_duration.as_secs_f64() * 1000.0,
        compile_rep.exec_duration.as_secs_f64() * 1000.0,
        compile_rep.stats.total_syscalls,
        format_denied(&compile_rep),
    );
    assert_eq!(
        compile_rep.exit_code, 0,
        "rustc compile inside KVM failed: stderr={c_stderr}"
    );
    assert!(
        !c_stderr.contains("MADV_DONTNEED does not work"),
        "jemalloc should see working MADV_DONTNEED, got stderr={c_stderr}"
    );
    assert!(out_bin.is_file(), "compiled Rust binary not produced");

    // Execute the freshly compiled multi-threaded Rust binary inside live /dev/kvm!
    let mut run_cfg = SandboxConfig::transparent();
    run_cfg.ram_size = 128 * 1024 * 1024;
    let run_rep = run_bin_in_kvm_with_cfg(&out_bin, &[], tmp.path(), &[], run_cfg);
    let r_stdout = String::from_utf8_lossy(&run_rep.captured_stdout);
    let r_stderr = String::from_utf8_lossy(&run_rep.captured_stderr);
    eprintln!(
        "[phase7-rustc-exec] exit={} setup={:.2}ms exec={:.2}ms syscalls={}\nstdout={r_stdout}\nstderr={r_stderr}",
        run_rep.exit_code,
        run_rep.setup_duration.as_secs_f64() * 1000.0,
        run_rep.exec_duration.as_secs_f64() * 1000.0,
        run_rep.stats.total_syscalls,
    );
    assert_eq!(run_rep.exit_code, 0, "compiled Rust binary failed: stderr={r_stderr}");
    assert!(
        r_stdout.contains("RUSTC-COMPILED-STD-RUN-OK fib40=102334155 primes200=46"),
        "unexpected Rust binary output: {r_stdout}"
    );
}

// ============================================================================
// 5. Heavy Concurrent Multi-Subsystem Stress (io_uring SQPOLL + VirtNetNs
//    Firewall Tightening + FUSE 7.48 Concurrent OpenAtomic -ENOSYS Latch)
// ============================================================================

struct StressUringBackend;

impl UringBackend for StressUringBackend {
    fn poll_source(&self, _fd: i32, mask: u32) -> Result<PollSource, i32> {
        Ok(PollSource::Immediate(mask))
    }
}

#[test]
fn test_heavy_parallel_uring_sqpoll_virtnet_firewall_and_fuse748_stress() {
    let t0 = Instant::now();
    let start_barrier = Arc::new(Barrier::new(3));

    // --- Track A: Concurrent io_uring SQPOLL + IOSQE_IO_LINK + POLL_ADD + TIMEOUT stress ---
    let b_a = Arc::clone(&start_barrier);
    let track_uring = thread::spawn(move || {
        b_a.wait();
        let params = IoUringParams {
            flags: IORING_SETUP_SQPOLL,
            sq_thread_idle: 50,
            ..Default::default()
        };
        let engine =
            Arc::new(IoUringEngine::new(64, &params, Arc::new(StressUringBackend)).unwrap());
        let mem = Arc::new(AtomicRingMemory::new(256 * 1024));
        let sq_off = 0u64;
        let cq_off = 0x1_0000u64;
        let sqes_off = 0x2_0000u64;
        engine
            .record_mmap(
                IORING_OFF_SQ_RING,
                sq_off,
                Arc::clone(&mem) as Arc<dyn RingMemory>,
            )
            .unwrap();
        engine
            .record_mmap(
                IORING_OFF_CQ_RING,
                cq_off,
                Arc::clone(&mem) as Arc<dyn RingMemory>,
            )
            .unwrap();
        engine
            .record_mmap(
                IORING_OFF_SQES,
                sqes_off,
                Arc::clone(&mem) as Arc<dyn RingMemory>,
            )
            .unwrap();

        let total_ops = 160u32;
        let mut sq_tail = 0u32;
        let mut cq_head = 0u32;
        let mut completed = 0u32;

        while sq_tail < total_ops {
            let batch = 16u32.min(total_ops - sq_tail);
            for i in 0..batch {
                let idx = (sq_tail + i) & 63;
                let sqe = if i % 4 == 0 {
                    IoUringSqe {
                        opcode: IORING_OP_POLL_ADD,
                        flags: IOSQE_IO_LINK,
                        fd: 7,
                        op_flags: 1,
                        user_data: u64::from(sq_tail + i + 1),
                        ..Default::default()
                    }
                } else if i % 8 == 7 {
                    IoUringSqe {
                        opcode: IORING_OP_TIMEOUT,
                        addr: 0x3_0000,
                        len: 1,
                        user_data: u64::from(sq_tail + i + 1),
                        ..Default::default()
                    }
                } else {
                    IoUringSqe {
                        opcode: IORING_OP_NOP,
                        user_data: u64::from(sq_tail + i + 1),
                        ..Default::default()
                    }
                };
                mem.write_bytes(sqes_off + u64::from(idx) * 64, &sqe.encode(false))
                    .unwrap();
            }
            sq_tail += batch;
            mem.atomic_store_u32(sq_off + 4, sq_tail, Ordering::Release)
                .unwrap();

            engine.enter(0, batch, IORING_ENTER_GETEVENTS).unwrap();
            let dl = Instant::now() + Duration::from_secs(2);
            while completed < sq_tail {
                let cq_tail = mem.atomic_load_u32(cq_off + 4, Ordering::Acquire).unwrap();
                while cq_head != cq_tail {
                    let cidx = cq_head & 127;
                    let mut cqe = [0u8; 16];
                    mem.read_bytes(cq_off + 64 + u64::from(cidx) * 16, &mut cqe)
                        .unwrap();
                    let ud = u64::from_le_bytes(cqe[0..8].try_into().unwrap());
                    assert!(
                        ud >= 1 && ud <= u64::from(total_ops),
                        "bad cqe user_data={ud}"
                    );
                    cq_head = cq_head.wrapping_add(1);
                    completed += 1;
                }
                mem.atomic_store_u32(cq_off, cq_head, Ordering::Release)
                    .unwrap();
                if completed >= sq_tail {
                    break;
                }
                assert!(Instant::now() < dl, "SQPOLL stalled at {completed}");
                thread::yield_now();
            }
        }
        assert_eq!(completed, total_ops);
        engine.shutdown();
    });

    // --- Track B: Concurrent FUSE 7.48 open_atomic -ENOSYS latch race + statfs + FuseCache ---
    let b_b = Arc::clone(&start_barrier);
    let track_fuse = thread::spawn(move || {
        b_b.wait();
        let broker = Arc::new(FuseBroker::new());
        let transport = Arc::new(FuseTransport::new());
        let stop = Arc::new(AtomicBool::new(false));
        let (srv_state, daemon) =
            spawn_enosys_open_atomic_fuse_daemon(Arc::clone(&transport), Arc::clone(&stop));

        let vfs = Arc::new(FuseVfs::with_defaults(Arc::clone(&transport)));
        vfs.init().expect("FUSE init");
        broker.mount("/mnt/p7stress", Arc::clone(&vfs)).unwrap();

        let worker_barrier = Arc::new(Barrier::new(4));
        let mut workers = Vec::new();
        for tid in 0..4usize {
            let v = Arc::clone(&vfs);
            let wb = Arc::clone(&worker_barrier);
            workers.push(thread::spawn(move || {
                wb.wait();
                for iter in 0..20usize {
                    let f1 = format!("p7_t{tid}_i{iter}.dat");
                    let f2 = format!("p7_t{tid}_i{iter}_mv.dat");
                    let body = format!("payload-{tid}-{iter}").into_bytes();
                    let (ent, fh) = v
                        .open_atomic(1, &f1, O_CREAT | 0o2, 0o644, 0)
                        .expect("open_atomic with -ENOSYS fallback must never fail");
                    assert_eq!(v.write(&fh, 0, &body).unwrap(), body.len());
                    assert_eq!(v.read(&fh, 0, 64).unwrap(), body);
                    v.release(fh).unwrap();
                    let st = v.statfs(1).unwrap();
                    assert_eq!(st.st.blocks, 8192);
                    v.rename(1, &f1, 1, &f2, 0).unwrap();
                    assert_eq!(v.lookup(1, &f2).unwrap().nodeid, ent.nodeid);
                    v.unlink(1, &f2).unwrap();
                }
            }));
        }
        for w in workers {
            w.join().unwrap();
        }
        assert!(vfs.is_open_atomic_disabled());
        let (oa_reqs, sfs_reqs) = {
            let g = srv_state.lock().unwrap();
            (g.open_atomic_reqs, g.statfs_reqs)
        };
        // At most 4 threads racing on the very first call before the AtomicBool latch is observed.
        assert!((1..=4).contains(&oa_reqs), "unexpected open_atomic_reqs={oa_reqs}");
        assert_eq!(sfs_reqs, 80);

        // Concurrent FuseCache writeback + invalidate stress
        let cache = Arc::new(FuseCache::new());
        let mut c_threads = Vec::new();
        for t in 0..4u64 {
            let c = Arc::clone(&cache);
            c_threads.push(thread::spawn(move || {
                for i in 0..50u64 {
                    let ino = 1000 + t * 100 + i;
                    c.writeback_write(ino, 0, b"0123456789abcdef");
                    c.invalidate_inode(ino, 8, 0);
                    assert_eq!(c.take_dirty_chunks(ino), vec![(0, b"01234567".to_vec())]);
                }
            }));
        }
        for th in c_threads {
            th.join().unwrap();
        }

        stop.store(true, Ordering::Release);
        transport.abort();
        daemon.join().unwrap();
        let _ = broker.unmount("/mnt/p7stress");
    });

    // --- Track C: Concurrent VirtNetNs TCP + UDP + live monotonic firewall tightening ---
    let b_c = Arc::clone(&start_barrier);
    let track_net = thread::spawn(move || {
        b_c.wait();
        let mut switch = VirtSwitch::empty();
        let _ = switch.create_namespace(
            INITIAL_NET_NS_ID,
            "p7-stress-ns",
            FirewallPolicy::isolated_container(),
        );
        let router = Arc::new(Mutex::new(VirtSocketRouter::new(
            switch,
            KernelHostGateway::Deny(DenyHostGateway::new()),
        )));
        let notify = Arc::new(Condvar::new());
        let net_ctx = VirtNetContext::from_shared(
            INITIAL_NET_NS_ID,
            Arc::clone(&router),
            Arc::clone(&notify),
        );

        let tcp_srv = {
            let mut r = router.lock().unwrap();
            let s = r
                .socket(INITIAL_NET_NS_ID, SockDomain::Inet, SockType::Stream, 0)
                .unwrap();
            r.bind(s, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 19701))
                .unwrap();
            r.listen(s, 64).unwrap();
            s
        };
        let udp_srv = {
            let mut r = router.lock().unwrap();
            let s = r
                .socket(INITIAL_NET_NS_ID, SockDomain::Inet, SockType::Dgram, 0)
                .unwrap();
            r.bind(s, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 19702))
                .unwrap();
            s
        };

        let served_tcp = Arc::new(AtomicUsize::new(0));
        let served_udp = Arc::new(AtomicUsize::new(0));

        let ctx_t = net_ctx.clone();
        let cnt_t = Arc::clone(&served_tcp);
        let t_srv = thread::spawn(move || {
            for _ in 0..24 {
                let (conn, _) = ctx_t.accept_wait(tcp_srv, false).unwrap();
                let (data, _) = ctx_t.recvfrom_wait(conn, 64, false).unwrap();
                let mut r = ctx_t.router.lock().unwrap();
                r.sendto(conn, &data, None).unwrap();
                r.close(conn).unwrap();
                ctx_t.wake_all();
                cnt_t.fetch_add(1, Ordering::AcqRel);
            }
        });

        let ctx_u = net_ctx.clone();
        let cnt_u = Arc::clone(&served_udp);
        let u_srv = thread::spawn(move || {
            for _ in 0..24 {
                let (data, from) = ctx_u.recvfrom_wait(udp_srv, 64, false).unwrap();
                let mut r = ctx_u.router.lock().unwrap();
                r.sendto(udp_srv, &data, from).unwrap();
                ctx_u.wake_all();
                cnt_u.fetch_add(1, Ordering::AcqRel);
            }
        });

        let mut clients = Vec::new();
        for cid in 0..4usize {
            let c_ctx = net_ctx.clone();
            clients.push(thread::spawn(move || {
                for i in 0..6usize {
                    let s = {
                        let mut r = c_ctx.router.lock().unwrap();
                        let s = r
                            .socket(INITIAL_NET_NS_ID, SockDomain::Inet, SockType::Stream, 0)
                            .unwrap();
                        r.connect(s, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 19701))
                            .unwrap();
                        r.sendto(s, format!("p7t-{cid}-{i}").as_bytes(), None)
                            .unwrap();
                        c_ctx.wake_all();
                        s
                    };
                    let (echo, _) = c_ctx.recvfrom_wait(s, 64, false).unwrap();
                    assert_eq!(echo, format!("p7t-{cid}-{i}").as_bytes());
                    c_ctx.router.lock().unwrap().close(s).unwrap();

                    let u = {
                        let mut r = c_ctx.router.lock().unwrap();
                        let s = r
                            .socket(INITIAL_NET_NS_ID, SockDomain::Inet, SockType::Dgram, 0)
                            .unwrap();
                        r.bind(s, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
                            .unwrap();
                        r.sendto(
                            s,
                            format!("p7u-{cid}-{i}").as_bytes(),
                            Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 19702)),
                        )
                        .unwrap();
                        c_ctx.wake_all();
                        s
                    };
                    let (uecho, _) = c_ctx.recvfrom_wait(u, 64, false).unwrap();
                    assert_eq!(uecho, format!("p7u-{cid}-{i}").as_bytes());
                    c_ctx.router.lock().unwrap().close(u).unwrap();
                }
            }));
        }
        for c in clients {
            c.join().unwrap();
        }
        t_srv.join().unwrap();
        u_srv.join().unwrap();
        assert_eq!(served_tcp.load(Ordering::Acquire), 24);
        assert_eq!(served_udp.load(Ordering::Acquire), 24);

        // Monotonic firewall tightening under concurrent attempts to widen!
        net_ctx.tighten_deny_all();
        let mut wideners = Vec::new();
        for _ in 0..4 {
            let w_ctx = net_ctx.clone();
            wideners.push(thread::spawn(move || {
                w_ctx.tighten_policy(FirewallPolicy::transparent_host());
                let mut r = w_ctx.router.lock().unwrap();
                let s = r
                    .socket(INITIAL_NET_NS_ID, SockDomain::Inet, SockType::Stream, 0)
                    .unwrap();
                assert!(
                    r.connect(s, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 19701))
                        .is_err(),
                    "firewall must stay monotonically denied even under concurrent widen attempts"
                );
                let _ = r.close(s);
            }));
        }
        for w in wideners {
            w.join().unwrap();
        }
        let mut r = router.lock().unwrap();
        let _ = r.close(tcp_srv);
        let _ = r.close(udp_srv);
    });

    track_uring.join().unwrap();
    track_fuse.join().unwrap();
    track_net.join().unwrap();
    eprintln!(
        "[phase7-parallel-stress] all 3 concurrent tracks passed in {:.2}ms",
        t0.elapsed().as_secs_f64() * 1000.0
    );
}
