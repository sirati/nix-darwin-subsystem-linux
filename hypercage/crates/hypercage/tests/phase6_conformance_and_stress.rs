#![forbid(unsafe_code)]

//! Live `/dev/kvm` Phase 6 deep POSIX/Linux conformance, real workloads (`node`, `gcc`,
//! `python3` `asyncio` / `ThreadPoolExecutor` / `multiprocessing` / `http.server` on `VirtNetNs`,
//! `diff`/`patch`/`gzip`/`sort`/`uniq`/`wc`/`cut`/`tr` pipelines), and subsystem concurrency
//! stress tests (`io_uring` `SQPOLL`, `FUSE` 7.45-7.48, `VirtNetNs`).

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Condvar, Mutex};
use std::thread;
use std::time::Instant;

use hypercage::hypercage_fuse::abi::{
    FuseAttr, FuseAttrOut, FuseEntryOut, FuseInitOut, FuseOpcode, FuseOpenOut, FuseOutHeader,
    FuseWriteOut, FUSE_KERNEL_MINOR_VERSION, FUSE_KERNEL_VERSION,
};
use hypercage::hypercage_fuse::cache::FuseCache;
use hypercage::hypercage_fuse::transport::FuseTransport;
use hypercage::hypercage_fuse::vfs::FuseVfs;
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
            "hypercage_p6_{tag}_{}_{}",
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

fn find_node() -> PathBuf {
    find_in_path("node")
        .or_else(|| find_nix_store_bin("-nodejs-", "node"))
        .expect("node binary not found in PATH or /nix/store")
}

fn find_gcc() -> PathBuf {
    find_in_path("gcc")
        .or_else(|| find_in_path("cc"))
        .or_else(|| find_nix_store_bin("-gcc-wrapper-", "gcc"))
        .expect("gcc binary not found in PATH or /nix/store")
}

fn find_sh() -> PathBuf {
    find_in_path("bash")
        .or_else(|| find_in_path("sh"))
        .or_else(|| {
            let p = PathBuf::from("/run/current-system/sw/bin/sh");
            p.is_file().then_some(p)
        })
        .expect("sh/bash binary not found")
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

fn run_bin_in_kvm(
    bin_path: &Path,
    args: &[&str],
    cwd: &Path,
    extra_env: &[(&str, &str)],
    ram_size: u64,
) -> RunReport {
    let mut cfg = SandboxConfig::transparent();
    cfg.ram_size = ram_size;
    run_bin_in_kvm_with_cfg(bin_path, args, cwd, extra_env, cfg)
}

// ============================================================================
// 1. Real unmodified Node.js inside live /dev/kvm HyperCage
// ============================================================================

#[test]
fn test_live_kvm_nodejs_v8_libuv_fs_crypto_timers() {
    let tmp = TempDir::new("nodejs");
    let node = find_node();

    let js = r#"
const fs = require('fs');
const crypto = require('crypto');
const path = require('path');
const zlib = require('zlib');
const { execFileSync } = require('child_process');

// Exercises V8 runtime, libuv epoll/eventfd/pipe2/timers, crypto getrandom, zlib, fs I/O, child_process
const data = { engine: 'hypercage', values: Array.from({ length: 64 }, (_, i) => i * i) };
const json = JSON.stringify(data);
const hash = crypto.createHash('sha256').update(json).digest('hex');
const rnd = crypto.randomBytes(16).toString('hex');
if (rnd.length !== 32) throw new Error('bad randomBytes');

const gz = zlib.gzipSync(Buffer.from(json));
const backGz = zlib.gunzipSync(gz).toString('utf8');
if (backGz !== json) throw new Error('zlib mismatch');

const p = path.join(process.cwd(), 'node_test.json');
fs.writeFileSync(p, json, { mode: 0o600 });
const back = fs.readFileSync(p, 'utf8');
if (back !== json) throw new Error('roundtrip mismatch');
fs.unlinkSync(p);

// Also exercise libuv child_process spawn + pipe
const sub = execFileSync(process.execPath, ['--jitless', '-e', 'process.stdout.write("child-node-ok")'], {
  encoding: 'utf8',
});
if (sub !== 'child-node-ok') throw new Error('bad child_process output: ' + sub);

setTimeout(() => {
  console.log('NODEJS-ALL-OK', hash.slice(0, 12));
}, 15);
"#;

    // HyperCage strictly enforces hardware W^X (forbidding PROT_WRITE|PROT_EXEC), so run
    // unmodified Node.js with V8's W^X-safe `--jitless` mode (1.5 GiB virtual reservation).
    let rep = run_bin_in_kvm(
        &node,
        &["--jitless", "-e", js],
        tmp.path(),
        &[],
        1536 * 1024 * 1024,
    );
    let stdout = String::from_utf8_lossy(&rep.captured_stdout);
    let stderr = String::from_utf8_lossy(&rep.captured_stderr);
    eprintln!(
        "[phase6-node] exit={} setup={:.2}ms exec={:.2}ms syscalls={} denied=[{}]\nstdout={stdout}\nstderr={stderr}",
        rep.exit_code,
        rep.setup_duration.as_secs_f64() * 1000.0,
        rep.exec_duration.as_secs_f64() * 1000.0,
        rep.stats.total_syscalls,
        format_denied(&rep),
    );
    assert_eq!(rep.exit_code, 0, "node failed: stderr={stderr}");
    assert!(stdout.contains("NODEJS-ALL-OK"), "unexpected stdout: {stdout}");
}

// ============================================================================
// 2. Real unmodified GCC compiling & executing a C program INSIDE /dev/kvm!
// ============================================================================

#[test]
fn test_live_kvm_gcc_compile_and_run_c_program() {
    let tmp = TempDir::new("gcc");
    let sh = find_sh();
    let gcc = find_gcc();

    let c_src = r#"
#include <stdio.h>
#include <stdint.h>

static uint64_t fib(int n) {
    uint64_t a = 0, b = 1;
    for (int i = 0; i < n; i++) {
        uint64_t t = a + b;
        a = b;
        b = t;
    }
    return a;
}

int main(void) {
    printf("GCC-COMPILED-RUN-OK fib(30)=%llu\n", (unsigned long long)fib(30));
    return 0;
}
"#;
    std::fs::write(tmp.path().join("hello.c"), c_src).unwrap();

    let script = format!(
        r#"
set -e
"{gcc}" -O2 -Wall -Werror hello.c -o hello_bin
./hello_bin
"#,
        gcc = gcc.display()
    );

    let rep = run_bin_in_kvm(&sh, &["-c", &script], tmp.path(), &[], 256 * 1024 * 1024);
    let stdout = String::from_utf8_lossy(&rep.captured_stdout);
    let stderr = String::from_utf8_lossy(&rep.captured_stderr);
    eprintln!(
        "[phase6-gcc] exit={} setup={:.2}ms exec={:.2}ms syscalls={} denied=[{}]\nstdout={stdout}\nstderr={stderr}",
        rep.exit_code,
        rep.setup_duration.as_secs_f64() * 1000.0,
        rep.exec_duration.as_secs_f64() * 1000.0,
        rep.stats.total_syscalls,
        format_denied(&rep),
    );
    assert_eq!(rep.exit_code, 0, "gcc compile+run failed: stderr={stderr}");
    assert!(
        stdout.contains("GCC-COMPILED-RUN-OK fib(30)=832040"),
        "unexpected stdout: {stdout}"
    );
}

// ============================================================================
// 3. Real Python3 asyncio + ThreadPoolExecutor(8) + multiprocessing + http.server on VirtNetNs
// ============================================================================

#[test]
fn test_live_kvm_python3_asyncio_threadpool_multiprocessing_and_http_virtnet() {
    let tmp = TempDir::new("py_deep");
    let py = find_python3();

    let script = r#"
import asyncio, concurrent.futures, http.server, multiprocessing, os, socket, sys
import threading, time, urllib.request

# A. asyncio: epoll + socketpair + timers + create_subprocess_exec
async def test_asyncio():
    # Timers + concurrent tasks
    async def sleeper(i):
        await asyncio.sleep(0.01)
        return i * i
    res = await asyncio.gather(*(sleeper(i) for i in range(6)))
    assert res == [0, 1, 4, 9, 16, 25], f"bad gather: {res}"

    # socketpair reader/writer on asyncio epoll selector
    s1, s2 = socket.socketpair()
    s1.setblocking(False)
    s2.setblocking(False)
    loop = asyncio.get_running_loop()
    received = bytearray()
    done = loop.create_future()

    def on_read():
        chunk = s1.recv(64)
        received.extend(chunk)
        if len(received) >= 13:
            loop.remove_reader(s1.fileno())
            done.set_result(bytes(received))

    loop.add_reader(s1.fileno(), on_read)
    s2.sendall(b"asyncio-epoll")
    got = await asyncio.wait_for(done, timeout=2.0)
    assert got == b"asyncio-epoll", f"bad socketpair: {got!r}"
    s1.close(); s2.close()

    # asyncio subprocess
    proc = await asyncio.create_subprocess_exec(
        sys.executable, "-c", "print('async-sub-ok')",
        stdout=asyncio.subprocess.PIPE,
    )
    out, _ = await asyncio.wait_for(proc.communicate(), timeout=5.0)
    assert proc.returncode == 0 and out.strip() == b"async-sub-ok", f"bad async sub: {proc.returncode} {out!r}"

asyncio.run(test_asyncio())
print("ASYNCIO-OK")

# B. ThreadPoolExecutor (8 workers, high futex/lock contention + concurrent file I/O)
lock = threading.Lock()
shared_sum = [0]
work_dir = os.getcwd()

def tp_worker(idx):
    p = os.path.join(work_dir, f"tp_{idx}.dat")
    payload = f"worker-{idx}-" * 64
    with open(p, "w") as f:
        f.write(payload)
    with open(p, "r") as f:
        assert f.read() == payload
    os.unlink(p)
    local = 0
    for j in range(1, 51):
        with lock:
            shared_sum[0] += j
        local += j
    return local

with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
    results = list(ex.map(tp_worker, range(8)))
assert results == [1275] * 8, f"bad tp results: {results}"
assert shared_sum[0] == 1275 * 8, f"bad shared_sum: {shared_sum[0]}"
print("THREADPOOL-OK")

# C. multiprocessing (fork context + Pipe)
ctx = multiprocessing.get_context("fork")
parent_conn, child_conn = ctx.Pipe()

def mp_child(conn, val):
    conn.send({"pid": os.getpid(), "val": val * 7})
    conn.close()

p = ctx.Process(target=mp_child, args=(child_conn, 6))
p.start()
child_conn.close()
msg = parent_conn.recv()
parent_conn.close()
p.join(timeout=5.0)
assert p.exitcode == 0 and msg["val"] == 42 and msg["pid"] != os.getpid(), f"bad mp: {p.exitcode} {msg}"
print("MULTIPROC-OK")

# D. http.server + urllib.request over VirtNetNs 127.0.0.1
class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = f"hello:{self.path}".encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, fmt, *args):
        pass

srv = http.server.HTTPServer(("127.0.0.1", 0), Handler)
port = srv.server_address[1]
srv_thread = threading.Thread(target=srv.handle_request, daemon=True)
srv_thread.start()
with urllib.request.urlopen(f"http://127.0.0.1:{port}/hypercage", timeout=3.0) as resp:
    body = resp.read().decode()
    assert resp.status == 200 and body == "hello:/hypercage", f"bad http: {resp.status} {body!r}"
srv_thread.join(timeout=3.0)
srv.server_close()
print("HTTP-VIRTNET-OK")
"#;

    let mut cfg = SandboxConfig::transparent();
    cfg.ram_size = 256 * 1024 * 1024;
    cfg.no_net = false;
    cfg.virt_net = Some(VirtNetContext::isolated(INITIAL_NET_NS_ID, "py-http"));

    let rep = run_bin_in_kvm_with_cfg(&py, &["-c", script], tmp.path(), &[], cfg);
    let stdout = String::from_utf8_lossy(&rep.captured_stdout);
    let stderr = String::from_utf8_lossy(&rep.captured_stderr);
    eprintln!(
        "[phase6-py-deep] exit={} setup={:.2}ms exec={:.2}ms syscalls={} denied=[{}]\nstdout={stdout}\nstderr={stderr}",
        rep.exit_code,
        rep.setup_duration.as_secs_f64() * 1000.0,
        rep.exec_duration.as_secs_f64() * 1000.0,
        rep.stats.total_syscalls,
        format_denied(&rep),
    );
    assert_eq!(rep.exit_code, 0, "python3 deep test failed: stderr={stderr}");
    assert!(stdout.contains("ASYNCIO-OK"), "missing ASYNCIO-OK: {stdout}");
    assert!(stdout.contains("THREADPOOL-OK"), "missing THREADPOOL-OK: {stdout}");
    assert!(stdout.contains("MULTIPROC-OK"), "missing MULTIPROC-OK: {stdout}");
    assert!(
        stdout.contains("HTTP-VIRTNET-OK"),
        "missing HTTP-VIRTNET-OK: {stdout}"
    );
}

// ============================================================================
// 4. Real diff / patch / gzip / sort / uniq / wc / cut / tr multi-stage pipeline
// ============================================================================

#[test]
fn test_live_kvm_diff_patch_gzip_sort_uniq_wc_cut_tr_pipeline() {
    let tmp = TempDir::new("unix_pipes");
    let sh = find_sh();

    let script = r#"
set -e
printf "banana:2\napple:1\ncherry:3\napple:1\ndate:4\nbanana:2\n" > v1.txt
printf "banana:2\napple:10\ncherry:3\napple:1\nelderberry:5\nbanana:2\n" > v2.txt

diff -u v1.txt v2.txt > changes.patch || true
cp v1.txt patched.txt
patch -s patched.txt < changes.patch
diff -u v2.txt patched.txt

# Multi-stage gzip | gunzip | cut | tr | sort | uniq | wc pipeline
gzip -c patched.txt | gzip -dc | cut -d: -f1 | tr 'a-z' 'A-Z' | sort | uniq > fruits.txt
LINE_COUNT=$(wc -l < fruits.txt | tr -d ' ')
test "$LINE_COUNT" = "4"
grep -qx "ELDERBERRY" fruits.txt
grep -qx "APPLE" fruits.txt
echo "UNIX-PIPES-OK lines=$LINE_COUNT"
"#;

    let rep = run_bin_in_kvm(&sh, &["-c", script], tmp.path(), &[], 128 * 1024 * 1024);
    let stdout = String::from_utf8_lossy(&rep.captured_stdout);
    let stderr = String::from_utf8_lossy(&rep.captured_stderr);
    eprintln!(
        "[phase6-unix-pipes] exit={} setup={:.2}ms exec={:.2}ms syscalls={} denied=[{}]\nstdout={stdout}\nstderr={stderr}",
        rep.exit_code,
        rep.setup_duration.as_secs_f64() * 1000.0,
        rep.exec_duration.as_secs_f64() * 1000.0,
        rep.stats.total_syscalls,
        format_denied(&rep),
    );
    assert_eq!(rep.exit_code, 0, "unix pipeline failed: stderr={stderr}");
    assert!(
        stdout.contains("UNIX-PIPES-OK lines=4"),
        "unexpected stdout: {stdout}"
    );
}

// ============================================================================
// 5. Comprehensive POSIX / Linux Syscall Edge-Case Conformance Suite (C ELF in /dev/kvm)
// ============================================================================

const POSIX_CONFORMANCE_C: &str = r#"
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/futex.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/signalfd.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int g_failures = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt " (errno=%d %s)\n", \
                __func__, __LINE__, ##__VA_ARGS__, errno, strerror(errno)); \
        g_failures++; \
    } \
} while (0)

// 1. RLIMIT_NOFILE, RLIMIT_DATA, RLIMIT_AS enforcement
static void test_rlimits(void) {
    struct rlimit orig_nf, rl;
    CHECK(getrlimit(RLIMIT_NOFILE, &orig_nf) == 0, "getrlimit NOFILE");

    rl.rlim_cur = 24;
    rl.rlim_max = orig_nf.rlim_max;
    CHECK(setrlimit(RLIMIT_NOFILE, &rl) == 0, "setrlimit NOFILE=24");

    int fds[32];
    int n = 0;
    int hit_emfile = 0;
    for (int i = 0; i < 32; i++) {
        int fd = open("/dev/null", O_RDONLY);
        if (fd < 0) {
            if (errno == EMFILE) hit_emfile = 1;
            break;
        }
        fds[n++] = fd;
    }
    for (int i = 0; i < n; i++) close(fds[i]);
    CHECK(hit_emfile == 1, "RLIMIT_NOFILE did not enforce EMFILE (opened %d)", n);

    // Restore NOFILE
    CHECK(setrlimit(RLIMIT_NOFILE, &orig_nf) == 0, "restore NOFILE");

    // RLIMIT_AS enforcement
    struct rlimit orig_as;
    CHECK(getrlimit(RLIMIT_AS, &orig_as) == 0, "getrlimit AS");
    // Set RLIMIT_AS to a tight cap (32 MiB) and try to mmap 64 MiB -> must fail ENOMEM
    rl.rlim_cur = 32ULL * 1024 * 1024;
    rl.rlim_max = orig_as.rlim_max;
    CHECK(setrlimit(RLIMIT_AS, &rl) == 0, "setrlimit AS=32M");
    void *big = mmap(NULL, 64ULL * 1024 * 1024, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(big == MAP_FAILED && errno == ENOMEM, "RLIMIT_AS mmap 64M should fail ENOMEM");
    if (big != MAP_FAILED) munmap(big, 64ULL * 1024 * 1024);
    CHECK(setrlimit(RLIMIT_AS, &orig_as) == 0, "restore AS");

    // RLIMIT_DATA enforcement via brk
    struct rlimit orig_data;
    CHECK(getrlimit(RLIMIT_DATA, &orig_data) == 0, "getrlimit DATA");
    rl.rlim_cur = 64 * 1024;
    rl.rlim_max = orig_data.rlim_max;
    CHECK(setrlimit(RLIMIT_DATA, &rl) == 0, "setrlimit DATA=64K");
    uintptr_t cur_brk = (uintptr_t)syscall(SYS_brk, 0);
    uintptr_t req_brk = cur_brk + 4 * 1024 * 1024;
    uintptr_t after_brk = (uintptr_t)syscall(SYS_brk, req_brk);
    CHECK(after_brk == cur_brk, "RLIMIT_DATA brk +4M should not grow (before=%lx after=%lx)",
          (unsigned long)cur_brk, (unsigned long)after_brk);
    CHECK(setrlimit(RLIMIT_DATA, &orig_data) == 0, "restore DATA");
}

// 2. open flags: O_CLOEXEC, O_NONBLOCK, O_APPEND, O_NOFOLLOW, O_TRUNC, O_EXCL, O_PATH
static void test_open_flags(void) {
    int fd = open("open_test.txt", O_CREAT | O_EXCL | O_RDWR | O_CLOEXEC, 0644);
    CHECK(fd >= 0, "O_CREAT|O_EXCL create");
    int fl = fcntl(fd, F_GETFD);
    CHECK((fl & FD_CLOEXEC) != 0, "O_CLOEXEC must set FD_CLOEXEC");

    // O_EXCL on existing file -> EEXIST
    errno = 0;
    int fd2 = open("open_test.txt", O_CREAT | O_EXCL | O_RDWR, 0644);
    CHECK(fd2 < 0 && errno == EEXIST, "O_CREAT|O_EXCL existing -> EEXIST");

    CHECK(write(fd, "hello", 5) == 5, "write hello");
    close(fd);

    // O_APPEND always appends regardless of lseek
    fd = open("open_test.txt", O_RDWR | O_APPEND);
    CHECK(fd >= 0, "open O_APPEND");
    CHECK(lseek(fd, 0, SEEK_SET) == 0, "lseek 0");
    CHECK(write(fd, "world", 5) == 5, "write world with O_APPEND");
    char buf[32] = {0};
    CHECK(pread(fd, buf, 10, 0) == 10 && memcmp(buf, "helloworld", 10) == 0,
          "O_APPEND content got '%s'", buf);
    close(fd);

    // O_TRUNC truncates
    fd = open("open_test.txt", O_WRONLY | O_TRUNC);
    CHECK(fd >= 0, "open O_TRUNC");
    struct stat st;
    CHECK(fstat(fd, &st) == 0 && st.st_size == 0, "O_TRUNC size=0 got %ld", (long)st.st_size);
    CHECK(write(fd, "abc", 3) == 3, "write abc");
    close(fd);

    // O_NOFOLLOW on symlink -> ELOOP
    CHECK(symlink("open_test.txt", "open_link") == 0, "symlink");
    errno = 0;
    int lfd = open("open_link", O_RDONLY | O_NOFOLLOW);
    CHECK(lfd < 0 && errno == ELOOP, "O_NOFOLLOW on symlink -> ELOOP");
    if (lfd >= 0) close(lfd);

    // O_PATH: read/write -> EBADF, fstat works, /proc/self/fd/<n> reopen works!
    int pfd = open("open_test.txt", O_PATH);
    CHECK(pfd >= 0, "open O_PATH");
    errno = 0;
    CHECK(read(pfd, buf, 3) < 0 && errno == EBADF, "read on O_PATH -> EBADF");
    errno = 0;
    CHECK(write(pfd, "x", 1) < 0 && errno == EBADF, "write on O_PATH -> EBADF");
    CHECK(fstat(pfd, &st) == 0 && st.st_size == 3, "fstat on O_PATH");

    char procfd[64];
    snprintf(procfd, sizeof(procfd), "/proc/self/fd/%d", pfd);
    int rfd = open(procfd, O_RDONLY);
    CHECK(rfd >= 0, "reopen O_PATH via %s", procfd);
    memset(buf, 0, sizeof(buf));
    CHECK(read(rfd, buf, 3) == 3 && memcmp(buf, "abc", 3) == 0,
          "read reopened O_PATH got '%s'", buf);
    close(rfd);
    close(pfd);
    unlink("open_link");
    unlink("open_test.txt");
}

// 3. dup / dup2 / dup3
static void test_dup_variants(void) {
    int fd = open("/dev/null", O_RDWR);
    CHECK(fd >= 0, "open /dev/null");

    // dup2(fd, fd) is a no-op returning fd
    CHECK(dup2(fd, fd) == fd, "dup2(fd, fd) -> fd");

    // dup3(fd, fd, 0) -> EINVAL
    errno = 0;
    CHECK(dup3(fd, fd, 0) < 0 && errno == EINVAL, "dup3(fd, fd, 0) -> EINVAL");

    // dup3 invalid flags -> EINVAL
    errno = 0;
    CHECK(dup3(fd, fd + 10, 0x123456) < 0 && errno == EINVAL, "dup3 invalid flags -> EINVAL");

    // dup3 with O_CLOEXEC sets FD_CLOEXEC on newfd only
    int nfd = dup3(fd, fd + 5, O_CLOEXEC);
    CHECK(nfd == fd + 5, "dup3 O_CLOEXEC");
    CHECK((fcntl(nfd, F_GETFD) & FD_CLOEXEC) != 0, "dup3 newfd has FD_CLOEXEC");
    CHECK((fcntl(fd, F_GETFD) & FD_CLOEXEC) == 0, "dup3 oldfd lacks FD_CLOEXEC");

    // F_DUPFD_CLOEXEC
    int ffd = fcntl(fd, F_DUPFD_CLOEXEC, 30);
    CHECK(ffd >= 30, "F_DUPFD_CLOEXEC >= 30 got %d", ffd);
    CHECK((fcntl(ffd, F_GETFD) & FD_CLOEXEC) != 0, "F_DUPFD_CLOEXEC sets FD_CLOEXEC");

    close(ffd);
    close(nfd);
    close(fd);
}

// 4. fcntl POSIX byte-range lock conflicts (F_SETLK / F_GETLK / F_UNLCK)
static void test_fcntl_locks(void) {
    int fd = open("lock_posix.dat", O_CREAT | O_RDWR | O_TRUNC, 0644);
    CHECK(fd >= 0, "open lock_posix.dat");
    CHECK(write(fd, "0123456789abcdef", 16) == 16, "write 16");

    struct flock fl;
    memset(&fl, 0, sizeof(fl));
    fl.l_type = F_WRLCK;
    fl.l_whence = SEEK_SET;
    fl.l_start = 4;
    fl.l_len = 8;
    CHECK(fcntl(fd, F_SETLK, &fl) == 0, "parent F_WRLCK [4..12)");

    // Fork a child to verify lock conflict via F_GETLK and F_SETLK -> EAGAIN/EACCES
    pid_t pid = fork();
    CHECK(pid >= 0, "fork for fcntl lock");
    if (pid == 0) {
        int cfd = open("lock_posix.dat", O_RDWR);
        if (cfd < 0) _exit(10);

        struct flock q;
        memset(&q, 0, sizeof(q));
        q.l_type = F_WRLCK;
        q.l_whence = SEEK_SET;
        q.l_start = 6;
        q.l_len = 4;
        if (fcntl(cfd, F_GETLK, &q) != 0) _exit(11);
        if (q.l_type != F_WRLCK) _exit(12);

        struct flock req;
        memset(&req, 0, sizeof(req));
        req.l_type = F_WRLCK;
        req.l_whence = SEEK_SET;
        req.l_start = 6;
        req.l_len = 4;
        if (fcntl(cfd, F_SETLK, &req) == 0) _exit(13);
        if (errno != EAGAIN && errno != EACCES) _exit(14);

        // Non-overlapping range [0..4) must succeed
        req.l_start = 0;
        req.l_len = 4;
        if (fcntl(cfd, F_SETLK, &req) != 0) _exit(15);
        close(cfd);
        _exit(0);
    }
    int st = 0;
    CHECK(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0,
          "fcntl lock child failed status=%d exit=%d", st, WEXITSTATUS(st));

    // Unlock
    fl.l_type = F_UNLCK;
    CHECK(fcntl(fd, F_SETLK, &fl) == 0, "F_UNLCK");
    close(fd);
    unlink("lock_posix.dat");
}

// 5. pipe2 (O_CLOEXEC|O_NONBLOCK, broken pipe EPIPE + SIGPIPE, partial r/w)
static volatile sig_atomic_t g_sigpipe_seen = 0;
static void on_sigpipe(int sig) {
    (void)sig;
    g_sigpipe_seen = 1;
}

static void test_pipe2_and_epipe(void) {
    int p[2];
    CHECK(pipe2(p, O_CLOEXEC | O_NONBLOCK) == 0, "pipe2 CLOEXEC|NONBLOCK");
    CHECK((fcntl(p[0], F_GETFD) & FD_CLOEXEC) != 0, "pipe2 r FD_CLOEXEC");
    CHECK((fcntl(p[1], F_GETFD) & FD_CLOEXEC) != 0, "pipe2 w FD_CLOEXEC");
    CHECK((fcntl(p[0], F_GETFL) & O_NONBLOCK) != 0, "pipe2 r O_NONBLOCK");
    CHECK((fcntl(p[1], F_GETFL) & O_NONBLOCK) != 0, "pipe2 w O_NONBLOCK");

    char tmp[16];
    errno = 0;
    CHECK(read(p[0], tmp, sizeof(tmp)) < 0 && errno == EAGAIN, "empty O_NONBLOCK pipe -> EAGAIN");

    // lseek on pipe -> ESPIPE
    errno = 0;
    CHECK(lseek(p[0], 0, SEEK_CUR) < 0 && errno == ESPIPE, "lseek on pipe -> ESPIPE");

    // Partial write/read
    CHECK(write(p[1], "abcdef", 6) == 6, "pipe write 6");
    CHECK(read(p[0], tmp, 2) == 2 && memcmp(tmp, "ab", 2) == 0, "pipe partial read 2");
    CHECK(read(p[0], tmp, 16) == 4 && memcmp(tmp, "cdef", 4) == 0, "pipe read remaining 4");

    // Broken pipe -> EPIPE + SIGPIPE
    struct sigaction sa, old_sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_sigpipe;
    sigemptyset(&sa.sa_mask);
    CHECK(sigaction(SIGPIPE, &sa, &old_sa) == 0, "install SIGPIPE handler");

    close(p[0]);
    g_sigpipe_seen = 0;
    errno = 0;
    CHECK(write(p[1], "z", 1) < 0 && errno == EPIPE, "write broken pipe -> EPIPE");
    CHECK(g_sigpipe_seen == 1, "write broken pipe must raise SIGPIPE");
    close(p[1]);
    sigaction(SIGPIPE, &old_sa, NULL);
}

// 6. epoll edge cases: EPOLLET, EPOLLONESHOT, MOD/DEL, EBADF, EPERM (regular file), ELOOP (cycle)
static void test_epoll_edge_cases(void) {
    int ep = epoll_create1(EPOLL_CLOEXEC);
    CHECK(ep >= 0, "epoll_create1");

    // Invalid fd -> EBADF
    struct epoll_event ev;
    ev.events = EPOLLIN;
    ev.data.u64 = 1;
    errno = 0;
    CHECK(epoll_ctl(ep, EPOLL_CTL_ADD, 9999, &ev) < 0 && errno == EBADF,
          "epoll_ctl invalid fd -> EBADF");

    // Regular file -> EPERM
    int rfd = open("epoll_reg.txt", O_CREAT | O_RDWR | O_TRUNC, 0644);
    CHECK(rfd >= 0, "open reg file");
    errno = 0;
    CHECK(epoll_ctl(ep, EPOLL_CTL_ADD, rfd, &ev) < 0 && errno == EPERM,
          "epoll_ctl regular file -> EPERM");
    close(rfd);
    unlink("epoll_reg.txt");

    // Self-add -> EINVAL, cycle ep -> ep2 -> ep -> ELOOP
    errno = 0;
    CHECK(epoll_ctl(ep, EPOLL_CTL_ADD, ep, &ev) < 0 && errno == EINVAL,
          "epoll_ctl self-add -> EINVAL");
    int ep2 = epoll_create1(EPOLL_CLOEXEC);
    CHECK(ep2 >= 0, "epoll_create1 ep2");
    CHECK(epoll_ctl(ep, EPOLL_CTL_ADD, ep2, &ev) == 0, "epoll add ep2 to ep");
    errno = 0;
    CHECK(epoll_ctl(ep2, EPOLL_CTL_ADD, ep, &ev) < 0 && errno == ELOOP,
          "epoll cycle ep2->ep -> ELOOP");
    CHECK(epoll_ctl(ep, EPOLL_CTL_DEL, ep2, NULL) == 0, "epoll del ep2");
    close(ep2);

    // EPOLLET + EPOLLONESHOT + MOD/DEL on pipe
    int p[2];
    CHECK(pipe2(p, O_NONBLOCK) == 0, "pipe2 for epoll");
    ev.events = EPOLLIN | EPOLLET;
    ev.data.u64 = 0x1234;
    CHECK(epoll_ctl(ep, EPOLL_CTL_ADD, p[0], &ev) == 0, "epoll add pipe");
    CHECK(write(p[1], "x", 1) == 1, "write x");
    struct epoll_event out[4];
    CHECK(epoll_wait(ep, out, 4, 100) == 1 && out[0].data.u64 == 0x1234, "EPOLLET first fire");
    CHECK(epoll_wait(ep, out, 4, 0) == 0, "EPOLLET must not refire without new edge");

    // MOD to EPOLLONESHOT rearms
    ev.events = EPOLLIN | EPOLLONESHOT;
    ev.data.u64 = 0x5678;
    CHECK(epoll_ctl(ep, EPOLL_CTL_MOD, p[0], &ev) == 0, "epoll mod EPOLLONESHOT");
    CHECK(epoll_wait(ep, out, 4, 100) == 1 && out[0].data.u64 == 0x5678, "EPOLLONESHOT fire");
    CHECK(epoll_wait(ep, out, 4, 0) == 0, "EPOLLONESHOT disarmed");
    CHECK(epoll_ctl(ep, EPOLL_CTL_DEL, p[0], NULL) == 0, "epoll del pipe");
    errno = 0;
    CHECK(epoll_ctl(ep, EPOLL_CTL_DEL, p[0], NULL) < 0 && errno == ENOENT,
          "epoll del missing -> ENOENT");

    close(p[0]);
    close(p[1]);
    close(ep);
}

// 7. mmap / munmap / mprotect / mremap / msync edge cases
static void test_mmap_edge_cases(void) {
    // W^X rejection (PROT_WRITE | PROT_EXEC) + valid W^X JIT transition (RW -> RX -> execute!)
    errno = 0;
    void *wx = mmap(NULL, 4096, PROT_READ | PROT_WRITE | PROT_EXEC,
                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(wx == MAP_FAILED && (errno == EACCES || errno == EPERM), "W^X mmap must fail");

    unsigned char *jit = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                              MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(jit != MAP_FAILED, "mmap RW for W^X JIT");
    // x86_64: mov eax, 42; ret -> b8 2a 00 00 00 c3
    unsigned char code[] = { 0xb8, 0x2a, 0x00, 0x00, 0x00, 0xc3 };
    memcpy(jit, code, sizeof(code));
    errno = 0;
    CHECK(mprotect(jit, 4096, PROT_READ | PROT_WRITE | PROT_EXEC) < 0
              && (errno == EACCES || errno == EPERM),
          "mprotect RWX must fail W^X");
    CHECK(mprotect(jit, 4096, PROT_READ | PROT_EXEC) == 0, "mprotect RW -> RX for JIT");
    int (*jit_fn)(void) = (int (*)(void))(void *)jit;
    CHECK(jit_fn() == 42, "W^X JIT RX call returned %d", jit_fn());
    CHECK(munmap(jit, 4096) == 0, "munmap JIT page");

    // PROT_NONE -> mprotect RW -> write -> mprotect RO
    void *p = mmap(NULL, 16384, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(p != MAP_FAILED, "mmap PROT_NONE 16K");
    CHECK(mprotect(p, 16384, PROT_READ | PROT_WRITE) == 0, "mprotect PROT_NONE -> RW");
    memset(p, 0x5A, 16384);
    CHECK(mprotect((char *)p + 4096, 4096, PROT_READ) == 0, "mprotect middle page RO");

    // Partial munmap of middle page [4096..8192), keep [0..4096) and [8192..16384)
    CHECK(munmap((char *)p + 4096, 4096) == 0, "partial munmap middle page");
    CHECK(((unsigned char *)p)[0] == 0x5A, "prefix page intact after partial munmap");
    CHECK(((unsigned char *)p)[8192] == 0x5A, "suffix page intact after partial munmap");
    CHECK(munmap(p, 4096) == 0, "munmap prefix");
    CHECK(munmap((char *)p + 8192, 8192) == 0, "munmap suffix");

    // Unmapped mremap -> EFAULT
    errno = 0;
    void *bad = mremap((void *)0x12345000UL, 4096, 8192, MREMAP_MAYMOVE);
    CHECK(bad == MAP_FAILED && errno == EFAULT, "mremap unmapped -> EFAULT");

    // MAP_SHARED file writeback + msync
    int fd = open("mmap_shared.bin", O_CREAT | O_RDWR | O_TRUNC, 0644);
    CHECK(fd >= 0, "open mmap_shared.bin");
    char zeros[4096] = {0};
    CHECK(write(fd, zeros, sizeof(zeros)) == 4096, "init mmap_shared.bin");
    char *mp = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    CHECK(mp != MAP_FAILED, "mmap MAP_SHARED");
    memcpy(mp + 100, "MSYNC-OK", 8);
    CHECK(msync(mp, 4096, MS_SYNC) == 0, "msync MS_SYNC");
    CHECK(munmap(mp, 4096) == 0, "munmap MAP_SHARED");
    char check[16] = {0};
    CHECK(pread(fd, check, 8, 100) == 8 && memcmp(check, "MSYNC-OK", 8) == 0,
          "MAP_SHARED writeback persisted got '%s'", check);
    close(fd);
    unlink("mmap_shared.bin");
}

// 8. Signals: rt_sigprocmask, SA_SIGINFO, SA_RESETHAND, SA_RESTART, nested, kill(0), tgkill, signalfd4
static volatile sig_atomic_t g_sig_count = 0;
static volatile sig_atomic_t g_sig_info_signo = 0;
static volatile sig_atomic_t g_nested_depth = 0;
static volatile sig_atomic_t g_max_nested = 0;

static void siginfo_handler(int sig, siginfo_t *info, void *uctx) {
    (void)uctx;
    g_sig_count++;
    g_sig_info_signo = info ? info->si_signo : -1;
    g_nested_depth++;
    if (g_nested_depth > g_max_nested) g_max_nested = g_nested_depth;
    if (sig == SIGUSR1 && g_nested_depth == 1) {
        // Trigger nested SIGUSR2 while inside SIGUSR1 handler
        kill(getpid(), SIGUSR2);
    }
    g_nested_depth--;
}

static volatile sig_atomic_t g_resethand_count = 0;
static void resethand_handler(int sig) {
    (void)sig;
    g_resethand_count++;
}

static void test_signals_and_signalfd(void) {
    // SA_SIGINFO + nested SIGUSR2 inside SIGUSR1
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = siginfo_handler;
    sa.sa_flags = SA_SIGINFO | SA_RESTART;
    sigemptyset(&sa.sa_mask);
    CHECK(sigaction(SIGUSR1, &sa, NULL) == 0, "sigaction SIGUSR1");
    CHECK(sigaction(SIGUSR2, &sa, NULL) == 0, "sigaction SIGUSR2");

    // Mask SIGUSR1, raise via kill(0, SIGUSR1), verify held while masked, delivered on unmask!
    sigset_t mask, oldmask;
    sigemptyset(&mask);
    sigaddset(&mask, SIGUSR1);
    CHECK(sigprocmask(SIG_BLOCK, &mask, &oldmask) == 0, "block SIGUSR1");
    g_sig_count = 0;
    g_max_nested = 0;
    CHECK(kill(0, SIGUSR1) == 0, "kill(0, SIGUSR1)");
    CHECK(g_sig_count == 0, "blocked SIGUSR1 must not fire yet");
    CHECK(sigprocmask(SIG_SETMASK, &oldmask, NULL) == 0, "unblock SIGUSR1");
    CHECK(g_sig_count == 2, "SIGUSR1 + nested SIGUSR2 expected count=2 got %d", g_sig_count);
    CHECK(g_max_nested == 2, "nested signal depth expected 2 got %d", g_max_nested);
    CHECK(g_sig_info_signo == SIGUSR2 || g_sig_info_signo == SIGUSR1, "SA_SIGINFO signo");

    // tgkill
    g_sig_count = 0;
    pid_t tid = (pid_t)syscall(SYS_gettid);
    CHECK(syscall(SYS_tgkill, getpid(), tid, SIGUSR2) == 0, "tgkill SIGUSR2");
    CHECK(g_sig_count == 1, "tgkill delivered SIGUSR2");

    // SA_RESETHAND: handler resets to SIG_DFL after first delivery
    struct sigaction rsa, cur;
    memset(&rsa, 0, sizeof(rsa));
    rsa.sa_handler = resethand_handler;
    rsa.sa_flags = SA_RESETHAND;
    sigemptyset(&rsa.sa_mask);
    CHECK(sigaction(SIGUSR2, &rsa, NULL) == 0, "sigaction SA_RESETHAND");
    g_resethand_count = 0;
    CHECK(kill(getpid(), SIGUSR2) == 0, "raise SIGUSR2 for SA_RESETHAND");
    CHECK(g_resethand_count == 1, "SA_RESETHAND fired once");
    CHECK(sigaction(SIGUSR2, NULL, &cur) == 0 && cur.sa_handler == SIG_DFL,
          "SA_RESETHAND must reset disposition to SIG_DFL");

    // signalfd4
    sigset_t sfd_mask;
    sigemptyset(&sfd_mask);
    sigaddset(&sfd_mask, SIGUSR1);
    CHECK(sigprocmask(SIG_BLOCK, &sfd_mask, &oldmask) == 0, "block SIGUSR1 for signalfd");
    int sfd = signalfd(-1, &sfd_mask, SFD_NONBLOCK | SFD_CLOEXEC);
    CHECK(sfd >= 0, "signalfd4");
    CHECK(kill(getpid(), SIGUSR1) == 0, "kill SIGUSR1 for signalfd");
    struct signalfd_siginfo ssi;
    memset(&ssi, 0, sizeof(ssi));
    CHECK(read(sfd, &ssi, sizeof(ssi)) == (ssize_t)sizeof(ssi) && ssi.ssi_signo == SIGUSR1,
          "signalfd4 read SIGUSR1 got %u", ssi.ssi_signo);
    close(sfd);
    sigprocmask(SIG_SETMASK, &oldmask, NULL);
}

struct sa_restart_arg {
    pid_t pid;
    pid_t tid;
    int wfd;
    int write_after;
};

static volatile sig_atomic_t g_sa_restart_hits = 0;
static void sa_restart_handler(int sig) {
    (void)sig;
    g_sa_restart_hits++;
}

static void *sa_restart_signaler(void *vp) {
    struct sa_restart_arg *a = (struct sa_restart_arg *)vp;
    struct timespec nap = { .tv_sec = 0, .tv_nsec = 15 * 1000 * 1000 };
    nanosleep(&nap, NULL);
    syscall(SYS_tgkill, a->pid, a->tid, SIGUSR1);
    if (a->write_after) {
        nanosleep(&nap, NULL);
        const char *msg = "RSTR";
        ssize_t ignored = write(a->wfd, msg, 4);
        (void)ignored;
    }
    return NULL;
}

static void test_sa_restart_behavior(void) {
    int rp[2];
    CHECK(pipe2(rp, O_CLOEXEC) == 0, "pipe2 for SA_RESTART test");

    // Case 1: WITHOUT SA_RESTART -> blocking read() must return -1 with errno == EINTR!
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = sa_restart_handler;
    sa.sa_flags = 0;
    sigemptyset(&sa.sa_mask);
    CHECK(sigaction(SIGUSR1, &sa, NULL) == 0, "sigaction SIGUSR1 without SA_RESTART");

    g_sa_restart_hits = 0;
    struct sa_restart_arg arg1 = {
        .pid = getpid(),
        .tid = (pid_t)syscall(SYS_gettid),
        .wfd = rp[1],
        .write_after = 0,
    };
    pthread_t th1;
    CHECK(pthread_create(&th1, NULL, sa_restart_signaler, &arg1) == 0, "pthread_create eintr");
    char buf[8] = {0};
    errno = 0;
    ssize_t r1 = read(rp[0], buf, 4);
    pthread_join(th1, NULL);
    CHECK(r1 < 0 && errno == EINTR, "read without SA_RESTART -> EINTR (got r=%zd)", r1);
    CHECK(g_sa_restart_hits == 1, "handler ran once without SA_RESTART");

    // Case 2: WITH SA_RESTART -> handler runs AND read() transparently restarts and receives "RSTR"!
    sa.sa_flags = SA_RESTART;
    CHECK(sigaction(SIGUSR1, &sa, NULL) == 0, "sigaction SIGUSR1 with SA_RESTART");
    g_sa_restart_hits = 0;
    struct sa_restart_arg arg2 = {
        .pid = getpid(),
        .tid = (pid_t)syscall(SYS_gettid),
        .wfd = rp[1],
        .write_after = 1,
    };
    pthread_t th2;
    CHECK(pthread_create(&th2, NULL, sa_restart_signaler, &arg2) == 0, "pthread_create restart");
    memset(buf, 0, sizeof(buf));
    ssize_t r2 = read(rp[0], buf, 4);
    pthread_join(th2, NULL);
    CHECK(r2 == 4 && memcmp(buf, "RSTR", 4) == 0, "read with SA_RESTART got r=%zd '%s'", r2, buf);
    CHECK(g_sa_restart_hits == 1, "handler ran once with SA_RESTART");

    close(rp[0]);
    close(rp[1]);
}

// 9. futex edge cases: EAGAIN, ETIMEDOUT, WAKE, CMP_REQUEUE, unaligned -> EINVAL, unmapped -> EFAULT
struct futex_ctx {
    uint32_t word1;
    uint32_t word2;
    int woke_ok;
};

static void *futex_waiter_fn(void *arg) {
    struct futex_ctx *c = (struct futex_ctx *)arg;
    long r = syscall(SYS_futex, &c->word1, FUTEX_WAIT_PRIVATE, 0, NULL, NULL, 0);
    if (r == 0) c->woke_ok = 1;
    return NULL;
}

static void test_futex_edge_cases(void) {
    uint32_t w = 42;
    // Value mismatch -> EAGAIN
    errno = 0;
    CHECK(syscall(SYS_futex, &w, FUTEX_WAIT_PRIVATE, 99, NULL, NULL, 0) < 0 && errno == EAGAIN,
          "FUTEX_WAIT mismatch -> EAGAIN");

    // Timeout -> ETIMEDOUT
    struct timespec ts = { .tv_sec = 0, .tv_nsec = 15 * 1000 * 1000 };
    errno = 0;
    CHECK(syscall(SYS_futex, &w, FUTEX_WAIT_PRIVATE, 42, &ts, NULL, 0) < 0 && errno == ETIMEDOUT,
          "FUTEX_WAIT timeout -> ETIMEDOUT");

    // Unaligned uaddr -> EINVAL
    errno = 0;
    CHECK(syscall(SYS_futex, ((char *)&w) + 1, FUTEX_WAIT_PRIVATE, 0, NULL, NULL, 0) < 0
              && errno == EINVAL,
          "FUTEX_WAIT unaligned -> EINVAL");

    // Unmapped uaddr -> EFAULT
    errno = 0;
    CHECK(syscall(SYS_futex, (void *)0x12345000UL, FUTEX_WAIT_PRIVATE, 0, NULL, NULL, 0) < 0
              && errno == EFAULT,
          "FUTEX_WAIT unmapped -> EFAULT");

    // FUTEX_CMP_REQUEUE + FUTEX_WAKE
    struct futex_ctx ctx = { .word1 = 0, .word2 = 0, .woke_ok = 0 };
    pthread_t th;
    CHECK(pthread_create(&th, NULL, futex_waiter_fn, &ctx) == 0, "pthread_create futex");
    struct timespec nap = { .tv_sec = 0, .tv_nsec = 15 * 1000 * 1000 };
    nanosleep(&nap, NULL);
    // CMP_REQUEUE mismatch -> EAGAIN
    errno = 0;
    CHECK(syscall(SYS_futex, &ctx.word1, FUTEX_CMP_REQUEUE_PRIVATE, 0, (void *)1, &ctx.word2, 777) < 0
              && errno == EAGAIN,
          "FUTEX_CMP_REQUEUE mismatch -> EAGAIN");
    // Requeue 0 wake, 1 requeue from word1 -> word2
    long rq = syscall(SYS_futex, &ctx.word1, FUTEX_CMP_REQUEUE_PRIVATE, 0, (void *)1, &ctx.word2, 0);
    CHECK(rq == 1, "FUTEX_CMP_REQUEUE expected 1 got %ld", rq);
    // Wake on word2
    long wk = syscall(SYS_futex, &ctx.word2, FUTEX_WAKE_PRIVATE, 1, NULL, NULL, 0);
    CHECK(wk == 1, "FUTEX_WAKE on requeued word2 expected 1 got %ld", wk);
    pthread_join(th, NULL);
    CHECK(ctx.woke_ok == 1, "requeued futex waiter did not wake cleanly");
}

// 10. preadv/pwritev negative offset -> EINVAL, statx, readlinkat, renameat2, unlinkat(AT_REMOVEDIR)
static void test_fs_syscalls(void) {
    int fd = open("fs_edge.txt", O_CREAT | O_RDWR | O_TRUNC, 0644);
    CHECK(fd >= 0, "open fs_edge.txt");
    char b[8] = "12345678";
    struct iovec iov = { .iov_base = b, .iov_len = 8 };
    errno = 0;
    CHECK(pwritev(fd, &iov, 1, -1) < 0 && errno == EINVAL, "pwritev neg offset -> EINVAL");
    CHECK(pwritev(fd, &iov, 1, 0) == 8, "pwritev 0");
    errno = 0;
    CHECK(preadv(fd, &iov, 1, -5) < 0 && errno == EINVAL, "preadv neg offset -> EINVAL");
    close(fd);

    // statx
    struct statx sx;
    memset(&sx, 0, sizeof(sx));
    CHECK(statx(AT_FDCWD, "fs_edge.txt", 0, STATX_BASIC_STATS, &sx) == 0 && sx.stx_size == 8,
          "statx size=8 got %llu", (unsigned long long)sx.stx_size);

    // readlinkat
    CHECK(symlink("fs_edge.txt", "fs_link") == 0, "symlink fs_link");
    char lbuf[64] = {0};
    ssize_t lr = readlinkat(AT_FDCWD, "fs_link", lbuf, sizeof(lbuf) - 1);
    CHECK(lr == 11 && strcmp(lbuf, "fs_edge.txt") == 0, "readlinkat got '%s'", lbuf);
    unlink("fs_link");

    // renameat2(RENAME_NOREPLACE | RENAME_EXCHANGE)
    int fd2 = open("fs_other.txt", O_CREAT | O_RDWR | O_TRUNC, 0644);
    CHECK(fd2 >= 0 && write(fd2, "OTHER", 5) == 5, "create fs_other.txt");
    close(fd2);

    errno = 0;
    CHECK(syscall(SYS_renameat2, AT_FDCWD, "fs_edge.txt", AT_FDCWD, "fs_other.txt", RENAME_NOREPLACE) < 0
              && errno == EEXIST,
          "renameat2 RENAME_NOREPLACE existing -> EEXIST");

    CHECK(syscall(SYS_renameat2, AT_FDCWD, "fs_edge.txt", AT_FDCWD, "fs_other.txt", RENAME_EXCHANGE) == 0,
          "renameat2 RENAME_EXCHANGE");
    // Verify swapped contents
    fd = open("fs_edge.txt", O_RDONLY);
    char check[16] = {0};
    CHECK(fd >= 0 && read(fd, check, 5) == 5 && memcmp(check, "OTHER", 5) == 0,
          "RENAME_EXCHANGE fs_edge.txt should have OTHER got '%s'", check);
    close(fd);
    fd2 = open("fs_other.txt", O_RDONLY);
    memset(check, 0, sizeof(check));
    CHECK(fd2 >= 0 && read(fd2, check, 8) == 8 && memcmp(check, "12345678", 8) == 0,
          "RENAME_EXCHANGE fs_other.txt should have 12345678 got '%s'", check);
    close(fd2);
    unlink("fs_edge.txt");
    unlink("fs_other.txt");

    // unlinkat(AT_REMOVEDIR)
    CHECK(mkdir("sub_dir", 0755) == 0, "mkdir sub_dir");
    errno = 0;
    CHECK(unlinkat(AT_FDCWD, "sub_dir", 0) < 0 && (errno == EISDIR || errno == EPERM),
          "unlinkat dir without AT_REMOVEDIR -> EISDIR");
    CHECK(unlinkat(AT_FDCWD, "sub_dir", AT_REMOVEDIR) == 0, "unlinkat AT_REMOVEDIR");
}

int main(void) {
    test_rlimits();
    test_open_flags();
    test_dup_variants();
    test_fcntl_locks();
    test_pipe2_and_epipe();
    test_epoll_edge_cases();
    test_mmap_edge_cases();
    test_signals_and_signalfd();
    test_sa_restart_behavior();
    test_futex_edge_cases();
    test_fs_syscalls();
    if (g_failures == 0) {
        printf("POSIX-CONFORMANCE-ALL-OK\n");
        return 0;
    }
    fprintf(stderr, "POSIX-CONFORMANCE-FAILED count=%d\n", g_failures);
    return 1;
}
"#;

#[test]
fn test_live_kvm_posix_syscall_conformance_c_suite() {
    let tmp = TempDir::new("posix_c");
    let gcc = find_gcc();
    let src_path = tmp.path().join("posix_conformance.c");
    let bin_path = tmp.path().join("posix_conformance");
    std::fs::write(&src_path, POSIX_CONFORMANCE_C).unwrap();

    let status = Command::new(&gcc)
        .arg("-O2")
        .arg("-pthread")
        .arg(&src_path)
        .arg("-o")
        .arg(&bin_path)
        .status()
        .expect("run host gcc");
    assert!(status.success(), "host gcc failed to compile conformance C suite");

    let run_dir = tmp.path().join("run");
    std::fs::create_dir_all(&run_dir).unwrap();

    let rep = run_bin_in_kvm(&bin_path, &[], &run_dir, &[], 256 * 1024 * 1024);
    let stdout = String::from_utf8_lossy(&rep.captured_stdout);
    let stderr = String::from_utf8_lossy(&rep.captured_stderr);
    eprintln!(
        "[phase6-posix-c] exit={} setup={:.2}ms exec={:.2}ms syscalls={} denied=[{}]\nstdout={stdout}\nstderr={stderr}",
        rep.exit_code,
        rep.setup_duration.as_secs_f64() * 1000.0,
        rep.exec_duration.as_secs_f64() * 1000.0,
        rep.stats.total_syscalls,
        format_denied(&rep),
    );
    assert_eq!(rep.exit_code, 0, "POSIX C conformance failed:\nstderr={stderr}");
    assert!(
        stdout.contains("POSIX-CONFORMANCE-ALL-OK"),
        "missing ok marker: {stdout}"
    );
}

// ============================================================================
// 6. Subsystem Concurrency Stress: io_uring SQPOLL + FUSE 7.45-7.48 + VirtNetNs
// ============================================================================

struct StressUringBackend;

impl UringBackend for StressUringBackend {
    fn poll_source(&self, _fd: i32, mask: u32) -> Result<PollSource, i32> {
        Ok(PollSource::Immediate(mask))
    }
}

#[test]
fn test_phase6_subsystem_stress_uring_fuse_virtnet() {
    // --- A. io_uring SQPOLL multi-batch concurrent submission + linked POLL_ADD + timeout stress ---
    {
        let params = IoUringParams {
            flags: IORING_SETUP_SQPOLL,
            sq_thread_idle: 20,
            ..Default::default()
        };
        let engine =
            Arc::new(IoUringEngine::new(64, &params, Arc::new(StressUringBackend)).unwrap());
        let mem = Arc::new(AtomicRingMemory::new(256 * 1024));
        let sq_off = 0u64;
        let cq_off = 0x1_0000u64;
        let sqes_off = 0x2_0000u64;
        engine
            .record_mmap(IORING_OFF_SQ_RING, sq_off, Arc::clone(&mem) as Arc<dyn RingMemory>)
            .unwrap();
        engine
            .record_mmap(IORING_OFF_CQ_RING, cq_off, Arc::clone(&mem) as Arc<dyn RingMemory>)
            .unwrap();
        engine
            .record_mmap(IORING_OFF_SQES, sqes_off, Arc::clone(&mem) as Arc<dyn RingMemory>)
            .unwrap();

        let total_ops = 128u32;
        let mut sq_tail = 0u32;
        let mut cq_head = 0u32;
        let mut seen = 0u32;

        while sq_tail < total_ops {
            let batch = 16u32.min(total_ops - sq_tail);
            for i in 0..batch {
                let idx = (sq_tail + i) & 63;
                let sqe = if i % 4 == 0 {
                    IoUringSqe {
                        opcode: IORING_OP_POLL_ADD,
                        flags: IOSQE_IO_LINK,
                        fd: 4,
                        op_flags: 1,
                        user_data: u64::from(sq_tail + i + 1),
                        ..Default::default()
                    }
                } else if i % 8 == 7 {
                    // Instant zero-duration timeout
                    IoUringSqe {
                        opcode: IORING_OP_TIMEOUT,
                        addr: 0x3_0000, // zeroed timespec in mem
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

            // Wait for CQEs via enter(0, batch, GETEVENTS)
            engine.enter(0, batch, IORING_ENTER_GETEVENTS).unwrap();
            let cq_tail = mem.atomic_load_u32(cq_off + 4, Ordering::Acquire).unwrap();
            while cq_head != cq_tail {
                let cidx = cq_head & 127;
                let mut cqe = [0u8; 16];
                mem.read_bytes(cq_off + 64 + u64::from(cidx) * 16, &mut cqe)
                    .unwrap();
                let ud = u64::from_le_bytes(cqe[0..8].try_into().unwrap());
                assert!(ud >= 1 && ud <= u64::from(total_ops), "bad cqe user_data={ud}");
                cq_head = cq_head.wrapping_add(1);
                seen += 1;
            }
            mem.atomic_store_u32(cq_off, cq_head, Ordering::Release)
                .unwrap();
        }
        assert_eq!(seen, total_ops, "SQPOLL dropped CQEs");
        engine.shutdown();
    }

    // --- B. FUSE 7.45-7.48 concurrent mount / read / write / unlink / rename / cache stress ---
    {
        let broker = Arc::new(FuseBroker::new());
        let transport = Arc::new(FuseTransport::new());
        let stop = Arc::new(AtomicBool::new(false));

        // Lightweight in-memory FUSE daemon handling Init, Lookup, Getattr, Open, Create, Read, Write, Unlink, Rename
        #[derive(Default)]
        struct MemFs {
            next_ino: u64,
            files: std::collections::BTreeMap<String, (u64, Vec<u8>)>,
        }
        let fs_state = Arc::new(Mutex::new(MemFs {
            next_ino: 2,
            files: std::collections::BTreeMap::new(),
        }));
        let t_srv = Arc::clone(&transport);
        let st_srv = Arc::clone(&fs_state);
        let stop_srv = Arc::clone(&stop);

        let daemon = thread::spawn(move || {
            while !stop_srv.load(Ordering::Acquire) {
                let req = match t_srv.dev_read_vec() {
                    Ok(r) => r,
                    Err(_) => break,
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
                        minor: FUSE_KERNEL_MINOR_VERSION,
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
                } else if opcode == FuseOpcode::Lookup as u32 {
                    let name = body
                        .split(|&b| b == 0)
                        .next()
                        .map(|s| String::from_utf8_lossy(s).into_owned())
                        .unwrap_or_default();
                    let g = st_srv.lock().unwrap();
                    if let Some(&(ino, ref data)) = g.files.get(&name) {
                        let attr = FuseAttr {
                            ino,
                            size: data.len() as u64,
                            mode: 0o100644,
                            nlink: 1,
                            ..Default::default()
                        };
                        FuseEntryOut {
                            nodeid: ino,
                            generation: 1,
                            entry_valid: 1,
                            attr_valid: 1,
                            entry_valid_nsec: 0,
                            attr_valid_nsec: 0,
                            attr,
                        }
                        .encode_into(&mut payload);
                    } else {
                        err = -libc_enoent();
                    }
                } else if opcode == FuseOpcode::Create as u32 {
                    // FuseCreateIn is 16 bytes followed by NUL-terminated name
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
                    let attr = FuseAttr {
                        ino,
                        size: 0,
                        mode: 0o100644,
                        nlink: 1,
                        ..Default::default()
                    };
                    FuseEntryOut {
                        nodeid: ino,
                        generation: 1,
                        entry_valid: 1,
                        attr_valid: 1,
                        entry_valid_nsec: 0,
                        attr_valid_nsec: 0,
                        attr,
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
                        err = -libc_enoent();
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
                        err = -libc_enoent();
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
                        attr_valid: 1,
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
                        err = -libc_enoent();
                    }
                } else if opcode == FuseOpcode::Rename as u32 || opcode == FuseOpcode::Rename2 as u32
                {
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
                        err = -libc_enoent();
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
                if t_srv.dev_write(&reply).is_err() {
                    break;
                }
            }
        });

        let vfs = Arc::new(FuseVfs::with_defaults(Arc::clone(&transport)));
        vfs.init().expect("FUSE init");
        broker.mount("/mnt/stress", Arc::clone(&vfs)).unwrap();

        // 4 concurrent client threads performing create -> write -> read -> rename -> unlink
        let barrier = Arc::new(Barrier::new(4));
        let mut workers = Vec::new();
        for tid in 0..4usize {
            let v = Arc::clone(&vfs);
            let b = Arc::clone(&barrier);
            workers.push(thread::spawn(move || {
                b.wait();
                for iter in 0..25usize {
                    let f1 = format!("t{tid}_i{iter}.txt");
                    let f2 = format!("t{tid}_i{iter}_ren.txt");
                    let msg = format!("fuse-stress-{tid}-{iter}").into_bytes();
                    let (entry, handle) = v.create(1, &f1, 0, 0o644, 0o022).unwrap();
                    let w = v.write(&handle, 0, &msg).unwrap();
                    assert_eq!(w, msg.len());
                    let got = v.read(&handle, 0, 64).unwrap();
                    assert_eq!(got, msg);
                    v.rename(1, &f1, 1, &f2, 0).unwrap();
                    let entry2 = v.lookup(1, &f2).unwrap();
                    assert_eq!(entry2.nodeid, entry.nodeid);
                    v.unlink(1, &f2).unwrap();
                }
            }));
        }
        for w in workers {
            w.join().unwrap();
        }

        // Also stress FuseCache concurrent insert + invalidate + writeback
        let cache = Arc::new(FuseCache::new());
        let mut c_threads = Vec::new();
        for t in 0..4u64 {
            let c = Arc::clone(&cache);
            c_threads.push(thread::spawn(move || {
                for i in 0..50u64 {
                    let ino = 100 + t * 100 + i;
                    c.insert_entry(
                        1,
                        &format!("e_{ino}"),
                        &FuseEntryOut {
                            nodeid: ino,
                            generation: 1,
                            entry_valid: 60,
                            attr_valid: 60,
                            entry_valid_nsec: 0,
                            attr_valid_nsec: 0,
                            attr: FuseAttr {
                                ino,
                                ..Default::default()
                            },
                        },
                    );
                    c.writeback_write(ino, 0, b"abcdefgh");
                    c.invalidate_inode(ino, 4, 0);
                    let dirty = c.take_dirty_chunks(ino);
                    assert_eq!(dirty, vec![(0, b"abcd".to_vec())]);
                }
            }));
        }
        for th in c_threads {
            th.join().unwrap();
        }

        stop.store(true, Ordering::Release);
        transport.abort();
        daemon.join().unwrap();
        let _ = broker.unmount("/mnt/stress");
    }

    // --- C. VirtNetNs concurrent TCP + UDP + monotonic firewall tightening stress ---
    {
        let mut switch = VirtSwitch::empty();
        let policy = FirewallPolicy::isolated_container();
        let _ = switch.create_namespace(INITIAL_NET_NS_ID, "stress-ns", policy);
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

        // Bind a TCP listener and UDP responder on 127.0.0.1
        let tcp_srv = {
            let mut r = router.lock().unwrap();
            let s = r
                .socket(INITIAL_NET_NS_ID, SockDomain::Inet, SockType::Stream, 0)
                .unwrap();
            r.bind(s, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 19001))
                .unwrap();
            r.listen(s, 64).unwrap();
            s
        };
        let udp_srv = {
            let mut r = router.lock().unwrap();
            let s = r
                .socket(INITIAL_NET_NS_ID, SockDomain::Inet, SockType::Dgram, 0)
                .unwrap();
            r.bind(s, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 19002))
                .unwrap();
            s
        };

        let served_tcp = Arc::new(AtomicUsize::new(0));
        let served_udp = Arc::new(AtomicUsize::new(0));
        let srv_done = Arc::new(AtomicBool::new(false));

        let ctx_tcp = net_ctx.clone();
        let tcp_cnt = Arc::clone(&served_tcp);
        let tcp_thread = thread::spawn(move || {
            for _ in 0..16 {
                let (conn, _) = ctx_tcp.accept_wait(tcp_srv, false).unwrap();
                let (data, _) = ctx_tcp.recvfrom_wait(conn, 64, false).unwrap();
                let mut r = ctx_tcp.router.lock().unwrap();
                r.sendto(conn, &data, None).unwrap();
                r.close(conn).unwrap();
                ctx_tcp.wake_all();
                tcp_cnt.fetch_add(1, Ordering::AcqRel);
            }
        });

        let ctx_udp = net_ctx.clone();
        let udp_cnt = Arc::clone(&served_udp);
        let udp_thread = thread::spawn(move || {
            for _ in 0..16 {
                let (data, from) = ctx_udp.recvfrom_wait(udp_srv, 64, false).unwrap();
                let mut r = ctx_udp.router.lock().unwrap();
                r.sendto(udp_srv, &data, from).unwrap();
                ctx_udp.wake_all();
                udp_cnt.fetch_add(1, Ordering::AcqRel);
            }
        });

        let mut clients = Vec::new();
        for cid in 0..4usize {
            let c_ctx = net_ctx.clone();
            clients.push(thread::spawn(move || {
                for i in 0..4usize {
                    // TCP echo
                    let sock = {
                        let mut r = c_ctx.router.lock().unwrap();
                        let s = r
                            .socket(INITIAL_NET_NS_ID, SockDomain::Inet, SockType::Stream, 0)
                            .unwrap();
                        r.connect(
                            s,
                            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 19001),
                        )
                        .unwrap();
                        let msg = format!("tcp-{cid}-{i}");
                        r.sendto(s, msg.as_bytes(), None).unwrap();
                        c_ctx.wake_all();
                        s
                    };
                    let (echo, _) = c_ctx.recvfrom_wait(sock, 64, false).unwrap();
                    assert_eq!(echo, format!("tcp-{cid}-{i}").as_bytes());
                    c_ctx.router.lock().unwrap().close(sock).unwrap();

                    // UDP echo
                    let usock = {
                        let mut r = c_ctx.router.lock().unwrap();
                        let s = r
                            .socket(INITIAL_NET_NS_ID, SockDomain::Inet, SockType::Dgram, 0)
                            .unwrap();
                        r.bind(s, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
                            .unwrap();
                        let msg = format!("udp-{cid}-{i}");
                        r.sendto(
                            s,
                            msg.as_bytes(),
                            Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 19002)),
                        )
                        .unwrap();
                        c_ctx.wake_all();
                        s
                    };
                    let (uecho, _) = c_ctx.recvfrom_wait(usock, 64, false).unwrap();
                    assert_eq!(uecho, format!("udp-{cid}-{i}").as_bytes());
                    c_ctx.router.lock().unwrap().close(usock).unwrap();
                }
            }));
        }

        for c in clients {
            c.join().unwrap();
        }
        tcp_thread.join().unwrap();
        udp_thread.join().unwrap();
        assert_eq!(served_tcp.load(Ordering::Acquire), 16);
        assert_eq!(served_udp.load(Ordering::Acquire), 16);

        // Monotonic firewall tightening under concurrency: deny all and verify new connects fail!
        net_ctx.tighten_deny_all();
        // Attempt to widen back to permissive -> must stay denied!
        net_ctx.tighten_policy(FirewallPolicy::transparent_host());

        let mut r = router.lock().unwrap();
        let blocked_sock = r
            .socket(INITIAL_NET_NS_ID, SockDomain::Inet, SockType::Stream, 0)
            .unwrap();
        let res = r.connect(
            blocked_sock,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 19001),
        );
        assert!(
            res.is_err(),
            "connect after tighten_deny_all must fail monotonically"
        );
        let _ = r.close(blocked_sock);
        let _ = r.close(tcp_srv);
        let _ = r.close(udp_srv);
        let _ = (srv_done, Instant::now());
    }
}

const fn libc_enoent() -> i32 {
    2
}
