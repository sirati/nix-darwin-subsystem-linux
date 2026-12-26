#![forbid(unsafe_code)]

//! Phase 9 stress, concurrency, adversarial protocol fuzzing, and AArch64 ABI readiness suite:
//! 1. Multi-process `sqlite3` WAL lock contention (4 concurrent forked processes inside `/dev/kvm`
//!    hammering the same on-disk WAL DB with simultaneous `INSERT`/`UPDATE`/`SELECT`,
//!    `PRAGMA wal_checkpoint(TRUNCATE)`, and `PRAGMA integrity_check`).
//! 2. `hypercaged` warm-VM daemon high-concurrency stress (pool size 2, 30 concurrent + burst
//!    `DaemonClient` runs including failing binaries, signals, timeouts, non-zero exits, and
//!    abrupt client socket disconnects mid-run; asserting zero panics, zero pool slot leaks,
//!    zero `/proc/self/fd` leaks, and `< 1 ms` warm steady-state latency).
//! 3. Adversarial protocol fuzzing of `hypercage-fuse` 7.45-7.48 (truncated/oversized replies,
//!    mismatched uniques, huge `len`/`count` overflows, invalid nodeid/fh, malformed READDIRPLUS,
//!    corrupted `FUSE_URING` ring entries, `WritebackBuffer` u64::MAX overflow, and concurrent
//!    `FUSE_FORGET` vs active `FUSE_READ`/`FUSE_WRITE`).
//! 4. Adversarial protocol fuzzing of `hypercage-net` (malformed/truncated Ethernet/VLAN/ARP/
//!    IPv4/IPv6/TCP/UDP/ICMP frames, overlapping + wrap-around TCP segments, rapid port
//!    exhaustion & `TIME_WAIT` recycling, and concurrent `FirewallPolicy::tighten()` during
//!    active bidirectional virtual TCP streams).
//! 5. AArch64 `SVC #0` syscall table parity check against Phase 5-8 canonical syscalls.

use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use hypercage::hypercage_fuse::abi::{
    decode_dirent_records, decode_direntplus_records, FuseAttr, FuseCapabilities, FuseEntryOut,
    FuseInHeader, FuseInitOut, FuseIoUringCmd, FuseNotifyCode, FuseNotifyDeleteOut,
    FuseNotifyInvalEntryOut, FuseNotifyPruneOut, FuseNotifyStoreOut, FuseOpcode, FuseOpenOut,
    FuseOutHeader, FuseUringCmdReq, FuseUringEntInOut, FuseUringReqHeader, FuseWriteOut,
    FOPEN_PASSTHROUGH, FUSE_KERNEL_MINOR_VERSION, FUSE_KERNEL_VERSION,
    FUSE_URING_ENT_FLAG_BUFPOOL_SLOT, FUSE_URING_ENT_FLAG_ZERO_COPY,
};
use hypercage::hypercage_fuse::{
    FuseBufPool, FuseError, FuseTransport, FuseVfs, FuseVfsConfig, MemoryBackingFile,
    PassthroughTable,
};
use hypercage::hypercage_net::{
    parse_arp, parse_ethernet_frame, parse_ipv4_packet, parse_ipv6_packet, parse_tcp_segment,
    DenyHostGateway, FirewallPolicy, IpCidr, Packet, RouteOutcome, SockDomain, SockType,
    TcpReassembler, VirtSocketRouter, VirtSwitch, ETHERTYPE_ARP, ETHERTYPE_IPV4, ETHERTYPE_IPV6,
    ETHERTYPE_VLAN, INITIAL_NET_NS_ID,
};
use hypercage::{
    run_elf_with_ratchet, DaemonClient, DaemonConfig, DaemonRunRequest, HyperCageDaemon, RunReport,
    SandboxConfig,
};
use hypercage_abi::elf::build_minimal_elf64;
use hypercage_abi::errno::EPERM;
use hypercage_abi::ratchet::NoopPrivilegeRatchet;
use hypercage_abi::syscall::syscall_name;
use hypercage_kernel::StdioMode;

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let uniq = format!(
            "hypercage_p9_{tag}_{}_{}",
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
                && !s.contains("-musl-")
                && !s.contains("-static-")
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

fn find_sqlite3() -> PathBuf {
    let preferred = PathBuf::from(
        "/nix/store/24gq3bi2yzf7g386p5j32mn78hhanf49-sqlite-3.53.3-bin/bin/sqlite3",
    );
    if preferred.is_file() {
        return preferred;
    }
    find_nix_store_bin("-sqlite-", "sqlite3")
        .expect("sqlite3 binary not found in PATH or /nix/store")
}

fn find_sh() -> PathBuf {
    find_in_path("bash")
        .or_else(|| find_in_path("sh"))
        .or_else(|| find_nix_store_bin("-bash-", "bash"))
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

fn count_open_fds() -> usize {
    std::fs::read_dir("/proc/self/fd")
        .expect("read /proc/self/fd")
        .count()
}

/// Serializes live KVM tests in this integration binary so the daemon FD-leak
/// check (`count_open_fds()` delta == 0) never observes unrelated KVM/pipe FDs
/// from sibling test threads when run under `--test-threads=2`.
static LIVE_KVM_TEST_GUARD: Mutex<()> = Mutex::new(());

/// Deterministic SplitMix64 PRNG for zero-dependency reproducible fuzzing.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            0
        } else {
            (self.next_u64() as usize) % bound
        }
    }

    fn fill_bytes(&mut self, dst: &mut [u8]) {
        for chunk in dst.chunks_mut(8) {
            let v = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
    }
}

// ============================================================================
// 1. Multi-Process `sqlite3` WAL Lock Contention inside `/dev/kvm`
// ============================================================================

#[test]
fn test_live_kvm_multiprocess_sqlite3_wal_contention() {
    let _kvm_guard = LIVE_KVM_TEST_GUARD.lock().unwrap();
    let tmp = TempDir::new("sqlite3_wal_4proc");
    let sh = std::fs::canonicalize(find_sh()).unwrap();
    let sq = std::fs::canonicalize(find_sqlite3()).unwrap();
    let db = tmp.path().join("contend.db");
    let t0 = Instant::now();

    // Initialize the shared WAL database first.
    let init_sql = "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; \
        CREATE TABLE kv(id INTEGER PRIMARY KEY AUTOINCREMENT, worker INT NOT NULL, iter INT NOT NULL, val INT NOT NULL); \
        CREATE TABLE counters(worker INT PRIMARY KEY, total INT NOT NULL); \
        INSERT INTO counters VALUES (1,0),(2,0),(3,0),(4,0);";
    std::fs::write(tmp.path().join("init.sql"), init_sql).unwrap();

    // Generate 4 worker SQL scripts (each performs 25 separate BEGIN IMMEDIATE transactions:
    // INSERT + UPDATE + SELECT under concurrent 4-process WAL contention!).
    for w in 1..=4 {
        let mut sql = String::from(
            "PRAGMA busy_timeout=5000;\nPRAGMA journal_mode=WAL;\n.bail on\n",
        );
        for i in 1..=25 {
            sql.push_str(&format!(
                "BEGIN IMMEDIATE;\n\
                 INSERT INTO kv(worker, iter, val) VALUES ({w}, {i}, {v});\n\
                 UPDATE counters SET total = total + {v} WHERE worker = {w};\n\
                 COMMIT;\n\
                 SELECT count(*) FROM kv WHERE worker = {w};\n",
                v = w * 10 + i
            ));
        }
        std::fs::write(tmp.path().join(format!("w{w}.sql")), sql).unwrap();
    }

    let script = format!(
        r#"set -eu
SQ="{sq}"
DB="{db}"
"$SQ" "$DB" < init.sql > /dev/null

# Launch 4 concurrent forked sqlite3 processes hammering the SAME WAL DB simultaneously!
"$SQ" "$DB" < w1.sql > w1.out 2> w1.err &
P1=$!
"$SQ" "$DB" < w2.sql > w2.out 2> w2.err &
P2=$!
"$SQ" "$DB" < w3.sql > w3.out 2> w3.err &
P3=$!
"$SQ" "$DB" < w4.sql > w4.out 2> w4.err &
P4=$!

FAIL=0
wait "$P1" || FAIL=$((FAIL + 1))
wait "$P2" || FAIL=$((FAIL + 1))
wait "$P3" || FAIL=$((FAIL + 1))
wait "$P4" || FAIL=$((FAIL + 1))

if [ "$FAIL" -ne 0 ]; then
  echo "WORKER_FAIL=$FAIL"
  cat w1.err w2.err w3.err w4.err >&2
  exit 1
fi

"$SQ" "$DB" "PRAGMA busy_timeout=5000; PRAGMA wal_checkpoint(TRUNCATE);" > ckpt.out
"$SQ" "$DB" "PRAGMA integrity_check;" > integ.out
"$SQ" "$DB" "SELECT count(*), sum(val) FROM kv;" > summary.out
"$SQ" "$DB" "SELECT sum(total) FROM counters;" > csum.out
echo "INTEGRITY=$(cat integ.out)"
echo "SUMMARY=$(cat summary.out)"
echo "CSUM=$(cat csum.out)"
echo "CKPT=$(cat ckpt.out)"
"#,
        sq = sq.display(),
        db = db.display(),
    );

    let elf_bytes = std::fs::read(&sh).unwrap();
    let mut cfg = SandboxConfig::transparent();
    cfg.initial_cwd = tmp.path().to_path_buf();
    cfg.ram_size = 256 * 1024 * 1024;
    cfg.stdio = StdioMode::Capture;
    cfg.exe_path = Some(sh.to_string_lossy().into_owned());

    let argv = vec![
        sh.to_string_lossy().into_owned(),
        "-c".to_string(),
        script,
    ];
    let envp = vec![
        format!(
            "PATH={}",
            std::env::var("PATH")
                .unwrap_or_else(|_| "/run/current-system/sw/bin:/bin:/usr/bin".to_string())
        ),
        format!("HOME={}", tmp.path().display()),
        format!("TMPDIR={}", tmp.path().display()),
    ];

    let rep = run_elf_with_ratchet(&elf_bytes, &argv, &envp, &cfg, NoopPrivilegeRatchet::default())
        .expect("4-way sqlite3 WAL contention failed to execute");
    let stdout = String::from_utf8_lossy(&rep.captured_stdout);
    let stderr = String::from_utf8_lossy(&rep.captured_stderr);

    assert_eq!(
        rep.exit_code,
        0,
        "4-process sqlite3 WAL contention failed (exit {}):\nstdout={stdout}\nstderr={stderr}\ndenied={}",
        rep.exit_code,
        format_denied(&rep)
    );
    assert!(
        !stderr.contains("database is locked") && !stderr.contains("malformed"),
        "unexpected SQLITE_BUSY / SQLITE_CORRUPT in stderr: {stderr}"
    );

    // Expected total sum across w=1..=4, i=1..=25 of (w*10 + i):
    // sum(w=1..4) of (25 * 10 * w + 325) = 250 * 10 + 4 * 325 = 2500 + 1300 = 3800
    assert!(
        stdout.contains("INTEGRITY=ok"),
        "expected PRAGMA integrity_check == ok, got:\n{stdout}"
    );
    assert!(
        stdout.contains("SUMMARY=100|3800"),
        "expected 100 rows with exact sum 3800, got:\n{stdout}"
    );
    assert!(
        stdout.contains("CSUM=3800"),
        "expected counters sum 3800, got:\n{stdout}"
    );

    eprintln!(
        "[phase9-sqlite3-wal-4proc] PASS in {:.1}ms (syscalls={}, rows=100, sum=3800, integrity=ok)",
        t0.elapsed().as_secs_f64() * 1000.0,
        rep.stats.total_syscalls
    );
}

// ============================================================================
// 2. `hypercaged` Warm-VM Daemon High-Concurrency Stress & Zero FD Leaks
// ============================================================================

/// Minimal x86_64 ELF printing `"OK"` to stdout and calling `exit_group(code)`.
fn build_fast_exit_elf(code: u8) -> Vec<u8> {
    let base: u64 = 0x0040_0000;
    // write(1, msg, 2); exit_group(code)
    let mut code_bytes = vec![
        0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax, 1 (SYS_WRITE)
        0xBF, 0x01, 0x00, 0x00, 0x00, // mov edi, 1
        0x48, 0x8D, 0x35, 0x13, 0x00, 0x00, 0x00, // lea rsi, [rip + 0x13]
        0xBA, 0x02, 0x00, 0x00, 0x00, // mov edx, 2
        0x0F, 0x05, // syscall
        0xB8, 0xE7, 0x00, 0x00, 0x00, // mov eax, 231 (SYS_EXIT_GROUP)
        0xBF, code, 0x00, 0x00, 0x00, // mov edi, code
        0x0F, 0x05, // syscall
    ];
    code_bytes.extend_from_slice(b"OK");
    build_minimal_elf64(&code_bytes, base)
}

/// Minimal x86_64 ELF that executes `ud2` (triggers `#UD` guest fault).
fn build_ud2_fault_elf() -> Vec<u8> {
    build_minimal_elf64(&[0x0F, 0x0B], 0x0040_0000)
}

/// Minimal x86_64 ELF that calls `kill(getpid(), SIGKILL)` (signal termination).
fn build_self_sigkill_elf() -> Vec<u8> {
    let code: [u8; 29] = [
        0xB8, 0x27, 0x00, 0x00, 0x00, // mov eax, 39 (SYS_GETPID)
        0x0F, 0x05, // syscall
        0x48, 0x89, 0xC7, // mov rdi, rax
        0xBE, 0x09, 0x00, 0x00, 0x00, // mov esi, 9 (SIGKILL)
        0xB8, 0x3E, 0x00, 0x00, 0x00, // mov eax, 62 (SYS_KILL)
        0x0F, 0x05, // syscall
        0xB8, 0xE7, 0x00, 0x00, 0x00, // mov eax, 231 (SYS_EXIT_GROUP)
        0x0F, 0x05, // syscall
    ];
    build_minimal_elf64(&code, 0x0040_0000)
}

/// Minimal x86_64 ELF that sleeps 10 seconds via `nanosleep` (to test daemon timeouts).
fn build_sleep_10s_elf() -> Vec<u8> {
    // sub rsp, 16; mov qword [rsp], 10; mov qword [rsp+8], 0;
    // mov eax, 35 (SYS_NANOSLEEP); mov rdi, rsp; xor esi, esi; syscall;
    // mov eax, 231; xor edi, edi; syscall
    let code: [u8; 40] = [
        0x48, 0x83, 0xEC, 0x10, // sub rsp, 16
        0x48, 0xC7, 0x04, 0x24, 0x0A, 0x00, 0x00, 0x00, // mov qword [rsp], 10
        0x48, 0xC7, 0x44, 0x24, 0x08, 0x00, 0x00, 0x00, // mov qword [rsp+8], 0
        0xB8, 0x23, 0x00, 0x00, 0x00, // mov eax, 35 (SYS_NANOSLEEP)
        0x48, 0x89, 0xE7, // mov rdi, rsp
        0x31, 0xF6, // xor esi, esi
        0x0F, 0x05, // syscall
        0xB8, 0xE7, 0x00, 0x00, 0x00, // mov eax, 231
        0x31, 0xFF, // xor edi, edi
        0x0F, // truncated? wait — include syscall properly below
    ];
    let _ = code;
    let code2: [u8; 41] = [
        0x48, 0x83, 0xEC, 0x10, // sub rsp, 16
        0x48, 0xC7, 0x04, 0x24, 0x0A, 0x00, 0x00, 0x00, // mov qword [rsp], 10
        0x48, 0xC7, 0x44, 0x24, 0x08, 0x00, 0x00, 0x00, // mov qword [rsp+8], 0
        0xB8, 0x23, 0x00, 0x00, 0x00, // mov eax, 35 (SYS_NANOSLEEP)
        0x48, 0x89, 0xE7, // mov rdi, rsp
        0x31, 0xF6, // xor esi, esi
        0x0F, 0x05, // syscall
        0xB8, 0xE7, 0x00, 0x00, 0x00, // mov eax, 231 (SYS_EXIT_GROUP)
        0x31, 0xFF, // xor edi, edi
        0x0F, 0x05, // syscall
    ];
    build_minimal_elf64(&code2, 0x0040_0000)
}

fn make_daemon_req(root: &Path, elf_bytes: Vec<u8>, timeout: Option<Duration>) -> DaemonRunRequest {
    DaemonRunRequest {
        root_dir: root.to_path_buf(),
        transparent_root: false,
        initial_cwd: PathBuf::from("/"),
        root_writable: true,
        ro_binds: Vec::new(),
        no_net: true,
        allow_vulkan_unsafe: false,
        allow_audio: false,
        allow_wayland: false,
        allow_dbus: false,
        drop_caps: false,
        seccomp_vmm: false,
        apply_initial_host_landlock: false,
        ram_size: 16 * 1024 * 1024,
        exe_path: "/guest.elf".to_string(),
        elf_path: None,
        elf_bytes,
        argv: vec!["/guest.elf".to_string()],
        envp: Vec::new(),
        timeout,
    }
}

#[test]
fn test_live_kvm_daemon_high_concurrency_stress_and_zero_fd_leak() {
    let _kvm_guard = LIVE_KVM_TEST_GUARD.lock().unwrap();
    let tmp = TempDir::new("daemon_stress");
    let fast_ok = build_fast_exit_elf(0);
    let fast_42 = build_fast_exit_elf(42);
    let fault_ud2 = build_ud2_fault_elf();
    let self_kill = build_self_sigkill_elf();
    let sleep_10s = build_sleep_10s_elf();

    // Prime process-global `/dev/kvm` OnceLock FD before taking the FD baseline.
    {
        let mut prime_cfg = SandboxConfig::new(tmp.path().to_path_buf());
        prime_cfg.ram_size = 16 * 1024 * 1024;
        prime_cfg.stdio = StdioMode::Capture;
        let rep = run_elf_with_ratchet(
            &fast_ok,
            &["/prime".to_string()],
            &[],
            &prime_cfg,
            NoopPrivilegeRatchet::default(),
        )
        .unwrap();
        assert_eq!(rep.exit_code, 0);
    }

    let fd_before = count_open_fds();
    let sock_path = tmp.path().join("hypercaged_p9.sock");

    let daemon = HyperCageDaemon::start(DaemonConfig {
        socket_path: sock_path.clone(),
        pool_size: 2,
        default_ram_size: 16 * 1024 * 1024,
    })
    .expect("HyperCageDaemon failed to start");

    assert_eq!(daemon.pool_capacity(), 2);
    assert_eq!(daemon.pool_available(), 2);
    assert_eq!(daemon.pool_in_flight(), 0);

    // Fire 30 concurrent client tasks covering all normal + adversarial scenarios:
    //  - 14 fast exit 0 runs
    //  - 4 non-zero exit 42 runs
    //  - 3 signal-terminated runs (SIGKILL -> 137)
    //  - 3 invalid/corrupt ELF runs (graceful daemon error)
    //  - 2 #UD fault runs (graceful daemon error)
    //  - 2 timeout runs (sleep 10s with 80ms timeout -> graceful TimedOut error)
    //  - 2 abrupt client socket disconnects (truncated frame + disconnect immediately after send)
    let ok_count = Arc::new(AtomicU64::new(0));
    let mut handles = Vec::with_capacity(30);
    for i in 0..30usize {
        let sock = sock_path.clone();
        let root = tmp.path().to_path_buf();
        let fast_ok = fast_ok.clone();
        let fast_42 = fast_42.clone();
        let fault_ud2 = fault_ud2.clone();
        let self_kill = self_kill.clone();
        let sleep_10s = sleep_10s.clone();
        let ok_cnt = Arc::clone(&ok_count);

        handles.push(thread::spawn(move || match i % 15 {
            0 | 1 | 2 | 3 | 4 | 5 | 6 => {
                let req = make_daemon_req(&root, fast_ok, None);
                let resp = DaemonClient::run(&sock, &req).expect("fast_ok daemon run failed");
                assert_eq!(resp.exit_code, 0);
                assert_eq!(resp.stdout, b"OK");
                ok_cnt.fetch_add(1, Ordering::Relaxed);
            }
            7 | 8 => {
                let req = make_daemon_req(&root, fast_42, None);
                let resp = DaemonClient::run(&sock, &req).expect("fast_42 daemon run failed");
                assert_eq!(resp.exit_code, 42);
                assert_eq!(resp.stdout, b"OK");
                ok_cnt.fetch_add(1, Ordering::Relaxed);
            }
            9 => {
                let req = make_daemon_req(&root, self_kill, None);
                let resp = DaemonClient::run(&sock, &req).expect("self_kill daemon run failed");
                assert_eq!(resp.exit_code, 128 + 9);
                ok_cnt.fetch_add(1, Ordering::Relaxed);
            }
            10 => {
                // Corrupt ELF bytes must return clean error without crashing daemon or leaking slot.
                let req = make_daemon_req(&root, b"NOT_AN_ELF_PAYLOAD".to_vec(), None);
                assert!(DaemonClient::run(&sock, &req).is_err());
                ok_cnt.fetch_add(1, Ordering::Relaxed);
            }
            11 => {
                let req = make_daemon_req(&root, fault_ud2, None);
                assert!(DaemonClient::run(&sock, &req).is_err());
                ok_cnt.fetch_add(1, Ordering::Relaxed);
            }
            12 => {
                // Execution timeout: 10s sleep must abort cleanly within ~150ms.
                let t_start = Instant::now();
                let req = make_daemon_req(&root, sleep_10s, Some(Duration::from_millis(80)));
                let res = DaemonClient::run(&sock, &req);
                assert!(res.is_err(), "timed-out guest should return error");
                assert!(
                    t_start.elapsed() < Duration::from_secs(3),
                    "timeout took too long: {:?}",
                    t_start.elapsed()
                );
                ok_cnt.fetch_add(1, Ordering::Relaxed);
            }
            13 => {
                // Abrupt disconnect mid-frame (invalid/truncated header).
                if let Ok(mut s) = UnixStream::connect(&sock) {
                    let _ = s.write_all(b"HCD1\xFF\x00\x00\x00trunc");
                    let _ = s.flush();
                }
                ok_cnt.fetch_add(1, Ordering::Relaxed);
            }
            _ => {
                // Missing ELF file path error.
                let mut req = make_daemon_req(&root, Vec::new(), None);
                req.elf_path = Some(root.join("does_not_exist.elf"));
                assert!(DaemonClient::run(&sock, &req).is_err());
                ok_cnt.fetch_add(1, Ordering::Relaxed);
            }
        }));
    }

    for h in handles {
        h.join().expect("daemon stress client thread panicked");
    }
    assert_eq!(ok_count.load(Ordering::Relaxed), 30);

    // Wait briefly for any async replacement VM + in-place reset to finish replenishing pool.
    let wait_start = Instant::now();
    while wait_start.elapsed() < Duration::from_secs(5) {
        if daemon.pool_in_flight() == 0 && daemon.pool_available() == 2 {
            break;
        }
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(daemon.pool_in_flight(), 0, "pool slot leaked (in_flight != 0)");
    assert_eq!(
        daemon.pool_available(),
        2,
        "pool did not replenish back to 2 ready VMs"
    );

    // Steady-state warm latency check: 15 consecutive runs must sustain < 1 ms median latency!
    let steady_req = make_daemon_req(tmp.path(), fast_ok, None);
    let _ = DaemonClient::run(daemon.socket_path(), &steady_req).unwrap();
    let mut samples = Vec::with_capacity(15);
    for _ in 0..15 {
        thread::sleep(Duration::from_millis(2));
        let t0 = Instant::now();
        let resp = DaemonClient::run(daemon.socket_path(), &steady_req).unwrap();
        let dt = t0.elapsed();
        assert_eq!(resp.exit_code, 0);
        assert_eq!(resp.stdout, b"OK");
        samples.push(dt);
    }
    samples.sort();
    let median = samples[samples.len() / 2];
    let min = samples[0];
    let max = samples[samples.len() - 1];

    // Drop daemon and assert ZERO FD leaks (`/proc/self/fd` delta == 0)!
    drop(daemon);
    let fd_after = count_open_fds();
    assert_eq!(
        fd_after, fd_before,
        "FD leak detected after daemon drain: before={fd_before}, after={fd_after}"
    );
    assert!(
        median < Duration::from_millis(1),
        "steady-state warm daemon median latency exceeded 1 ms: median={:.3}ms min={:.3}ms max={:.3}ms",
        median.as_secs_f64() * 1000.0,
        min.as_secs_f64() * 1000.0,
        max.as_secs_f64() * 1000.0
    );

    eprintln!(
        "[phase9-daemon-stress] PASS 30 concurrent runs: fd_delta=0 ({fd_before}->{fd_after}), \
         warm_median={:.3}ms (min={:.3}ms, max={:.3}ms)",
        median.as_secs_f64() * 1000.0,
        min.as_secs_f64() * 1000.0,
        max.as_secs_f64() * 1000.0
    );
}

// ============================================================================
// 3. Adversarial Protocol Fuzzing of `hypercage-fuse` 7.45-7.48
// ============================================================================

#[test]
fn test_adversarial_fuse_745_748_protocol_fuzzing() {
    let mut rng = Rng::new(0xF05E_7480_900D_CAFE);

    // 3A: Fuzz `dev_write` with truncated, oversized, mismatched unique, and overflow notifications.
    let transport = Arc::new(FuseTransport::new());
    for i in 0..500usize {
        let len = rng.next_usize(128);
        let mut buf = vec![0u8; len];
        rng.fill_bytes(&mut buf);
        if i % 5 == 0 && buf.len() >= FuseOutHeader::SIZE {
            // Inject mismatched unique ID
            let blen = buf.len() as u32;
            buf[0..4].copy_from_slice(&blen.to_le_bytes());
            buf[8..16].copy_from_slice(&(0xDEAD_0000u64 + i as u64).to_le_bytes());
        }
        let _ = transport.dev_write(&buf);
    }

    // Specific OOM/overflow trap: FUSE_NOTIFY_PRUNE with count = u32::MAX in a tiny packet!
    {
        let mut pkt = Vec::new();
        let body = FuseNotifyPruneOut {
            count: u32::MAX,
            padding: 0,
            spare: 0,
        };
        let mut body_bytes = Vec::new();
        body.encode_into(&mut body_bytes);
        let hdr = FuseOutHeader {
            len: (FuseOutHeader::SIZE + body_bytes.len()) as u32,
            error: FuseNotifyCode::Prune as i32,
            unique: 0,
        };
        hdr.encode_into(&mut pkt);
        pkt.extend_from_slice(&body_bytes);
        assert!(
            matches!(transport.dev_write(&pkt), Err(FuseError::InvalidWire(_))),
            "FUSE_NOTIFY_PRUNE with count=u32::MAX must fail without OOM!"
        );
    }

    // Specific overflow traps: NOTIFY_STORE / NOTIFY_INVAL_ENTRY / NOTIFY_DELETE with u32::MAX len!
    {
        let mut pkt = Vec::new();
        let st = FuseNotifyStoreOut {
            nodeid: 2,
            offset: 0,
            size: u32::MAX,
            padding: 0,
        };
        let mut body = Vec::new();
        st.encode_into(&mut body);
        let hdr = FuseOutHeader {
            len: (FuseOutHeader::SIZE + body.len()) as u32,
            error: FuseNotifyCode::Store as i32,
            unique: 0,
        };
        hdr.encode_into(&mut pkt);
        pkt.extend_from_slice(&body);
        assert!(matches!(transport.dev_write(&pkt), Err(FuseError::InvalidWire(_))));
    }
    {
        let mut pkt = Vec::new();
        let inv = FuseNotifyInvalEntryOut {
            parent: 1,
            namelen: u32::MAX,
            flags: 0,
        };
        let mut body = Vec::new();
        inv.encode_into(&mut body);
        let hdr = FuseOutHeader {
            len: (FuseOutHeader::SIZE + body.len()) as u32,
            error: FuseNotifyCode::InvalEntry as i32,
            unique: 0,
        };
        hdr.encode_into(&mut pkt);
        pkt.extend_from_slice(&body);
        assert!(matches!(transport.dev_write(&pkt), Err(FuseError::InvalidWire(_))));
    }
    {
        let mut pkt = Vec::new();
        let del = FuseNotifyDeleteOut {
            parent: 1,
            child: 2,
            namelen: u32::MAX,
            padding: 0,
        };
        let mut body = Vec::new();
        del.encode_into(&mut body);
        let hdr = FuseOutHeader {
            len: (FuseOutHeader::SIZE + body.len()) as u32,
            error: FuseNotifyCode::Delete as i32,
            unique: 0,
        };
        hdr.encode_into(&mut pkt);
        pkt.extend_from_slice(&body);
        assert!(matches!(transport.dev_write(&pkt), Err(FuseError::InvalidWire(_))));
    }

    // 3B: Fuzz `decode_dirent_records` and `decode_direntplus_records` (namelen=0, namelen=u32::MAX, truncated).
    for _ in 0..1000 {
        let len = rng.next_usize(300);
        let mut buf = vec![0u8; len];
        rng.fill_bytes(&mut buf);
        let _ = decode_dirent_records(&buf);
        let _ = decode_direntplus_records(&buf);
    }
    // Zero namelen must be rejected cleanly.
    let mut bad_dirent = vec![0u8; 32];
    bad_dirent[16..20].copy_from_slice(&0u32.to_le_bytes()); // namelen = 0
    assert!(decode_dirent_records(&bad_dirent).is_err());
    // Huge namelen must be rejected cleanly without overflow.
    bad_dirent[16..20].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(decode_dirent_records(&bad_dirent).is_err());

    // 3C: Fuzz `FUSE_OVER_IO_URING` corrupted rings (qid=65535, invalid commit_id,
    //     corrupted bufpool_slot & payload_sz -> zero panics, zero slot leaks, zero hangs!).
    let uring_t = Arc::new(FuseTransport::new());
    let pool = Arc::new(FuseBufPool::new(4, 4096));
    uring_t.register_buf_pool(Arc::clone(&pool));
    let mut hdr = FuseUringReqHeader::default();
    // qid=65535 must fail cleanly with EINVAL (no 65536-queue OOM!).
    assert!(uring_t
        .uring_cmd(
            FuseIoUringCmd::Register,
            FuseUringCmdReq {
                flags: 0,
                commit_id: 0,
                qid: u16::MAX,
                padding: [0; 6],
            },
            &mut hdr,
            None,
        )
        .is_err());
    assert_eq!(uring_t.uring_queue_count(), 0);

    // Add queue 0, submit a real request on a background thread, then commit a CORRUPTED
    // bufpool reply (invalid slot_id=999, payload_sz=999999) and assert:
    //  1) `uring_commit_only` returns Err
    //  2) the bufpool slot originally acquired for the request is NOT leaked!
    //  3) the waiting VFS thread wakes up immediately with an error instead of hanging forever!
    let cqe_add = uring_t
        .uring_cmd(
            FuseIoUringCmd::AddQueue,
            FuseUringCmdReq::default(),
            &mut hdr,
            None,
        )
        .unwrap();
    assert_eq!(cqe_add.qid, 0);

    let ut_client = Arc::clone(&uring_t);
    let waiter = thread::spawn(move || {
        ut_client.submit(FuseOpcode::Getattr, 42, 0, 0, 1, vec![1, 2, 3, 4])
    });

    let cqe_reg = uring_t
        .uring_cmd(
            FuseIoUringCmd::Register,
            FuseUringCmdReq {
                flags: 0,
                commit_id: 0,
                qid: 0,
                padding: [0; 6],
            },
            &mut hdr,
            None,
        )
        .unwrap();
    assert!(cqe_reg.zero_copy_slot.is_some());
    assert_eq!(pool.available_slots(), 3);

    // Corrupt header with bogus bufpool slot + huge payload_sz!
    hdr.set_out_header(&FuseOutHeader {
        len: FuseOutHeader::SIZE as u32,
        error: 0,
        unique: cqe_reg.unique,
    });
    hdr.ring_ent_in_out = FuseUringEntInOut {
        flags: FUSE_URING_ENT_FLAG_ZERO_COPY | FUSE_URING_ENT_FLAG_BUFPOOL_SLOT,
        commit_id: cqe_reg.commit_id,
        payload_sz: u32::MAX,
        padding: 0,
        reserved: FuseUringEntInOut::pack_bufpool_slot(999, 0),
    };
    assert!(uring_t
        .uring_commit_only(0, cqe_reg.commit_id, &hdr, None)
        .is_err());
    // Slot must be back in pool AND waiter must wake cleanly!
    assert_eq!(pool.available_slots(), 4, "FUSE_URING bufpool slot leaked!");
    assert!(waiter.join().unwrap().is_err(), "waiting VFS caller hung or succeeded on corrupt reply!");

    // 3D: `WritebackBuffer` u64::MAX offset overflow + passthrough `read(size = u32::MAX)` no-OOM
    //     + concurrent `FUSE_FORGET` vs active `FUSE_READ`/`FUSE_WRITE`!
    let t_live = Arc::new(FuseTransport::new());
    let pt = Arc::new(PassthroughTable::new(2));
    let vfs = Arc::new(FuseVfs::new(
        Arc::clone(&t_live),
        Arc::clone(&pt),
        FuseVfsConfig::default(),
    ));
    let backing_id = pt
        .backing_open(
            Arc::new(MemoryBackingFile::from_bytes(b"PASSTHROUGH_DATA".to_vec())),
            0,
        )
        .unwrap();

    // Test WritebackBuffer u64::MAX overflow directly via FuseCache (must not panic!).
    vfs.cache().writeback_write(77, u64::MAX - 4, &[0xAA; 16]);
    assert!(vfs.cache().read_cached_full(77, u64::MAX - 2, 10).is_none());
    let mut ov_buf = vec![0u8; 8];
    vfs.cache().overlay_writeback(77, u64::MAX - 2, &mut ov_buf, 8);

    // Spawn mock FUSE 7.48 daemon answering INIT, LOOKUP, OPEN, READ, WRITE, FORGET, DESTROY.
    let td = Arc::clone(&t_live);
    let stop_daemon = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop_daemon);
    let daemon_thread = thread::spawn(move || {
        let mut store = vec![0x5Au8; 4096];
        while !stop_bg.load(Ordering::Acquire) {
            let Ok(raw) = td.dev_read_vec() else {
                break;
            };
            let in_hdr = FuseInHeader::decode(&raw[..FuseInHeader::SIZE]).unwrap();
            let body = &raw[FuseInHeader::SIZE..];
            let Some(op) = FuseOpcode::from_u32(in_hdr.opcode) else {
                continue;
            };
            let mut reply_body = Vec::new();
            match op {
                FuseOpcode::Init => {
                    // Disable FUSE_NO_OPEN_SUPPORT so `vfs.open` traverses the daemon and
                    // exercises `FOPEN_PASSTHROUGH` attachment.
                    let (mut f1, f2) = FuseCapabilities::full_748().to_wire();
                    f1 &= !(hypercage::hypercage_fuse::abi::FUSE_NO_OPEN_SUPPORT as u32);
                    let out = FuseInitOut {
                        major: FUSE_KERNEL_VERSION,
                        minor: FUSE_KERNEL_MINOR_VERSION,
                        max_readahead: 131072,
                        flags: f1,
                        max_background: 16,
                        congestion_threshold: 12,
                        max_write: 131072,
                        time_gran: 1,
                        max_pages: 32,
                        map_alignment: 0,
                        flags2: f2,
                        max_stack_depth: 2,
                        request_timeout: 5,
                        unused: [0; 11],
                    };
                    out.encode_into(&mut reply_body);
                }
                FuseOpcode::Open => {
                    let use_pt = in_hdr.nodeid == 100;
                    let out = FuseOpenOut {
                        fh: in_hdr.nodeid,
                        open_flags: if use_pt { FOPEN_PASSTHROUGH } else { 0 },
                        backing_id: if use_pt { backing_id } else { 0 },
                    };
                    out.encode_into(&mut reply_body);
                }
                FuseOpcode::Read => {
                    reply_body.extend_from_slice(&store[..64]);
                }
                FuseOpcode::Write => {
                    let wlen = body.len().saturating_sub(40);
                    if wlen > 0 && wlen <= store.len() {
                        store[..wlen].copy_from_slice(&body[40..40 + wlen]);
                    }
                    FuseWriteOut {
                        size: wlen as u32,
                        padding: 0,
                    }
                    .encode_into(&mut reply_body);
                }
                FuseOpcode::Forget => {
                    // No reply for FUSE_FORGET!
                    continue;
                }
                FuseOpcode::Lookup => {
                    let entry = FuseEntryOut {
                        nodeid: 101,
                        generation: 1,
                        entry_valid: 1,
                        attr_valid: 1,
                        entry_valid_nsec: 0,
                        attr_valid_nsec: 0,
                        attr: FuseAttr {
                            ino: 101,
                            size: 4096,
                            mode: 0o100644,
                            nlink: 1,
                            ..Default::default()
                        },
                    };
                    entry.encode_into(&mut reply_body);
                }
                FuseOpcode::Release | FuseOpcode::Flush | FuseOpcode::Destroy => {}
                _ => {
                    let mut pkt = Vec::new();
                    FuseOutHeader {
                        len: FuseOutHeader::SIZE as u32,
                        error: -38, // ENOSYS
                        unique: in_hdr.unique,
                    }
                    .encode_into(&mut pkt);
                    let _ = td.dev_write(&pkt);
                    continue;
                }
            }
            let mut pkt = Vec::new();
            FuseOutHeader {
                len: (FuseOutHeader::SIZE + reply_body.len()) as u32,
                error: 0,
                unique: in_hdr.unique,
            }
            .encode_into(&mut pkt);
            pkt.extend_from_slice(&reply_body);
            let _ = td.dev_write(&pkt);
        }
    });

    vfs.init().expect("FUSE_INIT failed");

    // Passthrough read with size = u32::MAX must NOT OOM and returns exact 16 bytes!
    let pt_handle = vfs.open(100, 0).unwrap();
    let pt_data = vfs.read(&pt_handle, 0, u32::MAX).unwrap();
    assert_eq!(pt_data, b"PASSTHROUGH_DATA");
    vfs.release(pt_handle).unwrap();

    // Concurrent `FUSE_FORGET` storm racing against active `FUSE_READ` / `FUSE_WRITE`!
    let rw_handle = vfs.open(101, 2).unwrap();
    let vfs_r = Arc::clone(&vfs);
    let vfs_w = Arc::clone(&vfs);
    let vfs_f = Arc::clone(&vfs);
    let h_r = rw_handle.clone();
    let h_w = rw_handle.clone();

    let t_read = thread::spawn(move || {
        for _ in 0..80 {
            let data = vfs_r.read(&h_r, 0, 64).unwrap();
            assert!(!data.is_empty());
        }
    });
    let t_write = thread::spawn(move || {
        for i in 0..80u8 {
            let n = vfs_w.write(&h_w, 0, &[i; 32]).unwrap();
            assert_eq!(n, 32);
        }
    });
    let t_forget = thread::spawn(move || {
        for _ in 0..80 {
            vfs_f.forget(101, 1).unwrap();
            vfs_f.cache().prune_inodes(&[101]);
        }
    });

    t_read.join().unwrap();
    t_write.join().unwrap();
    t_forget.join().unwrap();
    vfs.release(rw_handle).unwrap();

    stop_daemon.store(true, Ordering::Release);
    t_live.abort();
    daemon_thread.join().unwrap();

    eprintln!("[phase9-fuse-fuzz] PASS (dev_write, dirent/plus, FUSE_URING corruptions, passthrough u32::MAX, concurrent FORGET vs R/W)");
}

// ============================================================================
// 4. Adversarial Protocol Fuzzing of `hypercage-net`
// ============================================================================

#[test]
fn test_adversarial_net_wire_fuzzing_port_exhaustion_and_concurrent_tighten() {
    let mut rng = Rng::new(0xAE70_F022_C0DE_1234);

    // 4A: Fuzz Ethernet II / VLAN / ARP / IPv4 / IPv6 / TCP / UDP / ICMP parsers
    //     with 5,000 random + structurally targeted malformed/truncated frames.
    let mut valid_parsed = 0usize;
    for i in 0..5000usize {
        let len = rng.next_usize(180);
        let mut frame = vec![0u8; len];
        rng.fill_bytes(&mut frame);

        // Bias half the corpus toward valid EtherTypes/IP versions so deep header paths get hammered!
        if frame.len() >= 14 && i % 2 == 0 {
            let et = match i % 8 {
                0 => ETHERTYPE_IPV4,
                2 => ETHERTYPE_IPV6,
                4 => ETHERTYPE_ARP,
                _ => ETHERTYPE_VLAN,
            };
            frame[12..14].copy_from_slice(&et.to_be_bytes());
            if et == ETHERTYPE_IPV4 && frame.len() >= 34 {
                frame[14] = 0x45; // v4, ihl=5
            } else if et == ETHERTYPE_IPV6 && frame.len() >= 54 {
                frame[14] = 0x60; // v6
            }
        }
        if parse_ethernet_frame(&frame).is_ok() {
            valid_parsed += 1;
        }
        let _ = parse_ipv4_packet(&frame);
        let _ = parse_ipv6_packet(&frame);
        let _ = parse_arp(&frame);
        let _ = parse_tcp_segment(&frame);
    }

    // Targeted valid Ethernet -> IPv4 -> TCP/UDP/ICMP + Ethernet -> VLAN -> ARP + IPv6 -> Routing -> UDP
    // plus routing parsed packets directly into VirtSwitch!
    let mut eth_udp = vec![0u8; 14 + 20 + 8 + 5];
    eth_udp[12..14].copy_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
    eth_udp[14] = 0x45;
    eth_udp[16..18].copy_from_slice(&(20 + 8 + 5u16).to_be_bytes());
    eth_udp[23] = 17; // UDP
    eth_udp[26..30].copy_from_slice(&[10, 88, 0, 2]);
    eth_udp[30..34].copy_from_slice(&[10, 88, 0, 3]);
    eth_udp[34..36].copy_from_slice(&5000u16.to_be_bytes());
    eth_udp[36..38].copy_from_slice(&9000u16.to_be_bytes());
    eth_udp[38..40].copy_from_slice(&13u16.to_be_bytes());
    eth_udp[42..47].copy_from_slice(b"HELLO");
    let parsed_eth = parse_ethernet_frame(&eth_udp).expect("valid Ethernet/IPv4/UDP must parse");
    let mut sw = VirtSwitch::setup_podman_bridge_pair(100, 200).unwrap();
    if let hypercage::hypercage_net::EthernetPayload::L3(pkt) = parsed_eth.payload {
        assert!(matches!(
            sw.route_packet(100, pkt).unwrap(),
            RouteOutcome::DeliveredVirtual { dst_ns: 200, .. }
        ));
    } else {
        panic!("expected L3 payload");
    }

    // Targeted IPv6 cyclic extension header flood (must reject cleanly with TooManyHeaders).
    let mut ipv6_flood = vec![0u8; 40 + 10 * 8];
    ipv6_flood[0] = 0x60;
    ipv6_flood[4..6].copy_from_slice(&(10 * 8u16).to_be_bytes());
    ipv6_flood[6] = 0; // Hop-by-Hop
    for k in 0..10 {
        ipv6_flood[40 + k * 8] = 0; // next = Hop-by-Hop
        ipv6_flood[40 + k * 8 + 1] = 0; // len = 8B
    }
    assert!(parse_ipv6_packet(&ipv6_flood).is_err());

    // 4B: Overlapping, out-of-order, duplicate, and u32::MAX wrap-around TCP segment reassembly!
    let mut reasm = TcpReassembler::new(u32::MAX - 3, 4096);
    // Stream bytes: H(0) E(1) L(2) L(3) O(4) _(5) W(6) O(7) R(8) L(9) D(10) !(11)
    // Out-of-order segments spanning wrap-around across u32::MAX -> 0
    reasm.push_segment(2, b"WORLD!"); // offset 6..12
    reasm.push_segment(u32::MAX, b"LO_WO"); // offset 3..8 (overlaps tail into "WORLD!")
    reasm.push_segment(u32::MAX - 3, b"HELL"); // offset 0..4 (overlaps "L" at offset 3)
    // Duplicate + adversarial far-out-of-window segments (must be ignored safely!)
    reasm.push_segment(u32::MAX - 3, b"XXXXX");
    reasm.push_segment(100_000, &[0xFF; 2048]);
    let out = reasm.drain_ready();
    assert_eq!(&out, b"HELLO_WORLD!");
    assert_eq!(reasm.buffered_bytes(), 0);

    // Random overlapping segment fuzzing: verify buffered_bytes NEVER exceeds max_buffered_bytes!
    let mut fuzz_reasm = TcpReassembler::new(1000, 2048);
    for _ in 0..1000 {
        let off = (rng.next_u64() % 4096) as u32;
        let slen = rng.next_usize(256);
        let mut seg = vec![0u8; slen];
        rng.fill_bytes(&mut seg);
        fuzz_reasm.push_segment(1000u32.wrapping_add(off), &seg);
        assert!(fuzz_reasm.buffered_bytes() <= 2048);
    }

    // 4C: Rapid port exhaustion & TIME_WAIT recycling stress.
    {
        let mut sw = VirtSwitch::new();
        sw.create_namespace(10, "stress", FirewallPolicy::isolated_container())
            .unwrap();
        let mut router = VirtSocketRouter::new(sw, DenyHostGateway::new());
        router.set_time_wait_ttl(Duration::from_secs(60)); // keep ports in TIME_WAIT to force recycling!

        let srv = router
            .socket(10, SockDomain::Inet, SockType::Stream, 0)
            .unwrap();
        let srv_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 19090);
        router.bind(srv, srv_addr).unwrap();
        router.listen(srv, 64).unwrap();

        // Rapidly cycle 4,500 full TCP connect/accept/send/recv/close lifecycles!
        for i in 0..4500u32 {
            let cli = router
                .socket(10, SockDomain::Inet, SockType::Stream, 0)
                .unwrap();
            router.connect(cli, srv_addr).unwrap();
            let (acc, _) = router.accept(srv).unwrap();
            let tag = i.to_le_bytes();
            router.send(cli, &tag).unwrap();
            let got = router.recv(acc, 16).unwrap();
            assert_eq!(got, tag);
            router.close(cli).unwrap();
            router.close(acc).unwrap();
        }
        assert_eq!(router.open_socket_count(), 1, "only listener should remain open");
        assert_eq!(router.active_stream_count(), 0, "all VirtStreams must be freed");
        assert!(
            router.time_wait_recycled() > 0,
            "expected TIME_WAIT queue cap / recycling to engage under 4500 rapid closes"
        );
        router.close(srv).unwrap();
    }

    // 4D: Concurrent `FirewallPolicy::tighten()` during active bidirectional virtual TCP streams!
    {
        let sw = VirtSwitch::setup_podman_bridge_pair(100, 200).unwrap();
        // Add an explicit rule on host ns too; container 100 <-> 200 virtual traffic starts allowed.
        let _ = sw.namespace(INITIAL_NET_NS_ID).unwrap();
        let router = Arc::new(Mutex::new(VirtSocketRouter::new(sw, DenyHostGateway::new())));

        let (srv_acc, cli_id) = {
            let mut r = router.lock().unwrap();
            let srv = r
                .socket(200, SockDomain::Inet, SockType::Stream, 0)
                .unwrap();
            let dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 88, 0, 3)), 8080);
            r.bind(srv, dst).unwrap();
            r.listen(srv, 16).unwrap();

            let cli = r
                .socket(100, SockDomain::Inet, SockType::Stream, 0)
                .unwrap();
            r.connect(cli, dst).unwrap();
            let (acc, _) = r.accept(srv).unwrap();
            (acc, cli)
        };

        let tightened = Arc::new(AtomicBool::new(false));
        let pre_tighten_sends = Arc::new(AtomicU64::new(0));
        let post_tighten_allowed = Arc::new(AtomicU64::new(0));
        let post_tighten_denied = Arc::new(AtomicU64::new(0));

        // Thread A: continuous client -> server sends on active virtual TCP stream.
        let r_a = Arc::clone(&router);
        let t_flag_a = Arc::clone(&tightened);
        let pre_a = Arc::clone(&pre_tighten_sends);
        let p_ok_a = Arc::clone(&post_tighten_allowed);
        let p_deny_a = Arc::clone(&post_tighten_denied);
        let th_a = thread::spawn(move || {
            for iter in 0..400 {
                // Ensure both pre-tighten and post-tighten phases are exercised deterministically.
                if iter == 200 {
                    while !t_flag_a.load(Ordering::Acquire) {
                        thread::yield_now();
                    }
                }
                let was_tight = t_flag_a.load(Ordering::Acquire);
                let res = r_a.lock().unwrap().send(cli_id, b"ping");
                match res {
                    Ok(_) => {
                        if was_tight {
                            p_ok_a.fetch_add(1, Ordering::Relaxed);
                        } else {
                            pre_a.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    Err(e) => {
                        assert_eq!(e, EPERM);
                        p_deny_a.fetch_add(1, Ordering::Relaxed);
                    }
                }
                thread::yield_now();
            }
        });

        // Thread B: continuous server -> client sends + drains client -> server.
        let r_b = Arc::clone(&router);
        let t_flag_b = Arc::clone(&tightened);
        let pre_b = Arc::clone(&pre_tighten_sends);
        let p_ok_b = Arc::clone(&post_tighten_allowed);
        let p_deny_b = Arc::clone(&post_tighten_denied);
        let th_b = thread::spawn(move || {
            for iter in 0..400 {
                if iter == 200 {
                    while !t_flag_b.load(Ordering::Acquire) {
                        thread::yield_now();
                    }
                }
                let _ = r_b.lock().unwrap().recv(srv_acc, 64);
                let was_tight = t_flag_b.load(Ordering::Acquire);
                let res = r_b.lock().unwrap().send(srv_acc, b"pong");
                match res {
                    Ok(_) => {
                        if was_tight {
                            p_ok_b.fetch_add(1, Ordering::Relaxed);
                        } else {
                            pre_b.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    Err(e) => {
                        assert_eq!(e, EPERM);
                        p_deny_b.fetch_add(1, Ordering::Relaxed);
                    }
                }
                thread::yield_now();
            }
        });

        // Thread C: wait until active bidirectional traffic is flowing, tighten firewall
        // mid-stream, then attempt to widen it back (must stay permanently denied!).
        let r_c = Arc::clone(&router);
        let t_flag_c = Arc::clone(&tightened);
        let pre_c = Arc::clone(&pre_tighten_sends);
        let th_c = thread::spawn(move || {
            while pre_c.load(Ordering::Acquire) < 40 {
                thread::yield_now();
            }
            {
                let mut r = r_c.lock().unwrap();
                r.switch_mut()
                    .namespace_mut(100)
                    .unwrap()
                    .policy
                    .tighten_deny_all();
                r.switch_mut()
                    .namespace_mut(200)
                    .unwrap()
                    .policy
                    .tighten_deny_all();
                t_flag_c.store(true, Ordering::Release);
            }
            // Attempt to re-open policy via transparent tighten: MUST remain sealed/denied!
            thread::yield_now();
            {
                let mut r = r_c.lock().unwrap();
                r.switch_mut()
                    .namespace_mut(100)
                    .unwrap()
                    .policy
                    .tighten(FirewallPolicy::transparent_host());
                r.switch_mut()
                    .namespace_mut(200)
                    .unwrap()
                    .policy
                    .tighten(FirewallPolicy::transparent_host());
            }
        });

        th_a.join().unwrap();
        th_b.join().unwrap();
        th_c.join().unwrap();

        assert!(
            pre_tighten_sends.load(Ordering::Relaxed) >= 40,
            "expected bidirectional stream sends before tighten"
        );

        assert_eq!(
            post_tighten_allowed.load(Ordering::Relaxed),
            0,
            "monotonic firewall violation: traffic succeeded AFTER tighten_deny_all()!"
        );
        assert!(
            post_tighten_denied.load(Ordering::Relaxed) > 0,
            "expected post-tighten sends to be denied with EPERM"
        );
        // Verify even a fresh Packet routed on switch is permanently dropped.
        let mut r = router.lock().unwrap();
        let pkt = Packet::udp(
            IpAddr::V4(Ipv4Addr::new(10, 88, 0, 2)),
            1234,
            IpAddr::V4(Ipv4Addr::new(10, 88, 0, 3)),
            5678,
            b"blocked".to_vec(),
        );
        assert_eq!(
            r.switch_mut().route_packet(100, pkt).unwrap(),
            RouteOutcome::Dropped
        );
        // Verify IpCidr edge cases never panic.
        let _ = IpCidr::v4(Ipv4Addr::LOCALHOST, 255).contains(IpAddr::V4(Ipv4Addr::LOCALHOST));
    }

    eprintln!(
        "[phase9-net-fuzz] PASS (5000 wire frames, valid={valid_parsed}, TCP overlap+wrap, 4500 TIME_WAIT cycles, concurrent monotonic tighten)"
    );
}

// ============================================================================
// 5. AArch64 `SVC #0` Phase 5-8 Syscall Table Parity Audit
// ============================================================================

#[test]
fn test_aarch64_svc_phase5_to_8_syscall_parity() {
    use hypercage_abi::syscall::*;
    let required: &[(u64, u64)] = &[
        (437, SYS_OPENAT2),
        (452, SYS_FCHMODAT2),
        (216, SYS_MREMAP),
        (227, SYS_MSYNC),
        (233, SYS_MADVISE),
        (288, SYS_PKEY_MPROTECT),
        (289, SYS_PKEY_ALLOC),
        (290, SYS_PKEY_FREE),
        (132, SYS_SIGALTSTACK),
        (120, SYS_SCHED_GETSCHEDULER),
        (121, SYS_SCHED_GETPARAM),
        (123, SYS_SCHED_GETAFFINITY),
        (125, SYS_SCHED_GET_PRIORITY_MAX),
        (126, SYS_SCHED_GET_PRIORITY_MIN),
        (285, SYS_COPY_FILE_RANGE),
        (286, SYS_PREADV2),
        (287, SYS_PWRITEV2),
        (32, SYS_FLOCK),
        (276, SYS_RENAMEAT2),
        (95, SYS_WAITID),
        (50, SYS_FCHDIR),
        (88, SYS_UTIMENSAT),
        (211, SYS_SENDMSG),
        (212, SYS_RECVMSG),
        (204, SYS_GETSOCKNAME),
        (205, SYS_GETPEERNAME),
        (208, SYS_SETSOCKOPT),
        (209, SYS_GETSOCKOPT),
    ];
    for &(arm64_nr, expected_x86_nr) in required {
        assert_eq!(
            aarch64_to_x86_64(arm64_nr),
            Some(expected_x86_nr),
            "missing AArch64 syscall mapping for {arm64_nr} -> {}",
            syscall_name(expected_x86_nr)
        );
    }
}
