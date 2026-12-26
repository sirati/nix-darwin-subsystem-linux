#![forbid(unsafe_code)]

//! Phase 13 live `/dev/kvm` regression & stress suite:
//! 1. Live multi-VM unmodified Python HTTP/TLS (`http.server` + `ssl`) server & client
//!    communicating over `hypercage-net` virtual bridge (`VirtSwitch` + `VirtSocketRouter`)
//!    with explicit allow/reject (`ECONNREFUSED`, `EACCES`, `EPERM`) firewall rules and
//!    zero host OS socket calls, plus `--sandbox --drop-caps --seccomp-vmm` verification.
//! 2. SQLite high-concurrency multi-process WAL stress: 4 simultaneous HyperCage VMs
//!    executing concurrent WAL transactions + checkpoints on the same database file,
//!    verifying 0 `SQLITE_BUSY` deadlocks, 0 corruption, and `PRAGMA integrity_check == ok`.
//! 3. Unmodified `git` (`init --bare`, `commit`, `push`, `clone`), `tar`/`zstd`/`xz`, and
//!    direct NixOS `#!` shebang `g++ -O2 -pthread` multi-threaded C++ compilation + execution.
//! 4. Live co-permission dropping audit on `/dev/kvm` inside an unprivileged user namespace
//!    (`unshare -Ur`, starting with full real host `CapEff`/`CapPrm`/`CapBnd`): verifies
//!    `capset`, `prctl(PR_CAPBSET_DROP, ...)`, `prctl(PR_SET_NO_NEW_PRIVS, 1)`, and real
//!    classic-BPF `seccomp(SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC, &fprog)`
//!    across `clone(CLONE_THREAD)`, `fork()`, and `execve()` drop permissions synchronously
//!    on BOTH guest state AND host `/proc/self/status` (and cannot be re-acquired), plus
//!    verifies `HyperCageDaemon` thread-scoped `--seccomp-vmm` confinement does not brick
//!    subsequent daemon requests.
//! 5. Mainstream conformance & race stress: concurrent multi-waiter `epoll_wait` +
//!    `epoll_ctl(MOD)` `EPOLLONESHOT` / `EPOLLET` (verifying zero AB-BA deadlock),
//!    `signalfd` inherited across `fork()`, `timerfd(CLOCK_BOOTTIME)` + `clock_nanosleep`,
//!    `mremap(MREMAP_DONTUNMAP)` + `MADV_DONTNEED` + `MAP_FIXED` shared-file safety,
//!    `/proc` completeness (`/proc/thread-self/status`, `/proc/self/limits`, `/proc/meminfo`,
//!    `/proc/uptime`, `/proc/self/fdinfo/0`), and `HyperCageDaemon` warm `ls` latency.

use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use hypercage::{
    run_elf_live, run_elf_with_ratchet, DaemonClient, DaemonConfig, DaemonRunRequest,
    HyperCageDaemon, KernelHostGateway, RunReport, SandboxConfig, VirtNetContext,
};
use hypercage_abi::errno::{EACCES, ECONNREFUSED};
use hypercage_abi::ratchet::NoopPrivilegeRatchet;
use hypercage_abi::syscall::syscall_name;
use hypercage_kernel::{MountSpec, StdioMode};
use hypercage_net::{
    DenyHostGateway, Direction, FirewallRule, IpCidr, PortRange, Protocol, VirtSocketRouter,
    VirtSwitch,
};

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let uniq = format!(
            "hypercage_p13_{tag}_{}_{}",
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
                && !s.contains("-aarch64-")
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

fn find_gcc() -> PathBuf {
    find_in_path("gcc")
        .or_else(|| find_in_path("cc"))
        .or_else(|| find_nix_store_bin("-gcc-wrapper-", "gcc"))
        .expect("gcc binary not found")
}

fn find_gpp() -> PathBuf {
    find_in_path("g++")
        .or_else(|| find_nix_store_bin("-gcc-wrapper-", "g++"))
        .expect("g++ binary not found")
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

fn run_bin_in_kvm(
    bin_path: &Path,
    args: &[&str],
    cwd: &Path,
    ram_mb: u64,
    extra_env: &[(&str, &str)],
) -> RunReport {
    let canonical = std::fs::canonicalize(bin_path).unwrap_or_else(|_| bin_path.to_path_buf());
    let elf_bytes = std::fs::read(&canonical).expect("read binary");

    let mut cfg = SandboxConfig::transparent();
    cfg.initial_cwd = cwd.to_path_buf();
    cfg.ram_size = ram_mb * 1024 * 1024;
    cfg.stdio = StdioMode::Capture;
    cfg.exe_path = Some(canonical.to_string_lossy().into_owned());
    cfg.timeout = Some(Duration::from_secs(18));

    let mut envp = vec![
        format!(
            "PATH={}",
            std::env::var("PATH")
                .unwrap_or_else(|_| "/run/current-system/sw/bin:/bin:/usr/bin".to_string())
        ),
        format!("HOME={}", cwd.display()),
        format!("TMPDIR={}", cwd.display()),
        "LC_ALL=C".to_string(),
    ];
    for &(k, v) in extra_env {
        envp.push(format!("{k}={v}"));
    }
    let mut argv = vec![canonical.to_string_lossy().into_owned()];
    for a in args {
        argv.push((*a).to_string());
    }

    run_elf_with_ratchet(&elf_bytes, &argv, &envp, &cfg, NoopPrivilegeRatchet::default())
        .unwrap_or_else(|e| panic!("KVM execution failed: {e}"))
}

// ============================================================================
// 1. Live Multi-VM Python HTTP/TLS Server + Client over `hypercage-net` Firewall
// ============================================================================

#[test]
fn test_live_kvm_phase13_multi_vm_http_tls_server_client_and_firewall_rules() {
    const CHILD_ENV: &str = "HYPERCAGE_P13_TLS_SANDBOX_ROOT";
    if let Ok(root_str) = std::env::var(CHILD_ENV) {
        run_python_tls_under_strict_sandbox_child(Path::new(&root_str));
        return;
    }

    let Some(py_bin) = find_nix_store_bin("-python3-3.", "python3") else {
        eprintln!("[phase13-http-tls] skipping: python3 not found in /nix/store");
        return;
    };
    let Some(openssl_bin) = find_in_path("openssl").or_else(|| find_nix_store_bin("-openssl-", "openssl")) else {
        eprintln!("[phase13-http-tls] skipping: openssl not found");
        return;
    };

    let tmp = TempDir::new("http_tls");
    let cert_path = tmp.path().join("server.crt");
    let key_path = tmp.path().join("server.key");
    let st = Command::new(&openssl_bin)
        .args([
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-keyout",
            key_path.to_str().unwrap(),
            "-out",
            cert_path.to_str().unwrap(),
            "-days",
            "1",
            "-nodes",
            "-subj",
            "/CN=10.88.0.3",
        ])
        .output()
        .expect("generate self-signed cert");
    assert!(
        st.status.success(),
        "openssl req failed: {}",
        String::from_utf8_lossy(&st.stderr)
    );

    // Build shared userspace virtual network:
    // NS_CLIENT (10.88.0.2/16) <--veth/bridge--> NS_SERVER (10.88.0.3/16)
    // DenyHostGateway guarantees ZERO host OS sockets are ever opened!
    const NS_CLIENT: u64 = 1001;
    const NS_SERVER: u64 = 1002;
    let mut sw = VirtSwitch::setup_podman_bridge_pair(NS_CLIENT, NS_SERVER).unwrap();
    {
        let cli_ns = sw.namespace_mut(NS_CLIENT).unwrap();
        // Explicitly allow HTTPS (8443) and HTTP (8080) to server 10.88.0.3.
        cli_ns.policy.add_rule(
            FirewallRule::allow_virtual("allow-https-8443")
                .with_direction(Direction::Egress)
                .with_protocol(Protocol::Tcp)
                .with_dst_cidr(IpCidr::v4(Ipv4Addr::new(10, 88, 0, 3), 32))
                .with_dst_ports(PortRange::single(8443)),
        );
        cli_ns.policy.add_rule(
            FirewallRule::allow_virtual("allow-http-8080")
                .with_direction(Direction::Egress)
                .with_protocol(Protocol::Tcp)
                .with_dst_cidr(IpCidr::v4(Ipv4Addr::new(10, 88, 0, 3), 32))
                .with_dst_ports(PortRange::single(8080)),
        );
        // Explicitly reject port 9999 with ECONNREFUSED and port 9998 with EACCES.
        cli_ns.policy.add_rule(
            FirewallRule::reject("reject-9999-econnrefused", ECONNREFUSED)
                .with_direction(Direction::Egress)
                .with_protocol(Protocol::Tcp)
                .with_dst_cidr(IpCidr::v4(Ipv4Addr::new(10, 88, 0, 3), 32))
                .with_dst_ports(PortRange::single(9999)),
        );
        cli_ns.policy.add_rule(
            FirewallRule::reject("reject-9998-eacces", EACCES)
                .with_direction(Direction::Egress)
                .with_protocol(Protocol::Tcp)
                .with_dst_cidr(IpCidr::v4(Ipv4Addr::new(10, 88, 0, 3), 32))
                .with_dst_ports(PortRange::single(9998)),
        );
    }

    let router = Arc::new(Mutex::new(VirtSocketRouter::new(
        sw,
        KernelHostGateway::Deny(DenyHostGateway::new()),
    )));
    let notify = Arc::new(Condvar::new());
    let server_net = VirtNetContext::from_shared(NS_SERVER, Arc::clone(&router), Arc::clone(&notify));
    let client_net = server_net.peer_namespace(NS_CLIENT);

    let ready_file = tmp.path().join("server.ready");
    let server_script = tmp.path().join("server.py");
    let client_script = tmp.path().join("client.py");

    std::fs::write(
        &server_script,
        format!(
            r#"
import http.server, json, ssl, threading, sys

class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = json.dumps({{"ok": True, "path": self.path, "peer": self.client_address[0]}}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        data = self.rfile.read(n).decode()
        body = json.dumps({{"echo": data, "len": n}}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, fmt, *args):
        pass

http_srv = http.server.HTTPServer(("10.88.0.3", 8080), Handler)
https_srv = http.server.HTTPServer(("10.88.0.3", 8443), Handler)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(certfile={cert:?}, keyfile={key:?})
https_srv.socket = ctx.wrap_socket(https_srv.socket, server_side=True)

def serve_one(srv):
    srv.handle_request()
    srv.server_close()

def serve_two(srv):
    srv.handle_request()
    srv.handle_request()
    srv.server_close()

t1 = threading.Thread(target=serve_one, args=(http_srv,))
t2 = threading.Thread(target=serve_two, args=(https_srv,))
t1.start()
t2.start()
open({ready:?}, "w").write("READY\n")
t1.join()
t2.join()
print("SERVER_DONE")
"#,
            cert = cert_path.to_str().unwrap(),
            key = key_path.to_str().unwrap(),
            ready = ready_file.to_str().unwrap(),
        ),
    )
    .unwrap();

    std::fs::write(
        &client_script,
        format!(
            r#"
import errno, http.client, json, os, socket, ssl, time

for _ in range(200):
    if os.path.exists({ready:?}):
        break
    time.sleep(0.02)
assert os.path.exists({ready:?}), "server never became ready"

# 1. Blocked firewall ports MUST fail with exact configured errnos!
for port, want in [(9999, errno.ECONNREFUSED), (9998, errno.EACCES)]:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.connect(("10.88.0.3", port))
        raise AssertionError(f"port {{port}} should have been blocked")
    except OSError as e:
        assert e.errno == want, f"port {{port}} expected errno {{want}}, got {{e.errno}}"
    finally:
        s.close()

# 2. External host egress MUST fail with EPERM!
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
try:
    s.connect(("1.1.1.1", 443))
    raise AssertionError("external egress should be denied")
except OSError as e:
    assert e.errno == errno.EPERM, f"expected EPERM, got {{e.errno}}"
finally:
    s.close()

# 3. Allowed plain HTTP GET on 10.88.0.3:8080
c1 = http.client.HTTPConnection("10.88.0.3", 8080, timeout=10)
c1.request("GET", "/hello-http")
r1 = c1.getresponse()
d1 = json.loads(r1.read().decode())
c1.close()
assert r1.status == 200 and d1["ok"] is True and d1["path"] == "/hello-http" and d1["peer"] == "10.88.0.2", d1

# 4. Allowed HTTPS/TLS GET + POST on 10.88.0.3:8443 with cert verification!
ctx = ssl.create_default_context(cafile={cert:?})
ctx.check_hostname = False
c2 = http.client.HTTPSConnection("10.88.0.3", 8443, context=ctx, timeout=10)
c2.request("GET", "/hello-tls")
r2 = c2.getresponse()
d2 = json.loads(r2.read().decode())
c2.close()
assert r2.status == 200 and d2["ok"] is True and d2["path"] == "/hello-tls", d2

c3 = http.client.HTTPSConnection("10.88.0.3", 8443, context=ctx, timeout=10)
c3.request("POST", "/echo", body=b"hypercage-phase13-tls-payload")
r3 = c3.getresponse()
d3 = json.loads(r3.read().decode())
c3.close()
assert r3.status == 200 and d3["echo"] == "hypercage-phase13-tls-payload" and d3["len"] == 29, d3

print("CLIENT_HTTP_TLS_FW_OK")
"#,
            ready = ready_file.to_str().unwrap(),
            cert = cert_path.to_str().unwrap(),
        ),
    )
    .unwrap();

    let py_canon = std::fs::canonicalize(&py_bin).unwrap_or(py_bin);
    let py_bytes = Arc::new(std::fs::read(&py_canon).expect("read python3 ELF"));
    let env_common = vec![
        format!(
            "PATH={}",
            std::env::var("PATH").unwrap_or_else(|_| "/bin:/usr/bin".to_string())
        ),
        format!("HOME={}", tmp.path().display()),
        format!("TMPDIR={}", tmp.path().display()),
        "LC_ALL=C".to_string(),
    ];

    let srv_bytes = Arc::clone(&py_bytes);
    let srv_exe = py_canon.to_string_lossy().into_owned();
    let srv_script_s = server_script.to_string_lossy().into_owned();
    let srv_cwd = tmp.path().to_path_buf();
    let srv_env = env_common.clone();

    let server_thread = std::thread::spawn(move || {
        let mut cfg = SandboxConfig::transparent();
        cfg.initial_cwd = srv_cwd;
        cfg.ram_size = 256 * 1024 * 1024;
        cfg.stdio = StdioMode::Capture;
        cfg.exe_path = Some(srv_exe.clone());
        cfg.no_net = false;
        cfg.virt_net = Some(server_net);
        cfg.timeout = Some(Duration::from_secs(18));
        run_elf_with_ratchet(
            &srv_bytes,
            &[srv_exe, srv_script_s],
            &srv_env,
            &cfg,
            NoopPrivilegeRatchet::default(),
        )
    });

    let mut cli_cfg = SandboxConfig::transparent();
    cli_cfg.initial_cwd = tmp.path().to_path_buf();
    cli_cfg.ram_size = 256 * 1024 * 1024;
    cli_cfg.stdio = StdioMode::Capture;
    cli_cfg.exe_path = Some(py_canon.to_string_lossy().into_owned());
    cli_cfg.no_net = false;
    cli_cfg.virt_net = Some(client_net);
    cli_cfg.timeout = Some(Duration::from_secs(18));

    let cli_rep = run_elf_with_ratchet(
        &py_bytes,
        &[
            py_canon.to_string_lossy().into_owned(),
            client_script.to_string_lossy().into_owned(),
        ],
        &env_common,
        &cli_cfg,
        NoopPrivilegeRatchet::default(),
    )
    .expect("client VM run");
    let srv_rep = server_thread.join().unwrap().expect("server VM run");

    let cli_out = String::from_utf8_lossy(&cli_rep.captured_stdout);
    let cli_err = String::from_utf8_lossy(&cli_rep.captured_stderr);
    let srv_out = String::from_utf8_lossy(&srv_rep.captured_stdout);
    let srv_err = String::from_utf8_lossy(&srv_rep.captured_stderr);
    assert_eq!(
        cli_rep.exit_code, 0,
        "client failed (exit {}):\nstdout={cli_out}\nstderr={cli_err}\nsrv_out={srv_out}\nsrv_err={srv_err}",
        cli_rep.exit_code
    );
    assert_eq!(
        srv_rep.exit_code, 0,
        "server failed (exit {}):\nstdout={srv_out}\nstderr={srv_err}",
        srv_rep.exit_code
    );
    assert!(cli_out.contains("CLIENT_HTTP_TLS_FW_OK"), "cli_out={cli_out}");
    assert!(srv_out.contains("SERVER_DONE"), "srv_out={srv_out}");

    // Confirm ZERO host OS sockets were touched and firewall counters recorded blocks!
    let guard = router.lock().unwrap();
    let audit = guard.audit();
    assert_eq!(audit.host_forwarded, 0, "zero host sockets allowed");
    assert!(audit.virtual_delivered > 0);
    assert!(audit.rejected >= 2, "expected >=2 rejected flows, got {}", audit.rejected);
    assert!(audit.dropped >= 1, "expected >=1 dropped external flow, got {}", audit.dropped);
    if let KernelHostGateway::Deny(ref deny) = guard.gateway() {
        assert_eq!(deny.attempted_calls(), 0);
    }
    drop(guard);

    // Also verify Python HTTP/TLS loopback server+client inside `--sandbox --drop-caps --seccomp-vmm`
    // in an isolated subprocess (so host Landlock + seccomp-vmm are genuinely enforced on the VMM!).
    let exe = std::env::current_exe().expect("current test binary");
    let out = Command::new(exe)
        .env(CHILD_ENV, tmp.path())
        .args([
            "--exact",
            "test_live_kvm_phase13_multi_vm_http_tls_server_client_and_firewall_rules",
            "--nocapture",
        ])
        .output()
        .expect("spawn sandbox TLS child");
    assert!(
        out.status.success(),
        "sandbox+drop-caps+seccomp-vmm TLS child failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    eprintln!("[phase13-http-tls] PASS (multi-VM TLS + firewall + strict --sandbox --drop-caps --seccomp-vmm)");
}

fn run_python_tls_under_strict_sandbox_child(tmp_root: &Path) {
    let py_bin = find_nix_store_bin("-python3-3.", "python3").expect("python3");
    let py_canon = std::fs::canonicalize(&py_bin).unwrap_or(py_bin);
    let py_bytes = std::fs::read(&py_canon).expect("read python3");

    let sbx = tmp_root.join("strict_tls_sbx");
    std::fs::create_dir_all(sbx.join("tmp")).unwrap();
    std::fs::copy(tmp_root.join("server.crt"), sbx.join("server.crt")).unwrap();
    std::fs::copy(tmp_root.join("server.key"), sbx.join("server.key")).unwrap();
    std::fs::write(
        sbx.join("loop_tls.py"),
        r#"
import http.server, http.client, ssl, threading

class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", "9")
        self.end_headers()
        self.wfile.write(b"SBX_TLSOK")
    def log_message(self, *a): pass

srv = http.server.HTTPServer(("127.0.0.1", 8443), H)
sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
sctx.load_cert_chain("/server.crt", "/server.key")
srv.socket = sctx.wrap_socket(srv.socket, server_side=True)
t = threading.Thread(target=srv.handle_request)
t.start()

cctx = ssl.create_default_context(cafile="/server.crt")
cctx.check_hostname = False
cli = http.client.HTTPSConnection("127.0.0.1", 8443, context=cctx, timeout=10)
cli.request("GET", "/")
body = cli.getresponse().read()
cli.close()
t.join()
srv.server_close()
assert body == b"SBX_TLSOK", body
print("STRICT_SANDBOX_TLS_OK")
"#,
    )
    .unwrap();

    let mut cfg = SandboxConfig::sandbox(sbx);
    cfg.ram_size = 256 * 1024 * 1024;
    cfg.stdio = StdioMode::Capture;
    cfg.seccomp_vmm = true;
    cfg.no_net = false;
    cfg.virt_net = Some(VirtNetContext::default_isolated());
    cfg.ro_binds.push(MountSpec {
        host_path: PathBuf::from("/nix/store"),
        guest_path: PathBuf::from("/nix/store"),
    });
    cfg.exe_path = Some(py_canon.to_string_lossy().into_owned());
    cfg.timeout = Some(Duration::from_secs(15));

    let rep = run_elf_live(
        &py_bytes,
        &[
            py_canon.to_string_lossy().into_owned(),
            "/loop_tls.py".to_string(),
        ],
        &["PATH=/bin:/usr/bin".to_string(), "HOME=/tmp".to_string()],
        &cfg,
    )
    .expect("strict sandbox TLS run");

    let stdout = String::from_utf8_lossy(&rep.captured_stdout);
    let stderr = String::from_utf8_lossy(&rep.captured_stderr);
    assert_eq!(
        rep.exit_code, 0,
        "strict sandbox TLS failed (exit {}): stdout={stdout} stderr={stderr}",
        rep.exit_code
    );
    assert!(stdout.contains("STRICT_SANDBOX_TLS_OK"), "stdout={stdout}");
    assert!(rep.ratchet.no_new_privs);
    assert!(rep.ratchet.landlock_domains_applied >= 1);
    assert!(rep.ratchet.seccomp_filters_applied >= 1);
    assert!(rep.ratchet.cap_drops_applied >= 1);
}

// ============================================================================
// 2. SQLite High-Concurrency 4-VM Multi-Process WAL Stress
// ============================================================================

#[test]
fn test_live_kvm_phase13_sqlite_4vm_concurrent_wal_stress() {
    let Some(sqlite_bin) = find_nix_store_bin("-sqlite-3.", "sqlite3") else {
        eprintln!("[phase13-sqlite-wal] skipping: sqlite3 not found");
        return;
    };
    let tmp = TempDir::new("sqlite_wal4");
    let db_path = tmp.path().join("stress.db");
    let sq_canon = std::fs::canonicalize(&sqlite_bin).unwrap_or(sqlite_bin);
    let sq_bytes = Arc::new(std::fs::read(&sq_canon).expect("read sqlite3 ELF"));

    // Initialize WAL database inside HyperCage.
    let init = run_bin_in_kvm(
        &sq_canon,
        &[
            db_path.to_str().unwrap(),
            "PRAGMA journal_mode=WAL; CREATE TABLE items(vm INT, seq INT, payload TEXT);",
        ],
        tmp.path(),
        128,
        &[],
    );
    assert_eq!(
        init.exit_code,
        0,
        "sqlite init failed: {}",
        String::from_utf8_lossy(&init.captured_stderr)
    );

    // Launch 4 simultaneous HyperCage VMs doing interleaved WAL writes + checkpoints.
    let mut handles = Vec::new();
    for vm_id in 1..=4 {
        let bytes = Arc::clone(&sq_bytes);
        let exe = sq_canon.to_string_lossy().into_owned();
        let db = db_path.to_string_lossy().into_owned();
        let cwd = tmp.path().to_path_buf();
        handles.push(std::thread::spawn(move || {
            let mut sql = String::from("PRAGMA busy_timeout=10000;");
            for batch in 0..4 {
                sql.push_str("BEGIN IMMEDIATE;");
                for k in 1..=10 {
                    let seq = batch * 10 + k;
                    sql.push_str(&format!(
                        "INSERT INTO items VALUES ({vm_id}, {seq}, 'vm{vm_id}-row{seq}');"
                    ));
                }
                sql.push_str("COMMIT;");
                if batch % 2 == 1 {
                    sql.push_str("PRAGMA wal_checkpoint(PASSIVE);");
                }
            }
            let mut cfg = SandboxConfig::transparent();
            cfg.initial_cwd = cwd.clone();
            cfg.ram_size = 128 * 1024 * 1024;
            cfg.stdio = StdioMode::Capture;
            cfg.exe_path = Some(exe.clone());
            cfg.timeout = Some(Duration::from_secs(18));
            let envp = vec![
                "PATH=/bin:/usr/bin".to_string(),
                format!("HOME={}", cwd.display()),
                format!("TMPDIR={}", cwd.display()),
                "LC_ALL=C".to_string(),
            ];
            let rep = run_elf_with_ratchet(
                &bytes,
                &[exe, db, sql],
                &envp,
                &cfg,
                NoopPrivilegeRatchet::default(),
            )
            .expect("sqlite worker VM");
            (vm_id, rep)
        }));
    }

    for h in handles {
        let (vm_id, rep) = h.join().unwrap();
        let stderr = String::from_utf8_lossy(&rep.captured_stderr);
        assert_eq!(
            rep.exit_code, 0,
            "sqlite VM {vm_id} failed (exit {}): stderr={stderr}",
            rep.exit_code
        );
        assert!(
            !stderr.contains("database is locked") && !stderr.contains("SQLITE_BUSY"),
            "VM {vm_id} hit SQLITE_BUSY: {stderr}"
        );
    }

    // Final TRUNCATE checkpoint + PRAGMA integrity_check + exact row count verification.
    let verify = run_bin_in_kvm(
        &sq_canon,
        &[
            db_path.to_str().unwrap(),
            "PRAGMA wal_checkpoint(TRUNCATE); PRAGMA integrity_check; SELECT 'ROWS=' || count(*) || ',VMS=' || count(DISTINCT vm) FROM items;",
        ],
        tmp.path(),
        128,
        &[],
    );
    let out = String::from_utf8_lossy(&verify.captured_stdout);
    let err = String::from_utf8_lossy(&verify.captured_stderr);
    assert_eq!(verify.exit_code, 0, "verify failed: out={out} err={err}");
    assert!(out.lines().any(|l| l.trim() == "ok"), "integrity_check not ok: {out}");
    assert!(out.contains("ROWS=160,VMS=4"), "unexpected row count: {out}");
    eprintln!("[phase13-sqlite-wal4] PASS (4 concurrent VMs, 160 rows, integrity_check=ok)");
}

// ============================================================================
// 3. Unmodified git (init/commit/push/clone) + tar/zstd/xz + direct g++ C++ MT
// ============================================================================

#[test]
fn test_live_kvm_phase13_git_tar_zstd_xz_and_direct_gpp_multithreaded_cpp() {
    let tmp = TempDir::new("git_cpp");
    let git = find_in_path("git").expect("git");
    let tar = find_in_path("tar").expect("tar");
    let zstd = find_in_path("zstd").expect("zstd");
    let xz = find_in_path("xz").expect("xz");
    let gpp = find_gpp();

    // 3a. git init --bare, init, commit, push, clone -b main
    let bare = tmp.path().join("bare.git");
    let src = tmp.path().join("repo_src");
    let cloned = tmp.path().join("repo_cloned");
    std::fs::create_dir_all(&bare).unwrap();
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(src.join("data.txt"), "hypercage-phase13-git-archive-payload\n").unwrap();

    assert_eq!(
        run_bin_in_kvm(&git, &["init", "--bare", bare.to_str().unwrap()], tmp.path(), 256, &[]).exit_code,
        0
    );
    assert_eq!(
        run_bin_in_kvm(&git, &["-C", src.to_str().unwrap(), "init", "-b", "main"], tmp.path(), 256, &[]).exit_code,
        0
    );
    assert_eq!(
        run_bin_in_kvm(&git, &["-C", src.to_str().unwrap(), "config", "user.email", "hc@example.com"], tmp.path(), 256, &[]).exit_code,
        0
    );
    assert_eq!(
        run_bin_in_kvm(&git, &["-C", src.to_str().unwrap(), "config", "user.name", "HyperCage"], tmp.path(), 256, &[]).exit_code,
        0
    );
    assert_eq!(
        run_bin_in_kvm(&git, &["-C", src.to_str().unwrap(), "add", "data.txt"], tmp.path(), 256, &[]).exit_code,
        0
    );
    assert_eq!(
        run_bin_in_kvm(&git, &["-C", src.to_str().unwrap(), "commit", "-m", "p13"], tmp.path(), 256, &[]).exit_code,
        0
    );
    assert_eq!(
        run_bin_in_kvm(&git, &["-C", src.to_str().unwrap(), "remote", "add", "origin", bare.to_str().unwrap()], tmp.path(), 256, &[]).exit_code,
        0
    );
    let push = run_bin_in_kvm(&git, &["-C", src.to_str().unwrap(), "push", "origin", "main"], tmp.path(), 256, &[]);
    assert_eq!(push.exit_code, 0, "git push stderr={}", String::from_utf8_lossy(&push.captured_stderr));
    let clone = run_bin_in_kvm(&git, &["clone", "-b", "main", bare.to_str().unwrap(), cloned.to_str().unwrap()], tmp.path(), 256, &[]);
    assert_eq!(clone.exit_code, 0, "git clone stderr={}", String::from_utf8_lossy(&clone.captured_stderr));
    assert_eq!(
        std::fs::read_to_string(cloned.join("data.txt")).unwrap(),
        "hypercage-phase13-git-archive-payload\n"
    );

    // 3b. tar + zstd + xz compression and decompression round-trip inside HyperCage
    let tar_file = tmp.path().join("pkg.tar");
    let zst_file = tmp.path().join("pkg.tar.zst");
    let xz_file = tmp.path().join("pkg.tar.xz");
    let out_zst = tmp.path().join("out_zst");
    let out_xz = tmp.path().join("out_xz");
    std::fs::create_dir_all(&out_zst).unwrap();
    std::fs::create_dir_all(&out_xz).unwrap();

    assert_eq!(
        run_bin_in_kvm(&tar, &["-cf", tar_file.to_str().unwrap(), "-C", cloned.to_str().unwrap(), "data.txt"], tmp.path(), 128, &[]).exit_code,
        0
    );
    assert_eq!(
        run_bin_in_kvm(&zstd, &["-q", "-o", zst_file.to_str().unwrap(), tar_file.to_str().unwrap()], tmp.path(), 128, &[]).exit_code,
        0
    );
    assert_eq!(
        run_bin_in_kvm(&xz, &["-k", tar_file.to_str().unwrap()], tmp.path(), 256, &[]).exit_code,
        0
    );
    assert!(zst_file.is_file() && xz_file.is_file());
    assert_eq!(
        run_bin_in_kvm(&zstd, &["-dq", "-o", out_zst.join("u.tar").to_str().unwrap(), zst_file.to_str().unwrap()], tmp.path(), 128, &[]).exit_code,
        0
    );
    assert_eq!(
        run_bin_in_kvm(&tar, &["-xf", out_zst.join("u.tar").to_str().unwrap(), "-C", out_zst.to_str().unwrap()], tmp.path(), 128, &[]).exit_code,
        0
    );
    assert_eq!(
        run_bin_in_kvm(&xz, &["-dk", "-c", xz_file.to_str().unwrap()], tmp.path(), 256, &[]).captured_stdout,
        std::fs::read(&tar_file).unwrap()
    );
    assert_eq!(
        std::fs::read_to_string(out_zst.join("data.txt")).unwrap(),
        "hypercage-phase13-git-archive-payload\n"
    );

    // 3c. Direct `g++ -O2 -pthread` (NixOS `#!` wrapper resolved natively by HyperCage!)
    let cpp_src = tmp.path().join("mt_p13.cpp");
    let cpp_bin = tmp.path().join("mt_p13");
    std::fs::write(
        &cpp_src,
        r#"
#include <atomic>
#include <iostream>
#include <mutex>
#include <thread>
#include <vector>
int main() {
    std::atomic<long> atomic_sum{0};
    long locked_sum = 0;
    std::mutex mtx;
    std::vector<std::thread> ts;
    for (int t = 0; t < 4; ++t) {
        ts.emplace_back([&, t] {
            long local = 0;
            for (int i = 1; i <= 5000; ++i) local += i + t;
            atomic_sum.fetch_add(local);
            std::lock_guard<std::mutex> lk(mtx);
            locked_sum += local;
        });
    }
    for (auto &th : ts) th.join();
    if (atomic_sum.load() != locked_sum) return 2;
    std::cout << "GPP_MT_OK=" << locked_sum << "\n";
    return 0;
}
"#,
    )
    .unwrap();
    let comp = run_bin_in_kvm(
        &gpp,
        &["-O2", "-pthread", "-o", cpp_bin.to_str().unwrap(), cpp_src.to_str().unwrap()],
        tmp.path(),
        512,
        &[],
    );
    assert_eq!(
        comp.exit_code, 0,
        "direct g++ failed (exit {}): stderr={}",
        comp.exit_code,
        String::from_utf8_lossy(&comp.captured_stderr)
    );
    let exec = run_bin_in_kvm(&cpp_bin, &[], tmp.path(), 128, &[]);
    let out = String::from_utf8_lossy(&exec.captured_stdout);
    assert_eq!(exec.exit_code, 0, "mt_p13 failed: {out}");
    assert!(out.contains("GPP_MT_OK=50040000"), "out={out}");
    eprintln!("[phase13-git-archive-gpp] PASS");
}

// ============================================================================
// 4. Co-Permission Dropping Live Audit (`unshare -Ur` + clone/fork/execve + daemon)
// ============================================================================

#[test]
fn test_live_kvm_phase13_co_permission_dropping_userns_clone_fork_execve_and_daemon() {
    const CHILD_ENV: &str = "HYPERCAGE_P13_CODROP_USERNS_DIR";
    if let Ok(dir) = std::env::var(CHILD_ENV) {
        run_co_drop_userns_child(Path::new(&dir));
        return;
    }

    let tmp = TempDir::new("codrop_userns");
    let gcc = find_gcc();

    // Post-execve helper verifying seccomp filter (chmod -> EACCES), NoNewPrivs, and dropped caps persist!
    let helper_src = tmp.path().join("post_exec.c");
    let helper_bin = tmp.path().join("post_exec");
    std::fs::write(
        &helper_src,
        r#"
#define _GNU_SOURCE
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

struct cap_hdr { uint32_t version; int pid; };
struct cap_dat { uint32_t eff, prm, inh; };

int main(void) {
    if (prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1) return 11;
    if (prctl(PR_GET_SECCOMP, 0, 0, 0, 0) != 2) return 12;
    if (prctl(PR_CAPBSET_READ, 13, 0, 0, 0) != 0) return 13; // CAP_NET_RAW still dropped

    struct cap_hdr hdr = { 0x20080522u, 0 };
    struct cap_dat dat[2] = {0};
    if (syscall(SYS_capget, &hdr, dat) != 0) return 14;
    uint32_t dropped_mask = (1u << 10) | (1u << 13) | (1u << 21);
    if ((dat[0].eff & dropped_mask) != 0 || (dat[0].prm & dropped_mask) != 0) return 15;

    // Attempt to re-acquire CAP_NET_RAW via capset -> MUST fail with EPERM!
    dat[0].eff |= (1u << 13);
    dat[0].prm |= (1u << 13);
    errno = 0;
    if (syscall(SYS_capset, &hdr, dat) != -1 || errno != EPERM) return 16;

    // Guest cBPF seccomp filter blocking SYS_chmod (90) with EACCES MUST survive execve!
    errno = 0;
    if (chmod("/tmp", 0755) != -1 || errno != EACCES) return 17;

    puts("POST_EXEC_CODROP_OK");
    return 0;
}
"#,
    )
    .unwrap();
    assert!(Command::new(&gcc)
        .args(["-O2", "-o"])
        .arg(&helper_bin)
        .arg(&helper_src)
        .status()
        .unwrap()
        .success());

    // Main guest probe: capset drop -> PR_CAPBSET_DROP -> worker thread PR_SET_NO_NEW_PRIVS +
    // seccomp(SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC, &fprog) -> fork -> execve!
    let main_src = tmp.path().join("codrop_main.c");
    let main_bin = tmp.path().join("codrop_main");
    std::fs::write(
        &main_src,
        r#"
#define _GNU_SOURCE
#include <errno.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef SECCOMP_FILTER_FLAG_TSYNC
#define SECCOMP_FILTER_FLAG_TSYNC 1
#endif

struct cap_hdr { uint32_t version; int pid; };
struct cap_dat { uint32_t eff, prm, inh; };

static void *thread_dropper(void *arg) {
    (void)arg;
    // Worker thread (clone(CLONE_THREAD)) sets NoNewPrivs AND installs a TSYNC cBPF seccomp filter
    // blocking SYS_chmod (90) with SECCOMP_RET_ERRNO | EACCES!
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) _exit(31);
    struct sock_filter filter[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (offsetof(struct seccomp_data, nr))),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_chmod, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EACCES),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog prog = {
        .len = (unsigned short)(sizeof(filter) / sizeof(filter[0])),
        .filter = filter,
    };
    if (syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC, &prog) != 0) {
        fprintf(stderr, "thread seccomp TSYNC failed errno=%d\n", errno);
        _exit(32);
    }
    errno = 0;
    if (chmod("/tmp", 0755) != -1 || errno != EACCES) _exit(33);
    return NULL;
}

int main(int argc, char **argv) {
    if (argc < 2) return 2;

    // 1. Verify we start with real capabilities in the userns (CAP_SETPCAP=8, NET_BIND=10, NET_RAW=13, SYS_ADMIN=21)
    struct cap_hdr hdr = { 0x20080522u, 0 };
    struct cap_dat dat[2] = {0};
    if (syscall(SYS_capget, &hdr, dat) != 0) return 20;
    uint32_t want = (1u << 8) | (1u << 10) | (1u << 13) | (1u << 21);
    if ((dat[0].eff & want) != want) {
        fprintf(stderr, "expected userns caps, got eff=%#x\n", dat[0].eff);
        return 21;
    }

    // 2. Drop CAP_NET_RAW (13) from bounding set via PR_CAPBSET_DROP (while we still hold CAP_SETPCAP)
    if (prctl(PR_CAPBSET_DROP, 13, 0, 0, 0) != 0) return 22;
    if (prctl(PR_CAPBSET_READ, 13, 0, 0, 0) != 0) return 23;

    // 3. Drop CAP_NET_BIND_SERVICE (10), CAP_NET_RAW (13), and CAP_SYS_ADMIN (21) via capset
    uint32_t drop_bits = (1u << 10) | (1u << 13) | (1u << 21);
    dat[0].eff &= ~drop_bits;
    dat[0].prm &= ~drop_bits;
    dat[0].inh &= ~drop_bits;
    if (syscall(SYS_capset, &hdr, dat) != 0) return 24;

    // Re-acquiring dropped cap MUST fail with EPERM!
    struct cap_dat bad[2] = { dat[0], dat[1] };
    bad[0].eff |= (1u << 21);
    errno = 0;
    if (syscall(SYS_capset, &hdr, bad) != -1 || errno != EPERM) return 25;

    // 4. Spawn worker thread to apply PR_SET_NO_NEW_PRIVS + TSYNC seccomp cBPF filter!
    pthread_t th;
    if (pthread_create(&th, NULL, thread_dropper, NULL) != 0) return 26;
    pthread_join(th, NULL);

    // Main thread MUST now observe NoNewPrivs == 1, Seccomp == 2, and chmod -> EACCES!
    if (prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1) return 27;
    if (prctl(PR_GET_SECCOMP, 0, 0, 0, 0) != 2) return 28;
    errno = 0;
    if (chmod("/tmp", 0755) != -1 || errno != EACCES) return 29;

    // 5. Fork child -> verify permissions stay dropped across fork, then execve into post_exec helper!
    pid_t pid = fork();
    if (pid < 0) return 30;
    if (pid == 0) {
        if (prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1) _exit(41);
        if (prctl(PR_GET_SECCOMP, 0, 0, 0, 0) != 2) _exit(42);
        errno = 0;
        if (chmod("/tmp", 0755) != -1 || errno != EACCES) _exit(43);
        char *child_argv[] = { argv[1], NULL };
        char *child_envp[] = { "PATH=/bin:/usr/bin", NULL };
        execve(argv[1], child_argv, child_envp);
        _exit(44);
    }
    int st = 0;
    if (waitpid(pid, &st, 0) != pid || !WIFEXITED(st) || WEXITSTATUS(st) != 0) {
        fprintf(stderr, "fork/exec child failed st=%#x\n", st);
        return 35;
    }
    puts("MAIN_CODROP_OK");
    return 0;
}
"#,
    )
    .unwrap();
    assert!(Command::new(&gcc)
        .args(["-O2", "-pthread", "-o"])
        .arg(&main_bin)
        .arg(&main_src)
        .status()
        .unwrap()
        .success());

    // Run isolated child inside `unshare -Ur` so the outer host VMM starts with full real caps!
    let exe = std::env::current_exe().expect("current test binary");
    let unshare_bin = find_in_path("unshare").expect("unshare");
    let out = Command::new(&unshare_bin)
        .arg("-Ur")
        .arg(&exe)
        .env(CHILD_ENV, tmp.path())
        .args([
            "--exact",
            "test_live_kvm_phase13_co_permission_dropping_userns_clone_fork_execve_and_daemon",
            "--nocapture",
        ])
        .output()
        .expect("spawn unshare -Ur co-drop child");
    assert!(
        out.status.success(),
        "userns co-drop child failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    // Also verify HyperCageDaemon with thread-scoped `--seccomp-vmm` + `--sandbox` does NOT
    // brick subsequent unconfined requests on the SAME daemon!
    let ls_bin = find_in_path("ls").expect("ls");
    let ls_canon = std::fs::canonicalize(&ls_bin).unwrap_or(ls_bin);
    let sock = tmp.path().join("daemon_seccomp.sock");
    let sbx_dir = tmp.path().join("daemon_sbx");
    std::fs::create_dir_all(&sbx_dir).unwrap();
    let _daemon = HyperCageDaemon::start(DaemonConfig {
        socket_path: sock.clone(),
        pool_size: 2,
        default_ram_size: 64 * 1024 * 1024,
    })
    .expect("start daemon");

    // Request 1: strict `--sandbox --drop-caps --seccomp-vmm`
    let confined_req = DaemonRunRequest {
        root_dir: sbx_dir.clone(),
        transparent_root: false,
        initial_cwd: PathBuf::from("/"),
        root_writable: false,
        ro_binds: vec![MountSpec {
            host_path: PathBuf::from("/nix/store"),
            guest_path: PathBuf::from("/nix/store"),
        }],
        no_net: true,
        allow_vulkan_unsafe: false,
        allow_audio: false,
        allow_wayland: false,
        allow_dbus: false,
        drop_caps: true,
        seccomp_vmm: true,
        apply_initial_host_landlock: true,
        ram_size: 64 * 1024 * 1024,
        exe_path: ls_canon.to_string_lossy().into_owned(),
        elf_path: Some(ls_canon.clone()),
        elf_bytes: Vec::new(),
        argv: vec!["ls".into(), "/".into()],
        envp: vec!["LC_ALL=C".into()],
        timeout: Some(Duration::from_secs(10)),
    };
    let r1 = DaemonClient::run(&sock, &confined_req).expect("daemon confined request");
    assert_eq!(r1.exit_code, 0);

    // Request 2: subsequent normal request on the SAME daemon reading a directory outside `sbx_dir`!
    let normal_req = DaemonRunRequest {
        root_dir: PathBuf::from("/"),
        transparent_root: true,
        initial_cwd: tmp.path().to_path_buf(),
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
        ram_size: 64 * 1024 * 1024,
        exe_path: ls_canon.to_string_lossy().into_owned(),
        elf_path: Some(ls_canon),
        elf_bytes: Vec::new(),
        argv: vec!["ls".into(), tmp.path().to_string_lossy().into_owned()],
        envp: vec!["LC_ALL=C".into()],
        timeout: Some(Duration::from_secs(10)),
    };
    let r2 = DaemonClient::run(&sock, &normal_req).expect("daemon post-confined request");
    assert_eq!(r2.exit_code, 0, "daemon must remain healthy after confined request");
    eprintln!("[phase13-codrop-userns-daemon] PASS");
}

fn run_co_drop_userns_child(dir: &Path) {
    let before = hypercage_host_security::read_process_proc_status().expect("read status before");
    let drop_bits: u64 = (1 << 10) | (1 << 13) | (1 << 21);
    assert_eq!(before.no_new_privs, 0);
    assert_eq!(before.seccomp, 0);
    assert_eq!(
        before.cap_eff & drop_bits,
        drop_bits,
        "userns host VMM should start with CAP_NET_BIND_SERVICE, CAP_NET_RAW, CAP_SYS_ADMIN"
    );
    assert_ne!(before.cap_bnd & (1 << 13), 0, "CapBnd should initially have CAP_NET_RAW");

    let main_bin = dir.join("codrop_main");
    let helper_bin = dir.join("post_exec");
    let elf_bytes = std::fs::read(&main_bin).unwrap();
    let mut cfg = SandboxConfig::transparent();
    cfg.initial_cwd = dir.to_path_buf();
    cfg.ram_size = 128 * 1024 * 1024;
    cfg.stdio = StdioMode::Capture;
    cfg.exe_path = Some(main_bin.to_string_lossy().into_owned());
    cfg.timeout = Some(Duration::from_secs(15));

    let rep = run_elf_live(
        &elf_bytes,
        &[
            main_bin.to_string_lossy().into_owned(),
            helper_bin.to_string_lossy().into_owned(),
        ],
        &["PATH=/bin:/usr/bin".to_string()],
        &cfg,
    )
    .expect("run_elf_live inside userns");

    let stdout = String::from_utf8_lossy(&rep.captured_stdout);
    let stderr = String::from_utf8_lossy(&rep.captured_stderr);
    assert_eq!(
        rep.exit_code, 0,
        "codrop_main failed (exit {}):\nstdout={stdout}\nstderr={stderr}",
        rep.exit_code
    );
    assert!(stdout.contains("POST_EXEC_CODROP_OK"), "stdout={stdout}");
    assert!(stdout.contains("MAIN_CODROP_OK"), "stdout={stdout}");

    // Verify outer host VMM thread `/proc/thread-self/status` synchronously dropped EVERY permission
    // (capset & PR_CAPBSET_DROP are per-thread on Linux, while seccomp TSYNC hits all threads)!
    let after_thread = hypercage_host_security::read_proc_status().expect("read thread status after");
    assert_eq!(after_thread.no_new_privs, 1, "host thread NoNewPrivs must be 1");
    assert_eq!(after_thread.seccomp, 2, "host thread Seccomp must be 2");
    assert!(
        after_thread.seccomp_filters >= 2,
        "host thread Seccomp_filters must be >= 2, got {}",
        after_thread.seccomp_filters
    );
    assert_eq!(
        after_thread.cap_eff & drop_bits,
        0,
        "host thread CapEff must drop CAP_NET_BIND_SERVICE/CAP_NET_RAW/CAP_SYS_ADMIN, got {:#x}",
        after_thread.cap_eff
    );
    assert_eq!(
        after_thread.cap_prm & drop_bits,
        0,
        "host thread CapPrm must drop CAP_NET_BIND_SERVICE/CAP_NET_RAW/CAP_SYS_ADMIN, got {:#x}",
        after_thread.cap_prm
    );
    assert_eq!(
        after_thread.cap_bnd & (1 << 13),
        0,
        "host thread CapBnd must drop CAP_NET_RAW (bit 13), got {:#x}",
        after_thread.cap_bnd
    );
    // Also verify process-wide `/proc/self/status` received TSYNC NoNewPrivs + Seccomp from worker thread!
    let after_proc = hypercage_host_security::read_process_proc_status().expect("read process status after");
    assert_eq!(after_proc.no_new_privs, 1, "host process NoNewPrivs must be 1 (TSYNC)");
    assert_eq!(after_proc.seccomp, 2, "host process Seccomp must be 2 (TSYNC)");
    assert!(after_proc.seccomp_filters >= 2);
}

// ============================================================================
// 5. Epoll Multi-Waiter/ONESHOT/ET Races, signalfd+fork, timerfd, mremap, /proc
// ============================================================================

#[test]
fn test_live_kvm_phase13_epoll_races_signalfd_fork_timerfd_mremap_proc() {
    let tmp = TempDir::new("mainstream_conf");
    let gcc = find_gcc();
    let src = tmp.path().join("p13_conf.c");
    let bin = tmp.path().join("p13_conf");
    let shared_file = tmp.path().join("shared_guard.bin");
    std::fs::write(&shared_file, vec![0x5Au8; 8192]).unwrap();

    std::fs::write(
        &src,
        r#"
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/mman.h>
#include <sys/signalfd.h>
#include <sys/timerfd.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef MREMAP_DONTUNMAP
#define MREMAP_DONTUNMAP 4
#endif

#define MUST(msg, cond) do { \
    if (!(cond)) { fprintf(stderr, "FAIL: %s (line %d, errno=%d)\n", msg, __LINE__, errno); return 1; } \
} while (0)

struct ep_ctx {
    int epfd;
    int rfd;
    atomic_int count;
    atomic_int done;
};

static void *ep_worker(void *arg) {
    struct ep_ctx *c = (struct ep_ctx *)arg;
    struct epoll_event ev;
    while (!atomic_load(&c->done)) {
        int n = epoll_wait(c->epfd, &ev, 1, 50);
        if (n == 1 && (ev.events & EPOLLIN)) {
            char b;
            if (read(c->rfd, &b, 1) == 1) {
                atomic_fetch_add(&c->count, 1);
            }
            struct epoll_event rearm = { .events = EPOLLIN | EPOLLONESHOT | EPOLLET, .data.fd = c->rfd };
            if (epoll_ctl(c->epfd, EPOLL_CTL_MOD, c->rfd, &rearm) != 0) _exit(71);
        }
    }
    return NULL;
}

static volatile int g_proc_hold = 1;
static void *proc_sleeper(void *arg) {
    (void)arg;
    while (g_proc_hold) usleep(1000);
    return NULL;
}

static int read_file_contains(const char *path, const char *needle) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return 0;
    char buf[4096];
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return 0;
    buf[n] = '\0';
    return strstr(buf, needle) != NULL;
}

int main(int argc, char **argv) {
    MUST("argc", argc >= 2);
    const char *shared_path = argv[1];

    // 1. Concurrent multi-waiter epoll_wait + epoll_ctl(MOD) EPOLLONESHOT | EPOLLET stress (zero AB-BA deadlock!)
    int pfd[2];
    MUST("pipe2", pipe2(pfd, O_NONBLOCK | O_CLOEXEC) == 0);
    int ep = epoll_create1(EPOLL_CLOEXEC);
    MUST("epoll_create1", ep >= 0);
    struct epoll_event ev = { .events = EPOLLIN | EPOLLONESHOT | EPOLLET, .data.fd = pfd[0] };
    MUST("epoll_add", epoll_ctl(ep, EPOLL_CTL_ADD, pfd[0], &ev) == 0);

    struct ep_ctx ctx = { .epfd = ep, .rfd = pfd[0], .count = 0, .done = 0 };
    pthread_t w1, w2;
    MUST("w1", pthread_create(&w1, NULL, ep_worker, &ctx) == 0);
    MUST("w2", pthread_create(&w2, NULL, ep_worker, &ctx) == 0);

    for (int i = 0; i < 120; i++) {
        char c = 'A';
        MUST("pipe_write", write(pfd[1], &c, 1) == 1);
        int tries = 0;
        while (atomic_load(&ctx.count) < i + 1 && tries++ < 500) usleep(500);
        MUST("oneshot_delivered", atomic_load(&ctx.count) == i + 1);
    }
    atomic_store(&ctx.done, 1);
    pthread_join(w1, NULL);
    pthread_join(w2, NULL);
    close(ep);
    close(pfd[0]);
    close(pfd[1]);

    // 2. signalfd inherited across fork() MUST receive signals sent to child!
    sigset_t smask;
    sigemptyset(&smask);
    sigaddset(&smask, SIGUSR1);
    MUST("sigprocmask", sigprocmask(SIG_BLOCK, &smask, NULL) == 0);
    int sfd = signalfd(-1, &smask, SFD_CLOEXEC);
    MUST("signalfd", sfd >= 0);
    pid_t child = fork();
    MUST("fork_sfd", child >= 0);
    if (child == 0) {
        if (kill(getpid(), SIGUSR1) != 0) _exit(81);
        struct signalfd_siginfo si;
        ssize_t n = read(sfd, &si, sizeof(si));
        if (n != (ssize_t)sizeof(si) || si.ssi_signo != SIGUSR1) _exit(82);
        _exit(0);
    }
    int st = 0;
    MUST("wait_sfd_child", waitpid(child, &st, 0) == child && WIFEXITED(st) && WEXITSTATUS(st) == 0);
    close(sfd);

    // 3. timerfd(CLOCK_BOOTTIME) + clock_nanosleep(CLOCK_BOOTTIME)
    int tfd = timerfd_create(CLOCK_BOOTTIME, TFD_CLOEXEC);
    MUST("timerfd_boottime", tfd >= 0);
    struct itimerspec its = {
        .it_interval = { 0, 0 },
        .it_value = { 0, 15000000 }, // 15 ms
    };
    MUST("timerfd_settime", timerfd_settime(tfd, 0, &its, NULL) == 0);
    uint64_t exp = 0;
    MUST("timerfd_read", read(tfd, &exp, sizeof(exp)) == 8 && exp >= 1);
    close(tfd);

    struct timespec slp = { 0, 10000000 }; // 10 ms
    MUST("clock_nanosleep_boottime", clock_nanosleep(CLOCK_BOOTTIME, 0, &slp, NULL) == 0);

    // 4. mremap(MREMAP_DONTUNMAP) + MADV_DONTNEED + MAP_FIXED overwriting MAP_SHARED must not corrupt file!
    unsigned char *a = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    MUST("mmap_a", a != MAP_FAILED);
    memset(a, 0xAB, 4096);
    unsigned char *b = mremap(a, 4096, 4096, MREMAP_MAYMOVE | MREMAP_DONTUNMAP);
    MUST("mremap_dontunmap", b != MAP_FAILED && b != a);
    MUST("mremap_copied", b[0] == 0xAB && b[4095] == 0xAB);
    MUST("mremap_old_zeroed", a[0] == 0 && a[4095] == 0);
    MUST("madvise_dontneed", madvise(b, 4096, MADV_DONTNEED) == 0);
    MUST("madvise_zeroed", b[0] == 0 && b[4095] == 0);
    munmap(a, 4096);
    munmap(b, 4096);

    int shfd = open(shared_path, O_RDWR);
    MUST("open_shared", shfd >= 0);
    unsigned char *sh = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, shfd, 0);
    MUST("mmap_shared", sh != MAP_FAILED && sh[0] == 0x5A);
    // Overwrite same VA with MAP_FIXED | MAP_ANONYMOUS: must NOT zero the backing file!
    unsigned char *anon = mmap(sh, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    MUST("mmap_fixed_over_shared", anon == sh && anon[0] == 0);
    munmap(anon, 4096);
    unsigned char check = 0;
    MUST("pread_shared_intact", pread(shfd, &check, 1, 0) == 1 && check == 0x5A);
    close(shfd);

    // 5. /proc completeness: Threads count, /proc/thread-self/status, limits, fdinfo, meminfo, uptime, version, loadavg, stat
    pthread_t pt;
    MUST("proc_thread", pthread_create(&pt, NULL, proc_sleeper, NULL) == 0);
    usleep(5000);
    MUST("proc_threads_2", read_file_contains("/proc/thread-self/status", "Threads:\t2"));
    MUST("proc_limits", read_file_contains("/proc/self/limits", "Max open files"));
    MUST("proc_fdinfo", read_file_contains("/proc/self/fdinfo/0", "pos:"));
    MUST("proc_meminfo", read_file_contains("/proc/meminfo", "MemTotal:"));
    MUST("proc_uptime", read_file_contains("/proc/uptime", "."));
    MUST("proc_version", read_file_contains("/proc/version", "Linux version"));
    MUST("proc_loadavg", read_file_contains("/proc/loadavg", "0.00"));
    MUST("proc_stat", read_file_contains("/proc/stat", "cpu0 "));
    g_proc_hold = 0;
    pthread_join(pt, NULL);

    puts("PHASE13-MAINSTREAM-CONF-OK");
    return 0;
}
"#,
    )
    .unwrap();
    assert!(Command::new(&gcc)
        .args(["-O2", "-pthread", "-o"])
        .arg(&bin)
        .arg(&src)
        .status()
        .unwrap()
        .success());

    let rep = run_bin_in_kvm(&bin, &[shared_file.to_str().unwrap()], tmp.path(), 128, &[]);
    let stdout = String::from_utf8_lossy(&rep.captured_stdout);
    let stderr = String::from_utf8_lossy(&rep.captured_stderr);
    assert_eq!(
        rep.exit_code,
        0,
        "p13_conf failed (exit {}):\nstdout={stdout}\nstderr={stderr}\ndenied={}",
        rep.exit_code,
        format_denied(&rep)
    );
    assert!(stdout.contains("PHASE13-MAINSTREAM-CONF-OK"), "stdout={stdout}");
    assert_eq!(rep.stats.total_denied(), 0);
    assert_eq!(std::fs::read(&shared_file).unwrap()[0], 0x5A);
    eprintln!("[phase13-mainstream-conf] PASS");
}

// ============================================================================
// 6. HyperCageDaemon Warm Pool Latency Benchmark
// ============================================================================

#[test]
fn test_live_kvm_phase13_hypercaged_warm_ls_latency() {
    let tmp = TempDir::new("warm_ls");
    let sock = tmp.path().join("hc.sock");
    let empty_dir = tmp.path().join("empty");
    std::fs::create_dir_all(&empty_dir).unwrap();
    let ls_bin = find_in_path("ls").expect("ls");
    let ls_canon = std::fs::canonicalize(&ls_bin).unwrap_or(ls_bin);

    let _daemon = HyperCageDaemon::start(DaemonConfig {
        socket_path: sock.clone(),
        pool_size: 3,
        default_ram_size: 64 * 1024 * 1024,
    })
    .expect("start HyperCageDaemon");

    let req = DaemonRunRequest {
        root_dir: PathBuf::from("/"),
        transparent_root: true,
        initial_cwd: empty_dir.clone(),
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
        ram_size: 64 * 1024 * 1024,
        exe_path: ls_canon.to_string_lossy().into_owned(),
        elf_path: Some(ls_canon),
        elf_bytes: Vec::new(),
        argv: vec!["ls".into(), empty_dir.to_string_lossy().into_owned()],
        envp: vec!["LC_ALL=C".into(), "PATH=/bin:/usr/bin".into()],
        timeout: Some(Duration::from_secs(10)),
    };

    // Warm up ELF + interpreter cache on run 0, then measure 5 warm runs.
    let warm0 = DaemonClient::run(&sock, &req).expect("warm0");
    assert_eq!(warm0.exit_code, 0);

    let mut walls_ms = Vec::new();
    for _ in 0..5 {
        let t0 = Instant::now();
        let resp = DaemonClient::run(&sock, &req).expect("warm ls");
        let wall = t0.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(resp.exit_code, 0);
        walls_ms.push(wall);
    }
    walls_ms.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let median_ms = walls_ms[walls_ms.len() / 2];
    eprintln!(
        "[phase13-hypercaged-warm-ls] 5 warm runs wall_ms={walls_ms:.2?} median={median_ms:.2} ms"
    );
    assert!(
        median_ms < 25.0,
        "warm ls daemon latency regression: median={median_ms:.2} ms"
    );
}
