#![forbid(unsafe_code)]

//! Phase 14 live `/dev/kvm` regression, container rootfs isolation, multi-VM load,
//! multithreaded seccomp/signal stress, and mainstream syscall conformance suite:
//!
//! 1. Container Rootfs Isolation (`--rootfs` / `--sandbox --drop-caps --seccomp-vmm`,
//!    `unshare(CLONE_NEWNS | CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWUTS)`,
//!    `sethostname`/`setdomainname`, `mount("tmpfs")`, `pivot_root`, `umount2`,
//!    `chroot`, component-by-component symlink resolution, `..` clamping,
//!    `RESOLVE_IN_ROOT` / `RESOLVE_BENEATH` symlink confinement, `/proc/self/root`
//!    and `/proc/self/cwd`).
//! 2. Multi-VM Unmodified Python 3 `ThreadingHTTPServer` Load Test over `hypercage-net`
//!    (60+ sequential & concurrent HTTP requests, zero virtual socket leaks, zero host
//!    FD leaks, zero lost wakeups, clean shutdown).
//! 3. Multithreaded cBPF `SECCOMP_FILTER_FLAG_TSYNC` + Signal (`SIGSEGV`/`SIGBUS`/
//!    `SIGALRM`/`SIGUSR1`/`SIGSYS`) + Per-Thread `sigaltstack` Stress Test.
//! 4. Mainstream Syscall Conformance Sweep (`preadv2`/`pwritev2` `RWF_*`,
//!    `copy_file_range`, `statfs`/`fstatfs`, `getrusage`, `times`, `utimensat`,
//!    `fchmodat`/`fchmodat2`, `renameat2`, `linkat`/`symlinkat`, `getgroups`/`setgroups`,
//!    thread-shared `umask`, `flock` vs `fcntl`, `dup3` `O_CLOEXEC` across `execve`,
//!    and 4-VM concurrent `O_APPEND` write integrity).

use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use hypercage::{run_elf_live, run_elf_with_ratchet, KernelHostGateway, RunReport, SandboxConfig, VirtNetContext};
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
            "hypercage_p14_{tag}_{}_{}",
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

fn compile_c(src_path: &Path, out_path: &Path, extra_args: &[&str]) {
    let gcc = find_gcc();
    let mut cmd = Command::new(&gcc);
    cmd.args(["-O2", "-Wall", "-Wextra", "-o"])
        .arg(out_path)
        .arg(src_path)
        .args(extra_args);
    let out = cmd.output().expect("invoke gcc");
    assert!(
        out.status.success(),
        "gcc failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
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

fn count_open_host_fds() -> usize {
    std::fs::read_dir("/proc/self/fd")
        .map(|rd| rd.count())
        .unwrap_or(0)
}

// ============================================================================
// 1. Container Rootfs Isolation (`--sandbox --drop-caps --seccomp-vmm` +
//    `unshare` + `sethostname` + `mount("tmpfs")` + `pivot_root` + `chroot` +
//    symlink escape clamping + `RESOLVE_IN_ROOT` / `RESOLVE_BENEATH`)
// ============================================================================

fn run_container_rootfs_child(rootfs: &Path, guest_bin: &Path) {
    let elf_bytes = std::fs::read(guest_bin).expect("read guest container probe");
    let mut cfg = SandboxConfig::sandbox(rootfs.to_path_buf());
    cfg.seccomp_vmm = true;
    cfg.ro_binds = vec![MountSpec {
        host_path: PathBuf::from("/nix/store"),
        guest_path: PathBuf::from("/nix/store"),
    }];
    cfg.ram_size = 96 * 1024 * 1024;
    cfg.stdio = StdioMode::Capture;
    cfg.exe_path = Some("/bin/ctr_probe".to_string());
    cfg.timeout = Some(Duration::from_secs(15));

    let argv = vec!["/bin/ctr_probe".to_string()];
    let envp = vec!["PATH=/bin:/usr/bin".to_string(), "HOME=/".to_string()];
    let rep = run_elf_live(&elf_bytes, &argv, &envp, &cfg)
        .unwrap_or_else(|e| panic!("container rootfs live run failed: {e}"));
    let stdout = String::from_utf8_lossy(&rep.captured_stdout);
    let stderr = String::from_utf8_lossy(&rep.captured_stderr);
    assert_eq!(
        rep.exit_code,
        0,
        "container rootfs probe failed (exit={}):\nstdout:\n{stdout}\nstderr:\n{stderr}\ndenied: {}",
        rep.exit_code,
        format_denied(&rep)
    );
    assert!(
        stdout.contains("PHASE14_CONTAINER_ROOTFS_OK"),
        "missing container marker:\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(rep.ratchet.no_new_privs, "host NoNewPrivs must be latched");
    assert!(
        rep.ratchet.landlock_domains_applied >= 2,
        "expected initial sandbox Landlock + post-pivot_root/umount narrowing, got {}",
        rep.ratchet.landlock_domains_applied
    );
    assert!(
        rep.ratchet.seccomp_filters_applied >= 1,
        "expected --seccomp-vmm outer filter"
    );
}

#[test]
fn test_live_kvm_phase14_container_rootfs_unshare_pivot_root_chroot_and_symlink_escape() {
    const CHILD_ROOT_ENV: &str = "HYPERCAGE_P14_CONTAINER_ROOT";
    const CHILD_BIN_ENV: &str = "HYPERCAGE_P14_CONTAINER_BIN";
    if let (Ok(r), Ok(b)) = (std::env::var(CHILD_ROOT_ENV), std::env::var(CHILD_BIN_ENV)) {
        run_container_rootfs_child(Path::new(&r), Path::new(&b));
        return;
    }

    let tmp = TempDir::new("container_rootfs");
    let rootfs = tmp.path().join("rootfs");
    for d in [
        "bin",
        "etc",
        "tmp",
        "proc",
        "sys",
        "dev",
        "nix/store",
        "sub/inner",
        "new_root/old_root",
        "new_root/mnt",
        "new_root/etc",
        "new_root/proc",
        "new_root/sub",
    ] {
        std::fs::create_dir_all(rootfs.join(d)).unwrap();
    }
    std::fs::write(rootfs.join("etc/container_id"), b"hypercage-ctr-root\n").unwrap();
    std::fs::write(rootfs.join("etc/passwd"), b"ctruser:x:1000:1000::/:/bin/sh\n").unwrap();
    std::fs::write(rootfs.join("sub/secret.txt"), b"OUTSIDE_INNER\n").unwrap();
    std::fs::write(rootfs.join("sub/inner/allowed.txt"), b"INSIDE_INNER\n").unwrap();
    std::fs::write(rootfs.join("new_root/etc/new_marker"), b"PIVOTED_ROOT_OK\n").unwrap();

    // Symlinks inside container rootfs:
    // 1. Absolute symlink resolving INSIDE guest root (must NOT hit host `/etc/container_id`!).
    std::os::unix::fs::symlink("/etc/container_id", rootfs.join("etc/abs_link")).unwrap();
    // 2. Relative escape symlink `../../../../../../../../etc/passwd` (must clamp at guest `/`).
    std::os::unix::fs::symlink(
        "../../../../../../../../etc/passwd",
        rootfs.join("etc/escape_rel"),
    )
    .unwrap();
    // 3. Symlink inside `/sub/inner` trying to escape via `../secret.txt` and `/etc/passwd`.
    std::os::unix::fs::symlink("../secret.txt", rootfs.join("sub/inner/sym_up")).unwrap();
    std::os::unix::fs::symlink("/etc/passwd", rootfs.join("sub/inner/sym_abs")).unwrap();
    std::os::unix::fs::symlink("/allowed.txt", rootfs.join("sub/inner/sym_in_root")).unwrap();

    let src = tmp.path().join("ctr_probe.c");
    let bin = rootfs.join("bin/ctr_probe");
    std::fs::write(
        &src,
        r#"
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/openat2.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>

static void die(const char *msg) {
    fprintf(stderr, "FAIL: %s (errno=%d: %s)\n", msg, errno, strerror(errno));
    exit(1);
}

static void read_exact_file(const char *path, char *buf, size_t sz) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) die(path);
    ssize_t n = read(fd, buf, sz - 1);
    if (n < 0) die("read");
    buf[n] = '\0';
    close(fd);
}

int main(void) {
    char buf[256];

    // 1. Absolute symlink inside container rootfs resolves relative to guest `/`!
    read_exact_file("/etc/abs_link", buf, sizeof(buf));
    if (strcmp(buf, "hypercage-ctr-root\n") != 0) die("abs_link mismatch");

    // 2. Relative `../../../../etc/passwd` symlink clamps at container `/` (never leaks host /etc/passwd)!
    read_exact_file("/etc/escape_rel", buf, sizeof(buf));
    if (strcmp(buf, "ctruser:x:1000:1000::/:/bin/sh\n") != 0) die("escape_rel leaked host or failed");

    // 3. openat2 RESOLVE_IN_ROOT & RESOLVE_BENEATH symlink confinement!
    int inner_fd = open("/sub/inner", O_RDONLY | O_DIRECTORY);
    if (inner_fd < 0) die("open /sub/inner");

    struct open_how how = { .flags = O_RDONLY, .mode = 0, .resolve = RESOLVE_IN_ROOT };
    int fd_in = syscall(SYS_openat2, inner_fd, "sym_in_root", &how, sizeof(how));
    if (fd_in < 0) die("openat2 RESOLVE_IN_ROOT sym_in_root");
    ssize_t rn = read(fd_in, buf, sizeof(buf) - 1);
    if (rn <= 0) die("read fd_in");
    buf[rn] = '\0';
    close(fd_in);
    if (strcmp(buf, "INSIDE_INNER\n") != 0) die("RESOLVE_IN_ROOT content mismatch");

    // `sym_up` points to `../secret.txt`; under RESOLVE_IN_ROOT `..` clamps at inner_fd (no `secret.txt` inside inner)!
    errno = 0;
    int fd_clamped = syscall(SYS_openat2, inner_fd, "sym_up", &how, sizeof(how));
    if (fd_clamped >= 0 || errno != ENOENT) die("RESOLVE_IN_ROOT did not clamp sym_up");

    // Under RESOLVE_BENEATH, BOTH `sym_up` (`../secret.txt`) and `sym_abs` (`/etc/passwd`) MUST fail with EXDEV!
    struct open_how how_b = { .flags = O_RDONLY, .mode = 0, .resolve = RESOLVE_BENEATH };
    errno = 0;
    int fd_b1 = syscall(SYS_openat2, inner_fd, "sym_up", &how_b, sizeof(how_b));
    if (fd_b1 >= 0 || errno != EXDEV) die("RESOLVE_BENEATH did not reject sym_up with EXDEV");
    errno = 0;
    int fd_b2 = syscall(SYS_openat2, inner_fd, "sym_abs", &how_b, sizeof(how_b));
    if (fd_b2 >= 0 || errno != EXDEV) die("RESOLVE_BENEATH did not reject sym_abs with EXDEV");
    close(inner_fd);

    // 4. unshare(CLONE_NEWNS | CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWUTS) under --sandbox --drop-caps!
    if (unshare(CLONE_NEWNS | CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWUTS) != 0) {
        die("unshare(NEWNS|NEWUSER|NEWPID|NEWUTS)");
    }

    // 5. sethostname + setdomainname -> verified via uname() & /proc/sys/kernel/{hostname,domainname}!
    if (sethostname("cage-ctr-14", 11) != 0) die("sethostname");
    if (setdomainname("cage.local", 10) != 0) die("setdomainname");
    struct utsname u;
    if (uname(&u) != 0) die("uname");
    if (strcmp(u.nodename, "cage-ctr-14") != 0) die("uname nodename mismatch");
    if (strcmp(u.domainname, "cage.local") != 0) die("uname domainname mismatch");
    read_exact_file("/proc/sys/kernel/hostname", buf, sizeof(buf));
    if (strcmp(buf, "cage-ctr-14\n") != 0) die("/proc/sys/kernel/hostname mismatch");
    read_exact_file("/proc/sys/kernel/domainname", buf, sizeof(buf));
    if (strcmp(buf, "cage.local\n") != 0) die("/proc/sys/kernel/domainname mismatch");

    // 6. mount propagation + private in-memory tmpfs under --sandbox --drop-caps --seccomp-vmm!
    if (mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) != 0) die("mount MS_PRIVATE");
    if (mount("tmpfs", "/new_root/mnt", "tmpfs", 0, "size=16m") != 0) die("mount tmpfs");
    int tfd = open("/new_root/mnt/hello.txt", O_RDWR | O_CREAT | O_TRUNC, 0644);
    if (tfd < 0) die("open tmpfs file");
    if (write(tfd, "TMPFS_IN_MEM_OK\n", 16) != 16) die("write tmpfs");
    close(tfd);
    struct statfs sfs;
    if (statfs("/new_root/mnt", &sfs) != 0) die("statfs tmpfs");
    if (sfs.f_type != 0x01021994) die("statfs f_type != TMPFS_MAGIC");

    // 7. pivot_root("/new_root", "/new_root/old_root") + chdir("/") + umount2("/old_root", MNT_DETACH)!
    if (syscall(SYS_pivot_root, "/new_root", "/new_root/old_root") != 0) die("pivot_root");
    if (chdir("/") != 0) die("chdir(/) after pivot_root");

    // Verify new root content, rebased tmpfs mount, and /proc/self/root + /proc/self/cwd!
    read_exact_file("/etc/new_marker", buf, sizeof(buf));
    if (strcmp(buf, "PIVOTED_ROOT_OK\n") != 0) die("new_marker after pivot_root");
    read_exact_file("/mnt/hello.txt", buf, sizeof(buf));
    if (strcmp(buf, "TMPFS_IN_MEM_OK\n") != 0) die("rebased tmpfs after pivot_root");
    // Before umount2, old_root is reachable at /old_root/etc/container_id!
    read_exact_file("/old_root/etc/container_id", buf, sizeof(buf));
    if (strcmp(buf, "hypercage-ctr-root\n") != 0) die("old_root before umount");

    if (umount2("/old_root", MNT_DETACH) != 0) die("umount2 /old_root");
    errno = 0;
    if (open("/old_root/etc/container_id", O_RDONLY) >= 0 || errno != ENOENT) {
        die("old_root still accessible after umount2");
    }

    struct stat st_root, st_proc_root;
    if (stat("/", &st_root) != 0) die("stat /");
    if (stat("/proc/self/root", &st_proc_root) != 0) die("stat /proc/self/root");
    if (st_root.st_ino != st_proc_root.st_ino) die("/proc/self/root inode mismatch");
    ssize_t rl = readlink("/proc/self/root", buf, sizeof(buf) - 1);
    if (rl <= 0) die("readlink /proc/self/root");
    buf[rl] = '\0';
    if (strcmp(buf, "/") != 0) die("readlink /proc/self/root != /");

    // 8. Forked child after unshare(CLONE_NEWPID) must see getpid()==1, getppid()==0!
    pid_t pid = fork();
    if (pid < 0) die("fork in new pidns");
    if (pid == 0) {
        if (getpid() != 1 || getppid() != 0) _exit(42);
        // Also test chroot("/sub") + cwd rebasing inside the child!
        // Preserve open `/proc` dirfd across chroot (real Linux & M5K hide `/proc` after chroot).
        int proc_fd = open("/proc", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (proc_fd < 0) _exit(42);
        if (chdir("/sub") != 0) _exit(43);
        if (chroot("/sub") != 0) _exit(44);
        char cwd[128];
        if (!getcwd(cwd, sizeof(cwd)) || strcmp(cwd, "/") != 0) _exit(45);
        struct stat pst;
        if (stat("/proc", &pst) == 0 || errno != ENOENT) _exit(49);
        ssize_t cl = readlinkat(proc_fd, "self/cwd", cwd, sizeof(cwd) - 1);
        if (cl <= 0) _exit(46);
        cwd[cl] = '\0';
        if (strcmp(cwd, "/") != 0) _exit(47);
        struct stat r1, r2;
        if (stat("/", &r1) != 0 || fstatat(proc_fd, "self/root", &r2, 0) != 0 || r1.st_ino != r2.st_ino) _exit(48);
        close(proc_fd);
        _exit(0);
    }
    int status = 0;
    if (waitpid(pid, &status, 0) != pid) die("waitpid");
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, "FAIL: pidns child exited with status=%d (code=%d)\n", status, WEXITSTATUS(status));
        return 1;
    }

    printf("PHASE14_CONTAINER_ROOTFS_OK\n");
    return 0;
}
"#,
    )
    .unwrap();
    compile_c(&src, &bin, &[]);

    // Run in isolated child process so host Landlock/seccomp-vmm never affect sibling tests!
    let exe = std::env::current_exe().expect("current test exe");
    let out = Command::new(&exe)
        .args([
            "--exact",
            "test_live_kvm_phase14_container_rootfs_unshare_pivot_root_chroot_and_symlink_escape",
            "--nocapture",
        ])
        .env(CHILD_ROOT_ENV, &rootfs)
        .env(CHILD_BIN_ENV, &bin)
        .output()
        .expect("spawn container rootfs child test");
    assert!(
        out.status.success(),
        "container rootfs child failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

// ============================================================================
// 2. Multi-VM Unmodified Python 3 `ThreadingHTTPServer` Load Test (60+ requests)
//    verifying zero socket leaks, zero FD leaks, zero lost wakeups, clean shutdown
// ============================================================================

#[test]
fn test_live_kvm_phase14_multi_vm_http_load_60_requests_zero_leaks() {
    let Some(py_bin) = find_nix_store_bin("-python3-3.", "python3") else {
        eprintln!("[phase14-http-load] skipping: python3 not found in /nix/store");
        return;
    };

    let tmp = TempDir::new("http_load");
    let fds_before = count_open_host_fds();

    const NS_CLIENT: u64 = 2001;
    const NS_SERVER: u64 = 2002;
    let mut sw = VirtSwitch::setup_podman_bridge_pair(NS_CLIENT, NS_SERVER).unwrap();
    {
        let cli_ns = sw.namespace_mut(NS_CLIENT).unwrap();
        cli_ns.policy.add_rule(
            FirewallRule::allow_virtual("allow-http-8080")
                .with_direction(Direction::Egress)
                .with_protocol(Protocol::Tcp)
                .with_dst_cidr(IpCidr::v4(Ipv4Addr::new(10, 88, 0, 3), 32))
                .with_dst_ports(PortRange::single(8080)),
        );
    }

    let router = Arc::new(Mutex::new(VirtSocketRouter::new(
        sw,
        KernelHostGateway::Deny(DenyHostGateway::new()),
    )));
    let notify = Arc::new(Condvar::new());
    let server_net =
        VirtNetContext::from_shared(NS_SERVER, Arc::clone(&router), Arc::clone(&notify));
    let client_net = server_net.peer_namespace(NS_CLIENT);

    let ready_file = tmp.path().join("srv.ready");
    let server_script = tmp.path().join("load_server.py");
    let client_script = tmp.path().join("load_client.py");

    std::fs::write(
        &server_script,
        format!(
            r#"
import http.server, json, os, threading

req_lock = threading.Lock()
req_count = 0

class LoadHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        global req_count
        if self.path == "/shutdown":
            body = json.dumps({{"shutdown": True, "served": req_count}}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            threading.Thread(target=self.server.shutdown, daemon=True).start()
            return
        with req_lock:
            req_count += 1
            n = req_count
        body = json.dumps({{"ok": True, "path": self.path, "count": n}}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        global req_count
        length = int(self.headers.get("Content-Length", "0"))
        payload = self.rfile.read(length).decode()
        with req_lock:
            req_count += 1
            n = req_count
        body = json.dumps({{"ok": True, "echo": payload, "len": length, "count": n}}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        pass

srv = http.server.ThreadingHTTPServer(("10.88.0.3", 8080), LoadHandler)
with open({ready:?}, "w") as f:
    f.write("ready\n")
srv.serve_forever(poll_interval=0.02)
srv.server_close()
print(f"SERVER_CLEAN_SHUTDOWN served={{req_count}}", flush=True)
"#,
            ready = ready_file.to_string_lossy()
        ),
    )
    .unwrap();

    std::fs::write(
        &client_script,
        r#"
import concurrent.futures, json, urllib.request

BASE = "http://10.88.0.3:8080"

def do_get(i):
    with urllib.request.urlopen(f"{BASE}/seq/{i}", timeout=5) as r:
        assert r.status == 200
        d = json.loads(r.read().decode())
        assert d["ok"] is True and d["path"] == f"/seq/{i}", d
        return i

def do_post(i):
    msg = f"payload-{i}-{'x' * 64}".encode()
    req = urllib.request.Request(f"{BASE}/post/{i}", data=msg, method="POST")
    with urllib.request.urlopen(req, timeout=5) as r:
        assert r.status == 200
        d = json.loads(r.read().decode())
        assert d["ok"] is True and d["len"] == len(msg) and d["echo"] == msg.decode(), d
        return i

# 20 sequential GET requests
for i in range(20):
    do_get(i)

# 40 concurrent POST+GET requests across 4 worker threads
with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
    futs = []
    for i in range(40):
        futs.append(ex.submit(do_post if (i % 2 == 0) else do_get, 100 + i))
    done = [f.result() for f in futs]
    assert len(done) == 40

# Trigger clean server shutdown
with urllib.request.urlopen(f"{BASE}/shutdown", timeout=5) as r:
    assert r.status == 200
    d = json.loads(r.read().decode())
    assert d["shutdown"] is True and d["served"] == 60, d

print("CLIENT_60_REQUESTS_OK", flush=True)
"#,
    )
    .unwrap();

    let py_canon = std::fs::canonicalize(&py_bin).unwrap();
    let py_bytes = Arc::new(std::fs::read(&py_canon).expect("read python3"));
    let cwd = tmp.path().to_path_buf();
    let py_path_str = py_canon.to_string_lossy().into_owned();
    let base_env = vec![
        format!("PATH={}", std::env::var("PATH").unwrap_or_default()),
        format!("HOME={}", cwd.display()),
        format!("TMPDIR={}", cwd.display()),
        "PYTHONDONTWRITEBYTECODE=1".to_string(),
        "LC_ALL=C".to_string(),
    ];

    let srv_bytes = Arc::clone(&py_bytes);
    let srv_path_str = py_path_str.clone();
    let srv_script_str = server_script.to_string_lossy().into_owned();
    let srv_cwd = cwd.clone();
    let srv_env = base_env.clone();

    let t0 = Instant::now();
    let server_handle = std::thread::spawn(move || {
        let mut cfg = SandboxConfig::transparent();
        cfg.initial_cwd = srv_cwd;
        cfg.no_net = false;
        cfg.virt_net = Some(server_net);
        cfg.ram_size = 256 * 1024 * 1024;
        cfg.stdio = StdioMode::Capture;
        cfg.exe_path = Some(srv_path_str.clone());
        cfg.timeout = Some(Duration::from_secs(18));
        run_elf_with_ratchet(
            &srv_bytes,
            &[srv_path_str, "-u".to_string(), srv_script_str],
            &srv_env,
            &cfg,
            NoopPrivilegeRatchet::default(),
        )
    });

    // Wait for server VM readiness marker.
    let wait_start = Instant::now();
    while !ready_file.exists() {
        assert!(
            wait_start.elapsed() < Duration::from_secs(10),
            "server VM did not become ready in time"
        );
        std::thread::sleep(Duration::from_millis(10));
    }

    let mut cli_cfg = SandboxConfig::transparent();
    cli_cfg.initial_cwd = cwd;
    cli_cfg.no_net = false;
    cli_cfg.virt_net = Some(client_net);
    cli_cfg.ram_size = 256 * 1024 * 1024;
    cli_cfg.stdio = StdioMode::Capture;
    cli_cfg.exe_path = Some(py_path_str.clone());
    cli_cfg.timeout = Some(Duration::from_secs(18));

    let cli_rep = run_elf_with_ratchet(
        &py_bytes,
        &[
            py_path_str,
            "-u".to_string(),
            client_script.to_string_lossy().into_owned(),
        ],
        &base_env,
        &cli_cfg,
        NoopPrivilegeRatchet::default(),
    )
    .expect("client VM failed");

    let srv_rep = server_handle
        .join()
        .expect("server thread panicked")
        .expect("server VM failed");

    let cli_out = String::from_utf8_lossy(&cli_rep.captured_stdout);
    let cli_err = String::from_utf8_lossy(&cli_rep.captured_stderr);
    let srv_out = String::from_utf8_lossy(&srv_rep.captured_stdout);
    let srv_err = String::from_utf8_lossy(&srv_rep.captured_stderr);

    assert_eq!(
        cli_rep.exit_code, 0,
        "client VM failed (exit={}):\nstdout:\n{cli_out}\nstderr:\n{cli_err}\nserver stdout:\n{srv_out}\nserver stderr:\n{srv_err}",
        cli_rep.exit_code
    );
    assert_eq!(
        srv_rep.exit_code, 0,
        "server VM failed (exit={}):\nstdout:\n{srv_out}\nstderr:\n{srv_err}",
        srv_rep.exit_code
    );
    assert!(cli_out.contains("CLIENT_60_REQUESTS_OK"), "client stdout: {cli_out}");
    assert!(
        srv_out.contains("SERVER_CLEAN_SHUTDOWN served=60"),
        "server stdout: {srv_out}"
    );

    // Zero virtual socket leaks and zero active stream leaks after both VMs drop!
    {
        let g = router.lock().unwrap();
        assert_eq!(
            g.open_socket_count(),
            0,
            "virtual socket leak detected: {} open sockets remaining",
            g.open_socket_count()
        );
        assert_eq!(
            g.active_stream_count(),
            0,
            "virtual TCP stream leak detected: {} active streams remaining",
            g.active_stream_count()
        );
    }

    // Zero host OS FD leaks!
    let fds_after = count_open_host_fds();
    assert!(
        fds_after <= fds_before + 1,
        "host FD leak detected: before={fds_before}, after={fds_after}"
    );
    eprintln!(
        "[phase14-http-load] 60 HTTP requests (20 seq + 40 concurrent) completed in {:.1} ms (open_socks=0, fds {fds_before}->{fds_after})",
        t0.elapsed().as_secs_f64() * 1000.0
    );
}

// ============================================================================
// 3. Multithreaded cBPF `SECCOMP_FILTER_FLAG_TSYNC` + Signal (`SIGSEGV`/`SIGBUS`/
//    `SIGALRM`/`SIGUSR1`/`SIGSYS`) + Per-Thread `sigaltstack` Stress Test
// ============================================================================

#[test]
fn test_live_kvm_phase14_seccomp_tsync_signals_sigaltstack_multithread_stress() {
    let tmp = TempDir::new("seccomp_sig_mt");
    let src = tmp.path().join("mt_stress.c");
    let bin = tmp.path().join("mt_stress");
    std::fs::write(
        &src,
        r#"
#define _GNU_SOURCE
#include <errno.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <unistd.h>

#ifndef SECCOMP_FILTER_FLAG_TSYNC
#define SECCOMP_FILTER_FLAG_TSYNC (1UL << 0)
#endif
#ifndef SECCOMP_FILTER_FLAG_TSYNC_ESRCH
#define SECCOMP_FILTER_FLAG_TSYNC_ESRCH (1UL << 4)
#endif

static atomic_int g_usr1_on_alt = 0;
static atomic_int g_bus_on_alt = 0;
static atomic_int g_segv_recovered = 0;
static atomic_int g_alrm_on_alt = 0;
static atomic_int g_sys_caught = 0;
static atomic_int g_workers_ready = 0;
static atomic_int g_tsync_done = 0;
static atomic_int g_worker_tids[3];

static __thread uintptr_t tls_alt_lo = 0;
static __thread uintptr_t tls_alt_hi = 0;

static int on_my_altstack(void) {
    volatile char probe = 0;
    uintptr_t p = (uintptr_t)&probe;
    return p >= tls_alt_lo && p < tls_alt_hi;
}

static void sig_handler(int sig, siginfo_t *si, void *uctx) {
    (void)uctx;
    int alt = on_my_altstack();
    if (sig == SIGUSR1 && alt) {
        atomic_fetch_add(&g_usr1_on_alt, 1);
    } else if (sig == SIGBUS && alt) {
        atomic_fetch_add(&g_bus_on_alt, 1);
    } else if (sig == SIGALRM && alt) {
        atomic_fetch_add(&g_alrm_on_alt, 1);
    } else if (sig == SIGSYS) {
        atomic_fetch_add(&g_sys_caught, 1);
    } else if (sig == SIGSEGV && alt && si && si->si_addr) {
        uintptr_t page = ((uintptr_t)si->si_addr) & ~(uintptr_t)4095;
        mprotect((void *)page, 4096, PROT_READ | PROT_WRITE);
        atomic_fetch_add(&g_segv_recovered, 1);
    }
}

static void install_my_altstack(void *mem, size_t sz) {
    tls_alt_lo = (uintptr_t)mem;
    tls_alt_hi = tls_alt_lo + sz;
    stack_t ss = { .ss_sp = mem, .ss_size = sz, .ss_flags = 0 };
    if (sigaltstack(&ss, NULL) != 0) {
        perror("sigaltstack");
        _exit(11);
    }
}

static void *worker_fn(void *arg) {
    int idx = (int)(intptr_t)arg;
    size_t alt_sz = 32768;
    void *alt_mem = mmap(NULL, alt_sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (alt_mem == MAP_FAILED) _exit(12);
    install_my_altstack(alt_mem, alt_sz);

    pid_t tid = (pid_t)syscall(SYS_gettid);
    atomic_store(&g_worker_tids[idx], tid);

    // Fault intentionally on a per-thread PROT_NONE guard page -> SIGSEGV handler on altstack recovers!
    volatile uint32_t *guard = mmap(NULL, 4096, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (guard == MAP_FAILED) _exit(13);
    *guard = 0x12345678u + (uint32_t)idx;
    if (*guard != 0x12345678u + (uint32_t)idx) _exit(14);
    munmap((void *)guard, 4096);

    atomic_fetch_add(&g_workers_ready, 1);

    // Spin executing syscalls while main thread sends signals and installs TSYNC filter.
    while (!atomic_load(&g_tsync_done)) {
        (void)syscall(SYS_getpid);
        sched_yield();
    }

    // Verify TSYNC filter is active on this sibling thread!
    errno = 0;
    long r_euid = syscall(SYS_geteuid);
    if (r_euid != -1 || errno != EPERM) {
        fprintf(stderr, "worker %d: expected geteuid=-EPERM after TSYNC, got %ld errno=%d\n", idx, r_euid, errno);
        _exit(15);
    }
    // Trigger SECCOMP_RET_TRAP on SYS_getegid -> catches SIGSYS!
    (void)syscall(SYS_getegid);

    // Worker 0 installs a thread-local divergent filter to test TSYNC rejection on main thread!
    if (idx == 0) {
        struct sock_filter local_insns[] = {
            BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
            BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_getppid, 0, 1),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EACCES),
            BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        };
        struct sock_fprog local_prog = { .len = 4, .filter = local_insns };
        if (syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &local_prog) != 0) _exit(16);
        atomic_store(&g_tsync_done, 2);
        while (atomic_load(&g_tsync_done) < 3) {
            sched_yield();
        }
    }

    munmap(alt_mem, alt_sz);
    return NULL;
}

int main(void) {
    size_t main_alt_sz = 32768;
    void *main_alt = mmap(NULL, main_alt_sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (main_alt == MAP_FAILED) return 1;
    install_my_altstack(main_alt, main_alt_sz);

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = sig_handler;
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK | SA_RESTART;
    int sigs[] = { SIGUSR1, SIGBUS, SIGSEGV, SIGALRM, SIGSYS };
    for (int i = 0; i < 5; i++) {
        if (sigaction(sigs[i], &sa, NULL) != 0) return 2;
    }

    pthread_t th[3];
    for (int i = 0; i < 3; i++) {
        if (pthread_create(&th[i], NULL, worker_fn, (void *)(intptr_t)i) != 0) return 3;
    }

    while (atomic_load(&g_workers_ready) < 3) {
        sched_yield();
    }

    // Send SIGUSR1 and SIGBUS to each worker thread via tgkill!
    pid_t pid = getpid();
    for (int i = 0; i < 3; i++) {
        pid_t tid = atomic_load(&g_worker_tids[i]);
        if (syscall(SYS_tgkill, pid, tid, SIGUSR1) != 0) return 4;
        if (syscall(SYS_tgkill, pid, tid, SIGBUS) != 0) return 5;
    }

    // Arm 30ms ITIMER_REAL -> SIGALRM delivered on altstack!
    struct itimerval it = { .it_interval = {0, 0}, .it_value = {0, 30000} };
    if (setitimer(ITIMER_REAL, &it, NULL) != 0) return 6;
    while (atomic_load(&g_alrm_on_alt) < 1) {
        usleep(5000);
    }

    // Install real cBPF filter with SECCOMP_FILTER_FLAG_TSYNC while sibling threads execute syscalls!
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) return 7;
    struct sock_filter insns[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_geteuid, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_getegid, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog prog = { .len = 6, .filter = insns };
    if (syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC, &prog) != 0) {
        perror("seccomp TSYNC");
        return 8;
    }
    atomic_store(&g_tsync_done, 1);

    // Wait for worker 0 to install its divergent thread-local filter, then verify TSYNC rejects!
    while (atomic_load(&g_tsync_done) < 2) {
        sched_yield();
    }
    struct sock_filter allow_all[] = { BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW) };
    struct sock_fprog allow_prog = { .len = 1, .filter = allow_all };
    long tsync_div = syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC, &allow_prog);
    if (tsync_div != atomic_load(&g_worker_tids[0])) {
        fprintf(stderr, "expected divergent tid %d, got %ld (errno=%d)\n", atomic_load(&g_worker_tids[0]), tsync_div, errno);
        return 9;
    }
    errno = 0;
    long tsync_esrch = syscall(
        SYS_seccomp,
        SECCOMP_SET_MODE_FILTER,
        SECCOMP_FILTER_FLAG_TSYNC | SECCOMP_FILTER_FLAG_TSYNC_ESRCH,
        &allow_prog
    );
    if (tsync_esrch != -1 || errno != ESRCH) {
        fprintf(stderr, "expected -ESRCH with TSYNC_ESRCH, got %ld errno=%d\n", tsync_esrch, errno);
        return 10;
    }
    atomic_store(&g_tsync_done, 3);

    for (int i = 0; i < 3; i++) {
        pthread_join(th[i], NULL);
    }

    int usr1 = atomic_load(&g_usr1_on_alt);
    int bus = atomic_load(&g_bus_on_alt);
    int segv = atomic_load(&g_segv_recovered);
    int alrm = atomic_load(&g_alrm_on_alt);
    int sys_c = atomic_load(&g_sys_caught);
    if (usr1 != 3 || bus != 3 || segv != 3 || alrm < 1 || sys_c != 3) {
        fprintf(stderr, "counts mismatch: usr1=%d bus=%d segv=%d alrm=%d sys=%d\n", usr1, bus, segv, alrm, sys_c);
        return 20;
    }
    printf("PHASE14_SECCOMP_SIGNAL_MT_OK usr1=%d bus=%d segv=%d alrm=%d sys=%d\n", usr1, bus, segv, alrm, sys_c);
    return 0;
}
"#,
    )
    .unwrap();
    compile_c(&src, &bin, &["-pthread"]);

    let elf_bytes = std::fs::read(&bin).unwrap();
    let mut cfg = SandboxConfig::transparent();
    cfg.initial_cwd = tmp.path().to_path_buf();
    cfg.ram_size = 128 * 1024 * 1024;
    cfg.stdio = StdioMode::Capture;
    cfg.exe_path = Some(bin.to_string_lossy().into_owned());
    cfg.timeout = Some(Duration::from_secs(15));

    let rep = run_elf_with_ratchet(
        &elf_bytes,
        &[bin.to_string_lossy().into_owned()],
        &["LC_ALL=C".to_string()],
        &cfg,
        NoopPrivilegeRatchet::default(),
    )
    .expect("multithread seccomp/signal stress KVM run failed");

    let stdout = String::from_utf8_lossy(&rep.captured_stdout);
    let stderr = String::from_utf8_lossy(&rep.captured_stderr);
    assert_eq!(
        rep.exit_code, 0,
        "mt stress failed (exit={}):\nstdout:\n{stdout}\nstderr:\n{stderr}",
        rep.exit_code
    );
    assert!(
        stdout.contains("PHASE14_SECCOMP_SIGNAL_MT_OK"),
        "missing marker:\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
}

// ============================================================================
// 4. Mainstream Syscall Conformance Sweep & 4-VM Concurrent `O_APPEND` Integrity
// ============================================================================

#[test]
fn test_live_kvm_phase14_mainstream_syscalls_and_concurrent_o_append() {
    let tmp = TempDir::new("syscalls_conf");
    let work = tmp.path().join("work");
    let ro_dir = tmp.path().join("ro_dir");
    std::fs::create_dir_all(&work).unwrap();
    std::fs::create_dir_all(&ro_dir).unwrap();
    std::fs::write(ro_dir.join("readonly.txt"), b"RO_DATA\n").unwrap();

    // Helper binary executed via execve to verify dup3 O_CLOEXEC behavior!
    let exec_src = tmp.path().join("cloexec_check.c");
    let exec_bin = work.join("cloexec_check");
    std::fs::write(
        &exec_src,
        r#"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
int main(int argc, char **argv) {
    if (argc != 3) return 2;
    int closed_fd = atoi(argv[1]);
    int kept_fd = atoi(argv[2]);
    errno = 0;
    if (fcntl(closed_fd, F_GETFD) != -1 || errno != EBADF) {
        fprintf(stderr, "cloexec fd %d leaked across execve!\n", closed_fd);
        return 3;
    }
    if (fcntl(kept_fd, F_GETFD) < 0) {
        fprintf(stderr, "kept fd %d closed unexpectedly!\n", kept_fd);
        return 4;
    }
    char b[16] = {0};
    if (pread(kept_fd, b, 4, 0) != 4) return 5;
    return 0;
}
"#,
    )
    .unwrap();
    compile_c(&exec_src, &exec_bin, &[]);

    let src = tmp.path().join("conformance.c");
    let bin = work.join("conformance");
    std::fs::write(
        &src,
        r#"
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/times.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef RWF_DSYNC
#define RWF_DSYNC 0x00000002
#endif
#ifndef RWF_SYNC
#define RWF_SYNC 0x00000004
#endif
#ifndef RWF_APPEND
#define RWF_APPEND 0x00000010
#endif
#ifndef SYS_fchmodat2
#define SYS_fchmodat2 452
#endif
#ifndef RENAME_NOREPLACE
#define RENAME_NOREPLACE (1 << 0)
#endif
#ifndef RENAME_EXCHANGE
#define RENAME_EXCHANGE (1 << 1)
#endif
#ifndef RENAME_WHITEOUT
#define RENAME_WHITEOUT (1 << 2)
#endif

static void die(const char *msg) {
    fprintf(stderr, "FAIL: %s (errno=%d: %s)\n", msg, errno, strerror(errno));
    exit(1);
}

static void *umask_thread(void *arg) {
    (void)arg;
    umask(0077);
    return NULL;
}

int main(void) {
    // 1. pwritev2 / preadv2 RWF_* flags
    int fd = open("/work/rwf.txt", O_RDWR | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) die("open rwf.txt");
    if (write(fd, "0123456789", 10) != 10) die("write rwf base");
    if (lseek(fd, 2, SEEK_SET) != 2) die("lseek 2");

    // RWF_APPEND with explicit offset != -1 must append to EOF AND leave file offset at 2!
    struct iovec iov = { .iov_base = "APPEND", .iov_len = 6 };
    ssize_t w = syscall(SYS_pwritev2, fd, &iov, 1, (long)0, (long)0, RWF_APPEND | RWF_DSYNC);
    if (w != 6) die("pwritev2 RWF_APPEND");
    if (lseek(fd, 0, SEEK_CUR) != 2) die("pwritev2 RWF_APPEND modified offset");

    // Unknown RWF flag must fail with EOPNOTSUPP!
    errno = 0;
    if (syscall(SYS_pwritev2, fd, &iov, 1, (long)0, (long)0, 0x80000000U) != -1 || errno != EOPNOTSUPP) {
        die("pwritev2 unknown flag != EOPNOTSUPP");
    }
    errno = 0;
    if (syscall(SYS_preadv2, fd, &iov, 1, (long)0, (long)0, 0x80000000U) != -1 || errno != EOPNOTSUPP) {
        die("preadv2 unknown flag != EOPNOTSUPP");
    }

    char rbuf[32] = {0};
    struct iovec riov = { .iov_base = rbuf, .iov_len = 16 };
    if (syscall(SYS_preadv2, fd, &riov, 1, (long)0, (long)0, 0) != 16) die("preadv2");
    if (memcmp(rbuf, "0123456789APPEND", 16) != 0) die("preadv2 content mismatch");

    // 2. copy_file_range edge cases
    int dst = open("/work/cfr_dst.txt", O_RDWR | O_CREAT | O_TRUNC, 0644);
    if (dst < 0) die("open cfr_dst");
    loff_t off_in = 4, off_out = 0;
    ssize_t c = syscall(SYS_copy_file_range, fd, &off_in, dst, &off_out, 12, 0);
    if (c != 12 || off_in != 16 || off_out != 12) die("copy_file_range normal");
    memset(rbuf, 0, sizeof(rbuf));
    if (pread(dst, rbuf, 12, 0) != 12 || memcmp(rbuf, "456789APPEND", 12) != 0) die("cfr content");

    // Overlapping same-file range -> EINVAL
    loff_t ov1 = 0, ov2 = 4;
    errno = 0;
    if (syscall(SYS_copy_file_range, fd, &ov1, fd, &ov2, 8, 0) != -1 || errno != EINVAL) {
        die("copy_file_range overlap != EINVAL");
    }
    // Negative offset -> EINVAL
    loff_t neg_off = -1;
    errno = 0;
    if (syscall(SYS_copy_file_range, fd, &neg_off, dst, NULL, 4, 0) != -1 || errno != EINVAL) {
        die("copy_file_range negative offset != EINVAL");
    }
    // O_APPEND dst -> EBADF even with len == 0
    int app_fd = open("/work/cfr_dst.txt", O_WRONLY | O_APPEND);
    if (app_fd < 0) die("open app_fd");
    errno = 0;
    if (syscall(SYS_copy_file_range, fd, NULL, app_fd, NULL, 0, 0) != -1 || errno != EBADF) {
        die("copy_file_range O_APPEND != EBADF");
    }
    close(app_fd);
    close(dst);

    // 3. statfs / fstatfs magic numbers & ST_RDONLY
    struct statfs sfs;
    if (statfs("/proc", &sfs) != 0 || sfs.f_type != 0x9fa0) die("statfs /proc != PROC_SUPER_MAGIC");
    if (statfs("/sys", &sfs) != 0 || sfs.f_type != 0x62656572) die("statfs /sys != SYSFS_MAGIC");
    if (statfs("/ro", &sfs) != 0 || (sfs.f_flags & 1) == 0) die("statfs /ro missing ST_RDONLY");
    int rofd = open("/ro/readonly.txt", O_RDONLY);
    if (rofd < 0) die("open /ro/readonly.txt");
    if (fstatfs(rofd, &sfs) != 0 || (sfs.f_flags & 1) == 0) die("fstatfs /ro missing ST_RDONLY");
    close(rofd);

    // 4. getrusage + times
    struct rusage ru;
    if (getrusage(RUSAGE_SELF, &ru) != 0 || ru.ru_maxrss <= 0) die("getrusage RUSAGE_SELF");
    errno = 0;
    if (getrusage(999, &ru) != -1 || errno != EINVAL) die("getrusage invalid who != EINVAL");
    struct tms t;
    clock_t ticks = times(&t);
    if (ticks == (clock_t)-1) die("times");

    // 5. utimensat + invalid flags
    struct timespec ts[2] = { { 1700000000, 123000 }, { 1700000100, 456000 } };
    if (utimensat(AT_FDCWD, "/work/rwf.txt", ts, 0) != 0) die("utimensat");
    struct stat st;
    if (stat("/work/rwf.txt", &st) != 0 || st.st_mtim.tv_sec != 1700000100) die("utimensat mtime verify");
    errno = 0;
    if (utimensat(AT_FDCWD, "/work/rwf.txt", ts, 0x1234) != -1 || errno != EINVAL) die("utimensat bad flags");

    // 6. fchmodat vs fchmodat2
    if (symlink("/work/rwf.txt", "/work/rwf.sym") != 0) die("symlink");
    if (syscall(SYS_fchmodat, AT_FDCWD, "/work/rwf.txt", 0640) != 0) die("fchmodat");
    if (stat("/work/rwf.txt", &st) != 0 || (st.st_mode & 0777) != 0640) die("fchmodat mode");
    errno = 0;
    if (syscall(SYS_fchmodat2, AT_FDCWD, "/work/rwf.sym", 0600, AT_SYMLINK_NOFOLLOW) != -1 || errno != EOPNOTSUPP) {
        die("fchmodat2 NOFOLLOW symlink != EOPNOTSUPP");
    }
    if (syscall(SYS_fchmodat2, fd, "", 0600, AT_EMPTY_PATH) != 0) die("fchmodat2 AT_EMPTY_PATH");
    if (fstat(fd, &st) != 0 || (st.st_mode & 0777) != 0600) die("fchmodat2 mode");
    errno = 0;
    if (syscall(SYS_fchmodat2, AT_FDCWD, "/work/rwf.txt", 0600, 0x4000) != -1 || errno != EINVAL) {
        die("fchmodat2 invalid flags");
    }

    // 7. linkat (default NOFOLLOW! vs AT_SYMLINK_FOLLOW vs AT_EMPTY_PATH vs invalid flags)
    if (linkat(AT_FDCWD, "/work/rwf.sym", AT_FDCWD, "/work/hard_sym", 0) != 0) die("linkat default nofollow");
    if (lstat("/work/hard_sym", &st) != 0 || !S_ISLNK(st.st_mode)) die("linkat(flags=0) followed symlink!");
    if (linkat(AT_FDCWD, "/work/rwf.sym", AT_FDCWD, "/work/hard_tgt", AT_SYMLINK_FOLLOW) != 0) die("linkat FOLLOW");
    if (lstat("/work/hard_tgt", &st) != 0 || !S_ISREG(st.st_mode)) die("linkat(FOLLOW) did not follow");
    errno = 0;
    if (linkat(AT_FDCWD, "/work/rwf.sym", AT_FDCWD, "/work/hard_bad", AT_SYMLINK_NOFOLLOW) != -1 || errno != EINVAL) {
        die("linkat(AT_SYMLINK_NOFOLLOW) != EINVAL");
    }

    // 8. renameat2 (RENAME_NOREPLACE, RENAME_EXCHANGE, RENAME_WHITEOUT)
    int fa = open("/work/ra.txt", O_WRONLY | O_CREAT | O_TRUNC, 0644);
    int fb = open("/work/rb.txt", O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fa < 0 || fb < 0) die("open ra/rb");
    if (write(fa, "AAA", 3) != 3 || write(fb, "BBB", 3) != 3) die("write ra/rb");
    close(fa); close(fb);
    errno = 0;
    if (syscall(SYS_renameat2, AT_FDCWD, "/work/ra.txt", AT_FDCWD, "/work/rb.txt", RENAME_NOREPLACE) != -1 || errno != EEXIST) {
        die("renameat2 NOREPLACE != EEXIST");
    }
    if (syscall(SYS_renameat2, AT_FDCWD, "/work/ra.txt", AT_FDCWD, "/work/rb.txt", RENAME_EXCHANGE) != 0) {
        die("renameat2 EXCHANGE");
    }
    fa = open("/work/ra.txt", O_RDONLY);
    memset(rbuf, 0, sizeof(rbuf));
    if (read(fa, rbuf, 3) != 3 || memcmp(rbuf, "BBB", 3) != 0) die("renameat2 EXCHANGE verify");
    close(fa);
    errno = 0;
    if (syscall(SYS_renameat2, AT_FDCWD, "/work/ra.txt", AT_FDCWD, "/work/rc.txt", RENAME_WHITEOUT) != -1 || errno != EPERM) {
        die("renameat2 WHITEOUT != EPERM");
    }

    // 9. getgroups / setgroups + thread-shared umask
    int ng = getgroups(0, NULL);
    if (ng < 1) die("getgroups(0)");
    gid_t set_g[3] = { 1000, 2000, 3000 };
    errno = 0;
    if (syscall(SYS_setgroups, 3, set_g) != -1 || errno != EPERM) die("unprivileged setgroups != EPERM");
    if (unshare(CLONE_NEWUSER) != 0) die("unshare NEWUSER for setgroups");
    if (syscall(SYS_setgroups, 3, set_g) != 0) die("setgroups in userns");
    gid_t got_g[4] = {0};
    if (getgroups(4, got_g) != 3 || got_g[0] != 1000 || got_g[1] != 2000 || got_g[2] != 3000) {
        die("getgroups after setgroups mismatch");
    }
    errno = 0;
    if (getgroups(2, got_g) != -1 || errno != EINVAL) die("getgroups small buf != EINVAL");

    umask(0022);
    pthread_t ut;
    if (pthread_create(&ut, NULL, umask_thread, NULL) != 0) die("pthread_create umask");
    pthread_join(ut, NULL);
    mode_t after_u = umask(0022);
    if (after_u != 0077) die("umask not shared across CLONE_THREAD");

    // 10. flock vs fcntl independence + flock invalid op
    int lf1 = open("/work/locktest.txt", O_RDWR | O_CREAT | O_TRUNC, 0644);
    int lf2 = open("/work/locktest.txt", O_RDWR);
    if (lf1 < 0 || lf2 < 0) die("open locktest");
    if (flock(lf1, LOCK_EX | LOCK_NB) != 0) die("flock lf1 LOCK_EX");
    errno = 0;
    if (flock(lf2, LOCK_EX | LOCK_NB) != -1 || errno != EWOULDBLOCK) die("flock lf2 conflict");
    // fcntl lock on lf2 MUST succeed independently of flock on lf1!
    struct flock fl = { .l_type = F_WRLCK, .l_whence = SEEK_SET, .l_start = 0, .l_len = 0 };
    if (fcntl(lf2, F_SETLK, &fl) != 0) die("fcntl independent of flock");
    errno = 0;
    if (flock(lf1, 0x9999) != -1 || errno != EINVAL) die("flock invalid op != EINVAL");
    close(lf1); close(lf2);

    // 11. dup3 error checks + O_CLOEXEC across execve
    errno = 0;
    if (dup3(fd, fd, 0) != -1 || errno != EINVAL) die("dup3 same fd != EINVAL");
    errno = 0;
    if (dup3(fd, 50, 0x1234) != -1 || errno != EINVAL) die("dup3 bad flags != EINVAL");
    int clo_fd = dup3(fd, 51, O_CLOEXEC);
    int keep_fd = dup3(fd, 52, 0);
    if (clo_fd != 51 || keep_fd != 52) die("dup3 alloc");
    pid_t cp = fork();
    if (cp < 0) die("fork for dup3 execve");
    if (cp == 0) {
        char *args[] = { "/work/cloexec_check", "51", "52", NULL };
        char *env[] = { NULL };
        execve("/work/cloexec_check", args, env);
        _exit(99);
    }
    int st_c = 0;
    if (waitpid(cp, &st_c, 0) != cp || !WIFEXITED(st_c) || WEXITSTATUS(st_c) != 0) {
        die("dup3 O_CLOEXEC across execve failed");
    }
    close(clo_fd); close(keep_fd); close(fd);

    printf("PHASE14_CONFORMANCE_OK\n");
    return 0;
}
"#,
    )
    .unwrap();
    compile_c(&src, &bin, &["-pthread"]);

    // Run conformance binary inside a jailed root with `/work` and `/ro` (--ro-bind) + `/nix/store`.
    let jail = tmp.path().join("jail");
    std::fs::create_dir_all(jail.join("work")).unwrap();
    std::fs::create_dir_all(jail.join("ro")).unwrap();
    std::fs::create_dir_all(jail.join("nix/store")).unwrap();
    // Copy compiled binaries into jail/work so jailed `/work/...` finds them cleanly.
    std::fs::copy(&bin, jail.join("work/conformance")).unwrap();
    std::fs::copy(&exec_bin, jail.join("work/cloexec_check")).unwrap();

    let elf_bytes = std::fs::read(jail.join("work/conformance")).unwrap();
    let mut cfg = SandboxConfig::new(jail.clone());
    cfg.ro_binds = vec![
        MountSpec {
            host_path: ro_dir,
            guest_path: PathBuf::from("/ro"),
        },
        MountSpec {
            host_path: PathBuf::from("/nix/store"),
            guest_path: PathBuf::from("/nix/store"),
        },
    ];
    cfg.ram_size = 128 * 1024 * 1024;
    cfg.stdio = StdioMode::Capture;
    cfg.exe_path = Some("/work/conformance".to_string());
    cfg.timeout = Some(Duration::from_secs(15));

    let rep = run_elf_with_ratchet(
        &elf_bytes,
        &["/work/conformance".to_string()],
        &["LC_ALL=C".to_string()],
        &cfg,
        NoopPrivilegeRatchet::default(),
    )
    .expect("conformance KVM run failed");
    let stdout = String::from_utf8_lossy(&rep.captured_stdout);
    let stderr = String::from_utf8_lossy(&rep.captured_stderr);
    assert_eq!(
        rep.exit_code,
        0,
        "conformance failed (exit={}):\nstdout:\n{stdout}\nstderr:\n{stderr}\ndenied: {}",
        rep.exit_code,
        format_denied(&rep)
    );
    assert!(stdout.contains("PHASE14_CONFORMANCE_OK"), "stdout: {stdout}");

    // 12. 4-VM Concurrent `O_APPEND` Atomic Write Integrity Test!
    let append_src = tmp.path().join("append_worker.c");
    let append_bin = tmp.path().join("append_worker");
    std::fs::write(
        &append_src,
        r#"
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
int main(int argc, char **argv) {
    if (argc != 3) return 2;
    int vm_id = atoi(argv[1]);
    int fd = open(argv[2], O_WRONLY | O_APPEND | O_CREAT, 0644);
    if (fd < 0) return 3;
    char line[65];
    for (int seq = 0; seq < 100; seq++) {
        int n = snprintf(line, sizeof(line), "VM%02d-SEQ%04d-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n", vm_id, seq);
        if (n != 64) return 4;
        if (write(fd, line, 64) != 64) return 5;
    }
    close(fd);
    return 0;
}
"#,
    )
    .unwrap();
    compile_c(&append_src, &append_bin, &[]);

    let shared_log = tmp.path().join("concurrent_append.log");
    let append_bytes = Arc::new(std::fs::read(&append_bin).unwrap());
    let mut handles = Vec::new();
    for vm_id in 0..4u32 {
        let bytes = Arc::clone(&append_bytes);
        let bin_str = append_bin.to_string_lossy().into_owned();
        let log_str = shared_log.to_string_lossy().into_owned();
        let cwd = tmp.path().to_path_buf();
        handles.push(std::thread::spawn(move || {
            let mut c = SandboxConfig::transparent();
            c.initial_cwd = cwd;
            c.ram_size = 64 * 1024 * 1024;
            c.stdio = StdioMode::Capture;
            c.exe_path = Some(bin_str.clone());
            c.timeout = Some(Duration::from_secs(15));
            run_elf_with_ratchet(
                &bytes,
                &[bin_str, vm_id.to_string(), log_str],
                &["LC_ALL=C".to_string()],
                &c,
                NoopPrivilegeRatchet::default(),
            )
            .expect("append VM run")
        }));
    }
    for (vm_id, h) in handles.into_iter().enumerate() {
        let r = h.join().expect("append thread panicked");
        assert_eq!(r.exit_code, 0, "append VM {vm_id} failed");
    }

    let content = std::fs::read_to_string(&shared_log).expect("read shared append log");
    assert_eq!(
        content.len(),
        4 * 100 * 64,
        "O_APPEND concurrent write size mismatch (lost/torn write!)"
    );
    let mut seen = [[false; 100]; 4];
    for (idx, line) in content.lines().enumerate() {
        assert_eq!(line.len(), 63, "line {idx} torn: {line:?}");
        assert!(line.starts_with("VM"), "line {idx} corrupted: {line:?}");
        let vm_id: usize = line[2..4].parse().expect("vm_id");
        let seq: usize = line[8..12].parse().expect("seq");
        assert!(!seen[vm_id][seq], "duplicate (vm={vm_id}, seq={seq})");
        seen[vm_id][seq] = true;
    }
    for vm_id in 0..4 {
        for seq in 0..100 {
            assert!(seen[vm_id][seq], "missing (vm={vm_id}, seq={seq})");
        }
    }
}
