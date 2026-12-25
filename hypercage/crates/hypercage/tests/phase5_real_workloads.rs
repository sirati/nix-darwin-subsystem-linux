#![forbid(unsafe_code)]

//! Live `/dev/kvm` Phase 5 real-world unmodified Linux workload regression tests:
//! 1. Unmodified NixOS `python3`: stdlib imports, JSON, hashlib, tempfile mode 0600,
//!    multi-threaded `threading.Thread` + `Lock`/`Event`, `socket.socketpair()`,
//!    `select.epoll()` (`EPOLLET` drain+refill, `EPOLLONESHOT`, `maxevents=1`),
//!    `select.select()`, `subprocess` pipe, `os.fork()` + `waitpid()`, `sqlite3`
//!    in-memory + on-disk + WAL mode, `mmap` `MAP_SHARED` persistence + `mremap`
//!    (`resize`) + VA reuse loop, `fcntl` POSIX locks + `flock`, `preadv`/`pwritev`,
//!    `sendfile`, `copy_file_range`, `os.link`, `/proc/self/exe` + `/proc/self/fd`,
//!    `getrlimit`/`setrlimit`, `sched_getaffinity`, `time.sleep`, and `signal.SIGUSR1`.
//! 2. Unmodified NixOS `sqlite3` CLI (on-disk DB, 100-row transaction, query,
//!    update, WAL & DELETE journal modes, reopen persistence).
//! 3. Unmodified NixOS `git` (`git init`, `git config`, `git add`, `git commit`,
//!    `git branch`, `git checkout`, `git merge --no-ff`, `git tag`, `git log`,
//!    `git diff`, `git status`, `git gc`, `git fsck --full`).
//! 4. Unmodified NixOS `tar` / `gzip` / `find` / `awk` / `sed` / `grep` / `sha256sum`
//!    pipelines + direct `#!` shebang script execution.
//! 5. Targeted regression tests for `hypercage-fuse`, `hypercage-uring` (`SQPOLL` +
//!    linked `POLL_ADD` + shutdown wakeup), and `hypercage-net` (dual-stack bind).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use hypercage::hypercage_fuse::abi::{FuseAttr, FuseEntryOut, FuseOpcode, FuseOutHeader};
use hypercage::hypercage_fuse::cache::FuseCache;
use hypercage::hypercage_fuse::transport::FuseTransport;
use hypercage::hypercage_net::{
    DenyHostGateway, SockDomain, SockType, VirtSocketRouter, VirtSwitch, INITIAL_NET_NS_ID,
};
use hypercage::hypercage_uring::{
    AtomicRingMemory, IoUringEngine, IoUringParams, IoUringSqe, PollSource, RingMemory,
    UringBackend, IORING_ENTER_GETEVENTS, IORING_OFF_CQ_RING, IORING_OFF_SQES, IORING_OFF_SQ_RING,
    IORING_OP_NOP, IORING_OP_POLL_ADD, IORING_SETUP_SQPOLL, IOSQE_IO_LINK,
};
use hypercage::{run_elf_with_ratchet, RunReport, SandboxConfig};
use hypercage_abi::ratchet::NoopPrivilegeRatchet;
use hypercage_abi::syscall::syscall_name;
use hypercage_kernel::StdioMode;

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let uniq = format!(
            "hypercage_p5_{tag}_{}_{}",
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
            if s.contains(substr) && !s.ends_with(".drv") && !s.contains("-env") {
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

fn find_git() -> PathBuf {
    find_in_path("git")
        .or_else(|| find_nix_store_bin("-git-", "git"))
        .expect("git binary not found")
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

fn run_bin_in_kvm(
    bin_path: &Path,
    args: &[&str],
    cwd: &Path,
    extra_env: &[(&str, &str)],
    ram_size: u64,
) -> RunReport {
    let canonical = std::fs::canonicalize(bin_path).unwrap_or_else(|_| bin_path.to_path_buf());
    let elf_bytes = std::fs::read(&canonical).expect("read ELF binary");

    let mut cfg = SandboxConfig::transparent();
    cfg.initial_cwd = cwd.to_path_buf();
    cfg.stdio = StdioMode::Capture;
    cfg.ram_size = ram_size;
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

#[test]
fn test_live_kvm_python3_stdlib_threads_epoll_subprocess_sqlite() {
    let tmp = TempDir::new("python3");
    let py = find_python3();

    let script = r#"
import os, sys, json, hashlib, tempfile, threading, socket, select, subprocess, sqlite3
import mmap, fcntl, signal, resource, time, shutil, stat

# 1. JSON + hashlib + tempfile (verify 0o600 permissions applied on O_CREAT!)
payload = {"engine": "hypercage", "nums": list(range(10))}
encoded = json.dumps(payload, sort_keys=True)
digest = hashlib.sha256(encoded.encode()).hexdigest()
with tempfile.NamedTemporaryFile(dir=os.getcwd(), delete=False) as tf:
    tf.write(encoded.encode())
    tf_path = tf.name
assert stat.S_IMODE(os.stat(tf_path).st_mode) == 0o600, f"bad mode: {oct(os.stat(tf_path).st_mode)}"
with open(tf_path, "rb") as rf:
    assert hashlib.sha256(rf.read()).hexdigest() == digest
os.unlink(tf_path)

# 2. Multi-threading with Lock & Event
lock = threading.Lock()
ready = threading.Event()
counter = [0]
def worker(n):
    ready.wait(timeout=5.0)
    for _ in range(n):
        with lock:
            counter[0] += 1

threads = [threading.Thread(target=worker, args=(25,)) for _ in range(3)]
for t in threads:
    t.start()
ready.set()
for t in threads:
    t.join(timeout=5.0)
assert counter[0] == 75, f"expected 75, got {counter[0]}"

# 3. socketpair + select.epoll (level-triggered, EPOLLET drain+refill, EPOLLONESHOT, maxevents=1)
s1, s2 = socket.socketpair()
ep = select.epoll()
ep.register(s1.fileno(), select.EPOLLIN)
s2.sendall(b"ping-epoll")
ev = ep.poll(timeout=2.0)
assert len(ev) == 1 and ev[0][0] == s1.fileno() and (ev[0][1] & select.EPOLLIN), f"bad epoll: {ev}"
assert s1.recv(64) == b"ping-epoll"

# EPOLLET drain + refill between polls (must NOT miss second edge!)
ep.modify(s1.fileno(), select.EPOLLIN | select.EPOLLET)
s2.sendall(b"edge1")
ev1 = ep.poll(timeout=1.0)
assert len(ev1) == 1 and ev1[0][0] == s1.fileno()
assert s1.recv(64) == b"edge1"
s2.sendall(b"edge2")
ev2 = ep.poll(timeout=1.0)
assert len(ev2) == 1 and ev2[0][0] == s1.fileno(), f"missed EPOLLET edge2: {ev2}"
assert s1.recv(64) == b"edge2"

# EPOLLONESHOT disarms after firing once until modified
ep.modify(s1.fileno(), select.EPOLLIN | select.EPOLLONESHOT)
s2.sendall(b"oneshot")
assert len(ep.poll(timeout=1.0)) == 1
assert ep.poll(timeout=0.0) == [], "EPOLLONESHOT should be disarmed"
ep.modify(s1.fileno(), select.EPOLLIN | select.EPOLLONESHOT)
assert len(ep.poll(timeout=1.0)) == 1
assert s1.recv(64) == b"oneshot"

# EPOLLET with maxevents=1 and 2 ready FDs must NOT lose the 2nd FD's edge!
p1, p2 = socket.socketpair()
ep.modify(s1.fileno(), select.EPOLLIN | select.EPOLLET)
ep.register(p1.fileno(), select.EPOLLIN | select.EPOLLET)
s2.sendall(b"a")
p2.sendall(b"b")
e_a = ep.poll(timeout=1.0, maxevents=1)
e_b = ep.poll(timeout=1.0, maxevents=1)
assert len(e_a) == 1 and len(e_b) == 1 and e_a[0][0] != e_b[0][0], f"lost maxevents=1 edge: {e_a}, {e_b}"
assert s1.recv(16) == b"a" and p1.recv(16) == b"b"
ep.close()
s1.close(); s2.close(); p1.close(); p2.close()

# 4. select.select + time.sleep (clock_nanosleep)
r_fd, w_fd = os.pipe()
os.write(w_fd, b"sel")
rr, wr, er = select.select([r_fd], [w_fd], [], 1.0)
assert r_fd in rr and w_fd in wr and not er
assert os.read(r_fd, 16) == b"sel"
os.close(r_fd); os.close(w_fd)
t0 = time.monotonic()
time.sleep(0.015)
assert time.monotonic() - t0 >= 0.010

# 5. mmap MAP_SHARED writeback + mremap (resize) + VA-reclaim stress loop
mm_path = os.path.join(os.getcwd(), "shared_mmap.bin")
with open(mm_path, "wb") as f:
    f.write(b"\x00" * 4096)
with open(mm_path, "r+b") as f:
    mm = mmap.mmap(f.fileno(), 4096, access=mmap.ACCESS_WRITE)
    mm[0:12] = b"HYPERCAGE-MM"
    mm.flush()
    mm.close()
with open(mm_path, "rb") as f:
    assert f.read(12) == b"HYPERCAGE-MM", "MAP_SHARED writeback did not persist!"

# mremap via mmap.resize on private anonymous mapping + VA reuse loop (64 x 2 MiB = 128 MiB)
anon = mmap.mmap(-1, 4096, flags=mmap.MAP_PRIVATE)
anon[0:5] = b"HELLO"
anon.resize(16384)
assert anon[0:5] == b"HELLO"
anon[8192:8197] = b"WORLD"
anon.resize(4096)
assert anon[0:5] == b"HELLO"
anon.close()
for _ in range(64):
    m = mmap.mmap(-1, 2 * 1024 * 1024)
    m[0] = 0x42
    m.close()

# 6. fcntl.flock + preadv/pwritev + sendfile + copy_file_range + os.link
lock_path = os.path.join(os.getcwd(), "lockfile.dat")
fd_a = os.open(lock_path, os.O_CREAT | os.O_RDWR | os.O_TRUNC, 0o644)
fd_b = os.open(lock_path, os.O_RDWR)
fcntl.flock(fd_a, fcntl.LOCK_EX | fcntl.LOCK_NB)
try:
    fcntl.flock(fd_b, fcntl.LOCK_EX | fcntl.LOCK_NB)
    raise AssertionError("expected BlockingIOError on conflicting flock")
except BlockingIOError:
    pass
fcntl.flock(fd_a, fcntl.LOCK_UN)
fcntl.flock(fd_b, fcntl.LOCK_EX | fcntl.LOCK_NB)
fcntl.flock(fd_b, fcntl.LOCK_UN)

assert os.pwritev(fd_a, [b"ABCD", b"EFGH"], 0) == 8
b1, b2 = bytearray(4), bytearray(4)
assert os.preadv(fd_b, [b1, b2], 0) == 8
assert bytes(b1) == b"ABCD" and bytes(b2) == b"EFGH"

cp_path = os.path.join(os.getcwd(), "copied.dat")
fd_c = os.open(cp_path, os.O_CREAT | os.O_RDWR | os.O_TRUNC, 0o644)
assert os.sendfile(fd_c, fd_a, 0, 8) == 8
os.lseek(fd_c, 0, os.SEEK_SET)
assert os.read(fd_c, 16) == b"ABCDEFGH"
cp2_path = os.path.join(os.getcwd(), "copied2.dat")
fd_d = os.open(cp2_path, os.O_CREAT | os.O_RDWR | os.O_TRUNC, 0o644)
assert os.copy_file_range(fd_a, fd_d, 8, offset_src=0, offset_dst=0) == 8
os.lseek(fd_d, 0, os.SEEK_SET)
assert os.read(fd_d, 16) == b"ABCDEFGH"

hl_path = os.path.join(os.getcwd(), "hardlink.dat")
os.link(lock_path, hl_path)
assert os.stat(hl_path).st_nlink == 2

# 7. /proc/self/exe + /proc/self/fd + rlimit + sched_getaffinity + signal
exe_link = os.readlink("/proc/self/exe")
assert "python" in exe_link, f"bad /proc/self/exe: {exe_link}"
fd_entries = os.listdir("/proc/self/fd")
assert str(fd_a) in fd_entries, f"fd {fd_a} missing from /proc/self/fd: {fd_entries}"
assert os.readlink(f"/proc/self/fd/{fd_a}").endswith("lockfile.dat")
os.close(fd_a); os.close(fd_b); os.close(fd_c); os.close(fd_d)

soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
assert soft >= 256 and hard >= soft
resource.setrlimit(resource.RLIMIT_NOFILE, (512, hard))
assert resource.getrlimit(resource.RLIMIT_NOFILE)[0] == 512
assert 0 in os.sched_getaffinity(0)

sig_seen = []
signal.signal(signal.SIGUSR1, lambda signum, frame: sig_seen.append(signum))
os.kill(os.getpid(), signal.SIGUSR1)
assert sig_seen == [signal.SIGUSR1], f"signal handler did not run: {sig_seen}"

# 8. subprocess pipe + os.fork()
out = subprocess.check_output([sys.executable, "-c", "print('sub-ok')"], text=True).strip()
assert out == "sub-ok", f"bad subprocess output: {out!r}"

r_p, w_p = os.pipe()
pid = os.fork()
if pid == 0:
    os.close(r_p)
    os.write(w_p, b"from-fork-child")
    os.close(w_p)
    os._exit(0)
os.close(w_p)
got_fork = os.read(r_p, 64)
os.close(r_p)
_, st = os.waitpid(pid, 0)
assert os.WIFEXITED(st) and os.WEXITSTATUS(st) == 0 and got_fork == b"from-fork-child"

# 9. sqlite3 in-memory + on-disk WAL transactions
mem_conn = sqlite3.connect(":memory:")
mem_conn.execute("CREATE TABLE kv(k TEXT PRIMARY KEY, v INT)")
mem_conn.executemany("INSERT INTO kv VALUES(?, ?)", [(f"k{i}", i * i) for i in range(20)])
mem_conn.commit()
assert mem_conn.execute("SELECT SUM(v) FROM kv").fetchone()[0] == sum(i * i for i in range(20))
mem_conn.close()

db_path = os.path.join(os.getcwd(), "py_test.db")
conn = sqlite3.connect(db_path)
assert conn.execute("PRAGMA journal_mode=WAL").fetchone()[0].lower() == "wal"
conn.execute("CREATE TABLE items(id INTEGER PRIMARY KEY, name TEXT)")
with conn:
    conn.executemany("INSERT INTO items(name) VALUES(?)", [(f"item-{i}",) for i in range(50)])
conn.close()

conn2 = sqlite3.connect(db_path)
assert conn2.execute("SELECT COUNT(*) FROM items").fetchone()[0] == 50
conn2.close()

print("PYTHON3-ALL-OK", digest[:12])
"#;

    let rep = run_bin_in_kvm(
        &py,
        &["-c", script],
        tmp.path(),
        &[],
        256 * 1024 * 1024,
    );
    let stdout = String::from_utf8_lossy(&rep.captured_stdout);
    let stderr = String::from_utf8_lossy(&rep.captured_stderr);
    eprintln!(
        "[phase5-python3] exit={} setup={:.2}ms exec={:.2}ms syscalls={} denied=[{}]\nstdout={stdout}\nstderr={stderr}",
        rep.exit_code,
        rep.setup_duration.as_secs_f64() * 1000.0,
        rep.exec_duration.as_secs_f64() * 1000.0,
        rep.stats.total_syscalls,
        format_denied(&rep),
    );
    assert_eq!(rep.exit_code, 0, "python3 failed: stderr={stderr}");
    assert!(stdout.contains("PYTHON3-ALL-OK"), "unexpected stdout: {stdout}");
}

#[test]
fn test_live_kvm_sqlite3_cli_transactions_and_wal() {
    let tmp = TempDir::new("sqlite3");
    let sq = find_sqlite3();
    let db = tmp.path().join("test.db");
    let db_str = db.to_string_lossy().into_owned();

    let mut sql = String::from(
        "PRAGMA journal_mode=DELETE;\n\
         CREATE TABLE rows(id INTEGER PRIMARY KEY, val TEXT, score INT);\n\
         BEGIN TRANSACTION;\n",
    );
    for i in 1..=100 {
        sql.push_str(&format!(
            "INSERT INTO rows(id, val, score) VALUES({i}, 'row-{i}', {});\n",
            i * 3
        ));
    }
    sql.push_str(
        "COMMIT;\n\
         UPDATE rows SET score = score + 1 WHERE id <= 50;\n\
         SELECT COUNT(*), SUM(score) FROM rows;\n\
         PRAGMA journal_mode=WAL;\n\
         INSERT INTO rows(id, val, score) VALUES(101, 'wal-row', 999);\n\
         PRAGMA wal_checkpoint(FULL);\n\
         SELECT COUNT(*), MAX(score) FROM rows;\n",
    );

    let rep = run_bin_in_kvm(&sq, &[&db_str, &sql], tmp.path(), &[], 128 * 1024 * 1024);
    let stdout = String::from_utf8_lossy(&rep.captured_stdout);
    let stderr = String::from_utf8_lossy(&rep.captured_stderr);
    eprintln!(
        "[phase5-sqlite3-write] exit={} setup={:.2}ms exec={:.2}ms syscalls={} denied=[{}]\nstdout={stdout}\nstderr={stderr}",
        rep.exit_code,
        rep.setup_duration.as_secs_f64() * 1000.0,
        rep.exec_duration.as_secs_f64() * 1000.0,
        rep.stats.total_syscalls,
        format_denied(&rep),
    );
    assert_eq!(rep.exit_code, 0, "sqlite3 write failed: stderr={stderr}");
    // sum(1..=100)*3 + 50 = 5050*3 + 50 = 15200
    assert!(stdout.contains("100|15200"), "unexpected query output: {stdout}");
    assert!(stdout.contains("101|999"), "unexpected WAL output: {stdout}");

    // Reopen in a fresh KVM VM to verify on-disk persistence!
    let rep2 = run_bin_in_kvm(
        &sq,
        &[&db_str, "SELECT COUNT(*), SUM(score) FROM rows;"],
        tmp.path(),
        &[],
        128 * 1024 * 1024,
    );
    let stdout2 = String::from_utf8_lossy(&rep2.captured_stdout);
    let stderr2 = String::from_utf8_lossy(&rep2.captured_stderr);
    assert_eq!(rep2.exit_code, 0, "sqlite3 reopen failed: stderr={stderr2}");
    assert_eq!(stdout2.trim(), "101|16199");
}

#[test]
fn test_live_kvm_git_workflow() {
    let tmp = TempDir::new("git");
    let sh = find_sh();
    let git = find_git();
    let git_dir = git.parent().unwrap().to_string_lossy().into_owned();
    let path_env = format!(
        "{git_dir}:{}",
        std::env::var("PATH").unwrap_or_default()
    );

    let script = r#"
set -e
git init -b main repo
cd repo
git config user.name "HyperCage Tester"
git config user.email "test@hypercage.local"
printf "hello hypercage\nline two\n" > README.md
git add README.md
git commit -m "initial commit"
git checkout -b feature
printf "feature content\n" > feature.txt
git add feature.txt
git commit -m "feature commit"
git checkout main
printf "hello hypercage\nline two\nline three\n" > README.md
git diff --stat
git add README.md
git commit -m "second commit"
git merge --no-ff feature -m "merge feature"
git tag -a v1.0 -m "release v1.0"
git gc --quiet
git fsck --full --strict
git log --oneline
git status --short
echo GIT-WORKFLOW-OK
"#;

    let rep = run_bin_in_kvm(
        &sh,
        &["-c", script],
        tmp.path(),
        &[("PATH", &path_env)],
        128 * 1024 * 1024,
    );
    let stdout = String::from_utf8_lossy(&rep.captured_stdout);
    let stderr = String::from_utf8_lossy(&rep.captured_stderr);
    eprintln!(
        "[phase5-git] exit={} setup={:.2}ms exec={:.2}ms syscalls={} denied=[{}]\nstdout={stdout}\nstderr={stderr}",
        rep.exit_code,
        rep.setup_duration.as_secs_f64() * 1000.0,
        rep.exec_duration.as_secs_f64() * 1000.0,
        rep.stats.total_syscalls,
        format_denied(&rep),
    );
    assert_eq!(rep.exit_code, 0, "git workflow failed: stderr={stderr}");
    assert!(stdout.contains("initial commit"), "missing commit 1: {stdout}");
    assert!(stdout.contains("feature commit"), "missing feature commit: {stdout}");
    assert!(stdout.contains("merge feature"), "missing merge commit: {stdout}");
    assert!(stdout.contains("GIT-WORKFLOW-OK"), "missing ok marker: {stdout}");
}

#[test]
fn test_live_kvm_tar_gzip_find_awk_sed_grep_pipeline() {
    let tmp = TempDir::new("pipeline");
    let sh = find_sh();
    let sh_canonical = std::fs::canonicalize(&sh).unwrap_or_else(|_| sh.clone());

    let script = format!(
        r#"
set -e
mkdir -p src/sub dest
printf "alpha 10\nbeta 20\ngamma 30\n" > src/a.txt
printf "delta 40\nepsilon 50\n" > src/sub/b.txt
ln -s a.txt src/link_a.txt
ln src/a.txt src/hard_a.txt

# Verify direct #! shebang script execution inside KVM
printf '#!{sh_bin}\necho SHEBANG-EXEC-OK-$1\n' > ./run_me.sh
chmod +x ./run_me.sh
./run_me.sh 42

# Archive with gzip compression, list, extract, verify checksums & contents
(cd src && sha256sum a.txt sub/b.txt > ../sums.sha256)
tar -czf archive.tar.gz -C src .
tar -tzf archive.tar.gz > /dev/null
tar -xzf archive.tar.gz -C dest
(cd dest && sha256sum -c ../sums.sha256)
cmp -s src/a.txt dest/a.txt
cmp -s src/sub/b.txt dest/sub/b.txt
test -L dest/link_a.txt

# Multi-stage find | sort | xargs | sed | grep | awk pipeline
SUM=$(find dest -type f -name '*.txt' ! -name 'hard_*' | sort | xargs cat | sed 's/gamma/GAMMA/' | grep -v delta | awk '{{s += $2}} END {{print s}}')
echo "SUM=$SUM"
test "$SUM" = "110"
echo PIPELINE-ALL-OK
"#,
        sh_bin = sh_canonical.display()
    );

    let rep = run_bin_in_kvm(&sh, &["-c", &script], tmp.path(), &[], 128 * 1024 * 1024);
    let stdout = String::from_utf8_lossy(&rep.captured_stdout);
    let stderr = String::from_utf8_lossy(&rep.captured_stderr);
    eprintln!(
        "[phase5-pipeline] exit={} setup={:.2}ms exec={:.2}ms syscalls={} denied=[{}]\nstdout={stdout}\nstderr={stderr}",
        rep.exit_code,
        rep.setup_duration.as_secs_f64() * 1000.0,
        rep.exec_duration.as_secs_f64() * 1000.0,
        rep.stats.total_syscalls,
        format_denied(&rep),
    );
    assert_eq!(rep.exit_code, 0, "pipeline failed: stderr={stderr}");
    assert!(stdout.contains("SHEBANG-EXEC-OK-42"), "shebang exec failed: {stdout}");
    assert!(stdout.contains("SUM=110"), "bad sum: {stdout}");
    assert!(stdout.contains("PIPELINE-ALL-OK"), "missing ok marker: {stdout}");
}

struct MockUringBackend;

impl UringBackend for MockUringBackend {
    fn poll_source(&self, _fd: i32, mask: u32) -> Result<PollSource, i32> {
        Ok(PollSource::Immediate(mask))
    }
}

#[test]
fn test_phase5_subsystem_regressions_fuse_uring_net() {
    // 1. hypercage-fuse: FuseTransport::dev_read must re-queue request if buf too small!
    let transport = Arc::new(FuseTransport::new());
    let t_client = Arc::clone(&transport);
    let client = thread::spawn(move || {
        t_client
            .submit(FuseOpcode::Lookup, 1, 0, 0, 1, b"hello.txt\0".to_vec())
            .expect("client lookup should succeed after retry")
    });
    // Wait briefly for client to enqueue request, then try undersized buffer first.
    thread::sleep(Duration::from_millis(10));
    let mut tiny = [0u8; 8];
    assert!(transport.dev_read(&mut tiny).is_err());
    // Retry with full buffer must receive the exact request (not lost/deadlocked!).
    let req_bytes = transport.dev_read_vec().expect("requeued request must arrive");
    let unique = u64::from_le_bytes(req_bytes[8..16].try_into().unwrap());
    let mut reply = Vec::new();
    FuseOutHeader {
        len: (FuseOutHeader::SIZE + 2) as u32,
        error: 0,
        unique,
    }
    .encode_into(&mut reply);
    reply.extend_from_slice(b"OK");
    transport.dev_write(&reply).unwrap();
    assert_eq!(client.join().unwrap(), b"OK");

    // 2. hypercage-fuse: FuseCache::invalidate_inode(ino, off, len <= 0) straddling dirty extent
    //    must preserve prefix bytes `[0..off)` instead of dropping the whole extent!
    let cache = FuseCache::new();
    cache.insert_entry(
        1,
        "wb",
        &FuseEntryOut {
            nodeid: 42,
            generation: 1,
            entry_valid: 60,
            attr_valid: 60,
            entry_valid_nsec: 0,
            attr_valid_nsec: 0,
            attr: FuseAttr::default(),
        },
    );
    cache.writeback_write(42, 0, b"0123456789");
    cache.invalidate_inode(42, 4, 0);
    let chunks = cache.take_dirty_chunks(42);
    assert_eq!(chunks, vec![(0, b"0123".to_vec())]);

    // 3. hypercage-uring: linked POLL_ADD -> NOP chain + shutdown wakes blocked wait_cqes!
    let params = IoUringParams {
        flags: IORING_SETUP_SQPOLL,
        sq_thread_idle: 10,
        ..Default::default()
    };
    let engine = Arc::new(IoUringEngine::new(16, &params, Arc::new(MockUringBackend)).unwrap());
    let mem = Arc::new(AtomicRingMemory::new(64 * 1024));
    engine
        .record_mmap(IORING_OFF_SQ_RING, 0, Arc::clone(&mem) as Arc<dyn RingMemory>)
        .unwrap();
    engine
        .record_mmap(IORING_OFF_CQ_RING, 0x4000, Arc::clone(&mem) as Arc<dyn RingMemory>)
        .unwrap();
    engine
        .record_mmap(IORING_OFF_SQES, 0x8000, Arc::clone(&mem) as Arc<dyn RingMemory>)
        .unwrap();

    // Submit linked POLL_ADD -> NOP chain with zero io_uring_enter (SQPOLL picks it up!).
    let sqe0 = IoUringSqe {
        opcode: IORING_OP_POLL_ADD,
        flags: IOSQE_IO_LINK,
        fd: 3,
        op_flags: 1, // POLLIN
        user_data: 0xAA01,
        ..Default::default()
    };
    let sqe1 = IoUringSqe {
        opcode: IORING_OP_NOP,
        user_data: 0xAA02,
        ..Default::default()
    };
    mem.write_bytes(0x8000, &sqe0.encode(false)).unwrap();
    mem.write_bytes(0x8000 + 64, &sqe1.encode(false)).unwrap();
    mem.atomic_store_u32(4, 2, Ordering::Release).unwrap(); // sq_tail = 2

    engine.enter(0, 2, IORING_ENTER_GETEVENTS).unwrap();
    let mut cqe0 = [0u8; 16];
    let mut cqe1 = [0u8; 16];
    mem.read_bytes(0x4000 + 64, &mut cqe0).unwrap();
    mem.read_bytes(0x4000 + 80, &mut cqe1).unwrap();
    let res0 = i32::from_le_bytes(cqe0[8..12].try_into().unwrap());
    let res1 = i32::from_le_bytes(cqe1[8..12].try_into().unwrap());
    assert_eq!(res0, 1, "linked POLL_ADD failed: res={res0}");
    assert_eq!(res1, 0, "chained NOP failed: res={res1}");
    mem.atomic_store_u32(0x4000, 2, Ordering::Release).unwrap(); // cq_head = 2

    // Blocked wait_cqes must wake cleanly on engine.shutdown() instead of deadlocking!
    let eng_wait = Arc::clone(&engine);
    let waiter = thread::spawn(move || eng_wait.enter(0, 1, IORING_ENTER_GETEVENTS));
    thread::sleep(Duration::from_millis(15));
    engine.shutdown();
    assert!(waiter.join().unwrap().is_err());

    // 4. hypercage-net: dual-stack IPv4 0.0.0.0:8080 and IPv6 [::]:8080 bind without collision!
    let switch = VirtSwitch::new();
    let mut router = VirtSocketRouter::new(switch, DenyHostGateway::new());
    let s4 = router
        .socket(INITIAL_NET_NS_ID, SockDomain::Inet, SockType::Stream, 0)
        .unwrap();
    let s6 = router
        .socket(INITIAL_NET_NS_ID, SockDomain::Inet6, SockType::Stream, 0)
        .unwrap();
    router
        .bind(s4, SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 8080))
        .unwrap();
    router
        .bind(s6, SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 8080))
        .expect("IPv6 [::]:8080 must not collide with IPv4 0.0.0.0:8080");
}
