#![forbid(unsafe_code)]

//! Phase 15 live `/dev/kvm` deep workload, `io_uring`, rootless user-namespace OCI,
//! concurrent multi-VM Vulkan (AMD RADV + VVL) / FUSE 7.48 stress, and mainstream
//! LTP syscall conformance suite:
//!
//! 1. Rootless User-Namespace OCI Flows (`CLONE_NEWUSER`, `/proc/self/uid_map`,
//!    `/proc/self/gid_map`, `/proc/self/setgroups`, virtual `setuid(0)`/`setgid(0)`
//!    while outer host VMM credentials/Landlock/seccomp stay strictly dropped) +
//!    real unmodified Linux CLI toolchains (`unshare -r`, `git`, `tar`/`gzip`,
//!    `openssl`, `sqlite3`, `python3` stdlib + `multiprocessing`, `awk`/`sed`/
//!    `grep`/`find`) inside `--rootfs --sandbox --drop-caps --seccomp-vmm --ro-root`
//!    with shared in-memory `--tmpfs /tmp` and `--tmpfs /dev/shm`.
//! 2. `io_uring` Deep Stress & Conformance on live KVM (`--allow-io-uring`):
//!    multi-SQE batches, `IOSQE_IO_LINK`, `IOSQE_IO_HARDLINK`, `IOSQE_CQE_SKIP_SUCCESS`,
//!    `READV`/`WRITEV`/`OPENAT`/`CLOSE`/`STATX`/`POLL_ADD`/`POLL_REMOVE`/`TIMEOUT`/
//!    `ASYNC_CANCEL`/`SOCKET`/`ACCEPT`/`CONNECT`/`SEND`/`RECV`/`SPLICE`,
//!    `IORING_REGISTER_FILES` (`IOSQE_FIXED_FILE` on `OPENAT`/`STATX`/`READ_FIXED`/
//!    `WRITE_FIXED`), `IORING_REGISTER_BUFFERS`, and SQ/CQ ring wrap-around over 1,200+ ops.
//! 3. Concurrent 2-VM Shared FUSE 7.48 Stress via `HyperCageDaemon`:
//!    1 FUSE 7.48 server VM + 2 concurrent client VMs performing creates, writes,
//!    truncates (`setattr`), `fsync`, cross-VM `statx` visibility checks, `rename`
//!    (including overwrite), `unlink`, and `readdir` scans with zero stale metadata.
//! 4. Concurrent 2-VM `--allow-vulkan-unsafe` (AMD RADV `1002:13c0` + Khronos VVL):
//!    2 concurrent jailed VMs (`--sandbox --ro-root --drop-caps --seccomp-vmm
//!    --allow-vulkan-unsafe`) executing `vk-probe --fill-buffer` simultaneously with
//!    `nvidia: 0` in `/proc/<pid>/maps` and 0 VVL validation errors.
//! 5. Phase 15 Mainstream LTP Syscall Conformance Regressions:
//!    `xattr` family (`set`/`get`/`list`/`remove` + `l*`/`f*`), `splice`/`tee`,
//!    `pause`/`alarm`/`getitimer`/`setitimer`, `getpriority`/`setpriority`,
//!    `sched_setaffinity`/`SCHED_DEADLINE`, `SA_RESETHAND` preserving `SA_SIGINFO`,
//!    `pwrite64` on `O_APPEND`, `msync` unmapped gap `ENOMEM`, `epoll_ctl` on `memfd`
//!    `EPERM`, cross-fork `epoll_wait` multi-waiter pipe wakeup, `F_SETLEASE`/
//!    `F_GETLEASE`, `F_SETOWN_EX`/`F_GETOWN_EX`, `openat2` `RESOLVE_NO_MAGICLINKS`,
//!    and socket conformance (`EOPNOTSUPP`, `EINVAL`, `0.0.0.0` connect, `O_NONBLOCK`).

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use hypercage::{
    run_elf_live, run_elf_with_ratchet, FuseBroker, RunReport, SandboxConfig, VirtNetContext,
    WarmVmPool,
};
use hypercage_abi::ratchet::NoopPrivilegeRatchet;
use hypercage_abi::syscall::syscall_name;
use hypercage_kernel::{MountSpec, StdioMode};

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let uniq = format!(
            "hypercage_p15_{tag}_{}_{}",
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
        // Canonicalize symlinks (e.g. `/etc/profiles/per-user/<user>/bin/bash` on NixOS
        // home-manager) into `/nix/store/...`, which is mounted read-only inside the jailed rootfs.
        let canon = std::fs::canonicalize(&p).unwrap_or(p);
        if canon.starts_with("/nix/store/") || canon.starts_with("/run/current-system/sw/bin/") {
            return Some(canon);
        }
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

fn spawn_self_test_child(test_name: &str, envs: &[(&str, &str)]) -> std::process::Child {
    let exe = std::env::current_exe().expect("current_exe");
    let mut cmd = Command::new(exe);
    cmd.args(["--exact", test_name, "--nocapture"]);
    for &(k, v) in envs {
        cmd.env(k, v);
    }
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    cmd.spawn().expect("spawn test child")
}

// ============================================================================
// 1. Rootless User-Namespace OCI Flow + Real CLI Toolchains in RO Container
// ============================================================================

fn run_userns_and_toolchains_child(mode: &str, rootfs: &Path, bin_or_script: &str, extra_path: &str) {
    let mut cfg = SandboxConfig::sandbox(rootfs.to_path_buf());
    cfg.root_writable = false;
    cfg.drop_caps = true;
    cfg.seccomp_vmm = true;
    cfg.apply_initial_host_landlock = true;
    cfg.tmpfs_mounts = vec![PathBuf::from("/tmp"), PathBuf::from("/dev/shm")];
    cfg.ro_binds = vec![
        MountSpec {
            host_path: PathBuf::from("/nix/store"),
            guest_path: PathBuf::from("/nix/store"),
        },
        MountSpec {
            host_path: PathBuf::from("/run/current-system/sw/bin"),
            guest_path: PathBuf::from("/run/current-system/sw/bin"),
        },
    ];
    cfg.ram_size = 256 * 1024 * 1024;
    cfg.stdio = StdioMode::Capture;
    cfg.timeout = Some(Duration::from_secs(30));

    let (elf_bytes, argv, envp) = if mode == "userns_c" {
        let p = Path::new(bin_or_script);
        let bytes = std::fs::read(p).expect("read userns_probe");
        cfg.exe_path = Some("/bin/userns_probe".to_string());
        (
            bytes,
            vec!["/bin/userns_probe".to_string()],
            vec!["PATH=/bin:/usr/bin".to_string(), "HOME=/tmp".to_string()],
        )
    } else {
        let bash = find_nix_store_bin("-bash-", "bash").expect("bash not found");
        let bytes = std::fs::read(&bash).expect("read bash");
        let bash_str = bash.to_string_lossy().into_owned();
        cfg.exe_path = Some(bash_str.clone());
        (
            bytes,
            vec![bash_str, "-ec".to_string(), bin_or_script.to_string()],
            vec![
                format!("PATH={extra_path}"),
                "HOME=/tmp".to_string(),
                "TMPDIR=/tmp".to_string(),
                "LC_ALL=C".to_string(),
            ],
        )
    };

    let rep = run_elf_live(&elf_bytes, &argv, &envp, &cfg)
        .unwrap_or_else(|e| panic!("phase15 {mode} live run failed: {e}"));
    let stdout = String::from_utf8_lossy(&rep.captured_stdout);
    let stderr = String::from_utf8_lossy(&rep.captured_stderr);
    assert_eq!(
        rep.exit_code,
        0,
        "phase15 {mode} failed (exit={}):\nstdout:\n{stdout}\nstderr:\n{stderr}\ndenied: {}",
        rep.exit_code,
        format_denied(&rep)
    );
    assert!(rep.ratchet.no_new_privs, "host NoNewPrivs must stay latched");
    assert!(
        rep.ratchet.landlock_domains_applied >= 1,
        "initial host Landlock domain must be applied"
    );
    assert!(
        rep.ratchet.seccomp_filters_applied >= 1,
        "outer --seccomp-vmm filter must be applied"
    );
    assert!(
        rep.ratchet.cap_drops_applied >= 1,
        "outer host cap drop must stay latched"
    );
    if mode == "userns_c" {
        assert!(
            stdout.contains("PHASE15_USERNS_OCI_OK"),
            "missing userns marker:\n{stdout}\n{stderr}"
        );
    } else {
        assert!(
            stdout.contains("PHASE15_TOOLCHAINS_OK"),
            "missing toolchains marker:\n{stdout}\n{stderr}"
        );
    }
}

#[test]
fn test_live_kvm_phase15_rootless_userns_oci_and_ro_container_toolchains() {
    const MODE_ENV: &str = "HYPERCAGE_P15_CTR_MODE";
    const ROOT_ENV: &str = "HYPERCAGE_P15_CTR_ROOT";
    const ARG_ENV: &str = "HYPERCAGE_P15_CTR_ARG";
    const PATH_ENV: &str = "HYPERCAGE_P15_CTR_PATH";

    if let (Ok(mode), Ok(root), Ok(arg)) = (
        std::env::var(MODE_ENV),
        std::env::var(ROOT_ENV),
        std::env::var(ARG_ENV),
    ) {
        let extra_path = std::env::var(PATH_ENV).unwrap_or_default();
        run_userns_and_toolchains_child(&mode, Path::new(&root), &arg, &extra_path);
        return;
    }

    let tmp = TempDir::new("userns_ctr");
    let rootfs = tmp.path().join("rootfs");
    for d in ["bin", "usr/bin", "etc", "tmp", "dev/shm", "proc", "var"] {
        std::fs::create_dir_all(rootfs.join(d)).unwrap();
    }
    std::fs::write(
        rootfs.join("etc/passwd"),
        b"root:x:0:0:root:/root:/bin/sh\nuser:x:1000:1000:user:/tmp:/bin/sh\n",
    )
    .unwrap();
    std::fs::write(rootfs.join("etc/group"), b"root:x:0:\nuser:x:1000:\n").unwrap();

    let bash = find_nix_store_bin("-bash-", "bash").expect("bash not found");
    std::os::unix::fs::symlink(&bash, rootfs.join("bin/sh")).unwrap();
    std::os::unix::fs::symlink(&bash, rootfs.join("bin/bash")).unwrap();

    // Part A: C guest validating CLONE_NEWUSER uid_map/gid_map/setgroups + --ro-root + lstat("/tmp")
    let src = tmp.path().join("userns_probe.c");
    let bin = rootfs.join("bin/userns_probe");
    std::fs::write(
        &src,
        r#"
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/fsuid.h>
#include <sys/stat.h>
#include <unistd.h>

static void die(const char *m) {
    fprintf(stderr, "FAIL: %s (errno=%d: %s)\n", m, errno, strerror(errno));
    exit(1);
}

static int write_str(const char *path, const char *s) {
    int fd = open(path, O_WRONLY);
    if (fd < 0) return -errno;
    ssize_t n = write(fd, s, strlen(s));
    int err = (n < 0) ? -errno : 0;
    close(fd);
    return err;
}

static void read_str(const char *path, char *buf, size_t cap) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) die(path);
    ssize_t n = read(fd, buf, cap - 1);
    if (n < 0) die("read");
    buf[n] = '\0';
    close(fd);
}

int main(void) {
    // 1. Verify --ro-root rejects writes with EROFS, while lstat("/tmp") succeeds (regression fix!)
    int ro_fd = open("/etc/should_fail", O_CREAT | O_WRONLY, 0644);
    if (ro_fd >= 0 || errno != EROFS) die("ro-root must fail with EROFS");

    struct stat st;
    if (lstat("/tmp", &st) != 0 || !S_ISDIR(st.st_mode)) die("lstat(/tmp) failed");
    if (lstat("/dev/shm", &st) != 0 || !S_ISDIR(st.st_mode)) die("lstat(/dev/shm) failed");

    int tf = open("/tmp/ro_check.txt", O_CREAT | O_RDWR | O_TRUNC, 0600);
    if (tf < 0) die("create /tmp/ro_check.txt");
    if (write(tf, "ok", 2) != 2) die("write /tmp");
    close(tf);

    uid_t outer_uid = getuid();
    gid_t outer_gid = getgid();

    // 2. Enter CLONE_NEWUSER -> unmapped creds report overflow 65534
    if (unshare(CLONE_NEWUSER) != 0) die("unshare(CLONE_NEWUSER)");
    if (getuid() != 65534 || geteuid() != 65534) die("expected overflow uid 65534 before uid_map");
    if (getgid() != 65534 || getegid() != 65534) die("expected overflow gid 65534 before gid_map");

    // 3. Writing gid_map BEFORE setgroups="deny" must fail with EPERM
    char gmap[64];
    snprintf(gmap, sizeof(gmap), "0 %u 1\n", (unsigned)outer_gid);
    if (write_str("/proc/self/gid_map", gmap) != -EPERM)
        die("gid_map before setgroups=deny must fail with EPERM");

    // 4. Write setgroups="deny", uid_map, gid_map
    if (write_str("/proc/self/setgroups", "deny\n") != 0) die("write setgroups=deny");
    char buf[512];
    read_str("/proc/self/setgroups", buf, sizeof(buf));
    if (strncmp(buf, "deny", 4) != 0) die("readback setgroups != deny");

    char umap[64];
    snprintf(umap, sizeof(umap), "0 %u 1\n", (unsigned)outer_uid);
    if (write_str("/proc/self/uid_map", umap) != 0) die("write uid_map");
    if (write_str("/proc/self/gid_map", gmap) != 0) die("write gid_map");

    // 5. Double-writing uid_map must fail with EPERM
    if (write_str("/proc/self/uid_map", umap) != -EPERM)
        die("double write uid_map must fail with EPERM");

    // 6. Verify mapped root (0) inside userns + setuid/setgid/getresuid/setfsuid + /proc/self/status
    if (getuid() != 0 || geteuid() != 0 || getgid() != 0 || getegid() != 0)
        die("mapped uid/gid should be 0");
    if (setuid(0) != 0 || setgid(0) != 0) die("setuid(0)/setgid(0) inside userns");
    uid_t ruid, euid, suid;
    gid_t rgid, egid, sgid;
    if (getresuid(&ruid, &euid, &suid) != 0 || ruid != 0 || euid != 0 || suid != 0)
        die("getresuid != 0");
    if (getresgid(&rgid, &egid, &sgid) != 0 || rgid != 0 || egid != 0 || sgid != 0)
        die("getresgid != 0");
    setfsuid(0);
    setfsgid(0);

    read_str("/proc/self/uid_map", buf, sizeof(buf));
    if (strstr(buf, "0") == NULL) die("uid_map readback empty");
    read_str("/proc/self/status", buf, sizeof(buf));
    if (strstr(buf, "Uid:\t0\t0\t0\t0") == NULL) die("/proc/self/status Uid mismatch");
    if (strstr(buf, "Gid:\t0\t0\t0\t0") == NULL) die("/proc/self/status Gid mismatch");

    puts("PHASE15_USERNS_OCI_OK");
    return 0;
}
"#,
    )
    .unwrap();
    compile_c(&src, &bin, &[]);

    let out_a = spawn_self_test_child(
        "test_live_kvm_phase15_rootless_userns_oci_and_ro_container_toolchains",
        &[
            (MODE_ENV, "userns_c"),
            (ROOT_ENV, rootfs.to_str().unwrap()),
            (ARG_ENV, bin.to_str().unwrap()),
        ],
    )
    .wait_with_output()
    .expect("wait userns_c child");
    assert!(
        out_a.status.success(),
        "userns_c child failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out_a.stdout),
        String::from_utf8_lossy(&out_a.stderr)
    );

    // Part B: Real unmodified Linux CLI toolchains inside --ro-root container
    let mut dirs: Vec<String> = Vec::new();
    let mut add_tool = |substr: &str, name: &str| -> bool {
        if let Some(p) = find_nix_store_bin(substr, name) {
            if let Some(d) = p.parent() {
                let s = d.to_string_lossy().into_owned();
                if !dirs.contains(&s) {
                    dirs.push(s);
                }
            }
            return true;
        }
        false
    };
    let has_unshare = add_tool("-util-linux-", "unshare");
    let has_git = add_tool("-git-", "git");
    let has_tar = add_tool("-gnutar-", "tar");
    let has_gzip = add_tool("-gzip-", "gzip");
    let has_openssl = add_tool("-openssl-", "openssl");
    let has_sqlite = add_tool("-sqlite-", "sqlite3");
    let has_python = add_tool("-python3-3.", "python3");
    add_tool("-gawk-", "awk");
    add_tool("-gnused-", "sed");
    add_tool("-gnugrep-", "grep");
    add_tool("-findutils-", "find");
    add_tool("-coreutils-", "id");
    if let Some(d) = bash.parent() {
        dirs.push(d.to_string_lossy().into_owned());
    }
    dirs.push("/run/current-system/sw/bin".to_string());
    let path_str = dirs.join(":");

    let mut script = String::from(
        r#"
cd /tmp
if touch /etc/should_fail 2>/dev/null; then exit 11; fi

mkdir -p /tmp/pipe_test/sub
printf 'alpha 10\nbeta 20\ngamma 30\n' > /tmp/pipe_test/a.txt
printf 'beta 40\ndelta 50\n' > /tmp/pipe_test/sub/b.txt
RES=$(find /tmp/pipe_test -type f -name '*.txt' | sort | xargs grep -h 'beta' | sed 's/beta/BETA/' | awk '{s+=$2} END {print s}')
test "$RES" = "60"
"#,
    );
    if has_unshare {
        script.push_str(&format!(
            r#"
unshare -r {} -ec 'test "$(id -u)" = "0" && test "$(id -g)" = "0" && grep -qx deny /proc/self/setgroups'
"#,
            bash.display()
        ));
    }
    if has_tar && has_gzip {
        script.push_str(
            r#"
mkdir -p /tmp/tar_in /tmp/tar_out
echo 'hello hypercage phase15' > /tmp/tar_in/msg.txt
tar -czf /tmp/archive.tar.gz -C /tmp/tar_in .
tar -xzf /tmp/archive.tar.gz -C /tmp/tar_out
grep -qx 'hello hypercage phase15' /tmp/tar_out/msg.txt
"#,
        );
    }
    if has_openssl {
        script.push_str(
            r#"
H=$(printf 'hypercage' | openssl dgst -sha256 | awk '{print $NF}')
test "$H" = "fec0bd21b6531b31be13d945b26edf56ae1967e31b0953ae0c939e5c12efbd0f"
openssl req -x509 -newkey rsa:2048 -keyout /tmp/k.pem -out /tmp/c.pem -days 1 -nodes -subj '/CN=hc-p15' 2>/dev/null
openssl x509 -in /tmp/c.pem -noout -subject | grep -q 'hc-p15'
"#,
        );
    }
    if has_sqlite {
        script.push_str(
            r#"
SUM=$(sqlite3 /tmp/test.db "CREATE TABLE kv(k TEXT PRIMARY KEY, v INT); BEGIN; INSERT INTO kv VALUES('a',10),('b',20),('c',12); COMMIT; SELECT sum(v) FROM kv;")
test "$SUM" = "42"
"#,
        );
    }
    if has_git {
        script.push_str(
            r#"
mkdir -p /tmp/repo && cd /tmp/repo
git init -q -b main
git config user.name 'HC Test'
git config user.email 'hc@test.local'
echo 'line1' > f.txt
git add f.txt
git commit -q -m 'init'
echo 'line2' >> f.txt
git diff --stat | grep -q '1 insertion'
git commit -q -am 'second'
test "$(git rev-list --count HEAD)" = "2"
"#,
        );
    }
    if has_python {
        script.push_str(
            r#"
python3 -c "
import hashlib, sqlite3, multiprocessing as mp
def worker(q, x): q.put(x * x)
ctx = mp.get_context('fork')
q = ctx.Queue()
p = ctx.Process(target=worker, args=(q, 13))
p.start()
val = q.get(timeout=5)
p.join(timeout=5)
assert val == 169 and p.exitcode == 0, (val, p.exitcode)
conn = sqlite3.connect('/tmp/py.db')
conn.execute('CREATE TABLE t(x INT)')
conn.execute('INSERT INTO t VALUES (99)')
conn.commit()
assert conn.execute('SELECT x FROM t').fetchone()[0] == 99
assert hashlib.sha256(b'ok').hexdigest().startswith('2689367b')
"
"#,
        );
    }
    script.push_str("echo PHASE15_TOOLCHAINS_OK\n");

    let out_b = spawn_self_test_child(
        "test_live_kvm_phase15_rootless_userns_oci_and_ro_container_toolchains",
        &[
            (MODE_ENV, "toolchains"),
            (ROOT_ENV, rootfs.to_str().unwrap()),
            (ARG_ENV, &script),
            (PATH_ENV, &path_str),
        ],
    )
    .wait_with_output()
    .expect("wait toolchains child");
    assert!(
        out_b.status.success(),
        "toolchains child failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out_b.stdout),
        String::from_utf8_lossy(&out_b.stderr)
    );
}

// ============================================================================
// 2. io_uring Deep Stress & Conformance on Live KVM (1,200+ ops wrap-around)
// ============================================================================

#[test]
fn test_live_kvm_phase15_io_uring_deep_stress_and_conformance() {
    let tmp = TempDir::new("io_uring_stress");
    let src = tmp.path().join("uring_stress.c");
    let bin = tmp.path().join("uring_stress");

    std::fs::write(
        &src,
        r#"
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/io_uring.h>
#include <linux/stat.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <unistd.h>

static void die(const char *m) {
    fprintf(stderr, "FAIL: %s (errno=%d: %s)\n", m, errno, strerror(errno));
    exit(1);
}

static int uring_setup(unsigned entries, struct io_uring_params *p) {
    return (int)syscall(__NR_io_uring_setup, entries, p);
}
static int uring_enter(int fd, unsigned to_submit, unsigned min_complete, unsigned flags) {
    return (int)syscall(__NR_io_uring_enter, fd, to_submit, min_complete, flags, NULL, 0);
}
static int uring_register(int fd, unsigned opcode, void *arg, unsigned nr_args) {
    return (int)syscall(__NR_io_uring_register, fd, opcode, arg, nr_args);
}

struct ring_ctx {
    int fd;
    uint32_t *sq_head, *sq_tail, *sq_mask, *sq_array;
    struct io_uring_sqe *sqes;
    uint32_t *cq_head, *cq_tail, *cq_mask;
    struct io_uring_cqe *cqes;
};

static void ring_init(struct ring_ctx *r, unsigned entries) {
    struct io_uring_params p;
    memset(&p, 0, sizeof(p));
    r->fd = uring_setup(entries, &p);
    if (r->fd < 0) die("io_uring_setup");
    size_t sq_sz = p.sq_off.array + p.sq_entries * sizeof(uint32_t);
    size_t cq_sz = p.cq_off.cqes + p.cq_entries * sizeof(struct io_uring_cqe);
    uint8_t *sq_ptr = mmap(NULL, sq_sz, PROT_READ | PROT_WRITE, MAP_SHARED, r->fd, IORING_OFF_SQ_RING);
    uint8_t *cq_ptr = mmap(NULL, cq_sz, PROT_READ | PROT_WRITE, MAP_SHARED, r->fd, IORING_OFF_CQ_RING);
    r->sqes = mmap(NULL, p.sq_entries * sizeof(struct io_uring_sqe), PROT_READ | PROT_WRITE, MAP_SHARED, r->fd, IORING_OFF_SQES);
    if (sq_ptr == MAP_FAILED || cq_ptr == MAP_FAILED || r->sqes == MAP_FAILED) die("mmap rings");
    r->sq_head = (uint32_t *)(sq_ptr + p.sq_off.head);
    r->sq_tail = (uint32_t *)(sq_ptr + p.sq_off.tail);
    r->sq_mask = (uint32_t *)(sq_ptr + p.sq_off.ring_mask);
    r->sq_array = (uint32_t *)(sq_ptr + p.sq_off.array);
    r->cq_head = (uint32_t *)(cq_ptr + p.cq_off.head);
    r->cq_tail = (uint32_t *)(cq_ptr + p.cq_off.tail);
    r->cq_mask = (uint32_t *)(cq_ptr + p.cq_off.ring_mask);
    r->cqes = (struct io_uring_cqe *)(cq_ptr + p.cq_off.cqes);
}

static struct io_uring_sqe *ring_get_sqe(struct ring_ctx *r) {
    uint32_t tail = *r->sq_tail;
    uint32_t idx = tail & *r->sq_mask;
    r->sq_array[idx] = idx;
    struct io_uring_sqe *sqe = &r->sqes[idx];
    memset(sqe, 0, sizeof(*sqe));
    *r->sq_tail = tail + 1;
    return sqe;
}

static struct io_uring_cqe ring_pop_cqe(struct ring_ctx *r) {
    uint32_t head = *r->cq_head;
    if (head == *r->cq_tail) die("cq unexpectedly empty");
    struct io_uring_cqe cqe = r->cqes[head & *r->cq_mask];
    *r->cq_head = head + 1;
    return cqe;
}

int main(void) {
    struct ring_ctx r;
    ring_init(&r, 32);

    // 1. Multi-SQE batch: OPENAT + WRITEV + READV + STATX + CLOSE
    const char *fpath = "uring_io.dat";
    struct io_uring_sqe *s = ring_get_sqe(&r);
    s->opcode = IORING_OP_OPENAT;
    s->fd = AT_FDCWD;
    s->addr = (uint64_t)(uintptr_t)fpath;
    s->len = 0644;
    s->open_flags = O_CREAT | O_RDWR | O_TRUNC;
    s->user_data = 101;
    if (uring_enter(r.fd, 1, 1, IORING_ENTER_GETEVENTS) != 1) die("enter openat");
    struct io_uring_cqe c = ring_pop_cqe(&r);
    if (c.user_data != 101 || c.res < 0) die("openat cqe");
    int ffd = c.res;

    char p1[] = "HYPERCAGE_";
    char p2[] = "URING_P15!";
    struct iovec wiov[2] = { { p1, 10 }, { p2, 10 } };
    char rbuf[32] = {0};
    struct iovec riov[1] = { { rbuf, 20 } };
    struct statx stx;
    memset(&stx, 0, sizeof(stx));

    s = ring_get_sqe(&r);
    s->opcode = IORING_OP_WRITEV; s->fd = ffd; s->addr = (uint64_t)(uintptr_t)wiov; s->len = 2; s->off = 0; s->user_data = 102; s->flags = IOSQE_IO_LINK;
    s = ring_get_sqe(&r);
    s->opcode = IORING_OP_READV; s->fd = ffd; s->addr = (uint64_t)(uintptr_t)riov; s->len = 1; s->off = 0; s->user_data = 103; s->flags = IOSQE_IO_LINK;
    s = ring_get_sqe(&r);
    s->opcode = IORING_OP_STATX; s->fd = AT_FDCWD; s->addr = (uint64_t)(uintptr_t)fpath; s->len = STATX_SIZE; s->off = (uint64_t)(uintptr_t)&stx; s->user_data = 104;
    if (uring_enter(r.fd, 3, 3, IORING_ENTER_GETEVENTS) != 3) die("enter batch rw+statx");
    c = ring_pop_cqe(&r); if (c.user_data != 102 || c.res != 20) die("writev cqe");
    c = ring_pop_cqe(&r); if (c.user_data != 103 || c.res != 20) die("readv cqe");
    c = ring_pop_cqe(&r); if (c.user_data != 104 || c.res != 0) die("statx cqe");
    if (memcmp(rbuf, "HYPERCAGE_URING_P15!", 20) != 0 || stx.stx_size != 20) die("rw/statx content");

    // 2. IOSQE_IO_LINK cancels tail on error with -ECANCELED
    s = ring_get_sqe(&r);
    s->opcode = IORING_OP_OPENAT; s->fd = AT_FDCWD; s->addr = (uint64_t)(uintptr_t)"no_such_file_p15"; s->open_flags = O_RDONLY; s->flags = IOSQE_IO_LINK; s->user_data = 201;
    s = ring_get_sqe(&r);
    s->opcode = IORING_OP_NOP; s->user_data = 202;
    if (uring_enter(r.fd, 2, 2, IORING_ENTER_GETEVENTS) != 2) die("enter link cancel");
    c = ring_pop_cqe(&r); if (c.user_data != 201 || c.res != -ENOENT) die("link head ENOENT");
    c = ring_pop_cqe(&r); if (c.user_data != 202 || c.res != -ECANCELED) die("link tail ECANCELED");

    // 3. IOSQE_IO_HARDLINK continues after error
    s = ring_get_sqe(&r);
    s->opcode = IORING_OP_OPENAT; s->fd = AT_FDCWD; s->addr = (uint64_t)(uintptr_t)"no_such_file_p15"; s->open_flags = O_RDONLY; s->flags = IOSQE_IO_HARDLINK; s->user_data = 203;
    s = ring_get_sqe(&r);
    s->opcode = IORING_OP_NOP; s->user_data = 204;
    if (uring_enter(r.fd, 2, 2, IORING_ENTER_GETEVENTS) != 2) die("enter hardlink");
    c = ring_pop_cqe(&r); if (c.user_data != 203 || c.res != -ENOENT) die("hardlink head");
    c = ring_pop_cqe(&r); if (c.user_data != 204 || c.res != 0) die("hardlink tail must succeed");

    // 4. IOSQE_CQE_SKIP_SUCCESS suppresses success CQE, emits failure CQE
    s = ring_get_sqe(&r);
    s->opcode = IORING_OP_NOP; s->flags = IOSQE_CQE_SKIP_SUCCESS; s->user_data = 205;
    s = ring_get_sqe(&r);
    s->opcode = IORING_OP_NOP; s->user_data = 206;
    if (uring_enter(r.fd, 2, 1, IORING_ENTER_GETEVENTS) != 2) die("enter skip_success");
    c = ring_pop_cqe(&r); if (c.user_data != 206 || c.res != 0) die("skip_success must skip 205");
    if (*r.cq_head != *r.cq_tail) die("extra cqe after skip_success");

    // 5. REGISTER_FILES + REGISTER_BUFFERS + IOSQE_FIXED_FILE on OPENAT/STATX/WRITE_FIXED/READ_FIXED
    int dirfd = open(".", O_RDONLY | O_DIRECTORY);
    if (dirfd < 0) die("open dirfd");
    int reg_fds[2] = { ffd, dirfd };
    if (uring_register(r.fd, IORING_REGISTER_FILES, reg_fds, 2) != 0) die("register_files");
    char fixed_w[16] = "FIXED_BUF_12345";
    char fixed_r[16] = {0};
    struct iovec reg_bufs[2] = { { fixed_w, 15 }, { fixed_r, 15 } };
    if (uring_register(r.fd, IORING_REGISTER_BUFFERS, reg_bufs, 2) != 0) die("register_buffers");

    s = ring_get_sqe(&r);
    s->opcode = IORING_OP_WRITE_FIXED; s->flags = IOSQE_FIXED_FILE | IOSQE_IO_LINK; s->fd = 0; s->buf_index = 0; s->addr = (uint64_t)(uintptr_t)fixed_w; s->len = 15; s->off = 0; s->user_data = 301;
    s = ring_get_sqe(&r);
    s->opcode = IORING_OP_READ_FIXED; s->flags = IOSQE_FIXED_FILE | IOSQE_IO_LINK; s->fd = 0; s->buf_index = 1; s->addr = (uint64_t)(uintptr_t)fixed_r; s->len = 15; s->off = 0; s->user_data = 302;
    struct statx stx2; memset(&stx2, 0, sizeof(stx2));
    s = ring_get_sqe(&r);
    s->opcode = IORING_OP_STATX; s->flags = IOSQE_FIXED_FILE | IOSQE_IO_LINK; s->fd = 1; s->addr = (uint64_t)(uintptr_t)fpath; s->len = STATX_SIZE; s->off = (uint64_t)(uintptr_t)&stx2; s->user_data = 303;
    s = ring_get_sqe(&r);
    s->opcode = IORING_OP_OPENAT; s->flags = IOSQE_FIXED_FILE; s->fd = 1; s->addr = (uint64_t)(uintptr_t)fpath; s->open_flags = O_RDONLY; s->user_data = 304;
    if (uring_enter(r.fd, 4, 4, IORING_ENTER_GETEVENTS) != 4) die("enter fixed ops");
    c = ring_pop_cqe(&r); if (c.user_data != 301 || c.res != 15) die("write_fixed");
    c = ring_pop_cqe(&r); if (c.user_data != 302 || c.res != 15) die("read_fixed");
    c = ring_pop_cqe(&r); if (c.user_data != 303 || c.res != 0 || stx2.stx_size != 20) die("statx fixed dirfd");
    c = ring_pop_cqe(&r); if (c.user_data != 304 || c.res < 0) die("openat fixed dirfd");
    int ro_fd2 = c.res;
    if (memcmp(fixed_r, "FIXED_BUF_12345", 15) != 0) die("fixed buf content");

    // CLOSE via io_uring
    s = ring_get_sqe(&r);
    s->opcode = IORING_OP_CLOSE; s->fd = ro_fd2; s->user_data = 305;
    if (uring_enter(r.fd, 1, 1, IORING_ENTER_GETEVENTS) != 1) die("enter close");
    c = ring_pop_cqe(&r); if (c.user_data != 305 || c.res != 0) die("close cqe");
    uring_register(r.fd, IORING_UNREGISTER_FILES, NULL, 0);
    uring_register(r.fd, IORING_UNREGISTER_BUFFERS, NULL, 0);
    close(dirfd);
    close(ffd);

    // 6. POLL_ADD on empty pipe MUST NOT fire prematurely; fires after write + POLL_REMOVE + ASYNC_CANCEL + TIMEOUT
    int pfd[2];
    if (pipe2(pfd, O_NONBLOCK) != 0) die("pipe2");
    s = ring_get_sqe(&r);
    s->opcode = IORING_OP_POLL_ADD; s->fd = pfd[0]; s->poll32_events = POLLIN; s->user_data = 401;
    if (uring_enter(r.fd, 1, 0, 0) != 1) die("enter poll_add");
    if (*r.cq_head != *r.cq_tail) die("poll_add fired prematurely on empty pipe!");

    // Write 4 bytes to pipe -> poll_add must now fire with POLLIN
    if (write(pfd[1], "PING", 4) != 4) die("write pipe");
    if (uring_enter(r.fd, 0, 1, IORING_ENTER_GETEVENTS) < 0) die("wait poll_add");
    c = ring_pop_cqe(&r);
    if (c.user_data != 401 || (c.res & POLLIN) == 0) die("poll_add did not report POLLIN");
    char pbuf[8] = {0};
    if (read(pfd[0], pbuf, 4) != 4) die("drain pipe");

    // POLL_ADD + POLL_REMOVE
    s = ring_get_sqe(&r);
    s->opcode = IORING_OP_POLL_ADD; s->fd = pfd[0]; s->poll32_events = POLLIN; s->user_data = 402;
    if (uring_enter(r.fd, 1, 0, 0) != 1) die("enter poll_add 402");
    s = ring_get_sqe(&r);
    s->opcode = IORING_OP_POLL_REMOVE; s->addr = 402; s->user_data = 403;
    if (uring_enter(r.fd, 1, 2, IORING_ENTER_GETEVENTS) != 1) die("enter poll_remove");
    int saw_402 = 0, saw_403 = 0;
    for (int i = 0; i < 2; i++) {
        c = ring_pop_cqe(&r);
        if (c.user_data == 402 && c.res == -ECANCELED) saw_402 = 1;
        if (c.user_data == 403 && c.res == 0) saw_403 = 1;
    }
    if (!saw_402 || !saw_403) die("poll_remove cqes");

    // POLL_ADD + ASYNC_CANCEL
    s = ring_get_sqe(&r);
    s->opcode = IORING_OP_POLL_ADD; s->fd = pfd[0]; s->poll32_events = POLLIN; s->user_data = 404;
    if (uring_enter(r.fd, 1, 0, 0) != 1) die("enter poll_add 404");
    s = ring_get_sqe(&r);
    s->opcode = IORING_OP_ASYNC_CANCEL; s->addr = 404; s->user_data = 405;
    if (uring_enter(r.fd, 1, 2, IORING_ENTER_GETEVENTS) != 1) die("enter async_cancel");
    int saw_404 = 0, saw_405 = 0;
    for (int i = 0; i < 2; i++) {
        c = ring_pop_cqe(&r);
        if (c.user_data == 404 && c.res == -ECANCELED) saw_404 = 1;
        if (c.user_data == 405 && c.res == 0) saw_405 = 1;
    }
    if (!saw_404 || !saw_405) die("async_cancel cqes");

    // Short relative TIMEOUT (5 ms) -> -ETIME
    struct { int64_t tv_sec; int64_t tv_nsec; } ts = { 0, 5000000 };
    s = ring_get_sqe(&r);
    s->opcode = IORING_OP_TIMEOUT; s->addr = (uint64_t)(uintptr_t)&ts; s->len = 1; s->user_data = 406;
    if (uring_enter(r.fd, 1, 1, IORING_ENTER_GETEVENTS) != 1) die("enter timeout");
    c = ring_pop_cqe(&r);
    if (c.user_data != 406 || c.res != -ETIME) die("timeout -ETIME");

    // 7. IORING_OP_SPLICE pipe-to-pipe
    int pfd2[2];
    if (pipe2(pfd2, O_NONBLOCK) != 0) die("pipe2 pfd2");
    if (write(pfd[1], "SPLICE_DATA_16!!", 16) != 16) die("write pfd");
    s = ring_get_sqe(&r);
    s->opcode = IORING_OP_SPLICE;
    s->splice_fd_in = pfd[0];
    s->splice_off_in = (uint64_t)-1;
    s->fd = pfd2[1];
    s->off = (uint64_t)-1;
    s->len = 16;
    s->user_data = 407;
    if (uring_enter(r.fd, 1, 1, IORING_ENTER_GETEVENTS) != 1) die("enter splice");
    c = ring_pop_cqe(&r);
    if (c.user_data != 407 || c.res != 16) die("splice cqe");
    char sbuf[20] = {0};
    if (read(pfd2[0], sbuf, 16) != 16 || memcmp(sbuf, "SPLICE_DATA_16!!", 16) != 0) die("splice content");
    close(pfd[0]); close(pfd[1]); close(pfd2[0]); close(pfd2[1]);

    // 8. SOCKET + CONNECT + ACCEPT + SEND + RECV via io_uring over loopback
    s = ring_get_sqe(&r);
    s->opcode = IORING_OP_SOCKET; s->fd = AF_INET; s->off = SOCK_STREAM; s->len = 0; s->user_data = 501;
    s = ring_get_sqe(&r);
    s->opcode = IORING_OP_SOCKET; s->fd = AF_INET; s->off = SOCK_STREAM; s->len = 0; s->user_data = 502;
    if (uring_enter(r.fd, 2, 2, IORING_ENTER_GETEVENTS) != 2) die("enter socket");
    c = ring_pop_cqe(&r);
    struct io_uring_cqe c2 = ring_pop_cqe(&r);
    int lsock = -1, csock = -1;
    if (c.user_data == 501 && c2.user_data == 502) {
        lsock = c.res; csock = c2.res;
    } else if (c.user_data == 502 && c2.user_data == 501) {
        lsock = c2.res; csock = c.res;
    } else {
        die("srv socket");
    }
    if (lsock < 0) die("srv socket");
    if (csock < 0) die("cli socket");

    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = htons(0);
    if (bind(lsock, (struct sockaddr *)&sa, sizeof(sa)) != 0) die("bind");
    socklen_t salen = sizeof(sa);
    if (getsockname(lsock, (struct sockaddr *)&sa, &salen) != 0) die("getsockname");
    if (listen(lsock, 4) != 0) die("listen");

    s = ring_get_sqe(&r);
    s->opcode = IORING_OP_CONNECT; s->fd = csock; s->addr = (uint64_t)(uintptr_t)&sa; s->off = sizeof(sa); s->user_data = 503;
    if (uring_enter(r.fd, 1, 1, IORING_ENTER_GETEVENTS) != 1) die("enter connect");
    c = ring_pop_cqe(&r); if (c.user_data != 503 || c.res != 0) die("connect cqe");

    struct sockaddr_in peer; socklen_t plen = sizeof(peer);
    s = ring_get_sqe(&r);
    s->opcode = IORING_OP_ACCEPT; s->fd = lsock; s->addr = (uint64_t)(uintptr_t)&peer; s->addr2 = (uint64_t)(uintptr_t)&plen; s->user_data = 504;
    if (uring_enter(r.fd, 1, 1, IORING_ENTER_GETEVENTS) != 1) die("enter accept");
    c = ring_pop_cqe(&r); if (c.user_data != 504 || c.res < 0) die("accept cqe");
    int asock = c.res;

    const char *msg = "URING_SOCK_OK";
    char rx[32] = {0};
    s = ring_get_sqe(&r);
    s->opcode = IORING_OP_SEND; s->flags = IOSQE_IO_LINK; s->fd = csock; s->addr = (uint64_t)(uintptr_t)msg; s->len = 13; s->user_data = 505;
    s = ring_get_sqe(&r);
    s->opcode = IORING_OP_RECV; s->fd = asock; s->addr = (uint64_t)(uintptr_t)rx; s->len = sizeof(rx); s->user_data = 506;
    if (uring_enter(r.fd, 2, 2, IORING_ENTER_GETEVENTS) != 2) die("enter send+recv");
    c = ring_pop_cqe(&r); if (c.user_data != 505 || c.res != 13) die("send cqe");
    c = ring_pop_cqe(&r); if (c.user_data != 506 || c.res != 13) die("recv cqe");
    if (memcmp(rx, msg, 13) != 0) die("recv content");
    close(asock); close(csock); close(lsock);

    // 9. SQ/CQ ring wrap-around stress: 1,280 ops in 32-entry ring (40 full wraps)
    for (int batch = 0; batch < 80; batch++) {
        uint64_t base = (uint64_t)(10000 + batch * 16);
        for (int j = 0; j < 16; j++) {
            s = ring_get_sqe(&r);
            s->opcode = IORING_OP_NOP;
            s->user_data = base + (uint64_t)j;
        }
        if (uring_enter(r.fd, 16, 16, IORING_ENTER_GETEVENTS) != 16) die("wrap batch enter");
        uint32_t seen_mask = 0;
        for (int j = 0; j < 16; j++) {
            c = ring_pop_cqe(&r);
            if (c.res != 0 || c.user_data < base || c.user_data >= base + 16) die("wrap batch cqe mismatch");
            seen_mask |= (1u << (unsigned)(c.user_data - base));
        }
        if (seen_mask != 0xFFFFu) die("wrap batch missing cqe");
    }

    // 10. Regression test: min_complete > cq_entries must clamp instead of deadlocking
    for (int j = 0; j < 32; j++) {
        s = ring_get_sqe(&r);
        s->opcode = IORING_OP_NOP;
        s->user_data = (uint64_t)(90000 + j);
    }
    if (uring_enter(r.fd, 32, 32, IORING_ENTER_GETEVENTS) != 32) die("fill half cq");
    for (int j = 0; j < 32; j++) {
        s = ring_get_sqe(&r);
        s->opcode = IORING_OP_NOP;
        s->user_data = (uint64_t)(90032 + j);
    }
    // Ask for min_complete=128 (> 64 cq_entries) — must clamp cleanly and return!
    if (uring_enter(r.fd, 32, 128, IORING_ENTER_GETEVENTS) != 32) die("clamped wait_cqes");
    uint64_t seen_clamp = 0;
    for (int j = 0; j < 64; j++) {
        c = ring_pop_cqe(&r);
        if (c.res != 0 || c.user_data < 90000 || c.user_data >= 90064) die("clamped cqe");
        seen_clamp |= (1ULL << (unsigned)(c.user_data - 90000));
    }
    if (seen_clamp != ~0ULL) die("clamped missing cqe");

    close(r.fd);
    puts("PHASE15_IO_URING_OK");
    return 0;
}
"#,
    )
    .unwrap();
    compile_c(&src, &bin, &[]);

    let elf_bytes = std::fs::read(&bin).unwrap();
    let mut cfg = SandboxConfig::transparent();
    cfg.initial_cwd = tmp.path().to_path_buf();
    cfg.allow_io_uring = true;
    cfg.no_net = false;
    cfg.virt_net = Some(VirtNetContext::default_isolated());
    cfg.ram_size = 96 * 1024 * 1024;
    cfg.stdio = StdioMode::Capture;
    cfg.timeout = Some(Duration::from_secs(20));

    let argv = vec![bin.to_string_lossy().into_owned()];
    let envp = vec!["PATH=/bin:/usr/bin".to_string()];
    let rep = run_elf_with_ratchet(&elf_bytes, &argv, &envp, &cfg, NoopPrivilegeRatchet::default())
        .expect("io_uring stress live run");
    let stdout = String::from_utf8_lossy(&rep.captured_stdout);
    let stderr = String::from_utf8_lossy(&rep.captured_stderr);
    assert_eq!(
        rep.exit_code,
        0,
        "io_uring stress failed (exit={}):\nstdout:\n{stdout}\nstderr:\n{stderr}\ndenied: {}",
        rep.exit_code,
        format_denied(&rep)
    );
    assert!(
        stdout.contains("PHASE15_IO_URING_OK"),
        "missing io_uring marker:\n{stdout}\n{stderr}"
    );
}

// ============================================================================
// 3. Concurrent 2-VM Shared FUSE 7.48 Stress via HyperCageDaemon
// ============================================================================

#[test]
fn test_live_kvm_phase15_concurrent_2vm_shared_fuse_748_stress() {
    let tmp = TempDir::new("fuse_2vm");
    let root_dir = tmp.path().join("root");
    std::fs::create_dir_all(root_dir.join("mnt/p15fuse")).unwrap();
    std::fs::create_dir_all(root_dir.join("bin")).unwrap();
    let sock_path = tmp.path().join("hypercaged.sock");

    let srv_src = tmp.path().join("fuse_srv.c");
    let srv_bin = tmp.path().join("fuse_srv");
    let cli_src = tmp.path().join("fuse_cli.c");
    let cli_bin = tmp.path().join("fuse_cli");

    // In-memory FUSE 7.48 server supporting LOOKUP, GETATTR, SETATTR(size), CREATE, OPEN,
    // READ, WRITE, FSYNC, UNLINK, RENAME2, OPENDIR, READDIRPLUS, RELEASEDIR, RELEASE
    // with non-zero generation tracking to catch cache generation bugs!
    std::fs::write(
        &srv_src,
        r#"
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>

struct fuse_in_header { uint32_t len, opcode; uint64_t unique, nodeid; uint32_t uid, gid, pid; uint16_t total_extlen, padding; };
struct fuse_out_header { uint32_t len; int32_t error; uint64_t unique; };
struct fuse_init_out {
    uint32_t major, minor, max_readahead, flags;
    uint16_t max_background, congestion_threshold;
    uint32_t max_write, time_gran;
    uint16_t max_pages, map_alignment;
    uint32_t flags2, max_stack_depth;
    uint16_t request_timeout;
    uint16_t unused[11];
};
struct fuse_attr {
    uint64_t ino, size, blocks, atime, mtime, ctime;
    uint32_t atimensec, mtimensec, ctimensec, mode, nlink, uid, gid, rdev, blksize, flags;
};
struct fuse_entry_out {
    uint64_t nodeid, generation, entry_valid, attr_valid;
    uint32_t entry_valid_nsec, attr_valid_nsec;
    struct fuse_attr attr;
};
struct fuse_attr_out { uint64_t attr_valid; uint32_t attr_valid_nsec, dummy; struct fuse_attr attr; };
struct fuse_setattr_in {
    uint32_t valid, padding;
    uint64_t fh, size, lock_owner, atime, mtime, ctime;
    uint32_t atimensec, mtimensec, ctimensec, unused2, mode, unused4, uid, gid, unused5;
};
struct fuse_open_out { uint64_t fh; uint32_t open_flags; int32_t backing_id; };
struct fuse_read_in { uint64_t fh, offset; uint32_t size, read_flags; uint64_t lock_owner; uint32_t flags, padding; };
struct fuse_write_in { uint64_t fh, offset; uint32_t size, write_flags; uint64_t lock_owner; uint32_t flags, padding; };
struct fuse_write_out { uint32_t size, padding; };
struct fuse_create_in { uint32_t flags, mode, umask, open_flags; };
struct fuse_rename2_in { uint64_t newdir; uint32_t flags, padding; };
struct fuse_dirent { uint64_t ino, off; uint32_t namelen, type; };
struct fuse_direntplus { struct fuse_entry_out entry_out; struct fuse_dirent dirent; };

enum {
    FUSE_LOOKUP = 1, FUSE_GETATTR = 3, FUSE_SETATTR = 4, FUSE_UNLINK = 10,
    FUSE_OPEN = 14, FUSE_READ = 15, FUSE_WRITE = 16, FUSE_RELEASE = 18,
    FUSE_FSYNC = 20, FUSE_FLUSH = 25, FUSE_INIT = 26, FUSE_OPENDIR = 27,
    FUSE_READDIR = 28, FUSE_RELEASEDIR = 29, FUSE_CREATE = 35,
    FUSE_DESTROY = 38, FUSE_READDIRPLUS = 44, FUSE_RENAME2 = 45
};

#define MAX_FILES 128
struct file_slot {
    int used;
    uint64_t ino;
    uint64_t gen;
    char name[64];
    uint8_t data[2048];
    size_t size;
};
static struct file_slot g_files[MAX_FILES];
static uint64_t g_next_ino = 10;
static uint64_t g_next_gen = 1;
static int g_done_flags = 0;

static void reply(int fd, uint64_t unique, int32_t err, const void *body, size_t blen) {
    uint8_t buf[16384];
    struct fuse_out_header hdr = { (uint32_t)(sizeof(hdr) + blen), err, unique };
    memcpy(buf, &hdr, sizeof(hdr));
    if (blen) memcpy(buf + sizeof(hdr), body, blen);
    ssize_t w = write(fd, buf, sizeof(hdr) + blen);
    (void)w;
}

static struct fuse_attr make_attr(uint64_t ino, uint32_t mode, uint64_t size) {
    struct fuse_attr a;
    memset(&a, 0, sizeof(a));
    a.ino = ino; a.mode = mode; a.nlink = (mode & S_IFDIR) ? 2 : 1;
    a.size = size; a.blksize = 4096; a.blocks = (size + 511) / 512;
    return a;
}

static struct file_slot *find_by_name(const char *name) {
    for (int i = 0; i < MAX_FILES; i++)
        if (g_files[i].used && strcmp(g_files[i].name, name) == 0) return &g_files[i];
    return NULL;
}

static struct file_slot *find_by_ino(uint64_t ino) {
    for (int i = 0; i < MAX_FILES; i++)
        if (g_files[i].used && g_files[i].ino == ino) return &g_files[i];
    return NULL;
}

static struct file_slot *alloc_file(const char *name) {
    for (int i = 0; i < MAX_FILES; i++) {
        if (!g_files[i].used) {
            memset(&g_files[i], 0, sizeof(g_files[i]));
            g_files[i].used = 1;
            g_files[i].ino = g_next_ino++;
            g_files[i].gen = g_next_gen++;
            snprintf(g_files[i].name, sizeof(g_files[i].name), "%s", name);
            return &g_files[i];
        }
    }
    return NULL;
}

int main(void) {
    int fd = open("/dev/fuse", O_RDWR);
    if (fd < 0) return 1;
    char opts[64];
    snprintf(opts, sizeof(opts), "fd=%d,rootmode=40755,user_id=1000,group_id=1000", fd);
    if (mount("p15fuse", "/mnt/p15fuse", "fuse", 0, opts) != 0) return 2;

    uint8_t req[16384];
    for (;;) {
        ssize_t n = read(fd, req, sizeof(req));
        if (n < (ssize_t)sizeof(struct fuse_in_header)) break;
        struct fuse_in_header *in = (struct fuse_in_header *)req;
        uint8_t *payload = req + sizeof(*in);

        if (in->opcode == FUSE_INIT) {
            struct fuse_init_out out; memset(&out, 0, sizeof(out));
            out.major = 7; out.minor = 48; out.max_readahead = 65536; out.max_write = 65536;
            reply(fd, in->unique, 0, &out, sizeof(out));
        } else if (in->opcode == FUSE_LOOKUP) {
            const char *name = (const char *)payload;
            struct file_slot *f = find_by_name(name);
            if (!f) { reply(fd, in->unique, -ENOENT, NULL, 0); continue; }
            struct fuse_entry_out e; memset(&e, 0, sizeof(e));
            e.nodeid = f->ino; e.generation = f->gen; e.entry_valid = 1; e.attr_valid = 1;
            e.attr = make_attr(f->ino, S_IFREG | 0666, f->size);
            reply(fd, in->unique, 0, &e, sizeof(e));
        } else if (in->opcode == FUSE_GETATTR) {
            struct fuse_attr_out a; memset(&a, 0, sizeof(a));
            a.attr_valid = 1;
            if (in->nodeid == 1) a.attr = make_attr(1, S_IFDIR | 0755, 0);
            else {
                struct file_slot *f = find_by_ino(in->nodeid);
                if (!f) { reply(fd, in->unique, -ENOENT, NULL, 0); continue; }
                a.attr = make_attr(f->ino, S_IFREG | 0666, f->size);
            }
            reply(fd, in->unique, 0, &a, sizeof(a));
        } else if (in->opcode == FUSE_SETATTR) {
            struct fuse_setattr_in *si = (struct fuse_setattr_in *)payload;
            struct file_slot *f = find_by_ino(in->nodeid);
            if (!f) { reply(fd, in->unique, -ENOENT, NULL, 0); continue; }
            if ((si->valid & (1u << 3)) && si->size <= sizeof(f->data)) {
                if (si->size > f->size) memset(f->data + f->size, 0, si->size - f->size);
                f->size = (size_t)si->size;
            }
            struct fuse_attr_out a; memset(&a, 0, sizeof(a));
            a.attr_valid = 1;
            a.attr = make_attr(f->ino, S_IFREG | 0666, f->size);
            reply(fd, in->unique, 0, &a, sizeof(a));
        } else if (in->opcode == FUSE_CREATE) {
            const char *name = (const char *)(payload + sizeof(struct fuse_create_in));
            struct file_slot *f = find_by_name(name);
            if (!f) f = alloc_file(name);
            if (!f) { reply(fd, in->unique, -ENOSPC, NULL, 0); continue; }
            if (strcmp(name, "done_0") == 0) g_done_flags |= 1;
            if (strcmp(name, "done_1") == 0) g_done_flags |= 2;
            struct { struct fuse_entry_out e; struct fuse_open_out o; } co;
            memset(&co, 0, sizeof(co));
            co.e.nodeid = f->ino; co.e.generation = f->gen; co.e.entry_valid = 1; co.e.attr_valid = 1;
            co.e.attr = make_attr(f->ino, S_IFREG | 0666, f->size);
            co.o.fh = f->ino;
            reply(fd, in->unique, 0, &co, sizeof(co));
        } else if (in->opcode == FUSE_OPEN) {
            struct fuse_open_out o = { in->nodeid, 0, 0 };
            reply(fd, in->unique, 0, &o, sizeof(o));
        } else if (in->opcode == FUSE_WRITE) {
            struct fuse_write_in *wi = (struct fuse_write_in *)payload;
            struct file_slot *f = find_by_ino(in->nodeid);
            if (!f) { reply(fd, in->unique, -ENOENT, NULL, 0); continue; }
            size_t cn = wi->size;
            if (wi->offset >= sizeof(f->data)) cn = 0;
            else if (wi->offset + cn > sizeof(f->data)) cn = sizeof(f->data) - wi->offset;
            if (cn > 0) {
                memcpy(f->data + wi->offset, payload + sizeof(*wi), cn);
                if (wi->offset + cn > f->size) f->size = (size_t)(wi->offset + cn);
            }
            struct fuse_write_out wo = { (uint32_t)cn, 0 };
            reply(fd, in->unique, 0, &wo, sizeof(wo));
        } else if (in->opcode == FUSE_READ) {
            struct fuse_read_in *ri = (struct fuse_read_in *)payload;
            struct file_slot *f = find_by_ino(in->nodeid);
            if (!f) { reply(fd, in->unique, -ENOENT, NULL, 0); continue; }
            if (ri->offset >= f->size) reply(fd, in->unique, 0, NULL, 0);
            else {
                size_t avail = f->size - (size_t)ri->offset;
                if (avail > ri->size) avail = ri->size;
                reply(fd, in->unique, 0, f->data + ri->offset, avail);
            }
        } else if (in->opcode == FUSE_UNLINK) {
            const char *name = (const char *)payload;
            struct file_slot *f = find_by_name(name);
            if (!f) { reply(fd, in->unique, -ENOENT, NULL, 0); continue; }
            f->used = 0;
            reply(fd, in->unique, 0, NULL, 0);
        } else if (in->opcode == FUSE_RENAME2) {
            const char *oldn = (const char *)(payload + sizeof(struct fuse_rename2_in));
            const char *newn = oldn + strlen(oldn) + 1;
            struct file_slot *src = find_by_name(oldn);
            if (!src) { reply(fd, in->unique, -ENOENT, NULL, 0); continue; }
            struct file_slot *dst = find_by_name(newn);
            if (dst && dst != src) dst->used = 0;
            snprintf(src->name, sizeof(src->name), "%s", newn);
            reply(fd, in->unique, 0, NULL, 0);
        } else if (in->opcode == FUSE_OPENDIR) {
            struct fuse_open_out o = { 1, 0, 0 };
            reply(fd, in->unique, 0, &o, sizeof(o));
        } else if (in->opcode == FUSE_READDIRPLUS || in->opcode == FUSE_READDIR) {
            struct fuse_read_in *ri = (struct fuse_read_in *)payload;
            uint8_t out[8192];
            size_t pos = 0;
            uint64_t idx = 0;
            for (int i = 0; i < MAX_FILES; i++) {
                if (!g_files[i].used) continue;
                idx++;
                if (idx <= ri->offset) continue;
                size_t nlen = strlen(g_files[i].name);
                if (in->opcode == FUSE_READDIRPLUS) {
                    size_t rec = (sizeof(struct fuse_direntplus) + nlen + 7) & ~(size_t)7;
                    if (pos + rec > sizeof(out) || pos + rec > ri->size) break;
                    struct fuse_direntplus dp; memset(&dp, 0, sizeof(dp));
                    dp.entry_out.nodeid = g_files[i].ino;
                    dp.entry_out.generation = g_files[i].gen;
                    dp.entry_out.entry_valid = 1;
                    dp.entry_out.attr_valid = 1;
                    dp.entry_out.attr = make_attr(g_files[i].ino, S_IFREG | 0666, g_files[i].size);
                    dp.dirent.ino = g_files[i].ino;
                    dp.dirent.off = idx;
                    dp.dirent.namelen = (uint32_t)nlen;
                    dp.dirent.type = DT_REG;
                    memcpy(out + pos, &dp, sizeof(dp));
                    memcpy(out + pos + sizeof(dp), g_files[i].name, nlen);
                    memset(out + pos + sizeof(dp) + nlen, 0, rec - sizeof(dp) - nlen);
                    pos += rec;
                } else {
                    size_t rec = (sizeof(struct fuse_dirent) + nlen + 7) & ~(size_t)7;
                    if (pos + rec > sizeof(out) || pos + rec > ri->size) break;
                    struct fuse_dirent d = { g_files[i].ino, idx, (uint32_t)nlen, DT_REG };
                    memcpy(out + pos, &d, sizeof(d));
                    memcpy(out + pos + sizeof(d), g_files[i].name, nlen);
                    memset(out + pos + sizeof(d) + nlen, 0, rec - sizeof(d) - nlen);
                    pos += rec;
                }
            }
            reply(fd, in->unique, 0, out, pos);
        } else if (in->opcode == FUSE_FSYNC || in->opcode == FUSE_FLUSH ||
                   in->opcode == FUSE_RELEASEDIR || in->opcode == FUSE_RELEASE) {
            reply(fd, in->unique, 0, NULL, 0);
            if (in->opcode == FUSE_RELEASE && g_done_flags == 3) break;
        } else if (in->opcode == FUSE_DESTROY) {
            reply(fd, in->unique, 0, NULL, 0);
            break;
        } else {
            reply(fd, in->unique, -ENOSYS, NULL, 0);
        }
    }
    umount2("/mnt/p15fuse", 0);
    close(fd);
    puts("PHASE15_FUSE_SRV_OK");
    return 0;
}
"#,
    )
    .unwrap();

    // Concurrent client VM binary: creates, writes, truncates, statx-verifies, renames (overwriting),
    // fsyncs, reads dir, unlinks, and signals completion via `done_<id>`.
    std::fs::write(
        &cli_src,
        r#"
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/stat.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

static void die(const char *m, int id, int iter) {
    fprintf(stderr, "FAIL vm%d iter=%d: %s (errno=%d: %s)\n", id, iter, m, errno, strerror(errno));
    exit(1);
}

int main(int argc, char **argv) {
    int id = (argc > 1) ? atoi(argv[1]) : 0;
    for (int i = 0; i < 12; i++) {
        char p_a[96], p_b[96], payload[64], rbuf[64];
        snprintf(p_a, sizeof(p_a), "/mnt/p15fuse/vm%d_a_%d", id, i);
        snprintf(p_b, sizeof(p_b), "/mnt/p15fuse/vm%d_b_%d", id, i);
        snprintf(payload, sizeof(payload), "VM%d_ITER_%02d_PAYLOAD", id, i);
        size_t plen = strlen(payload);

        // Create & write p_a
        int fd = open(p_a, O_CREAT | O_RDWR | O_TRUNC, 0666);
        if (fd < 0) die("open create p_a", id, i);
        if (write(fd, payload, plen) != (ssize_t)plen) die("write p_a", id, i);
        if (fsync(fd) != 0) die("fsync p_a", id, i);

        // Truncate p_a to 8 bytes then verify statx size == 8 (tests cache invalidation!)
        if (ftruncate(fd, 8) != 0) die("ftruncate p_a", id, i);
        struct statx stx;
        if (syscall(__NR_statx, AT_FDCWD, p_a, 0, STATX_SIZE, &stx) != 0) die("statx after trunc", id, i);
        if (stx.stx_size != 8) die("stale statx size after truncate", id, i);

        // Rewrite full payload & verify size via statx
        if (lseek(fd, 0, SEEK_SET) != 0) die("lseek", id, i);
        if (write(fd, payload, plen) != (ssize_t)plen) die("rewrite p_a", id, i);
        close(fd);
        if (syscall(__NR_statx, AT_FDCWD, p_a, 0, STATX_SIZE, &stx) != 0) die("statx after rewrite", id, i);
        if (stx.stx_size != plen) die("stale statx size after rewrite", id, i);

        // Create pre-existing target p_b with different data, then rename p_a -> p_b (overwrite!)
        int fdb = open(p_b, O_CREAT | O_RDWR | O_TRUNC, 0666);
        if (fdb < 0) die("open p_b", id, i);
        if (write(fdb, "OLD", 3) != 3) die("write OLD", id, i);
        close(fdb);

        if (rename(p_a, p_b) != 0) die("rename p_a -> p_b", id, i);
        if (syscall(__NR_statx, AT_FDCWD, p_b, 0, STATX_SIZE, &stx) != 0) die("statx p_b post-rename", id, i);
        if (stx.stx_size != plen) die("stale metadata after rename overwrite", id, i);

        // Read back p_b and verify exact contents
        int rfd = open(p_b, O_RDONLY);
        if (rfd < 0) die("open p_b read", id, i);
        memset(rbuf, 0, sizeof(rbuf));
        if (read(rfd, rbuf, sizeof(rbuf) - 1) != (ssize_t)plen) die("read p_b", id, i);
        close(rfd);
        if (memcmp(rbuf, payload, plen) != 0) die("p_b payload mismatch", id, i);

        // Scan directory via readdir and confirm our renamed file is listed
        DIR *d = opendir("/mnt/p15fuse");
        if (!d) die("opendir", id, i);
        char want[64];
        snprintf(want, sizeof(want), "vm%d_b_%d", id, i);
        int found = 0;
        struct dirent *de;
        while ((de = readdir(d)) != NULL) {
            if (strcmp(de->d_name, want) == 0) found = 1;
        }
        closedir(d);
        if (!found) die("renamed file missing from readdir", id, i);

        // Unlink p_b and verify ENOENT
        if (unlink(p_b) != 0) die("unlink p_b", id, i);
        if (stat(p_b, &(struct stat){0}) == 0 || errno != ENOENT) die("p_b still exists after unlink", id, i);
    }

    char done_p[64];
    snprintf(done_p, sizeof(done_p), "/mnt/p15fuse/done_%d", id);
    int dfd = open(done_p, O_CREAT | O_RDWR, 0666);
    if (dfd >= 0) close(dfd);
    printf("PHASE15_FUSE_CLI_%d_OK\n", id);
    return 0;
}
"#,
    )
    .unwrap();

    compile_c(&srv_src, &srv_bin, &[]);
    compile_c(&cli_src, &cli_bin, &[]);

    let pool = std::sync::Arc::new(WarmVmPool::new(3, 32 * 1024 * 1024).expect("start WarmVmPool"));
    let broker = std::sync::Arc::new(FuseBroker::new());
    let srv_bytes = std::fs::read(&srv_bin).expect("read fuse_srv");
    let cli_bytes = std::fs::read(&cli_bin).expect("read fuse_cli");

    let make_cfg = |name: &str, broker_ref: &std::sync::Arc<FuseBroker>| {
        let mut cfg = SandboxConfig::new(root_dir.clone());
        cfg.initial_cwd = PathBuf::from("/");
        cfg.root_writable = true;
        cfg.ro_binds = vec![MountSpec {
            host_path: PathBuf::from("/nix/store"),
            guest_path: PathBuf::from("/nix/store"),
        }];
        cfg.no_net = true;
        cfg.ram_size = 32 * 1024 * 1024;
        cfg.stdio = StdioMode::Capture;
        cfg.exe_path = Some(format!("/bin/{name}"));
        cfg.timeout = Some(Duration::from_secs(20));
        cfg.fuse_broker = Some(std::sync::Arc::clone(broker_ref));
        cfg
    };

    let srv_cfg = make_cfg("fuse_srv", &broker);
    let pool_srv = std::sync::Arc::clone(&pool);
    let srv_handle = std::thread::spawn(move || {
        let mut vm = pool_srv.acquire_lease(32 * 1024 * 1024)?;
        vm.as_mut().run_elf(
            &srv_bytes,
            &["/bin/fuse_srv".to_string()],
            &["PATH=/bin:/usr/bin".to_string()],
            &srv_cfg,
            NoopPrivilegeRatchet::default(),
        )
    });

    // Wait until FUSE 7.48 mount & INIT complete
    let vfs = {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some((v, _)) = broker.resolve_mount("/mnt/p15fuse") {
                break v;
            }
            assert!(Instant::now() < deadline, "timed out waiting for FUSE mount");
            std::thread::sleep(Duration::from_millis(5));
        }
    };
    let sess = vfs
        .wait_for_session(Duration::from_secs(5))
        .expect("FUSE 7.48 INIT");
    assert_eq!((sess.major, sess.minor), (7, 48));

    // Launch 2 concurrent client VMs against the explicitly shared FUSE 7.48 mount!
    let pool0 = std::sync::Arc::clone(&pool);
    let bytes0 = cli_bytes.clone();
    let cfg0 = make_cfg("fuse_cli", &broker);
    let h0 = std::thread::spawn(move || {
        let mut vm = pool0.acquire_lease(32 * 1024 * 1024)?;
        vm.as_mut().run_elf(
            &bytes0,
            &["/bin/fuse_cli".to_string(), "0".to_string()],
            &["PATH=/bin:/usr/bin".to_string()],
            &cfg0,
            NoopPrivilegeRatchet::default(),
        )
    });

    let pool1 = std::sync::Arc::clone(&pool);
    let cfg1 = make_cfg("fuse_cli", &broker);
    let h1 = std::thread::spawn(move || {
        let mut vm = pool1.acquire_lease(32 * 1024 * 1024)?;
        vm.as_mut().run_elf(
            &cli_bytes,
            &["/bin/fuse_cli".to_string(), "1".to_string()],
            &["PATH=/bin:/usr/bin".to_string()],
            &cfg1,
            NoopPrivilegeRatchet::default(),
        )
    });

    let r0 = h0.join().expect("cli0 join").expect("cli0 run");
    let r1 = h1.join().expect("cli1 join").expect("cli1 run");
    assert_eq!(
        r0.exit_code,
        0,
        "FUSE client VM0 failed (exit={}):\nstdout:\n{}\nstderr:\n{}",
        r0.exit_code,
        String::from_utf8_lossy(&r0.captured_stdout),
        String::from_utf8_lossy(&r0.captured_stderr)
    );
    assert_eq!(
        r1.exit_code,
        0,
        "FUSE client VM1 failed (exit={}):\nstdout:\n{}\nstderr:\n{}",
        r1.exit_code,
        String::from_utf8_lossy(&r1.captured_stdout),
        String::from_utf8_lossy(&r1.captured_stderr)
    );
    assert!(String::from_utf8_lossy(&r0.captured_stdout).contains("PHASE15_FUSE_CLI_0_OK"));
    assert!(String::from_utf8_lossy(&r1.captured_stdout).contains("PHASE15_FUSE_CLI_1_OK"));

    let rsrv = srv_handle.join().expect("srv join").expect("srv run");
    assert_eq!(
        rsrv.exit_code,
        0,
        "FUSE server failed (exit={}):\nstdout:\n{}\nstderr:\n{}",
        rsrv.exit_code,
        String::from_utf8_lossy(&rsrv.captured_stdout),
        String::from_utf8_lossy(&rsrv.captured_stderr)
    );
    assert!(String::from_utf8_lossy(&rsrv.captured_stdout).contains("PHASE15_FUSE_SRV_OK"));
    drop(pool);
    let _ = sock_path;
}

// ============================================================================
// 4. Concurrent 2-VM --allow-vulkan-unsafe (AMD RADV 1002:13c0 + Khronos VVL)
//    STRICTLY AMD iGPU ONLY (NEVER touches NVIDIA GPU; verifies nvidia: 0).
// ============================================================================

fn find_store_path_containing(substr: &str, rel_check: &str) -> Option<PathBuf> {
    let Ok(entries) = std::fs::read_dir("/nix/store") else {
        return None;
    };
    let mut matches: Vec<PathBuf> = entries
        .flatten()
        .filter_map(|e| {
            let s = e.file_name().to_string_lossy().into_owned();
            if s.contains(substr)
                && !s.ends_with(".drv")
                && !s.contains("-apple-darwin")
                && !s.contains("-aarch64-unknown-linux")
            {
                let p = e.path();
                if p.join(rel_check).exists() {
                    return Some(p);
                }
            }
            None
        })
        .collect();
    matches.sort();
    matches.into_iter().next()
}

fn run_vulkan_child(rootfs: &Path, sock: &str, vk_probe: &str, sv_icd: &str, loader_lib: &str) {
    let elf_bytes = std::fs::read(vk_probe).expect("read vk-probe");
    let mut cfg = SandboxConfig::sandbox(rootfs.to_path_buf());
    cfg.root_writable = false;
    cfg.drop_caps = true;
    cfg.seccomp_vmm = true;
    cfg.apply_initial_host_landlock = true;
    cfg.allow_vulkan_unsafe = true;
    cfg.ro_binds = vec![MountSpec {
        host_path: PathBuf::from("/nix/store"),
        guest_path: PathBuf::from("/nix/store"),
    }];
    cfg.ram_size = 128 * 1024 * 1024;
    cfg.stdio = StdioMode::Capture;
    cfg.exe_path = Some(vk_probe.to_string());
    cfg.timeout = Some(Duration::from_secs(20));

    let argv = vec![vk_probe.to_string(), "--fill-buffer".to_string()];
    let envp = vec![
        format!("SV_SOCKET={sock}"),
        format!("VK_ICD_FILENAMES={sv_icd}"),
        format!("VK_DRIVER_FILES={sv_icd}"),
        format!("LD_LIBRARY_PATH={loader_lib}"),
        "HOME=/tmp".to_string(),
    ];
    let rep = run_elf_live(&elf_bytes, &argv, &envp, &cfg)
        .unwrap_or_else(|e| panic!("jailed vk-probe failed: {e}"));
    let stdout = String::from_utf8_lossy(&rep.captured_stdout);
    let stderr = String::from_utf8_lossy(&rep.captured_stderr);
    assert_eq!(
        rep.exit_code,
        0,
        "vk-probe failed (exit={}):\nstdout:\n{stdout}\nstderr:\n{stderr}\ndenied: {}",
        rep.exit_code,
        format_denied(&rep)
    );
    assert!(
        stdout.contains("GPU FILL OK"),
        "missing GPU FILL OK:\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(rep.ratchet.no_new_privs);
    assert!(rep.ratchet.landlock_domains_applied >= 1);
    assert!(rep.ratchet.seccomp_filters_applied >= 1);
    assert!(rep.ratchet.cap_drops_applied >= 1);
}

#[test]
fn test_live_kvm_phase15_concurrent_2vm_vulkan_amd_radv_vvl() {
    const VK_ROOT_ENV: &str = "HYPERCAGE_P15_VK_ROOT";
    const VK_SOCK_ENV: &str = "HYPERCAGE_P15_VK_SOCK";
    const VK_PROBE_ENV: &str = "HYPERCAGE_P15_VK_PROBE";
    const VK_ICD_ENV: &str = "HYPERCAGE_P15_VK_ICD";
    const VK_LOADER_ENV: &str = "HYPERCAGE_P15_VK_LOADER";

    if let (Ok(r), Ok(s), Ok(p), Ok(icd), Ok(ld)) = (
        std::env::var(VK_ROOT_ENV),
        std::env::var(VK_SOCK_ENV),
        std::env::var(VK_PROBE_ENV),
        std::env::var(VK_ICD_ENV),
        std::env::var(VK_LOADER_ENV),
    ) {
        run_vulkan_child(Path::new(&r), &s, &p, &icd, &ld);
        return;
    }

    // Verify AMD iGPU renderD128 exists (vendor 0x1002 = AMD; NEVER touch NVIDIA!).
    let vendor_ok = std::fs::read_to_string("/sys/class/drm/renderD128/device/vendor")
        .map(|s| s.trim() == "0x1002")
        .unwrap_or(false);
    let prefer_or_find = |preferred: &str, substr: &str, rel_check: &str| -> Option<PathBuf> {
        let p = PathBuf::from(preferred);
        if p.join(rel_check).exists() {
            return Some(p);
        }
        find_store_path_containing(substr, rel_check)
    };
    let sv_srv_pkg = prefer_or_find(
        "/nix/store/v5nghd3rwnnq3hgrldmnbn803322w1f6-rust_sv-gpu-server-0.1.0",
        "rust_sv-gpu-server-",
        "bin/sv-gpu-server",
    );
    let vk_probe_pkg = prefer_or_find(
        "/nix/store/0bhjdzk3d60sm4c8z29cy4kamna519vb-rust_vk-probe-0.1.0",
        "rust_vk-probe-",
        "bin/vk-probe",
    );
    let sv_icd_pkg = prefer_or_find(
        "/nix/store/yklh50bcb33lz6xsgldrs7j801fc90c6-sv-icd-0.1.0",
        "-sv-icd-0.",
        "share/vulkan/icd.d/sv_icd.json",
    );
    let loader_pkg = prefer_or_find(
        "/nix/store/i5p83jmafxzw98q980k8qwhdby5yf0i4-vulkan-loader-1.4.350.0",
        "vulkan-loader-",
        "lib/libvulkan.so.1",
    );
    let mesa_pkg = prefer_or_find(
        "/nix/store/svxxdnik6q27kjw1rmsn9x89mwi7xhck-mesa-26.2.0",
        "mesa-26.2",
        "share/vulkan/icd.d/radeon_icd.x86_64.json",
    )
    .or_else(|| find_store_path_containing("-mesa-", "share/vulkan/icd.d/radeon_icd.x86_64.json"));
    let vvl_pkg = prefer_or_find(
        "/nix/store/nr17h12gkx6ida53rkx676bafc797wpm-vulkan-validation-layers-1.4.350.0",
        "vulkan-validation-layers-",
        "share/vulkan/explicit_layer.d/VkLayer_khronos_validation.json",
    );

    if !vendor_ok
        || sv_srv_pkg.is_none()
        || vk_probe_pkg.is_none()
        || sv_icd_pkg.is_none()
        || loader_pkg.is_none()
        || mesa_pkg.is_none()
        || vvl_pkg.is_none()
    {
        eprintln!("SKIP: AMD RADV renderD128 or sv-gpu-server/vk-probe/VVL store paths unavailable");
        return;
    }

    let sv_srv = sv_srv_pkg.unwrap().join("bin/sv-gpu-server");
    let vk_probe = vk_probe_pkg.unwrap().join("bin/vk-probe");
    let sv_icd = sv_icd_pkg.unwrap().join("share/vulkan/icd.d/sv_icd.json");
    let loader_lib = loader_pkg.unwrap().join("lib");
    let mesa = mesa_pkg.unwrap();
    let vvl = vvl_pkg.unwrap();
    let radeon_icd = mesa.join("share/vulkan/icd.d/radeon_icd.x86_64.json");
    let vvl_layer_dir = vvl.join("share/vulkan/explicit_layer.d");

    let tmp = TempDir::new("vk_2vm");
    let rootfs = tmp.path().join("rootfs");
    std::fs::create_dir_all(rootfs.join("tmp")).unwrap();
    std::fs::create_dir_all(rootfs.join("dev/shm")).unwrap();
    let sock_path = tmp.path().join("sv_gpu.sock");

    // Start host sv-gpu-server strictly pinned to AMD iGPU 1002:13c0 + Khronos VVL
    let mut srv = Command::new(&sv_srv)
        .arg("serve")
        .arg("--socket")
        .arg(&sock_path)
        .args(["--clients", "2"])
        .env("SV_SOCKET", &sock_path)
        .env("VK_ICD_FILENAMES", &radeon_icd)
        .env("VK_DRIVER_FILES", &radeon_icd)
        .env("MESA_VK_DEVICE_SELECT", "1002:13c0!")
        .env("VK_LAYER_PATH", &vvl_layer_dir)
        .env("VK_INSTANCE_LAYERS", "VK_LAYER_KHRONOS_validation")
        .env("VK_LOADER_LAYERS_ENABLE", "VK_LAYER_KHRONOS_validation")
        .env(
            "LD_LIBRARY_PATH",
            format!("{}:{}/lib:{}/lib", loader_lib.display(), mesa.display(), vvl.display()),
        )
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn sv-gpu-server");

    let deadline = Instant::now() + Duration::from_secs(5);
    while !sock_path.exists() {
        assert!(Instant::now() < deadline, "sv-gpu-server did not bind socket");
        std::thread::sleep(Duration::from_millis(20));
    }

    // Launch 2 concurrent jailed HyperCage VMs executing vk-probe --fill-buffer!
    let envs = [
        (VK_ROOT_ENV, rootfs.to_str().unwrap()),
        (VK_SOCK_ENV, sock_path.to_str().unwrap()),
        ("SV_SOCKET", sock_path.to_str().unwrap()),
        (VK_PROBE_ENV, vk_probe.to_str().unwrap()),
        (VK_ICD_ENV, sv_icd.to_str().unwrap()),
        (VK_LOADER_ENV, loader_lib.to_str().unwrap()),
    ];
    let c0 = spawn_self_test_child("test_live_kvm_phase15_concurrent_2vm_vulkan_amd_radv_vvl", &envs);
    let c1 = spawn_self_test_child("test_live_kvm_phase15_concurrent_2vm_vulkan_amd_radv_vvl", &envs);

    let o0 = c0.wait_with_output().expect("wait vk vm0");
    let o1 = c1.wait_with_output().expect("wait vk vm1");

    // Verify /proc/<srv_pid>/maps has ZERO nvidia references before stopping server!
    let maps = std::fs::read_to_string(format!("/proc/{}/maps", srv.id())).unwrap_or_default();
    let nvidia_hits = maps
        .lines()
        .filter(|l| l.to_ascii_lowercase().contains("nvidia"))
        .count();

    let _ = srv.kill();
    let srv_out = srv.wait_with_output().expect("reap sv-gpu-server");
    let srv_log = format!(
        "{}\n{}",
        String::from_utf8_lossy(&srv_out.stdout),
        String::from_utf8_lossy(&srv_out.stderr)
    );

    assert_eq!(nvidia_hits, 0, "SAFETY VIOLATION: sv-gpu-server loaded nvidia!");
    assert!(
        !srv_log.contains("Validation Error"),
        "Khronos VVL reported validation errors:\n{srv_log}"
    );
    assert!(
        o0.status.success(),
        "Vulkan VM0 failed:\nstdout:\n{}\nstderr:\n{}\nserver:\n{srv_log}",
        String::from_utf8_lossy(&o0.stdout),
        String::from_utf8_lossy(&o0.stderr)
    );
    assert!(
        o1.status.success(),
        "Vulkan VM1 failed:\nstdout:\n{}\nstderr:\n{}\nserver:\n{srv_log}",
        String::from_utf8_lossy(&o1.stdout),
        String::from_utf8_lossy(&o1.stderr)
    );
}

// ============================================================================
// 5. Phase 15 Mainstream LTP Syscall Conformance Regressions
// ============================================================================

#[test]
fn test_live_kvm_phase15_ltp_syscall_conformance_regressions() {
    let tmp = TempDir::new("ltp_reg");
    let src = tmp.path().join("ltp_reg.c");
    let bin = tmp.path().join("ltp_reg");

    std::fs::write(
        &src,
        r#"
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/openat2.h>
#include <netinet/in.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <unistd.h>

static void die(const char *m) {
    fprintf(stderr, "FAIL: %s (errno=%d: %s)\n", m, errno, strerror(errno));
    exit(1);
}

static volatile int g_siginfo_seen = 0;
static volatile int g_alrm_seen = 0;

static void sigusr1_handler(int sig, siginfo_t *info, void *uctx) {
    (void)uctx;
    if (sig == SIGUSR1 && info && info->si_signo == SIGUSR1) {
        g_siginfo_seen = 1;
    }
}

static void sigalrm_handler(int sig) {
    if (sig == SIGALRM) g_alrm_seen = 1;
}

int main(void) {
    // 1. xattr family (set/get/list/remove + f* + XATTR_CREATE/XATTR_REPLACE/ENODATA/ERANGE)
    int xfd = open("xattr_file", O_CREAT | O_RDWR | O_TRUNC, 0644);
    if (xfd < 0) die("open xattr_file");
    if (setxattr("xattr_file", "user.p15", "val1", 4, XATTR_CREATE) != 0) die("setxattr create");
    if (setxattr("xattr_file", "user.p15", "val2", 4, XATTR_CREATE) == 0 || errno != EEXIST)
        die("setxattr XATTR_CREATE duplicate must fail EEXIST");
    if (fsetxattr(xfd, "user.p15", "val2", 4, XATTR_REPLACE) != 0) die("fsetxattr replace");
    char xbuf[32] = {0};
    if (getxattr("xattr_file", "user.p15", xbuf, 2) >= 0 || errno != ERANGE)
        die("getxattr short buf must fail ERANGE");
    if (fgetxattr(xfd, "user.p15", xbuf, sizeof(xbuf)) != 4 || memcmp(xbuf, "val2", 4) != 0)
        die("fgetxattr value mismatch");
    char lbuf[64] = {0};
    ssize_t lsz = flistxattr(xfd, lbuf, sizeof(lbuf));
    if (lsz < 9 || memcmp(lbuf, "user.p15\0", 9) != 0) die("flistxattr");
    if (removexattr("xattr_file", "user.p15") != 0) die("removexattr");
    if (getxattr("xattr_file", "user.p15", xbuf, sizeof(xbuf)) >= 0 || errno != ENODATA)
        die("getxattr after remove must fail ENODATA");
    close(xfd);

    // 2. Pure-safe splice/tee pipe transfer + SPLICE_F_NONBLOCK EAGAIN on empty pipe
    int pa[2], pb[2];
    if (pipe(pa) != 0 || pipe(pb) != 0) die("pipes");
    if (splice(pa[0], NULL, pb[1], NULL, 4, SPLICE_F_NONBLOCK) >= 0 || errno != EAGAIN)
        die("nonblocking splice on empty pipe must fail EAGAIN");
    if (write(pa[1], "SPLT", 4) != 4) die("write splice pipe");
    if (tee(pa[0], pb[1], 4, SPLICE_F_NONBLOCK) != 4) die("tee pipe->pipe");
    char tbuf[8] = {0};
    if (read(pb[0], tbuf, 4) != 4 || memcmp(tbuf, "SPLT", 4) != 0) die("read tee result");
    if (splice(pa[0], NULL, pb[1], NULL, 4, SPLICE_F_NONBLOCK) != 4) die("splice pipe->pipe");
    memset(tbuf, 0, sizeof(tbuf));
    if (read(pb[0], tbuf, 4) != 4 || memcmp(tbuf, "SPLT", 4) != 0) die("read splice result");
    close(pa[0]); close(pa[1]); close(pb[0]); close(pb[1]);

    // 3. SA_RESETHAND preserving SA_SIGINFO (sigaction01)
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = sigusr1_handler;
    sa.sa_flags = SA_SIGINFO | SA_RESETHAND;
    if (sigaction(SIGUSR1, &sa, NULL) != 0) die("sigaction SIGUSR1");
    raise(SIGUSR1);
    if (!g_siginfo_seen) die("SA_RESETHAND did not preserve SA_SIGINFO");

    // 4. pause + setitimer/getitimer + alarm
    struct sigaction al;
    memset(&al, 0, sizeof(al));
    al.sa_handler = sigalrm_handler;
    if (sigaction(SIGALRM, &al, NULL) != 0) die("sigaction SIGALRM");
    struct itimerval itv = { {0, 0}, {0, 20000} }; // 20ms
    if (setitimer(ITIMER_REAL, &itv, NULL) != 0) die("setitimer");
    struct itimerval cur;
    if (getitimer(ITIMER_REAL, &cur) != 0) die("getitimer");
    if (pause() != -1 || errno != EINTR || !g_alrm_seen) die("pause interrupted by SIGALRM");

    // 5. getpriority/setpriority + sched_setaffinity + SCHED_DEADLINE
    errno = 0;
    int prio = getpriority(PRIO_PROCESS, 0);
    if (errno != 0 || prio < -20 || prio > 19) die("getpriority");
    cpu_set_t cpus;
    CPU_ZERO(&cpus);
    CPU_SET(0, &cpus);
    if (sched_setaffinity(0, sizeof(cpus), &cpus) != 0) die("sched_setaffinity");
    if (sched_get_priority_min(6 /* SCHED_DEADLINE */) != 0) die("SCHED_DEADLINE min");
    if (sched_get_priority_max(6 /* SCHED_DEADLINE */) != 0) die("SCHED_DEADLINE max");

    // 6. pwrite64 on O_APPEND preserves file offset (pwrite04)
    int afd = open("append.dat", O_CREAT | O_RDWR | O_TRUNC | O_APPEND, 0644);
    if (afd < 0) die("open append.dat");
    if (write(afd, "ABCD", 4) != 4) die("write ABCD");
    if (lseek(afd, 1, SEEK_SET) != 1) die("lseek 1");
    if (pwrite(afd, "EF", 2, 0) != 2) die("pwrite on O_APPEND");
    if (lseek(afd, 0, SEEK_CUR) != 1) die("pwrite modified offset on O_APPEND");
    close(afd);

    // 7. msync over unmapped gap returns ENOMEM (msync03)
    size_t pgsz = (size_t)sysconf(_SC_PAGESIZE);
    char *m = mmap(NULL, pgsz * 3, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (m == MAP_FAILED) die("mmap 3 pages");
    if (munmap(m + pgsz, pgsz) != 0) die("munmap middle page");
    if (msync(m, pgsz * 3, MS_SYNC) == 0 || errno != ENOMEM) die("msync gap must fail ENOMEM");
    munmap(m, pgsz);
    munmap(m + 2 * pgsz, pgsz);

    // 8. epoll_ctl on memfd -> EPERM (epoll_ctl06) + cross-fork epoll_wait pipe wakeup (epoll_wait15)
    int ep = epoll_create1(0);
    int mfd = (int)syscall(__NR_memfd_create, "p15mfd", 0);
    if (ep < 0 || mfd < 0) die("epoll_create1/memfd");
    struct epoll_event ev = { .events = EPOLLIN, .data.fd = mfd };
    if (epoll_ctl(ep, EPOLL_CTL_ADD, mfd, &ev) == 0 || errno != EPERM)
        die("epoll_ctl ADD memfd must fail EPERM");
    close(mfd);
    close(ep);

    int ep_pipe[2];
    if (pipe(ep_pipe) != 0) die("ep_pipe");
    pid_t kids[4];
    for (int i = 0; i < 4; i++) {
        pid_t pid = fork();
        if (pid < 0) die("fork epoll child");
        if (pid == 0) {
            int cep = epoll_create1(0);
            struct epoll_event cev = { .events = EPOLLIN, .data.u32 = (uint32_t)i };
            if (epoll_ctl(cep, EPOLL_CTL_ADD, ep_pipe[0], &cev) != 0) _exit(2);
            struct epoll_event out;
            int n = epoll_wait(cep, &out, 1, 2000);
            _exit((n == 1 && (out.events & EPOLLIN)) ? 0 : 3);
        }
        kids[i] = pid;
    }
    usleep(30000);
    if (write(ep_pipe[1], "W", 1) != 1) die("write ep_pipe");
    for (int i = 0; i < 4; i++) {
        int st = 0;
        if (waitpid(kids[i], &st, 0) != kids[i] || !WIFEXITED(st) || WEXITSTATUS(st) != 0)
            die("cross-fork epoll_wait child did not wake");
    }
    close(ep_pipe[0]); close(ep_pipe[1]);

    // 9. F_SETLEASE/F_GETLEASE + F_SETOWN/F_GETOWN + openat2 RESOLVE_NO_MAGICLINKS
    int lfd = open("lease.dat", O_CREAT | O_RDWR | O_TRUNC, 0644);
    if (lfd < 0) die("open lease.dat");
    if (fcntl(lfd, F_SETLEASE, F_WRLCK) != 0) die("F_SETLEASE");
    if (fcntl(lfd, F_GETLEASE) != F_WRLCK) die("F_GETLEASE");
    if (fcntl(lfd, F_SETLEASE, F_UNLCK) != 0) die("F_SETLEASE unlock");
    if (fcntl(lfd, F_SETOWN, getpid()) != 0) die("F_SETOWN");
    if (fcntl(lfd, F_GETOWN) != getpid()) die("F_GETOWN");

    char proc_fd[64];
    snprintf(proc_fd, sizeof(proc_fd), "/proc/self/fd/%d", lfd);
    struct open_how how;
    memset(&how, 0, sizeof(how));
    how.flags = O_RDONLY;
    how.resolve = RESOLVE_NO_MAGICLINKS;
    if (syscall(__NR_openat2, AT_FDCWD, proc_fd, &how, sizeof(how)) >= 0 || errno != ELOOP)
        die("openat2 RESOLVE_NO_MAGICLINKS must fail ELOOP");
    close(lfd);

    // 10. Socket conformance (UDP accept EOPNOTSUPP, invalid type EINVAL, O_NONBLOCK, 0.0.0.0 connect)
    if (socket(AF_INET, 999, 0) >= 0 || errno != EINVAL) die("socket invalid type EINVAL");
    int udp = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    if (udp < 0) die("socket udp");
    if ((fcntl(udp, F_GETFL) & O_NONBLOCK) == 0) die("SOCK_NONBLOCK not preserved in F_GETFL");
    if (accept(udp, NULL, NULL) >= 0 || errno != EOPNOTSUPP) die("UDP accept EOPNOTSUPP");
    socklen_t neg_len = (socklen_t)-1;
    struct sockaddr_in tmp_sa;
    if (getsockname(udp, (struct sockaddr *)&tmp_sa, &neg_len) == 0 || errno != EINVAL)
        die("getsockname negative addrlen EINVAL");
    close(udp);

    puts("PHASE15_LTP_REGRESSIONS_OK");
    return 0;
}
"#,
    )
    .unwrap();
    compile_c(&src, &bin, &[]);

    let elf_bytes = std::fs::read(&bin).unwrap();
    let mut cfg = SandboxConfig::transparent();
    cfg.initial_cwd = tmp.path().to_path_buf();
    cfg.no_net = false;
    cfg.virt_net = Some(VirtNetContext::default_isolated());
    cfg.ram_size = 96 * 1024 * 1024;
    cfg.stdio = StdioMode::Capture;
    cfg.timeout = Some(Duration::from_secs(20));

    let argv = vec![bin.to_string_lossy().into_owned()];
    let envp = vec!["PATH=/bin:/usr/bin".to_string()];
    let rep = run_elf_with_ratchet(&elf_bytes, &argv, &envp, &cfg, NoopPrivilegeRatchet::default())
        .expect("ltp regression live run");
    let stdout = String::from_utf8_lossy(&rep.captured_stdout);
    let stderr = String::from_utf8_lossy(&rep.captured_stderr);
    assert_eq!(
        rep.exit_code,
        0,
        "ltp regressions failed (exit={}):\nstdout:\n{stdout}\nstderr:\n{stderr}\ndenied: {}",
        rep.exit_code,
        format_denied(&rep)
    );
    assert!(
        stdout.contains("PHASE15_LTP_REGRESSIONS_OK"),
        "missing ltp regressions marker:\n{stdout}\n{stderr}"
    );
}
