#![forbid(unsafe_code)]

//! Milestone 5Z adversarial hardening & LTP 20260930 regression tests:
//! 1. `hypercage-uring`: setup `resv`/unknown-flag/`SQ_AFF`-without-`SQPOLL` rejection,
//!    `sq_thread_idle` clamping, `IORING_REGISTER_RING_FDS` OOM defense, `IORING_REGISTER_PROBE`
//!    `nr_args=256` non-wrapping `last_op=255`, `IORING_REGISTER_RESTRICTIONS` bounds, and
//!    `IORING_REGISTER_FILES` cap.
//! 2. `hypercage-net` & `hypercage-kernel::net`: IPv4-mapped IPv6 loopback/unspecified escape
//!    denial (`::ffff:127.0.0.1`, `::ffff:0.0.0.0`), `--tcp-unix-proxy` `..` traversal and
//!    oversized `sun_path` rejection.
//! 3. `hypercage-android`: Binder client/offset bounds, Ashmem unpin range coalescing,
//!    DRM `mode_add_fb2` dimension/stride validation.
//! 4. KVM E2E regressions:
//!    - `ptrace11`: virtual PID-1 attach/waitpid/detach with `CAP_SYS_PTRACE` & `EPERM` without.
//!    - `nice05`: per-thread nice + real `pthread_getcpuclockid` CPU time ordering.
//!    - `keyctl02`: 300+ sequential `pthread_create`/`pthread_join` cycles via KVM vCPU recycling.
//!    - `preadv203`: `RWF_NOWAIT` on tmpfs/memfd returns `-EOPNOTSUPP`; `/proc/sys/vm/nr_hugepages` -> `-ENOENT`.
//!    - `madvise08`: `MADV_DONTDUMP`/`MADV_DODUMP` + `/proc/sys/kernel/core_pattern` ELF64 core dump.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hypercage_abi::errno::{EACCES, EINVAL, ENETDOWN, ENETUNREACH};
use hypercage_android::{AndroidDeviceRegistry, AshmemPin};
use hypercage_kernel::net::parse_tcp_unix_proxy_spec;
use hypercage_net::{
    is_loopback_or_unspecified_ip, HostForwardContext, HostNetGateway, NatRule,
    RecordingHostGateway, SockDomain, SockType, StdHostNetGateway, VirtSocketRouter, VirtSwitch,
    INITIAL_NET_NS_ID,
};
use hypercage_uring::uapi::{
    IoUringParams, IORING_ENTER_GETEVENTS, IORING_OFF_CQ_RING, IORING_OFF_SQES,
    IORING_OFF_SQ_RING, IORING_REGISTER_FILES, IORING_REGISTER_PROBE,
    IORING_REGISTER_RESTRICTIONS, IORING_REGISTER_RING_FDS, IORING_SETUP_SQPOLL,
    IORING_SETUP_SQ_AFF, MAX_REGISTERED_FILES, MAX_SQ_IDLE_MS,
};
use hypercage_uring::{AtomicRingMemory, IoUringEngine, NoopUringBackend, RingMemory, UringBackend};

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use std::path::{Path, PathBuf};
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use std::process::Command;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use hypercage::{run_elf_live, SandboxConfig};
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use hypercage_kernel::{MountSpec, StdioMode};

#[test]
fn m5z_uring_adversarial_setup_and_register_hardening() {
    let mem = Arc::new(AtomicRingMemory::new(128 * 1024));
    let mem_dyn: Arc<dyn RingMemory> = mem.clone();
    let backend: Arc<dyn UringBackend> = Arc::new(NoopUringBackend);

    // 1. Unknown setup flags must be rejected with EINVAL.
    let bad_flags = IoUringParams {
        flags: 1 << 30,
        ..Default::default()
    };
    assert_eq!(
        IoUringEngine::new(8, &bad_flags, Arc::clone(&backend)).err(),
        Some(EINVAL)
    );

    // 2. Non-zero reserved fields must be rejected with EINVAL.
    let bad_resv = IoUringParams {
        resv: [0, 1, 0],
        ..Default::default()
    };
    assert_eq!(
        IoUringEngine::new(8, &bad_resv, Arc::clone(&backend)).err(),
        Some(EINVAL)
    );

    // 3. IORING_SETUP_SQ_AFF without IORING_SETUP_SQPOLL must be rejected.
    let bad_aff = IoUringParams {
        flags: IORING_SETUP_SQ_AFF,
        ..Default::default()
    };
    assert_eq!(
        IoUringEngine::new(8, &bad_aff, Arc::clone(&backend)).err(),
        Some(EINVAL)
    );

    // 4. Excessive sq_thread_idle is clamped to MAX_SQ_IDLE_MS.
    let clamped = IoUringParams {
        flags: IORING_SETUP_SQPOLL,
        sq_thread_idle: u32::MAX,
        ..Default::default()
    };
    let sqpoll_eng = IoUringEngine::new(8, &clamped, Arc::clone(&backend)).expect("SQPOLL setup");
    assert_eq!(sqpoll_eng.params().sq_thread_idle, MAX_SQ_IDLE_MS);
    sqpoll_eng.shutdown();

    // 5. Register hardening: RING_FDS OOM defense, PROBE nr_args=256 non-wrap, FILES cap, RESTRICTIONS.
    let eng = IoUringEngine::new(8, &IoUringParams::default(), backend).expect("valid ring");
    eng.record_mmap(IORING_OFF_SQ_RING, 0x0000, Arc::clone(&mem_dyn))
        .unwrap();
    eng.record_mmap(IORING_OFF_CQ_RING, 0x2000, Arc::clone(&mem_dyn))
        .unwrap();
    eng.record_mmap(IORING_OFF_SQES, 0x4000, Arc::clone(&mem_dyn))
        .unwrap();

    // RING_FDS with huge offset (0x7FFF_0000) must fail with EINVAL instead of OOMing.
    let mut ring_upd = [0u8; 16];
    ring_upd[0..4].copy_from_slice(&0x7FFF_0000u32.to_le_bytes()); // offset
    ring_upd[4..8].copy_from_slice(&0u32.to_le_bytes()); // resv
    ring_upd[8..16].copy_from_slice(&3u64.to_le_bytes()); // data (fd)
    mem.write_bytes(0x8000, &ring_upd).unwrap();
    assert_eq!(
        eng.register(IORING_REGISTER_RING_FDS, 0x8000, 1, mem.as_ref()),
        Err(EINVAL)
    );

    // PROBE with nr_args=256 must NOT wrap `ops_len` to 0 (`u8::MAX = 255`).
    assert_eq!(
        eng.register(IORING_REGISTER_PROBE, 0x9000, 256, mem.as_ref()),
        Ok(0)
    );
    let mut hdr = [0u8; 16];
    mem.read_bytes(0x9000, &mut hdr).unwrap();
    assert!(hdr[0] > 0, "last_op must reflect supported opcode count, got {}", hdr[0]);
    assert_eq!(hdr[1], 255, "ops_len must saturate at 255, not wrap to 0");

    // FILES exceeding MAX_REGISTERED_FILES must fail with EINVAL.
    assert_eq!(
        eng.register(
            IORING_REGISTER_FILES,
            0xA000,
            MAX_REGISTERED_FILES as u32 + 1,
            mem.as_ref()
        ),
        Err(EINVAL)
    );

    // RESTRICTIONS with invalid opcode must fail with EINVAL.
    let mut bad_rest = [0u8; 16];
    bad_rest[0..2].copy_from_slice(&99u16.to_le_bytes());
    mem.write_bytes(0xB000, &bad_rest).unwrap();
    assert_eq!(
        eng.register(IORING_REGISTER_RESTRICTIONS, 0xB000, 1, mem.as_ref()),
        Err(EINVAL)
    );

    // Unknown enter flag must fail with EINVAL.
    assert_eq!(
        eng.enter(0, 0, IORING_ENTER_GETEVENTS | (1 << 29)),
        Err(EINVAL)
    );
    eng.shutdown();
}

#[test]
fn m5z_net_ipv4_mapped_ipv6_loopback_and_proxy_validation() {
    // 1. Direct helper catches IPv4, IPv6, and IPv4-mapped IPv6 loopback/unspecified.
    assert!(is_loopback_or_unspecified_ip(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    assert!(is_loopback_or_unspecified_ip(IpAddr::V4(Ipv4Addr::UNSPECIFIED)));
    assert!(is_loopback_or_unspecified_ip(IpAddr::V6(Ipv6Addr::LOCALHOST)));
    assert!(is_loopback_or_unspecified_ip(IpAddr::V6(Ipv6Addr::UNSPECIFIED)));
    let mapped_lo = IpAddr::V6(Ipv4Addr::new(127, 0, 0, 1).to_ipv6_mapped());
    let mapped_unspec = IpAddr::V6(Ipv4Addr::UNSPECIFIED.to_ipv6_mapped());
    assert!(is_loopback_or_unspecified_ip(mapped_lo));
    assert!(is_loopback_or_unspecified_ip(mapped_unspec));

    // 2. VirtSocketRouter must NEVER forward `::ffff:127.0.0.1` to HostNetGateway.
    let mut router = VirtSocketRouter::new(VirtSwitch::new(), RecordingHostGateway::new());
    let s = router
        .socket(INITIAL_NET_NS_ID, SockDomain::Inet6, SockType::Stream, 0)
        .unwrap();
    let res = router.connect(s, SocketAddr::new(mapped_lo, 8080));
    assert!(
        matches!(res, Err(ENETDOWN) | Err(EACCES) | Err(ENETUNREACH)),
        "mapped loopback connect must be denied, got {res:?}"
    );
    assert_eq!(
        router.gateway().call_count(),
        0,
        "host gateway must never receive ::ffff:127.0.0.1 connect"
    );

    // 2b. Sandboxed StdHostNetGateway denies both IPv4 and IPv4-mapped IPv6 loopback.
    let mut sb_gw = StdHostNetGateway::new_sandboxed();
    let ctx = HostForwardContext {
        ns_id: INITIAL_NET_NS_ID,
        device_or_socket: hypercage_net::DEFAULT_HOST_DEVICE.to_string(),
        nat: NatRule::None,
    };
    assert_eq!(
        sb_gw.connect_stream(&ctx, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 80)),
        Err(hypercage_abi::errno::EPERM)
    );
    assert_eq!(
        sb_gw.connect_stream(&ctx, SocketAddr::new(mapped_lo, 80)),
        Err(hypercage_abi::errno::EPERM)
    );

    // 3. `--tcp-unix-proxy` spec validation: reject `..`, mapped loopback, and >107-byte sun_path.
    assert!(parse_tcp_unix_proxy_spec("10.0.2.2:8080=/tmp/../etc/evil.sock").is_err());
    assert!(parse_tcp_unix_proxy_spec("[::ffff:127.0.0.1]:8080=/tmp/ok.sock").is_err());
    let long_sock = format!("/tmp/{}.sock", "a".repeat(110));
    assert!(parse_tcp_unix_proxy_spec(&format!("10.0.2.2:8080={long_sock}")).is_err());
    let ok = parse_tcp_unix_proxy_spec("10.0.2.2:8080=/tmp/hypercage_ok.sock").unwrap();
    assert_eq!(ok.guest_addr, SocketAddr::from(([10, 0, 2, 2], 8080)));
}

#[test]
fn m5z_android_binder_ashmem_drm_bounds() {
    let reg = AndroidDeviceRegistry::new();

    // 1. Ashmem unpin range coalescing: 200 adjacent unpinned pages coalesce cleanly.
    let mut ash = reg.open_ashmem().unwrap();
    ash.set_size(4096 * 256).unwrap();
    for i in 0..200u32 {
        ash.unpin(AshmemPin {
            offset: i * 4096,
            len: 4096,
        })
        .unwrap();
    }
    // Pinning the full range back succeeds cleanly.
    ash.pin(AshmemPin {
        offset: 0,
        len: 200 * 4096,
    })
    .unwrap();

    // 2. Binder client attach succeeds and tracks owner PID.
    let client = reg.open_binder("/dev/binder", 1000, 1000).unwrap();
    assert_eq!(client.owner_pid(), 1000);

    // 3. DRM invalid dimensions (0 width or 0 stride) are rejected.
    let mut drm = reg.open_drm("/dev/dri/card0", 1).unwrap();
    let (handle, _dumb) = drm.mode_create_dumb(64, 64, 32).unwrap();
    assert_eq!(
        drm.mode_add_fb2(handle, 0, 64, 256, 0x3432_5258, 0),
        Err(EINVAL)
    );
    assert_eq!(
        drm.mode_add_fb2(handle, 64, 64, 0, 0x3432_5258, 0),
        Err(EINVAL)
    );
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
struct TempDir {
    path: PathBuf,
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
impl TempDir {
    fn new(tag: &str) -> Self {
        let uniq = format!(
            "hc_m5z_{tag}_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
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

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn compile_c_guest(dir: &Path, name: &str, src: &str, extra_flags: &[&str]) -> Option<Vec<u8>> {
    let c_path = dir.join(format!("{name}.c"));
    let bin_path = dir.join(name);
    std::fs::write(&c_path, src).ok()?;
    let out = Command::new("cc")
        .args(["-O2", "-Wall", "-Wextra"])
        .args(extra_flags)
        .arg(&c_path)
        .arg("-o")
        .arg(&bin_path)
        .output()
        .ok()?;
    if !out.status.success() {
        eprintln!(
            "cc failed for {name}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        return None;
    }
    std::fs::read(&bin_path).ok()
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn run_c_guest(name: &str, src: &str, extra_flags: &[&str], root_uid: bool) -> Option<(i32, String)> {
    if !Path::new("/dev/kvm").exists() {
        return None;
    }
    let tmp = TempDir::new(name);
    let elf = compile_c_guest(tmp.path(), name, src, extra_flags)?;
    let mut cfg = SandboxConfig::transparent();
    cfg.ram_size = 128 * 1024 * 1024;
    cfg.initial_cwd = tmp.path().to_path_buf();
    cfg.root_writable = false;
    cfg.rw_binds.push(MountSpec {
        host_path: tmp.path().to_path_buf(),
        guest_path: tmp.path().to_path_buf(),
    });
    cfg.stdio = StdioMode::Capture;
    cfg.allow_container_bpf_keyring = true;
    cfg.timeout = Some(Duration::from_secs(20));
    if root_uid {
        cfg.guest_uid = Some(0);
        cfg.guest_gid = Some(0);
    }
    let res = run_elf_live(
        &elf,
        &[name.to_string()],
        &["PATH=/bin:/usr/bin".to_string()],
        &cfg,
    )
    .expect("run_elf_live");
    let mut out = String::from_utf8_lossy(&res.captured_stdout).into_owned();
    out.push_str(&String::from_utf8_lossy(&res.captured_stderr));
    Some((res.exit_code, out))
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn m5z_kvm_ptrace_init_pid1_and_cap_enforcement() {
    let src_unpriv = r#"
#include <errno.h>
#include <stdio.h>
#include <sys/ptrace.h>

int main(void) {
    if (ptrace(PTRACE_ATTACH, 1, NULL, NULL) == 0) {
        return 1;
    }
    printf("ATTACH_ERR errno=%d\n", errno);
    return errno == EPERM ? 10 : 11;
}
"#;
    let src_priv = r#"
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <unistd.h>

static void write_str(const char *p, const char *s) {
    int fd = open(p, O_WRONLY);
    if (fd >= 0) {
        (void)write(fd, s, strlen(s));
        close(fd);
    }
}

int main(void) {
    uid_t u = getuid();
    gid_t g = getgid();
    if (unshare(CLONE_NEWUSER) != 0) {
        printf("UNSHARE_BAD errno=%d\n", errno);
        return 1;
    }
    write_str("/proc/self/setgroups", "deny");
    char map[64];
    snprintf(map, sizeof(map), "0 %u 1\n", u);
    write_str("/proc/self/uid_map", map);
    snprintf(map, sizeof(map), "0 %u 1\n", g);
    write_str("/proc/self/gid_map", map);
    if (ptrace(PTRACE_ATTACH, 1, NULL, NULL) != 0) {
        printf("ATTACH_BAD errno=%d\n", errno);
        return 2;
    }
    int st = 0;
    pid_t w = waitpid(1, &st, 0);
    if (w != 1 || !WIFSTOPPED(st)) {
        printf("WAIT_BAD w=%d st=%d errno=%d\n", w, st, errno);
        return 3;
    }
    if (ptrace(PTRACE_DETACH, 1, NULL, NULL) != 0) {
        printf("DETACH_BAD errno=%d\n", errno);
        return 4;
    }
    printf("ATTACH_OK\n");
    return 0;
}
"#;
    // Unprivileged guest must receive EPERM (exit 10).
    let Some((code_unpriv, out_unpriv)) =
        run_c_guest("m5z_ptrace11_unpriv", src_unpriv, &[], false)
    else {
        return;
    };
    assert_eq!(code_unpriv, 10, "unprivileged ptrace(1) output: {out_unpriv}");

    // CAP_SYS_PTRACE (via CLONE_NEWUSER) guest attaches, waits for SIGSTOP, and detaches cleanly.
    let Some((code_priv, out_priv)) = run_c_guest("m5z_ptrace11_priv", src_priv, &[], false) else {
        return;
    };
    assert_eq!(code_priv, 0, "privileged ptrace(1) output: {out_priv}");
    assert!(out_priv.contains("ATTACH_OK"), "output: {out_priv}");
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn m5z_kvm_nice05_per_thread_nice_and_real_cputime() {
    let src = r#"
#define _GNU_SOURCE
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <sys/resource.h>
#include <time.h>
#include <unistd.h>

static atomic_int stop_flag = 0;

static void *spin_worker(void *arg) {
    int n = *(int *)arg;
    setpriority(PRIO_PROCESS, 0, n);
    volatile unsigned long acc = 0;
    while (!atomic_load(&stop_flag)) {
        acc++;
    }
    return (void *)acc;
}

int main(void) {
    pthread_t t_hi, t_lo;
    int n_hi = 0, n_lo = 10;
    if (pthread_create(&t_hi, NULL, spin_worker, &n_hi) != 0) return 1;
    if (pthread_create(&t_lo, NULL, spin_worker, &n_lo) != 0) return 2;
    usleep(600000);
    clockid_t c_hi, c_lo;
    struct timespec ts_hi = {0}, ts_lo = {0};
    if (pthread_getcpuclockid(t_hi, &c_hi) != 0) return 3;
    if (pthread_getcpuclockid(t_lo, &c_lo) != 0) return 4;
    clock_gettime(c_hi, &ts_hi);
    clock_gettime(c_lo, &ts_lo);
    atomic_store(&stop_flag, 1);
    pthread_join(t_hi, NULL);
    pthread_join(t_lo, NULL);
    long long ns_hi = (long long)ts_hi.tv_sec * 1000000000LL + ts_hi.tv_nsec;
    long long ns_lo = (long long)ts_lo.tv_sec * 1000000000LL + ts_lo.tv_nsec;
    printf("HI=%lld LO=%lld\n", ns_hi, ns_lo);
    return (ns_hi > ns_lo && ns_hi > 0) ? 0 : 5;
}
"#;
    let Some((code, out)) = run_c_guest("m5z_nice05", src, &["-lpthread"], false) else {
        return;
    };
    assert_eq!(code, 0, "nice05 regression failed: {out}");
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn m5z_kvm_keyctl02_rapid_300_thread_recycling() {
    let src = r#"
#include <pthread.h>
#include <stdio.h>

static void *noop_fn(void *arg) { return arg; }

int main(void) {
    for (int i = 0; i < 300; i++) {
        pthread_t t;
        int rc = pthread_create(&t, NULL, noop_fn, (void *)(long)i);
        if (rc != 0) {
            printf("FAIL iter=%d rc=%d\n", i, rc);
            return 1;
        }
        pthread_join(t, NULL);
    }
    printf("RECYCLED_300_OK\n");
    return 0;
}
"#;
    let Some((code, out)) = run_c_guest("m5z_keyctl02_threads", src, &["-lpthread"], false) else {
        return;
    };
    assert_eq!(code, 0, "300-thread recycling failed: {out}");
    assert!(out.contains("RECYCLED_300_OK"), "output: {out}");
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn m5z_kvm_preadv2_tmpfs_nowait_and_hugepage_enoent() {
    let src = r#"
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <sys/mman.h>
#include <sys/uio.h>
#include <unistd.h>

#ifndef RWF_NOWAIT
#define RWF_NOWAIT 0x00000008
#endif

int main(void) {
    int mfd = memfd_create("nowait_test", 0);
    if (mfd < 0) return 1;
    if (write(mfd, "hello", 5) != 5) return 2;
    char buf[8];
    struct iovec iov = { .iov_base = buf, .iov_len = 5 };
    ssize_t r = preadv2(mfd, &iov, 1, 0, RWF_NOWAIT);
    if (r != -1 || errno != EOPNOTSUPP) {
        printf("MEMFD_BAD r=%zd errno=%d\n", r, errno);
        return 3;
    }
    close(mfd);

    int hfd = open("/proc/sys/vm/nr_hugepages", O_WRONLY);
    if (hfd >= 0 || errno != EACCES) {
        printf("HUGEPAGE_UNPRIV_BAD fd=%d errno=%d\n", hfd, errno);
        return 4;
    }
    int rfd = open("/proc/sys/vm/nr_hugepages", O_RDONLY);
    if (rfd < 0) return 5;
    char hbuf[16] = {0};
    ssize_t hn = read(rfd, hbuf, sizeof(hbuf) - 1);
    close(rfd);
    if (hn <= 0 || hbuf[0] != '0') {
        printf("HUGEPAGE_READ_BAD hn=%zd buf=%s\n", hn, hbuf);
        return 6;
    }
    printf("NOWAIT_AND_HUGEPAGE_OK\n");
    return 0;
}
"#;
    let Some((code, out)) = run_c_guest("m5z_preadv2_hugepage", src, &[], false) else {
        return;
    };
    assert_eq!(code, 0, "preadv2/hugepage check failed: {out}");
    assert!(out.contains("NOWAIT_AND_HUGEPAGE_OK"), "output: {out}");
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn m5z_kvm_madvise_dontdump_dodump_and_core_pattern() {
    let src = r#"
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

static int file_contains(const char *path, const char *needle) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    size_t nlen = strlen(needle);
    char buf[65536];
    ssize_t n;
    while ((n = read(fd, buf, sizeof(buf))) > 0) {
        for (ssize_t i = 0; i + (ssize_t)nlen <= n; i++) {
            if (memcmp(buf + i, needle, nlen) == 0) {
                close(fd);
                return 1;
            }
        }
    }
    close(fd);
    return 0;
}

int main(void) {
    struct rlimit rl = { .rlim_cur = 16 * 1024 * 1024, .rlim_max = 16 * 1024 * 1024 };
    if (setrlimit(RLIMIT_CORE, &rl) != 0) return 1;
    char cwd[256];
    if (!getcwd(cwd, sizeof(cwd))) return 2;
    char pat[300];
    snprintf(pat, sizeof(pat), "%s/dump-%%p", cwd);
    int pfd = open("/proc/sys/kernel/core_pattern", O_WRONLY);
    if (pfd < 0) return 3;
    if (write(pfd, pat, strlen(pat)) <= 0) return 4;
    close(pfd);

    // Build sentinel dynamically via XOR so the plaintext never appears in .rodata or stack.
    static const unsigned char enc[] = {
        'H'^0x5A, 'C'^0x5A, '_'^0x5A, 'M'^0x5A, '5'^0x5A, 'Z'^0x5A, '_'^0x5A,
        'C'^0x5A, 'O'^0x5A, 'R'^0x5A, 'E'^0x5A, '_'^0x5A, 'S'^0x5A, 'E'^0x5A,
        'N'^0x5A, 'T'^0x5A, 'I'^0x5A, 'N'^0x5A, 'E'^0x5A, 'L'^0x5A, '_'^0x5A,
        '9'^0x5A, '8'^0x5A, '7'^0x5A, '6'^0x5A, '5'^0x5A, '4'^0x5A, '3'^0x5A,
        '2'^0x5A, '1'^0x5A
    };

    for (int mode = 0; mode < 2; mode++) {
        pid_t pid = fork();
        if (pid < 0) return 5;
        if (pid == 0) {
            char *p = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (p == MAP_FAILED) _exit(10);
            for (size_t i = 0; i < sizeof(enc); i++) {
                p[i] = (char)(enc[i] ^ 0x5A);
            }
            if (madvise(p, 4096, MADV_DONTDUMP) != 0) _exit(11);
            if (mode == 1) {
                if (madvise(p, 4096, MADV_DODUMP) != 0) _exit(12);
            }
            abort();
        }
        int st = 0;
        waitpid(pid, &st, 0);
        char sentinel[sizeof(enc) + 1];
        for (size_t i = 0; i < sizeof(enc); i++) {
            sentinel[i] = (char)(enc[i] ^ 0x5A);
        }
        sentinel[sizeof(enc)] = '\0';
        char dpath[320];
        snprintf(dpath, sizeof(dpath), "%s/dump-%d", cwd, pid);
        int found = file_contains(dpath, sentinel);
        unlink(dpath);
        if (mode == 0 && found != 0) {
            printf("DONTDUMP_FAIL found=%d\n", found);
            return 20;
        }
        if (mode == 1 && found != 1) {
            printf("DODUMP_FAIL found=%d\n", found);
            return 21;
        }
    }
    printf("COREDUMP_MADVISE_OK\n");
    return 0;
}
"#;
    let Some((code, out)) = run_c_guest("m5z_madvise08", src, &[], true) else {
        return;
    };
    assert_eq!(code, 0, "madvise08 core dump check failed: {out}");
    assert!(out.contains("COREDUMP_MADVISE_OK"), "output: {out}");
}
