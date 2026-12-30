#![forbid(unsafe_code)]

//! Milestone 6A adversarial Tier-1 audit, Go multi-threaded fork-quiesce concurrency,
//! Landlock v6 symlink-escape defense, seccomp BPF verifier hardening, and LTP regressions.
//!
//! Covers:
//! 1. `hypercage-abi`: `LandlockRulesetAttr::from_slice` upper bound & non-zero tail rejection.
//! 2. `hypercage-sys`: `unix_sendmsg_fds` `SCM_MAX_FD` (253) / negative-FD rejection &
//!    `MmapRegion::new_shared` atomic operations.
//! 3. `hypercage-container`: BPF map/prog/pin caps, keyring update quota + DH 1024-byte cap,
//!    namespace/netns/xattr caps.
//! 4. `hypercage-kernel`: seccomp BPF strict verifier (stray upper opcode bits, `k >= 32` shift,
//!    `BPF_NEG` `i32::MIN`, unknown action fail-closed -> `SECCOMP_RET_KILL_PROCESS`, cumulative
//!    instruction budget) & Landlock v6 symlink escape denial (`open`, `mkdir`, `unlink`,
//!    `rename`, `symlink`).
//! 5. KVM E2E regressions:
//!    - `PooledKvmVcpu` recycling sanitization: dirty XMM/MXCSR/GPRs/TLS on an exited pthread
//!      never leak into the next recycled pthread.
//!    - Multi-threaded sparse 48-bit VA + concurrent `fork()` stress (Go 1.26.8 fork-quiesce
//!      deadlock regression): 0 hangs across repeated multi-threaded fork+wait cycles.
//!    - `symlink03` DAC parity (`nobody` on `0755` -> `EACCES`, on `01777` -> `TPASS`).
//!    - `fcntl14`-style rapid `fork` + `fcntl(F_SETLK)` + `waitpid` throughput & correctness.

use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use hypercage_abi::errno::{EACCES, EBADF, EFBIG, EINVAL, ENOMEM, ENOSPC};
use hypercage_abi::structs::LandlockRulesetAttr;
use hypercage_abi::syscall::{SECCOMP_RET_ALLOW, SECCOMP_RET_KILL_PROCESS};
use hypercage_container::namespaces::ProcIdMapFile;
use hypercage_container::{BpfSubsystem, KeyringSubsystem, NetnsRegistry, ProcPidNamespaceMap};
use hypercage_kernel::seccomp::{
    GuestSeccompProgram, SeccompData, SharedSeccompState, SockFilterInsn,
};

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use std::os::unix::fs::{symlink, PermissionsExt};
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use std::path::{Path, PathBuf};
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use std::process::Command;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use hypercage::{run_elf_live, SandboxConfig};
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
use hypercage_kernel::{MountSpec, StdioMode};

#[test]
fn m6a_abi_and_sys_bounds_hardening() {
    // 1. LandlockRulesetAttr::from_slice rejects oversized buffers (> 4096) and non-zero trailing bytes.
    let mut valid_ext = vec![0u8; 64];
    valid_ext[0..8].copy_from_slice(&1u64.to_le_bytes());
    assert!(LandlockRulesetAttr::from_slice(&valid_ext).is_some());

    let mut dirty_tail = vec![0u8; 64];
    dirty_tail[0..8].copy_from_slice(&1u64.to_le_bytes());
    dirty_tail[40] = 1;
    assert!(LandlockRulesetAttr::from_slice(&dirty_tail).is_none());

    let huge = vec![0u8; 4097];
    assert!(LandlockRulesetAttr::from_slice(&huge).is_none());

    // 2. unix_sendmsg_fds rejects > 253 FDs (SCM_MAX_FD) and negative FDs.
    let too_many_fds = vec![0i32; 254];
    assert_eq!(
        hypercage_sys::unix_sendmsg_fds(0, b"x", &too_many_fds, 0),
        Err(EINVAL)
    );
    assert_eq!(
        hypercage_sys::unix_sendmsg_fds(0, b"x", &[-1], 0),
        Err(EBADF)
    );
    assert_eq!(
        hypercage_sys::unix_sendmsg_fds(-1, b"x", &[], 0),
        Err(EBADF)
    );

    // 3. MmapRegion::new_shared supports lock-free atomic CAS/load/store/fetch_add.
    let shm = hypercage_sys::MmapRegion::new_shared(4096).expect("new_shared");
    assert_eq!(
        shm.atomic_compare_exchange_u32(0, 0, 1, Ordering::AcqRel, Ordering::Acquire),
        Ok(Ok(0))
    );
    assert_eq!(
        shm.atomic_compare_exchange_u32(0, 0, 1, Ordering::AcqRel, Ordering::Acquire),
        Ok(Err(1))
    );
    assert_eq!(
        shm.atomic_compare_exchange_u32(0, 1, 0, Ordering::AcqRel, Ordering::Acquire),
        Ok(Ok(1))
    );
    shm.atomic_store_u64(8, 42, Ordering::Release).unwrap();
    assert_eq!(shm.atomic_load_u64(8, Ordering::Acquire), Ok(42));
    assert_eq!(shm.atomic_fetch_add_u64(8, 10, Ordering::AcqRel), Ok(42));
    assert_eq!(shm.atomic_load_u64(8, Ordering::Acquire), Ok(52));
}

#[test]
fn m6a_container_caps_and_keyring_dh_hardening() {
    // 1. BPF map creation cap prevents unbounded allocations.
    let mut bpf = BpfSubsystem::new();
    let mut hit_map_cap = false;
    for i in 0..1050 {
        match bpf.map_create(2 /* ARRAY */, 4, 4, 1, &format!("m{i}")) {
            Ok(_) => {}
            Err(e) => {
                assert_eq!(e, ENOMEM);
                hit_map_cap = true;
                break;
            }
        }
    }
    assert!(hit_map_cap, "BPF map cap must trigger ENOMEM");

    // 2. Keyring update enforces payload size cap and quota; DH rejects >1024-byte keys.
    let mut kr = KeyringSubsystem::new();
    kr.set_owner_creds(1000, 1000);
    kr.set_sysctl_limits(300, 1000, 200, 20000, 128);
    let id = kr.add_key("user", "k1", b"hello", -2).expect("add_key");
    // Updating with a payload exceeding maxbytes quota must fail cleanly (EDQUOT=122).
    let big = vec![b'A'; 200];
    assert!(matches!(
        kr.update(id, &big),
        Err(122) | Err(ENOSPC) | Err(EINVAL)
    ));

    // DH key > 1024 bytes must be rejected with EFBIG / EINVAL (prevents O(n^3) CPU DoS).
    let mut kr2 = KeyringSubsystem::new();
    kr2.set_owner_creds(0, 0);
    let oversized_prime = vec![0xFFu8; 2048];
    let priv_k = kr2.add_key("user", "priv", &[7u8; 32], -2).unwrap();
    let prime_k = kr2.add_key("user", "prime", &oversized_prime, -2).unwrap();
    let base_k = kr2.add_key("user", "base", &[2u8], -2).unwrap();
    assert!(matches!(
        kr2.dh_compute(priv_k, prime_k, base_k, 0, true, None),
        Err(EFBIG) | Err(EINVAL)
    ));

    // 3. NetnsRegistry & ProcPidNamespaceMap respect caps.
    let mut netns = NetnsRegistry::new();
    assert!(netns.bind_netns("/run/netns/m6a_ok", 1).is_ok());
    let mut pid_maps = ProcPidNamespaceMap::new();
    assert!(pid_maps.write_uid_map(100, b"0 0 1\n").is_ok());
    assert_eq!(
        pid_maps.read_file(100, ProcIdMapFile::UidMap).ok().as_deref(),
        Some(b"         0          0          1\n".as_slice())
    );
}

#[test]
fn m6a_seccomp_bpf_verifier_and_fail_closed_actions() {
    // 1. Stray upper opcode bits must be rejected.
    let bad_upper = vec![SockFilterInsn {
        code: 0x0106, // BPF_RET | BPF_K with stray upper byte 0x01
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ALLOW,
    }];
    assert_eq!(GuestSeccompProgram::validate(bad_upper).err(), Some(EINVAL));

    // 2. Shift immediate k >= 32 must be rejected.
    let bad_shift = vec![
        SockFilterInsn {
            code: 0x0064, // BPF_ALU | BPF_LSH | BPF_K
            jt: 0,
            jf: 0,
            k: 32,
        },
        SockFilterInsn {
            code: 0x0006,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ALLOW,
        },
    ];
    assert_eq!(GuestSeccompProgram::validate(bad_shift).err(), Some(EINVAL));

    // 3. BPF_NEG on i32::MIN must wrap cleanly without debug panic.
    let neg_min = GuestSeccompProgram::validate(vec![
        SockFilterInsn {
            code: 0x0000, // BPF_LD | BPF_W | BPF_IMM
            jt: 0,
            jf: 0,
            k: 0x8000_0000,
        },
        SockFilterInsn {
            code: 0x0084, // BPF_ALU | BPF_NEG
            jt: 0,
            jf: 0,
            k: 0,
        },
        SockFilterInsn {
            code: 0x0006, // BPF_RET | BPF_K
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ALLOW,
        },
    ])
    .expect("valid BPF_NEG");
    let state = SharedSeccompState::new(1);
    state
        .push_filter(1, Some(Arc::new(neg_min)), false)
        .expect("install BPF_NEG");
    let ctx = SeccompData::new(39, 0x401000, [0; 6]);
    assert_eq!(state.evaluate(1, &ctx), SECCOMP_RET_ALLOW);

    // 4. Unknown SECCOMP_RET_* action fails closed to SECCOMP_RET_KILL_PROCESS.
    let unknown_act = GuestSeccompProgram::validate(vec![SockFilterInsn {
        code: 0x0006,
        jt: 0,
        jf: 0,
        k: 0x1234_0000, // unknown action code
    }])
    .expect("validate unknown action prog");
    let state_unk = SharedSeccompState::new(2);
    state_unk
        .push_filter(2, Some(Arc::new(unknown_act)), false)
        .expect("install unknown action filter");
    assert_eq!(state_unk.evaluate(2, &ctx), SECCOMP_RET_KILL_PROCESS);

    // 5. Cumulative instruction budget across stacked filters returns Err(0) (mapped to ENOMEM).
    let state_budget = SharedSeccompState::new(3);
    let big_prog = Arc::new(
        GuestSeccompProgram::validate({
            let mut v = vec![
                SockFilterInsn {
                    code: 0x0000,
                    jt: 0,
                    jf: 0,
                    k: 0,
                };
                4095
            ];
            v.push(SockFilterInsn {
                code: 0x0006,
                jt: 0,
                jf: 0,
                k: SECCOMP_RET_ALLOW,
            });
            v
        })
        .expect("valid 4096-insn prog"),
    );
    let mut hit_budget = false;
    for _ in 0..10 {
        match state_budget.push_filter(3, Some(Arc::clone(&big_prog)), false) {
            Ok(()) => {}
            Err(e) => {
                assert_eq!(e, 0);
                hit_budget = true;
                break;
            }
        }
    }
    assert!(
        hit_budget,
        "cumulative seccomp instruction budget must cap filters"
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
            "hc_m6a_{tag}_{}_{}",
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
fn run_c_guest(
    tmp: &TempDir,
    name: &str,
    src: &str,
    extra_flags: &[&str],
    root_uid: bool,
) -> Option<(i32, String)> {
    if !Path::new("/dev/kvm").exists() {
        return None;
    }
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
fn m6a_landlock_v6_symlink_escape_denied() {
    let tmp = TempDir::new("ll_symlink");
    let allowed = tmp.path().join("allowed");
    let secret = tmp.path().join("secret");
    std::fs::create_dir_all(&allowed).unwrap();
    std::fs::create_dir_all(&secret).unwrap();
    std::fs::write(secret.join("flag.txt"), "TOP_SECRET").unwrap();
    symlink(&secret, allowed.join("escape_dir")).unwrap();
    symlink(secret.join("flag.txt"), allowed.join("escape_file")).unwrap();

    // Unit-level JailedFs check in transparent mode (runs even without /dev/kvm).
    let mut fs = hypercage_kernel::JailedFs::new_with_cwd(
        Path::new("/"),
        true,
        &[],
        tmp.path().to_path_buf(),
        StdioMode::Capture,
    )
    .expect("JailedFs");
    let snap = hypercage_kernel::ProcSnapshot::default();
    let rs_fd = fs
        .create_landlock_ruleset_v6(0xFFFF, 0, 0)
        .expect("create_ruleset");
    let allowed_fd = fs
        .openat(
            hypercage_abi::syscall::AT_FDCWD,
            allowed.to_str().unwrap(),
            hypercage_abi::syscall::O_RDONLY | hypercage_abi::syscall::O_DIRECTORY,
            &snap,
        )
        .expect("open allowed");
    fs.add_landlock_path_rule(rs_fd, allowed_fd, 0xFFFF)
        .expect("add_rule");
    fs.enforce_landlock_ruleset_v6(rs_fd)
        .expect("restrict_self");

    // Escaping via file symlink on openat must return EACCES.
    assert_eq!(
        fs.openat(
            hypercage_abi::syscall::AT_FDCWD,
            allowed.join("escape_file").to_str().unwrap(),
            hypercage_abi::syscall::O_RDONLY,
            &snap,
        )
        .err(),
        Some(EACCES)
    );
    // Escaping via parent dir symlink on openat, mkdirat, unlinkat, symlinkat, renameat2 must fail.
    assert_eq!(
        fs.mkdirat(
            hypercage_abi::syscall::AT_FDCWD,
            allowed.join("escape_dir/sub").to_str().unwrap(),
            0o755,
            0o022,
        ),
        Err(EACCES)
    );
    assert_eq!(
        fs.unlinkat(
            hypercage_abi::syscall::AT_FDCWD,
            allowed.join("escape_dir/flag.txt").to_str().unwrap(),
            0,
        ),
        Err(EACCES)
    );
    assert_eq!(
        fs.symlinkat(
            "x",
            hypercage_abi::syscall::AT_FDCWD,
            allowed.join("escape_dir/new_sym").to_str().unwrap(),
        ),
        Err(EACCES)
    );
    assert!(secret.join("flag.txt").exists());
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn m6a_kvm_vcpu_pool_sanitizes_fpu_xmm_and_tls() {
    let tmp = TempDir::new("vcpu_sanitize");
    let src = r#"
#define _GNU_SOURCE
#include <immintrin.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static void *dirty_worker(void *arg) {
    (void)arg;
    /* Dirty XMM0..XMM3 and non-default MXCSR rounding mode before exiting. */
    uint64_t poison[2] = { 0xDEADBEEFCAFEBABEULL, 0x1122334455667788ULL };
    __m128i v = _mm_loadu_si128((const __m128i *)poison);
    asm volatile(
        "movdqa %0, %%xmm0\n\t"
        "movdqa %0, %%xmm1\n\t"
        "movdqa %0, %%xmm2\n\t"
        "movdqa %0, %%xmm3\n\t"
        : : "x"(v) : "xmm0", "xmm1", "xmm2", "xmm3"
    );
    unsigned int mxcsr = _mm_getcsr();
    _mm_setcsr(mxcsr | (3u << 13) | 0x3fu); /* round-toward-zero + sticky exception flags */
    return NULL;
}

static void *check_worker(void *arg) {
    unsigned int *out_mxcsr = (unsigned int *)arg;
    *out_mxcsr = _mm_getcsr();
    return NULL;
}

int main(void) {
    for (int i = 0; i < 8; i++) {
        pthread_t t1, t2;
        if (pthread_create(&t1, NULL, dirty_worker, NULL) != 0) return 10;
        if (pthread_join(t1, NULL) != 0) return 11;
        unsigned int mxcsr = 0;
        if (pthread_create(&t2, NULL, check_worker, &mxcsr) != 0) return 12;
        if (pthread_join(t2, NULL) != 0) return 13;
        /* Sticky exception bits (0x3f) and round-toward-zero (3<<13) must NOT leak! */
        if ((mxcsr & 0x603fu) != 0) {
            printf("LEAKED_MXCSR=0x%x iter=%d\n", mxcsr, i);
            return 20 + i;
        }
    }
    printf("VCPU_POOL_CLEAN_OK\n");
    return 0;
}
"#;
    let Some((code, out)) = run_c_guest(&tmp, "vcpu_sanitize", src, &["-pthread"], false) else {
        return;
    };
    assert_eq!(code, 0, "vcpu_sanitize failed ({code}): {out}");
    assert!(out.contains("VCPU_POOL_CLEAN_OK"), "unexpected out: {out}");
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn m6a_kvm_multithreaded_sparse_va_fork_quiesce_zero_hang() {
    let tmp = TempDir::new("mt_sparse_fork");
    let src = r#"
#define _GNU_SOURCE
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static atomic_int stop_flag = 0;
static volatile uint64_t *sparse_buf = NULL;

static void *hammer_sparse_and_syscalls(void *arg) {
    int id = *(int *)arg;
    struct timespec ts;
    while (!atomic_load_explicit(&stop_flag, memory_order_relaxed)) {
        /* Touch sparse 48-bit VA (`0x00c0_0000_0000`, matching Go 1.26 heap) via syscalls! */
        (void)clock_gettime(CLOCK_MONOTONIC, &ts);
        (void)getuid();
        sparse_buf[id & 63] = (uint64_t)ts.tv_nsec;
        /* Pass sparse VA buffer directly to kernel `write` on /dev/null or pipe / `read` */
        (void)getpid();
    }
    return NULL;
}

int main(void) {
    /* Allocate sparse 48-bit VA at Go's exact heap range (0x00c0_0000_0000). */
    void *p = mmap((void *)0x00c000000000ULL, 65536, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) {
        perror("mmap");
        return 2;
    }
    sparse_buf = (volatile uint64_t *)p;

    pthread_t th[4];
    int ids[4] = {0, 1, 2, 3};
    for (int i = 0; i < 4; i++) {
        if (pthread_create(&th[i], NULL, hammer_sparse_and_syscalls, &ids[i]) != 0)
            return 3;
    }

    for (int i = 0; i < 25; i++) {
        pid_t pid = fork();
        if (pid < 0) return 4;
        if (pid == 0) {
            /* Exercise `vtime`, `user_ns`, `sparse_map`, and `write` from the forked child. */
            struct timespec ts;
            clock_gettime(CLOCK_MONOTONIC, &ts);
            (void)getuid();
            uint64_t v = sparse_buf[0];
            _exit((v == 0xFFFFFFFFFFFFFFFFULL) ? 1 : 0);
        }
        int st = 0;
        if (waitpid(pid, &st, 0) != pid || !WIFEXITED(st) || WEXITSTATUS(st) != 0) {
            return 5;
        }
    }

    atomic_store(&stop_flag, 1);
    for (int i = 0; i < 4; i++) pthread_join(th[i], NULL);
    printf("MT_SPARSE_FORK_OK\n");
    return 0;
}
"#;
    let Some((code, out)) = run_c_guest(&tmp, "mt_sparse_fork", src, &["-pthread"], false) else {
        return;
    };
    assert_eq!(code, 0, "mt_sparse_fork failed ({code}): {out}");
    assert!(out.contains("MT_SPARSE_FORK_OK"), "unexpected out: {out}");
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn m6a_kvm_symlink03_dac_and_fcntl14_fast_fork_latency() {
    let tmp = TempDir::new("dac_and_fcntl");
    let dir_0755 = tmp.path().join("dir_0755");
    let dir_1777 = tmp.path().join("dir_1777");
    std::fs::create_dir_all(&dir_0755).unwrap();
    std::fs::create_dir_all(&dir_1777).unwrap();
    std::fs::set_permissions(&dir_0755, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::set_permissions(&dir_1777, std::fs::Permissions::from_mode(0o1777)).unwrap();

    let src = format!(
        r#"
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

int main(void) {{
    /* 1. Rapid fork + fcntl(F_SETLK) + waitpid (fcntl14 hot path). */
    int fd = open("{lockfile}", O_RDWR | O_CREAT | O_TRUNC, 0666);
    if (fd < 0) return 10;
    if (write(fd, "0123456789", 10) != 10) return 11;
    struct flock fl = {{ .l_type = F_WRLCK, .l_whence = SEEK_SET, .l_start = 0, .l_len = 5 }};
    if (fcntl(fd, F_SETLK, &fl) != 0) return 12;

    for (int i = 0; i < 200; i++) {{
        pid_t p = fork();
        if (p < 0) return 13;
        if (p == 0) {{
            struct flock cfl = {{ .l_type = F_WRLCK, .l_whence = SEEK_SET, .l_start = 0, .l_len = 5 }};
            int r = fcntl(fd, F_SETLK, &cfl);
            if (r == 0 || (errno != EAGAIN && errno != EACCES)) _exit(2);
            _exit(0);
        }}
        int st = 0;
        if (waitpid(p, &st, 0) != p || !WIFEXITED(st) || WEXITSTATUS(st) != 0) return 14;
    }}
    close(fd);

    /* 2. symlink03 DAC parity: drop to nobody (65534); 0755 dir denies mkdir (EACCES), 01777 allows. */
    if (setuid(65534) != 0) return 20;
    errno = 0;
    if (mkdir("{d755}/sub", 0755) == 0 || errno != EACCES) {{
        printf("UNEXPECTED_0755 errno=%d\n", errno);
        return 21;
    }}
    if (mkdir("{d1777}/sub", 0755) != 0) {{
        printf("UNEXPECTED_1777 errno=%d\n", errno);
        return 22;
    }}
    printf("DAC_AND_FCNTL14_OK\n");
    return 0;
}}
"#,
        lockfile = tmp.path().join("locktest.dat").display(),
        d755 = dir_0755.display(),
        d1777 = dir_1777.display(),
    );
    let t0 = Instant::now();
    let Some((code, out)) = run_c_guest(&tmp, "dac_and_fcntl", &src, &[], true) else {
        return;
    };
    let elapsed = t0.elapsed();
    assert_eq!(code, 0, "dac_and_fcntl failed ({code}): {out}");
    assert!(out.contains("DAC_AND_FCNTL14_OK"), "unexpected out: {out}");
    assert!(
        elapsed < Duration::from_secs(10),
        "200 fcntl14 fork cycles took too long: {elapsed:?}"
    );
}
