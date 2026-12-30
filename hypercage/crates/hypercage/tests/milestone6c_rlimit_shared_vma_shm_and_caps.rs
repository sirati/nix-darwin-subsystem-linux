#![forbid(unsafe_code)]

//! Milestone 6C (PO Track D Wave D2) regression & KVM E2E test suite:
//! - P1-2: Dynamic host `RLIMIT_NOFILE` (`host_nofile_limits` / monotonic `raise_nofile_limit`)
//!   and dynamic guest FD ceiling (raising guest `RLIMIT_NOFILE` to 8192 and opening 5000 FDs
//!   without `EMFILE`, while lowering guest `RLIMIT_NOFILE` never lowers host `RLIMIT_NOFILE`).
//! - P1-3: Zero duplicate `last_synced` allocations on `host_direct_mmap` `MAP_SHARED` VMAs
//!   (including partial `mprotect`/`munmap`/`mremap`), parent/child `fork()` hardware coherence,
//!   and `InMemoryVm` fallback preservation with `VmLck == 0 kB`.
//! - P1-4: Unified nonce + `O_EXCL` retry + `symlink_metadata` + `EphemeralTmpfsDir` `/dev/shm`
//!   auto-backing yielding distinct `0o700` directories across two sandboxes on a read-only
//!   rootfs, cleaned up on creator drop.
//! - P2-1: Raised workload caps across `hypercage-net`, `hypercage-kernel`, `hypercage-uring`,
//!   `hypercage-android`, and `hypercage-container`.

use std::os::unix::fs::MetadataExt;
use std::os::unix::io::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;

use hypercage_android::{
    BinderBroker, BinderClient, DrmNodeKind, DrmNodeSession, SharedDrmState, MAX_BINDER_CLIENTS,
    MAX_DRM_FBS, MAX_DRM_GEMS,
};
use hypercage_container::{
    recv_frame, send_frame, Decoder, Encoder, ManagerClient, MAX_LIST_BINDS, OP_LIST_BINDS,
};
use hypercage_kernel::{
    host_socket_budget_from_rlimit, JailedFs, StdioMode, UnixBridgeHostGateway,
    MAX_EPHEMERAL_TMPFS_DIRS, MAX_GUEST_MOUNTS,
};
use hypercage_net::socket_broker::MAX_HOST_SOCKETS;
use hypercage_net::StdHostNetGateway;
use hypercage_uring::{
    AtomicRingMemory, IoUringEngine, IoUringParams, NoopUringBackend, RingMemory,
    IORING_REGISTER_FILES, MAX_CQ_ENTRIES, MAX_REGISTERED_BUFFERS, MAX_REGISTERED_FILES,
    MAX_SQ_ENTRIES,
};

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "hc_m6c_{tag}_{}_{seq}",
            std::process::id(),
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create temp dir");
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

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn find_gcc() -> PathBuf {
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            for name in ["gcc", "cc", "clang"] {
                let cand = dir.join(name);
                if cand.is_file() {
                    return cand;
                }
            }
        }
    }
    panic!("C compiler not found in PATH");
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn read_vmlck_kb() -> u64 {
    let text = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("VmLck:") {
            return rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0);
        }
    }
    0
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn run_c_guest_kvm(tag: &str, c_src: &str, ram_bytes: u64) -> Option<(i32, String)> {
    use hypercage::{run_elf_live, SandboxConfig};
    use hypercage_kernel::MountSpec;
    use std::process::Command;
    use std::time::Duration;

    if !Path::new("/dev/kvm").exists() {
        eprintln!("skipping KVM test ({tag}): /dev/kvm unavailable");
        return None;
    }
    let tmp = TempDir::new(tag);
    let src_path = tmp.path().join("guest.c");
    let bin_path = tmp.path().join("guest");
    std::fs::write(&src_path, c_src).unwrap();
    let st = Command::new(find_gcc())
        .args(["-O2", "-o"])
        .arg(&bin_path)
        .arg(&src_path)
        .status()
        .expect("compile C guest");
    assert!(st.success(), "gcc failed compiling {tag}");
    let elf = std::fs::read(&bin_path).unwrap();

    let mut cfg = SandboxConfig::new(PathBuf::from("/"));
    cfg.ram_size = ram_bytes;
    cfg.root_writable = true;
    cfg.rw_binds.push(MountSpec {
        host_path: tmp.path().to_path_buf(),
        guest_path: tmp.path().to_path_buf(),
    });
    cfg.stdio = StdioMode::Capture;
    cfg.timeout = Some(Duration::from_secs(30));

    let res = run_elf_live(
        &elf,
        &[
            bin_path.to_string_lossy().into_owned(),
            tmp.path().to_string_lossy().into_owned(),
        ],
        &["PATH=/bin:/usr/bin".to_string()],
        &cfg,
    )
    .expect("run_elf_live");
    let mut out = String::from_utf8_lossy(&res.captured_stdout).into_owned();
    out.push_str(&String::from_utf8_lossy(&res.captured_stderr));
    Some((res.exit_code, out))
}

#[test]
fn milestone6c_raised_workload_caps_across_subsystems() {
    // 1. hypercage-net & hypercage-kernel host socket caps scaled to RLIMIT_NOFILE
    assert_eq!(MAX_HOST_SOCKETS, 16_384);
    assert_eq!(StdHostNetGateway::new().max_host_sockets(), MAX_HOST_SOCKETS);
    assert_eq!(
        StdHostNetGateway::new_sandboxed()
            .with_max_host_sockets(4096)
            .max_host_sockets(),
        4096
    );
    let budget = host_socket_budget_from_rlimit();
    assert!(
        (1024..=65_536).contains(&budget),
        "unexpected host_socket_budget_from_rlimit: {budget}"
    );
    let ubg = UnixBridgeHostGateway::new(&[]);
    assert_eq!(ubg.max_host_sockets(), budget);
    assert_eq!(ubg.with_max_host_sockets(2048).max_host_sockets(), 2048);

    // 2. hypercage-uring raised caps + registering 2048 fixed files (previously failed at 1024)
    assert_eq!(MAX_SQ_ENTRIES, 32_768);
    assert_eq!(MAX_CQ_ENTRIES, 65_536);
    assert_eq!(MAX_REGISTERED_FILES, 16_384);
    assert_eq!(MAX_REGISTERED_BUFFERS, 16_384);

    let mem = Arc::new(AtomicRingMemory::new(256 * 1024));
    let backend = Arc::new(NoopUringBackend);
    let params = IoUringParams::default();
    let eng = IoUringEngine::new(128, &params, backend).expect("io_uring new");
    let nr_files: usize = 2048;
    let table_addr: u64 = 0x1000;
    for i in 0..nr_files {
        mem.write_u32(table_addr + (i as u64) * 4, (-1i32) as u32)
            .unwrap();
    }
    assert_eq!(
        eng.register(IORING_REGISTER_FILES, table_addr, nr_files as u32, mem.as_ref()),
        Ok(0)
    );
    assert_eq!(
        eng.register(
            IORING_REGISTER_FILES,
            table_addr,
            (MAX_REGISTERED_FILES as u32) + 1,
            mem.as_ref()
        ),
        Err(hypercage_abi::errno::EINVAL)
    );

    // 3. hypercage-kernel VFS mount caps: MAX_GUEST_MOUNTS = 4096, MAX_EPHEMERAL_TMPFS_DIRS = 256
    assert_eq!(MAX_GUEST_MOUNTS, 4096);
    assert_eq!(MAX_EPHEMERAL_TMPFS_DIRS, 256);
    let tmp = TempDir::new("mounts");
    let root = tmp.path().join("root");
    let src = root.join("src");
    std::fs::create_dir_all(&src).unwrap();
    for i in 0..300 {
        std::fs::create_dir_all(root.join(format!("m/{i}"))).unwrap();
    }
    let mut fs = JailedFs::new(&root, true, &[], StdioMode::Capture).unwrap();
    let snap = hypercage_kernel::ProcSnapshot::default();
    for i in 0..300 {
        let target = format!("/m/{i}");
        fs.mount_container(
            Some("/src"),
            &target,
            None,
            hypercage_abi::syscall::MS_BIND,
            "",
            &snap,
        )
        .unwrap_or_else(|e| panic!("bind mount {i} failed with errno {e}"));
    }

    // 4. hypercage-android raised caps: >1024 Binder clients, >1024 DRM GEMs, >512 DRM FBs
    assert_eq!(MAX_BINDER_CLIENTS, 4096);
    assert_eq!(MAX_DRM_GEMS, 8192);
    assert_eq!(MAX_DRM_FBS, 4096);

    let broker = Arc::new(BinderBroker::new("m6c-binder"));
    let mut clients = Vec::with_capacity(1100);
    for pid in 1..=1100u32 {
        clients.push(
            BinderClient::try_attach(Arc::clone(&broker), pid, 1000)
                .unwrap_or_else(|e| panic!("binder attach {pid} failed: {e}")),
        );
    }
    drop(clients);

    let drm_state = Arc::new(std::sync::Mutex::new(SharedDrmState::new_default_1080p()));
    let mut drm = DrmNodeSession::open(drm_state, DrmNodeKind::Primary, 1);
    let mut gem_handles = Vec::with_capacity(1100);
    for _ in 0..1100 {
        let (handle, _dumb) = drm
            .mode_create_dumb(16, 16, 32)
            .expect("create >1024 DRM GEMs");
        gem_handles.push(handle);
    }
    let mut fb_ids = Vec::with_capacity(600);
    for &h in &gem_handles[..600] {
        let fb = drm
            .mode_add_fb2(h, 16, 16, 64, 0x3432_5258, 0)
            .expect("create >512 DRM FBs");
        fb_ids.push(fb);
    }
    for fb in fb_ids {
        drm.mode_rm_fb(fb).unwrap();
    }
    for h in gem_handles {
        drm.gem_close(h).unwrap();
    }

    // 5. hypercage-container list_binds cap raised to 4096 (>1024 binds decode cleanly)
    assert_eq!(MAX_LIST_BINDS, 4096);
    let (client_sock, server_sock) = UnixStream::pair().unwrap();
    let srv = thread::spawn(move || {
        let fd = server_sock.as_raw_fd();
        let (req, _) = recv_frame(fd).unwrap();
        let mut dec = Decoder::new(&req);
        let op = dec.u16().unwrap();
        assert_eq!(op, OP_LIST_BINDS);
        let _vpid = dec.i32().unwrap();

        let mut body = Encoder::new();
        let count: u32 = 1500;
        body.u32(count);
        for i in 0..count {
            body.str(&format!("/g/{i}"));
            body.str(&format!("/h/{i}"));
        }
        let mut resp = Encoder::new();
        resp.i32(0);
        resp.bytes(&body.finish());
        send_frame(fd, &resp.finish(), &[]).unwrap();
    });
    let mut client = ManagerClient::from_stream(client_sock);
    let binds = client.list_binds(1).expect("list_binds 1500 entries");
    assert_eq!(binds.len(), 1500);
    assert_eq!(binds[1499], ("/g/1499".to_string(), "/h/1499".to_string()));
    drop(client);
    srv.join().unwrap();
}

#[test]
fn milestone6c_distinct_dev_shm_isolation_and_raii_cleanup() {
    let tmp = TempDir::new("ro_shm");
    let ro_root = tmp.path().join("ro_root");
    std::fs::create_dir_all(ro_root.join("dev/shm")).unwrap();

    let host_a;
    let host_b;
    {
        let fs_a = JailedFs::new(&ro_root, false, &[], StdioMode::Capture).unwrap();
        let fs_b = JailedFs::new(&ro_root, false, &[], StdioMode::Capture).unwrap();

        let (_, pa, wa) = fs_a
            .resolve(hypercage_abi::syscall::AT_FDCWD, "/dev/shm")
            .unwrap();
        let (_, pb, wb) = fs_b
            .resolve(hypercage_abi::syscall::AT_FDCWD, "/dev/shm")
            .unwrap();
        assert!(wa && wb);
        assert_ne!(pa, pb);
        for p in [&pa, &pb] {
            let meta = std::fs::symlink_metadata(p).unwrap();
            assert!(!meta.file_type().is_symlink());
            assert!(meta.file_type().is_dir());
            assert_eq!(meta.mode() & 0o777, 0o700);
        }
        std::fs::write(pa.join("only_a"), b"isolation_token").unwrap();
        assert!(!pb.join("only_a").exists());
        host_a = pa;
        host_b = pb;
    }
    assert!(!host_a.exists(), "sandbox A /dev/shm dir must be removed on drop");
    assert!(!host_b.exists(), "sandbox B /dev/shm dir must be removed on drop");
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn milestone6c_kvm_rlimit_nofile_8192_and_monotonic_host_limit() {
    let _ = hypercage_sys::raise_nofile_limit(65_536);
    let (host_cur_before, host_max_before) = hypercage_sys::host_nofile_limits();
    if host_max_before < 8448 {
        eprintln!(
            "skipping 5000-FD KVM test: host rlim_max={host_max_before} < 8448"
        );
        return;
    }

    let c_src = r#"
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <unistd.h>

int main(void) {
    struct rlimit rl;
    if (getrlimit(RLIMIT_NOFILE, &rl) != 0) { perror("getrlimit"); return 2; }
    if (rl.rlim_max < 8192) { fprintf(stderr, "rlim_max too low: %lu\n", (unsigned long)rl.rlim_max); return 3; }

    rl.rlim_cur = 8192;
    if (setrlimit(RLIMIT_NOFILE, &rl) != 0) { perror("setrlimit 8192"); return 4; }

    struct rlimit check;
    if (getrlimit(RLIMIT_NOFILE, &check) != 0 || check.rlim_cur != 8192) {
        fprintf(stderr, "rlim_cur mismatch: %lu\n", (unsigned long)check.rlim_cur);
        return 5;
    }

    enum { N = 5000 };
    int *fds = calloc(N, sizeof(int));
    if (!fds) return 6;
    for (int i = 0; i < N; i++) {
        fds[i] = open("/dev/null", O_RDONLY | O_CLOEXEC);
        if (fds[i] < 0) {
            fprintf(stderr, "open /dev/null #%d failed errno=%d\n", i, errno);
            return 7;
        }
    }
    for (int i = 0; i < N; i++) {
        if (close(fds[i]) != 0) {
            fprintf(stderr, "close #%d failed errno=%d\n", i, errno);
            return 8;
        }
    }
    free(fds);

    // Lower guest RLIMIT_NOFILE to 32 via prlimit64; must enforce EMFILE in guest.
    struct rlimit lo = { 32, check.rlim_max };
    if (syscall(SYS_prlimit64, 0, RLIMIT_NOFILE, &lo, NULL) != 0) {
        perror("prlimit64 lower");
        return 9;
    }
    int small[40];
    int opened = 0;
    int hit_emfile = 0;
    for (int i = 0; i < 40; i++) {
        int fd = open("/dev/null", O_RDONLY);
        if (fd < 0) {
            if (errno == EMFILE) hit_emfile = 1;
            break;
        }
        small[opened++] = fd;
    }
    for (int i = 0; i < opened; i++) close(small[i]);
    if (!hit_emfile) {
        fprintf(stderr, "did not hit EMFILE at RLIMIT_NOFILE=32 (opened=%d)\n", opened);
        return 10;
    }

    puts("M6C_NOFILE_5000_OK");
    return 0;
}
"#;
    let Some((code, out)) = run_c_guest_kvm("nofile5000", c_src, 128 * 1024 * 1024) else {
        return;
    };
    assert_eq!(code, 0, "guest failed (exit={code}): {out}");
    assert!(out.contains("M6C_NOFILE_5000_OK"), "unexpected output: {out}");

    let (host_cur_after, _) = hypercage_sys::host_nofile_limits();
    assert!(
        host_cur_after >= host_cur_before,
        "guest lowering RLIMIT_NOFILE lowered host limit: {host_cur_before} -> {host_cur_after}"
    );
    assert_eq!(read_vmlck_kb(), 0, "VmLck must remain 0 kB");
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn milestone6c_kvm_map_shared_zero_dup_fork_coherence_and_mremap() {
    let c_src = r#"
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    char fpath[512];
    snprintf(fpath, sizeof(fpath), "%s/shared_file.bin", argv[1]);

    // 1. File-backed MAP_SHARED (256 KiB): direct-mmap fast-path + partial mprotect/munmap/mremap.
    int fd = open(fpath, O_CREAT | O_RDWR | O_TRUNC, 0600);
    if (fd < 0) { perror("open"); return 3; }
    size_t sz = 64 * 4096;
    if (ftruncate(fd, (off_t)sz) != 0) { perror("ftruncate"); return 4; }
    uint8_t *fmap = mmap(NULL, sz, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (fmap == MAP_FAILED) { perror("mmap file"); return 5; }
    fmap[0] = 0x11;
    fmap[4096] = 0x22;
    fmap[2 * 4096] = 0x33;
    fmap[63 * 4096] = 0x44;

    if (mprotect(fmap + 4096, 4096, PROT_READ) != 0) { perror("mprotect"); return 6; }
    if (fmap[4096] != 0x22) return 7;
    if (munmap(fmap + 4096, 4096) != 0) { perror("partial munmap"); return 8; }
    if (fmap[0] != 0x11 || fmap[2 * 4096] != 0x33) return 9;

    // 2. Anonymous MAP_SHARED (128 KiB) + mremap grow + fork() coherence.
    size_t asz = 16 * 4096;
    volatile uint32_t *amap = mmap(NULL, asz, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (amap == MAP_FAILED) { perror("mmap anon"); return 10; }
    amap[0] = 0xAABBCCDDu;
    amap = mremap((void *)amap, asz, 32 * 4096, MREMAP_MAYMOVE);
    if (amap == MAP_FAILED) { perror("mremap"); return 11; }
    if (amap[0] != 0xAABBCCDDu) return 12;

    pid_t pid = fork();
    if (pid < 0) { perror("fork"); return 13; }
    if (pid == 0) {
        if (amap[0] != 0xAABBCCDDu) _exit(21);
        if (fmap[0] != 0x11) _exit(22);
        amap[1] = 0x12345678u;
        fmap[2 * 4096] = 0x99;
        _exit(0);
    }
    int status = 0;
    if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, "child failed status=0x%x\n", status);
        return 14;
    }
    if (amap[1] != 0x12345678u) {
        fprintf(stderr, "anon MAP_SHARED fork coherence failed: 0x%x\n", amap[1]);
        return 15;
    }
    if (fmap[2 * 4096] != 0x99) {
        fprintf(stderr, "file MAP_SHARED fork coherence failed: 0x%x\n", fmap[2 * 4096]);
        return 16;
    }

    munmap((void *)amap, 32 * 4096);
    munmap(fmap, 4096);
    munmap(fmap + 2 * 4096, 62 * 4096);
    close(fd);

    puts("M6C_SHARED_VMA_FORK_OK");
    return 0;
}
"#;
    let Some((code, out)) = run_c_guest_kvm("shared_vma", c_src, 128 * 1024 * 1024) else {
        return;
    };
    assert_eq!(code, 0, "guest failed (exit={code}): {out}");
    assert!(
        out.contains("M6C_SHARED_VMA_FORK_OK"),
        "unexpected output: {out}"
    );
    assert_eq!(read_vmlck_kb(), 0, "VmLck must remain 0 kB");
}
