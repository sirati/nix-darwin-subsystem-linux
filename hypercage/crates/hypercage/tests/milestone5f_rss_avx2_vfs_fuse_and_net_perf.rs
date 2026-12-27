#![forbid(unsafe_code)]

//! Milestone 5F verification & performance regression suite:
//! 1. Anonymous RSS reclaim on `/dev/kvm`: untouched `mmap(128 MiB)` < 2 MiB delta,
//!    touch 128 MiB -> ~128 MiB delta, `madvise(MADV_DONTNEED)` drops back within < 4 MiB,
//!    re-touch + `munmap` drops back within < 4 MiB, `VmLck == 0 kB` throughout.
//! 2. Safe guest XSAVE / OSXSAVE / AVX / AVX2 in KVM (`cpuid`, `xgetbv(0)`, real 256-bit
//!    `vmovdqu`/`vpaddd`/`vzeroupper` with zero `#UD`) + unmodified `zstd -3` throughput check.
//! 3. `#VMEXIT` (`getuid`), VFS `stat("/dev/null")`, `/proc/self/stat` `open+read+close`,
//!    `--tmpfs` `open+read+close`, and guest FUSE `FOPEN_KEEP_CACHE` `pread` latency &
//!    0-roundtrip cache verification.
//! 4. `hypercage-net` 128-conn short-lived loopback TCP churn (2,048 connections, 0 drops!).

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant};

use hypercage_fuse::abi::*;
use hypercage_fuse::{FuseTransport, FuseVfs};
use hypercage_kernel::VirtNetContext;
use hypercage_net::{SockDomain, SockType};

// ============================================================================
// 1. Cross-platform FUSE `FOPEN_KEEP_CACHE` in-VMM read cache & coherence
// ============================================================================

#[test]
fn m5f_fuse_fopen_keep_cache_zero_roundtrip_and_coherence() {
    let transport = Arc::new(FuseTransport::new());
    let vfs = Arc::new(FuseVfs::with_defaults(Arc::clone(&transport)));
    let daemon_reads = Arc::new(AtomicUsize::new(0));
    let keep_cache_flag = Arc::new(std::sync::atomic::AtomicBool::new(true));

    let daemon_t = Arc::clone(&transport);
    let daemon_reads_c = Arc::clone(&daemon_reads);
    let keep_flag_c = Arc::clone(&keep_cache_flag);
    let daemon = thread::spawn(move || {
        let mut page_data = vec![0xA5u8; 4096];
        let short_data = b"SHORT-FUSE-EOF-PAYLOAD-37-BYTES-EXACT".to_vec();
        let send_reply = |unique: u64, error: i32, body: &[u8]| {
            let mut pkt = Vec::with_capacity(FuseOutHeader::SIZE + body.len());
            FuseOutHeader {
                len: (FuseOutHeader::SIZE + body.len()) as u32,
                error,
                unique,
            }
            .encode_into(&mut pkt);
            pkt.extend_from_slice(body);
            let _ = daemon_t.dev_write(&pkt);
        };
        while let Ok(raw) = daemon_t.dev_read_vec() {
            let hdr = FuseInHeader::decode(&raw[..FuseInHeader::SIZE]).unwrap();
            match FuseOpcode::from_u32(hdr.opcode) {
                Some(FuseOpcode::Init) => {
                    let out = FuseInitOut {
                        major: 7,
                        minor: 45,
                        max_readahead: 131072,
                        flags: 0,
                        max_background: 12,
                        congestion_threshold: 9,
                        max_write: 131072,
                        time_gran: 1,
                        max_pages: 32,
                        map_alignment: 12,
                        flags2: 0,
                        max_stack_depth: 2,
                        request_timeout: 30,
                        unused: [0; 11],
                    };
                    send_reply(hdr.unique, 0, &out.to_bytes());
                }
                Some(FuseOpcode::Lookup) => {
                    let name_bytes = &raw[FuseInHeader::SIZE..];
                    let nul = name_bytes
                        .iter()
                        .position(|&b| b == 0)
                        .unwrap_or(name_bytes.len());
                    let name = std::str::from_utf8(&name_bytes[..nul]).unwrap_or("");
                    let (ino, sz) = match name {
                        "page.bin" => (2u64, page_data.len() as u64),
                        "short.txt" => (3u64, short_data.len() as u64),
                        _ => {
                            send_reply(hdr.unique, -hypercage_fuse::errno::ENOENT, &[]);
                            continue;
                        }
                    };
                    let attr = FuseAttr {
                        ino,
                        size: sz,
                        blocks: 8,
                        mode: 0o100644,
                        nlink: 1,
                        blksize: 4096,
                        ..Default::default()
                    };
                    let entry = FuseEntryOut {
                        nodeid: ino,
                        generation: 1,
                        entry_valid: 60,
                        attr_valid: 60,
                        entry_valid_nsec: 0,
                        attr_valid_nsec: 0,
                        attr,
                    };
                    send_reply(hdr.unique, 0, &entry.to_bytes());
                }
                Some(FuseOpcode::Open) => {
                    let flags = if keep_flag_c.load(Ordering::Acquire) {
                        FOPEN_KEEP_CACHE
                    } else {
                        0
                    };
                    let out = FuseOpenOut {
                        fh: hdr.nodeid * 10,
                        open_flags: flags,
                        backing_id: 0,
                    };
                    send_reply(hdr.unique, 0, &out.to_bytes());
                }
                Some(FuseOpcode::Read) => {
                    daemon_reads_c.fetch_add(1, Ordering::AcqRel);
                    let req = FuseReadIn::decode(&raw[FuseInHeader::SIZE..]).unwrap();
                    let src = if hdr.nodeid == 2 {
                        &page_data
                    } else {
                        &short_data
                    };
                    let start = (req.offset as usize).min(src.len());
                    let end = start.saturating_add(req.size as usize).min(src.len());
                    send_reply(hdr.unique, 0, &src[start..end]);
                }
                Some(FuseOpcode::Write) => {
                    let req = FuseWriteIn::decode(&raw[FuseInHeader::SIZE..]).unwrap();
                    let payload = &raw[FuseInHeader::SIZE + FuseWriteIn::SIZE..];
                    if hdr.nodeid == 2 {
                        let off = req.offset as usize;
                        let end = off + payload.len();
                        if end > page_data.len() {
                            page_data.resize(end, 0);
                        }
                        page_data[off..end].copy_from_slice(payload);
                    }
                    let out = FuseWriteOut {
                        size: payload.len() as u32,
                        padding: 0,
                    };
                    send_reply(hdr.unique, 0, &out.to_bytes());
                }
                Some(FuseOpcode::Release) | Some(FuseOpcode::Flush) => {
                    send_reply(hdr.unique, 0, &[]);
                }
                Some(FuseOpcode::Destroy) => {
                    send_reply(hdr.unique, 0, &[]);
                    break;
                }
                _ => send_reply(hdr.unique, -hypercage_fuse::errno::ENOSYS, &[]),
            }
        }
    });

    vfs.init().expect("FUSE_INIT");

    // 1. 4096-byte file with FOPEN_KEEP_CACHE: 2,000 reads must trigger ONLY 1 FUSE_READ!
    let entry = vfs.lookup(FUSE_ROOT_ID, "page.bin").expect("lookup page.bin");
    let handle = vfs.open(entry.nodeid, 0).expect("open page.bin");
    let first = vfs.read(&handle, 0, 4096).expect("first read");
    assert_eq!(first.len(), 4096);
    assert_eq!(first[0], 0xA5);
    assert_eq!(daemon_reads.load(Ordering::Acquire), 1);

    let t0 = Instant::now();
    for _ in 0..2000 {
        let got = vfs.read(&handle, 0, 4096).expect("cached read");
        assert_eq!(got.len(), 4096);
        assert_eq!(got[4095], 0xA5);
    }
    let dt = t0.elapsed();
    assert_eq!(
        daemon_reads.load(Ordering::Acquire),
        1,
        "FOPEN_KEEP_CACHE must serve all 2,000 repeat reads with 0 extra daemon round-trips"
    );
    eprintln!(
        "[m5f] in-VMM FuseVfs FOPEN_KEEP_CACHE 4K read: {:.3} us/op (2000 reads, 1 daemon FUSE_READ)",
        dt.as_secs_f64() * 1e6 / 2000.0
    );

    // 2. Short-read EOF caching (37-byte file read with 4096-byte buffer): 100 reads -> 1 FUSE_READ!
    let short_entry = vfs.lookup(FUSE_ROOT_ID, "short.txt").expect("lookup short.txt");
    let short_h = vfs.open(short_entry.nodeid, 0).expect("open short.txt");
    let before_short = daemon_reads.load(Ordering::Acquire);
    for _ in 0..100 {
        let got = vfs.read(&short_h, 0, 4096).expect("short read");
        assert_eq!(got.len(), 37);
    }
    assert_eq!(
        daemon_reads.load(Ordering::Acquire),
        before_short + 1,
        "short-read EOF must be cached under FOPEN_KEEP_CACHE"
    );

    // 3. Write invalidation coherence: write new bytes -> next read must fetch updated data.
    vfs.write(&handle, 0, &[0x5A; 16]).expect("write");
    let after_w = vfs.read(&handle, 0, 4096).expect("read after write");
    assert_eq!(&after_w[..16], &[0x5A; 16]);
    assert_eq!(after_w[16], 0xA5);
    let reads_after_write = daemon_reads.load(Ordering::Acquire);
    assert!(reads_after_write >= before_short + 2);

    // 4. `FUSE_NOTIFY_INVAL_INODE` invalidates cached pages.
    vfs.cache().invalidate_inode(entry.nodeid, 0, 0);
    let _ = vfs.read(&handle, 0, 4096).expect("read after inval");
    assert_eq!(daemon_reads.load(Ordering::Acquire), reads_after_write + 1);

    // 5. Re-open WITHOUT `FOPEN_KEEP_CACHE` invalidates cached pages per Linux FUSE semantics.
    let reads_before_reopen = daemon_reads.load(Ordering::Acquire);
    keep_cache_flag.store(false, Ordering::Release);
    let uncached_h = vfs.open(entry.nodeid, 0).expect("open without keep_cache");
    let _ = vfs.read(&uncached_h, 0, 4096).expect("uncached read 1");
    let _ = vfs.read(&uncached_h, 0, 4096).expect("uncached read 2");
    assert_eq!(
        daemon_reads.load(Ordering::Acquire),
        reads_before_reopen + 2,
        "open without FOPEN_KEEP_CACHE must invalidate cache and hit daemon"
    );

    let _ = vfs.release(uncached_h);
    let _ = vfs.release(short_h);
    let _ = vfs.release(handle);
    let _ = vfs.destroy();
    transport.abort();
    let _ = daemon.join();
}

// ============================================================================
// 2. Cross-platform `hypercage-net` 128-conn short-lived TCP churn (0 drops!)
// ============================================================================

#[test]
fn m5f_virt_net_128_conn_short_lived_tcp_churn() {
    const WORKERS: usize = 128;
    const ITERS_PER_WORKER: usize = 16; // 2,048 short-lived TCP connections total
    const TOTAL_CONNS: usize = WORKERS * ITERS_PER_WORKER;

    let net = VirtNetContext::default_isolated();
    let srv_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 18080);

    let listener_id = {
        let mut r = net.router.lock().unwrap();
        let s = r
            .socket(net.ns_id, SockDomain::Inet, SockType::Stream, 0)
            .expect("create listener socket");
        r.bind(s, srv_addr).expect("bind 127.0.0.1:18080");
        // Explicitly test standard `listen(fd, 128)` under 128 concurrent churn threads!
        r.listen(s, 128).expect("listen");
        s
    };

    let srv_net = net.clone();
    let served = Arc::new(AtomicUsize::new(0));
    let served_c = Arc::clone(&served);
    let server = thread::spawn(move || {
        for _ in 0..TOTAL_CONNS {
            let (child, _peer) = srv_net
                .accept_wait_interruptible(listener_id, false, || false)
                .expect("accept");
            let (req, _) = srv_net
                .recvfrom_wait_interruptible(child, 64, false, false, || false)
                .expect("server recv");
            assert_eq!(req, b"PING");
            let wake = srv_net
                .router
                .lock()
                .unwrap()
                .sendto_with_wake(child, b"PONG", None)
                .expect("server send")
                .1;
            if let Some(peer) = wake {
                srv_net.wake_sock(peer);
            }
            let close_wake = srv_net
                .router
                .lock()
                .unwrap()
                .close_with_wake(child)
                .expect("server close");
            if let Some(peer) = close_wake {
                srv_net.wake_sock(peer);
            }
            served_c.fetch_add(1, Ordering::Relaxed);
        }
    });

    let barrier = Arc::new(Barrier::new(WORKERS + 1));
    let drops = Arc::new(AtomicUsize::new(0));
    let mut handles = Vec::with_capacity(WORKERS);
    for _ in 0..WORKERS {
        let cnet = net.clone();
        let bar = Arc::clone(&barrier);
        let drops_c = Arc::clone(&drops);
        handles.push(thread::spawn(move || {
            bar.wait();
            for _ in 0..ITERS_PER_WORKER {
                let cli = cnet
                    .router
                    .lock()
                    .unwrap()
                    .socket(cnet.ns_id, SockDomain::Inet, SockType::Stream, 0)
                    .expect("create client socket");
                let conn_res = cnet.router.lock().unwrap().connect_with_wake(cli, srv_addr);
                let wake_l = match conn_res {
                    Ok(w) => w,
                    Err(_) => {
                        drops_c.fetch_add(1, Ordering::Relaxed);
                        let _ = cnet.router.lock().unwrap().close(cli);
                        continue;
                    }
                };
                if let Some(l) = wake_l {
                    cnet.wake_sock(l);
                }
                let wake_s = cnet
                    .router
                    .lock()
                    .unwrap()
                    .sendto_with_wake(cli, b"PING", None)
                    .expect("client send")
                    .1;
                if let Some(p) = wake_s {
                    cnet.wake_sock(p);
                }
                let (resp, _) = cnet
                    .recvfrom_wait_interruptible(cli, 64, false, false, || false)
                    .expect("client recv");
                assert_eq!(resp, b"PONG");
                let wake_c = cnet
                    .router
                    .lock()
                    .unwrap()
                    .close_with_wake(cli)
                    .expect("client close");
                if let Some(p) = wake_c {
                    cnet.wake_sock(p);
                }
            }
        }));
    }

    let t0 = Instant::now();
    barrier.wait();
    for h in handles {
        h.join().expect("client worker join");
    }
    server.join().expect("server join");
    let elapsed = t0.elapsed();
    let rps = TOTAL_CONNS as f64 / elapsed.as_secs_f64();

    assert_eq!(
        drops.load(Ordering::Acquire),
        0,
        "128-conn short-lived TCP churn must have 0 drops"
    );
    assert_eq!(served.load(Ordering::Acquire), TOTAL_CONNS);
    eprintln!(
        "[m5f] hypercage-net 128-conn short-lived TCP churn: {TOTAL_CONNS}/{TOTAL_CONNS} OK, 0 drops, {:.0} RPS ({:.1} ms)",
        rps,
        elapsed.as_secs_f64() * 1e3
    );
}

// ============================================================================
// 3–5. Live `/dev/kvm` RSS Reclaim, AVX2/XSAVE/zstd, #VMEXIT/VFS/FUSE tests
// ============================================================================

#[cfg(target_os = "linux")]
mod kvm_m5f {
    use super::*;
    use std::path::{Path, PathBuf};
    use std::process::Command;

    use hypercage::{run_elf_live, FuseBroker, SandboxConfig};
    use hypercage_kernel::{MountSpec, StdioMode};

    fn have_kvm() -> bool {
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/kvm")
            .is_ok()
    }

    fn read_self_status_kb(key: &str) -> u64 {
        let text = std::fs::read_to_string("/proc/self/status").expect("read /proc/self/status");
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix(key) {
                let num = rest
                    .split_whitespace()
                    .next()
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(0);
                return num;
            }
        }
        0
    }

    /// Build a minimal static x86_64 Linux ELF64 executable from raw machine code + optional rodata.
    ///
    /// Code loads at `0x40_1000` (1 page RX); rodata (if any) loads at `0x40_2000` (1 page RO).
    fn build_x86_64_elf(code: &[u8], rodata: &[u8]) -> Vec<u8> {
        const LOAD_VADDR: u64 = 0x0040_0000;
        const CODE_OFF: usize = 0x1000;
        const RODATA_OFF: usize = 0x2000;
        assert!(code.len() <= 0x1000);
        assert!(rodata.len() <= 0x1000);

        let total_size = if rodata.is_empty() {
            CODE_OFF + 0x1000
        } else {
            RODATA_OFF + 0x1000
        };
        let mut elf = vec![0u8; total_size];

        // ELF64 header (64 bytes)
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2; // ELFCLASS64
        elf[5] = 1; // ELFDATA2LSB
        elf[6] = 1; // EV_CURRENT
        elf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        elf[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
        elf[20..24].copy_from_slice(&1u32.to_le_bytes());
        elf[24..32].copy_from_slice(&(LOAD_VADDR + CODE_OFF as u64).to_le_bytes()); // e_entry
        elf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        elf[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
        elf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        let phnum: u16 = if rodata.is_empty() { 1 } else { 2 };
        elf[56..58].copy_from_slice(&phnum.to_le_bytes());

        // Program header 0: PT_LOAD RX at 0x40_1000
        let mut write_phdr = |idx: usize, flags: u32, off: u64, vaddr: u64, sz: u64| {
            let p = 64 + idx * 56;
            elf[p..p + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
            elf[p + 4..p + 8].copy_from_slice(&flags.to_le_bytes());
            elf[p + 8..p + 16].copy_from_slice(&off.to_le_bytes());
            elf[p + 16..p + 24].copy_from_slice(&vaddr.to_le_bytes());
            elf[p + 24..p + 32].copy_from_slice(&vaddr.to_le_bytes());
            elf[p + 32..p + 40].copy_from_slice(&sz.to_le_bytes());
            elf[p + 40..p + 48].copy_from_slice(&sz.to_le_bytes());
            elf[p + 48..p + 56].copy_from_slice(&0x1000u64.to_le_bytes());
        };
        write_phdr(0, 5 /* PF_R | PF_X */, CODE_OFF as u64, LOAD_VADDR + CODE_OFF as u64, 0x1000);
        if !rodata.is_empty() {
            write_phdr(
                1,
                4, /* PF_R */
                RODATA_OFF as u64,
                LOAD_VADDR + RODATA_OFF as u64,
                0x1000,
            );
            elf[RODATA_OFF..RODATA_OFF + rodata.len()].copy_from_slice(rodata);
        }
        elf[CODE_OFF..CODE_OFF + code.len()].copy_from_slice(code);
        elf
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

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(tag: &str) -> Self {
            let p = std::env::temp_dir().join(format!(
                "hc_m5f_{tag}_{}_{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            std::fs::create_dir_all(&p).unwrap();
            Self(p)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn m5f_kvm_rss_reclaim_mmap_madvise_munmap_and_vmlck_zero() {
        if !have_kvm() {
            eprintln!("[m5f] skipping KVM RSS reclaim test (/dev/kvm unavailable)");
            return;
        }
        let Some(gcc) = find_in_path("gcc") else {
            eprintln!("[m5f] skipping KVM RSS reclaim test (gcc unavailable)");
            return;
        };
        let dir = TempDir::new("rss");
        let src = dir.path().join("rss_probe.c");
        let bin = dir.path().join("rss_probe");
        let gate_dir = dir.path().join("gates");
        std::fs::create_dir_all(&gate_dir).unwrap();

        // Guest C probe synchronizes each phase with the host test via simple marker files
        // inside a shared bind dir so the host reads exact `/proc/self/status` `VmRSS`/`VmLck`
        // at every phase while the VM is alive!
        let c_code = r#"
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

static void touch_file(const char *p) {
    int fd = open(p, O_CREAT | O_WRONLY | O_TRUNC, 0644);
    if (fd >= 0) {
        (void)write(fd, "1\n", 2);
        close(fd);
    }
}

static void wait_file(const char *p) {
    struct timespec ts = {0, 2000000}; // 2ms
    for (int i = 0; i < 5000; i++) {
        if (access(p, F_OK) == 0) return;
        nanosleep(&ts, NULL);
    }
    _exit(99);
}

int main(void) {
    const size_t SZ = 128UL * 1024UL * 1024UL;

    // Phase 0: baseline before mmap
    touch_file("/gates/p0_ready");
    wait_file("/gates/p0_go");

    // Phase 1: mmap 128 MiB untouched
    volatile uint8_t *buf = mmap(NULL, SZ, PROT_READ | PROT_WRITE,
                                 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (buf == MAP_FAILED) return 10;
    touch_file("/gates/p1_ready");
    wait_file("/gates/p1_go");

    // Phase 2: dirty every 4 KiB page of all 128 MiB
    for (size_t off = 0; off < SZ; off += 4096) {
        buf[off] = (uint8_t)((off >> 12) ^ 0x5A);
    }
    touch_file("/gates/p2_ready");
    wait_file("/gates/p2_go");

    // Phase 3: madvise(MADV_DONTNEED) -> host RSS must drop back to baseline!
    if (madvise((void *)buf, SZ, MADV_DONTNEED) != 0) return 11;
    touch_file("/gates/p3_ready");
    wait_file("/gates/p3_go");

    // Phase 4: verify demand-zero pages, re-dirty all 128 MiB, then munmap!
    for (size_t off = 0; off < SZ; off += 4096) {
        if (buf[off] != 0) return 12;
        buf[off] = 0xCC;
    }
    if (munmap((void *)buf, SZ) != 0) return 13;
    touch_file("/gates/p4_ready");
    wait_file("/gates/p4_go");
    return 0;
}
"#;
        std::fs::write(&src, c_code).unwrap();
        let st = Command::new(&gcc)
            .args(["-O2", "-o"])
            .arg(&bin)
            .arg(&src)
            .status()
            .expect("invoke gcc");
        assert!(st.success(), "gcc rss_probe failed");

        let mut cfg = SandboxConfig::transparent();
        cfg.ram_size = 256 * 1024 * 1024;
        cfg.stdio = StdioMode::Capture;
        cfg.timeout = Some(Duration::from_secs(30));
        cfg.rw_binds.push(MountSpec {
            guest_path: PathBuf::from("/gates"),
            host_path: gate_dir.clone(),
        });
        let bin_bytes = std::fs::read(&bin).expect("read rss_probe binary");
        let argv = vec![bin.to_string_lossy().into_owned()];

        let gate_host = gate_dir.clone();
        let observer = thread::spawn(move || {
            let wait_ready = |name: &str| {
                let p = gate_host.join(name);
                let deadline = Instant::now() + Duration::from_secs(20);
                while !p.exists() {
                    assert!(Instant::now() < deadline, "timed out waiting for {name}");
                    thread::sleep(Duration::from_millis(2));
                }
            };
            let release = |name: &str| {
                std::fs::write(gate_host.join(name), "go\n").unwrap();
            };

            wait_ready("p0_ready");
            let rss_base = read_self_status_kb("VmRSS:");
            let lck0 = read_self_status_kb("VmLck:");
            release("p0_go");

            wait_ready("p1_ready");
            let rss_untouched = read_self_status_kb("VmRSS:");
            let lck1 = read_self_status_kb("VmLck:");
            release("p1_go");

            wait_ready("p2_ready");
            let rss_touched = read_self_status_kb("VmRSS:");
            let lck2 = read_self_status_kb("VmLck:");
            release("p2_go");

            wait_ready("p3_ready");
            let rss_dontneed = read_self_status_kb("VmRSS:");
            let lck3 = read_self_status_kb("VmLck:");
            release("p3_go");

            wait_ready("p4_ready");
            let rss_munmap = read_self_status_kb("VmRSS:");
            let lck4 = read_self_status_kb("VmLck:");
            release("p4_go");

            (
                rss_base,
                rss_untouched,
                rss_touched,
                rss_dontneed,
                rss_munmap,
                [lck0, lck1, lck2, lck3, lck4],
            )
        });

        let report = run_elf_live(&bin_bytes, &argv, &[], &cfg).expect("run rss_probe in KVM");
        let (rss_base, rss_untouched, rss_touched, rss_dontneed, rss_munmap, lcks) =
            observer.join().expect("observer join");

        assert_eq!(report.exit_code, 0, "rss_probe exited non-zero: {:?}", report);

        let untouched_delta_mib = (rss_untouched as i64 - rss_base as i64) as f64 / 1024.0;
        let touched_delta_mib = (rss_touched as i64 - rss_base as i64) as f64 / 1024.0;
        let dontneed_delta_mib = (rss_dontneed as i64 - rss_base as i64) as f64 / 1024.0;
        let munmap_delta_mib = (rss_munmap as i64 - rss_base as i64) as f64 / 1024.0;

        eprintln!(
            "[m5f] KVM 128 MiB RSS reclaim: base={:.1} MiB, untouched_delta={:+.2} MiB, touched_delta={:+.1} MiB, madvise_dontneed_delta={:+.2} MiB, munmap_delta={:+.2} MiB, VmLck={:?} kB",
            rss_base as f64 / 1024.0,
            untouched_delta_mib,
            touched_delta_mib,
            dontneed_delta_mib,
            munmap_delta_mib,
            lcks
        );

        assert_eq!(lcks, [0, 0, 0, 0, 0], "VmLck must remain 0 kB throughout");
        assert!(
            untouched_delta_mib < 2.0,
            "untouched mmap(128 MiB) must increase VmRSS by < 2 MiB (got {untouched_delta_mib:.2} MiB)"
        );
        assert!(
            touched_delta_mib >= 115.0,
            "touching 128 MiB must increase VmRSS by ~128 MiB (got {touched_delta_mib:.1} MiB)"
        );
        assert!(
            dontneed_delta_mib < 4.0,
            "madvise(MADV_DONTNEED) must drop VmRSS within < 4 MiB of baseline (got {dontneed_delta_mib:+.2} MiB)"
        );
        assert!(
            munmap_delta_mib < 4.0,
            "munmap(128 MiB) must drop VmRSS within < 4 MiB of baseline (got {munmap_delta_mib:+.2} MiB)"
        );
    }

    #[test]
    fn m5f_kvm_avx2_xsave_and_zstd_native() {
        if !have_kvm() {
            eprintln!("[m5f] skipping KVM AVX2 test (/dev/kvm unavailable)");
            return;
        }
        // Check whether host CPU supports AVX2 via /proc/cpuinfo before asserting AVX2 execution.
        let cpuinfo = std::fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
        if !cpuinfo.contains(" avx2") {
            eprintln!("[m5f] skipping KVM AVX2 test (host CPU lacks avx2)");
            return;
        }

        // Prepare two 32-byte (8 x u32) vectors in rodata at 0x40_2000 and 0x40_2020.
        let mut rodata = Vec::with_capacity(64);
        for i in 0u32..8 {
            rodata.extend_from_slice(&(100 + i).to_le_bytes());
        }
        for i in 0u32..8 {
            rodata.extend_from_slice(&(200 + i * 10).to_le_bytes());
        }

        // Pure x86_64 machine code (at 0x40_1000):
        // 1. cpuid(1) -> save ecx to [rsp]
        // 2. cpuid(7, 0) -> save ebx to [rsp+4]
        // 3. xgetbv(0) -> save eax to [rsp+8], edx to [rsp+12]
        // 4. vmovdqu ymm0, [0x402000]
        // 5. vmovdqu ymm1, [0x402020]
        // 6. vpaddd ymm0, ymm0, ymm1
        // 7. vmovdqu [rsp+16], ymm0
        // 8. vzeroupper
        // 9. write(1, rsp, 48)
        // 10. exit_group(0)
        #[rustfmt::skip]
        let code: Vec<u8> = vec![
            0x48, 0x83, 0xEC, 0x40,                         // sub rsp, 64
            // cpuid(1)
            0xB8, 0x01, 0x00, 0x00, 0x00,                   // mov eax, 1
            0x31, 0xC9,                                     // xor ecx, ecx
            0x0F, 0xA2,                                     // cpuid
            0x89, 0x0C, 0x24,                               // mov [rsp], ecx
            // cpuid(7, 0)
            0xB8, 0x07, 0x00, 0x00, 0x00,                   // mov eax, 7
            0x31, 0xC9,                                     // xor ecx, ecx
            0x0F, 0xA2,                                     // cpuid
            0x89, 0x5C, 0x24, 0x04,                         // mov [rsp+4], ebx
            // xgetbv(0)
            0x31, 0xC9,                                     // xor ecx, ecx
            0x0F, 0x01, 0xD0,                               // xgetbv
            0x89, 0x44, 0x24, 0x08,                         // mov [rsp+8], eax
            0x89, 0x54, 0x24, 0x0C,                         // mov [rsp+12], edx
            // rsi = 0x402000, rdi = 0x402020
            0xBE, 0x00, 0x20, 0x40, 0x00,                   // mov esi, 0x402000
            0xBF, 0x20, 0x20, 0x40, 0x00,                   // mov edi, 0x402020
            // vmovdqu ymm0, [rsi]  (VEX.256.F3.0F 6F /r)
            0xC5, 0xFE, 0x6F, 0x06,
            // vmovdqu ymm1, [rdi]
            0xC5, 0xFE, 0x6F, 0x0F,
            // vpaddd ymm0, ymm0, ymm1  (VEX.256.66.0F FE /r, vvvv=~0=1111, modrm=0xC1)
            0xC5, 0xFD, 0xFE, 0xC1,
            // vmovdqu [rsp+16], ymm0  (VEX.256.F3.0F 7F /r)
            0xC5, 0xFE, 0x7F, 0x44, 0x24, 0x10,
            // vzeroupper
            0xC5, 0xF8, 0x77,
            // write(1, rsp, 48)
            0xB8, 0x01, 0x00, 0x00, 0x00,                   // mov eax, 1 (SYS_write)
            0xBF, 0x01, 0x00, 0x00, 0x00,                   // mov edi, 1
            0x48, 0x89, 0xE6,                               // mov rsi, rsp
            0xBA, 0x30, 0x00, 0x00, 0x00,                   // mov edx, 48
            0x0F, 0x05,                                     // syscall
            // exit_group(0)
            0xB8, 0xE7, 0x00, 0x00, 0x00,                   // mov eax, 231
            0x31, 0xFF,                                     // xor edi, edi
            0x0F, 0x05,                                     // syscall
        ];

        let elf_bytes = build_x86_64_elf(&code, &rodata);
        let dir = TempDir::new("avx2");
        let elf_path = dir.path().join("avx2_probe");
        std::fs::write(&elf_path, &elf_bytes).unwrap();

        let mut cfg = SandboxConfig::transparent();
        cfg.stdio = StdioMode::Capture;
        cfg.timeout = Some(Duration::from_secs(10));
        let argv = vec![elf_path.to_string_lossy().into_owned()];
        let report = run_elf_live(&elf_bytes, &argv, &[], &cfg).expect("run avx2_probe in KVM");
        assert_eq!(report.exit_code, 0, "AVX2 guest must execute with 0 #UD");
        assert_eq!(report.captured_stdout.len(), 48);

        let cpuid1_ecx = u32::from_le_bytes(report.captured_stdout[0..4].try_into().unwrap());
        let cpuid7_ebx = u32::from_le_bytes(report.captured_stdout[4..8].try_into().unwrap());
        let xcr0_lo = u32::from_le_bytes(report.captured_stdout[8..12].try_into().unwrap());

        assert_ne!(cpuid1_ecx & (1 << 26), 0, "CPUID.1:ECX.XSAVE must be set");
        assert_ne!(cpuid1_ecx & (1 << 27), 0, "CPUID.1:ECX.OSXSAVE must be set");
        assert_ne!(cpuid1_ecx & (1 << 28), 0, "CPUID.1:ECX.AVX must be set");
        assert_ne!(cpuid7_ebx & (1 << 5), 0, "CPUID.7:EBX.AVX2 must be set");
        assert_eq!(xcr0_lo & 0x7, 0x7, "XCR0 must enable x87|SSE|AVX");

        for i in 0u32..8 {
            let off = 16 + (i as usize) * 4;
            let got = u32::from_le_bytes(report.captured_stdout[off..off + 4].try_into().unwrap());
            let expected = (100 + i) + (200 + i * 10);
            assert_eq!(got, expected, "AVX2 vpaddd lane {i} mismatch");
        }
        eprintln!(
            "[m5f] KVM AVX2/XSAVE verified: cpuid1.ecx={cpuid1_ecx:#x}, cpuid7.ebx={cpuid7_ebx:#x}, XCR0={xcr0_lo:#x}, 8/8 AVX2 lanes exact"
        );

        // Optional real unmodified `zstd -3` throughput check if `zstd` is on PATH.
        if let Some(zstd_bin) = find_in_path("zstd") {
            let data_file = dir.path().join("input_16m.bin");
            let out_file = dir.path().join("input_16m.zst");
            // 16 MiB patterned compressible buffer.
            let mut payload = vec![0u8; 16 * 1024 * 1024];
            for (i, chunk) in payload.chunks_mut(64).enumerate() {
                let s = format!("hypercage-m5f-avx2-zstd-block-{i:08x}-payload-0123456789abcdef\n");
                let b = s.as_bytes();
                let n = b.len().min(chunk.len());
                chunk[..n].copy_from_slice(&b[..n]);
            }
            std::fs::write(&data_file, &payload).unwrap();

            let zstd_bytes = std::fs::read(&zstd_bin).expect("read zstd binary");
            let zargv = vec![
                zstd_bin.to_string_lossy().into_owned(),
                "-3".into(),
                "-f".into(),
                data_file.to_string_lossy().into_owned(),
                "-o".into(),
                out_file.to_string_lossy().into_owned(),
            ];
            let mut zcfg = SandboxConfig::transparent();
            zcfg.ram_size = 256 * 1024 * 1024;
            zcfg.stdio = StdioMode::Capture;
            zcfg.timeout = Some(Duration::from_secs(30));

            let t0 = Instant::now();
            let zrep = run_elf_live(&zstd_bytes, &zargv, &[], &zcfg).expect("run zstd -3 in KVM");
            let dt = t0.elapsed();
            assert_eq!(
                zrep.exit_code,
                0,
                "zstd -3 failed: {:?}",
                String::from_utf8_lossy(&zrep.captured_stderr)
            );
            let mib_s = 16.0 / dt.as_secs_f64();
            eprintln!(
                "[m5f] KVM native zstd -3 (16 MiB): {:.1} ms ({:.1} MiB/s)",
                dt.as_secs_f64() * 1e3,
                mib_s
            );
        }
    }

    #[test]
    fn m5f_kvm_vmexit_vfs_and_guest_fuse_keep_cache_bench() {
        if !have_kvm() {
            eprintln!("[m5f] skipping KVM latency benchmark (/dev/kvm unavailable)");
            return;
        }
        let Some(gcc) = find_in_path("gcc") else {
            eprintln!("[m5f] skipping KVM latency benchmark (gcc unavailable)");
            return;
        };

        let dir = TempDir::new("bench");
        let src = dir.path().join("bench.c");
        let bin = dir.path().join("bench");
        let c_code = r#"
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

int main(void) {
    uint64_t t0, t1;
    // 1. getuid() #VMEXIT latency (10,000 iters)
    t0 = now_ns();
    for (int i = 0; i < 10000; i++) {
        (void)syscall(SYS_getuid);
    }
    t1 = now_ns();
    double getuid_us = (double)(t1 - t0) / (10000.0 * 1000.0);

    // 2. stat("/dev/null") (5,000 iters)
    struct stat st;
    t0 = now_ns();
    for (int i = 0; i < 5000; i++) {
        if (stat("/dev/null", &st) != 0) return 2;
    }
    t1 = now_ns();
    double stat_null_us = (double)(t1 - t0) / (5000.0 * 1000.0);

    // 3. open+read+close("/proc/self/stat") (2,000 iters)
    char buf[512];
    t0 = now_ns();
    for (int i = 0; i < 2000; i++) {
        int fd = open("/proc/self/stat", O_RDONLY);
        if (fd < 0) return 3;
        ssize_t n = read(fd, buf, sizeof(buf));
        close(fd);
        if (n <= 0) return 4;
    }
    t1 = now_ns();
    double proc_stat_us = (double)(t1 - t0) / (2000.0 * 1000.0);

    // 4. open+read+close("/tmp/bench.txt") on --tmpfs /tmp (2,000 iters)
    int wfd = open("/tmp/bench.txt", O_CREAT | O_WRONLY | O_TRUNC, 0644);
    if (wfd < 0) return 5;
    if (write(wfd, "hello-tmpfs-bench\n", 18) != 18) return 6;
    close(wfd);
    t0 = now_ns();
    for (int i = 0; i < 2000; i++) {
        int fd = open("/tmp/bench.txt", O_RDONLY);
        if (fd < 0) return 7;
        ssize_t n = read(fd, buf, sizeof(buf));
        close(fd);
        if (n != 18) return 8;
    }
    t1 = now_ns();
    double tmpfs_us = (double)(t1 - t0) / (2000.0 * 1000.0);

    // 5. Guest FUSE FOPEN_KEEP_CACHE pread (2,000 iters of 4096 B)
    int ffd = open("/mnt/fuse/cached.bin", O_RDONLY);
    if (ffd < 0) return 9;
    char fbuf[4096];
    if (pread(ffd, fbuf, 4096, 0) != 4096) return 10; // warm cache (1 daemon FUSE_READ)
    t0 = now_ns();
    for (int i = 0; i < 2000; i++) {
        if (pread(ffd, fbuf, 4096, 0) != 4096) return 11;
    }
    t1 = now_ns();
    close(ffd);
    double fuse_pread_us = (double)(t1 - t0) / (2000.0 * 1000.0);

    printf("getuid=%.2f stat_null=%.2f proc_stat=%.2f tmpfs_orc=%.2f fuse_pread=%.2f\n",
           getuid_us, stat_null_us, proc_stat_us, tmpfs_us, fuse_pread_us);
    return 0;
}
"#;
        std::fs::write(&src, c_code).unwrap();
        let st = Command::new(&gcc)
            .args(["-O2", "-o"])
            .arg(&bin)
            .arg(&src)
            .status()
            .expect("invoke gcc");
        assert!(st.success(), "gcc bench failed");

        // Mount an in-process FUSE daemon serving `/mnt/fuse/cached.bin` with FOPEN_KEEP_CACHE.
        let broker = Arc::new(FuseBroker::new());
        let transport = Arc::new(FuseTransport::new());
        let vfs = Arc::new(FuseVfs::with_defaults(Arc::clone(&transport)));
        broker
            .mount("/mnt/fuse", Arc::clone(&vfs))
            .expect("mount /mnt/fuse");
        let fuse_reads = Arc::new(AtomicUsize::new(0));
        let daemon_t = Arc::clone(&transport);
        let fuse_reads_c = Arc::clone(&fuse_reads);
        let daemon = thread::spawn(move || {
            let payload = vec![0x42u8; 4096];
            let send_reply = |unique: u64, error: i32, body: &[u8]| {
                let mut pkt = Vec::with_capacity(FuseOutHeader::SIZE + body.len());
                FuseOutHeader {
                    len: (FuseOutHeader::SIZE + body.len()) as u32,
                    error,
                    unique,
                }
                .encode_into(&mut pkt);
                pkt.extend_from_slice(body);
                let _ = daemon_t.dev_write(&pkt);
            };
            while let Ok(raw) = daemon_t.dev_read_vec() {
                let hdr = FuseInHeader::decode(&raw[..FuseInHeader::SIZE]).unwrap();
                match FuseOpcode::from_u32(hdr.opcode) {
                    Some(FuseOpcode::Init) => {
                        let out = FuseInitOut {
                            major: 7,
                            minor: 45,
                            max_readahead: 131072,
                            flags: 0,
                            max_background: 12,
                            congestion_threshold: 9,
                            max_write: 131072,
                            time_gran: 1,
                            max_pages: 32,
                            map_alignment: 12,
                            flags2: 0,
                            max_stack_depth: 2,
                            request_timeout: 30,
                            unused: [0; 11],
                        };
                        send_reply(hdr.unique, 0, &out.to_bytes());
                    }
                    Some(FuseOpcode::Getattr) => {
                        let attr = if hdr.nodeid == FUSE_ROOT_ID {
                            FuseAttr {
                                ino: FUSE_ROOT_ID,
                                size: 0,
                                blocks: 0,
                                mode: 0o040755,
                                nlink: 2,
                                blksize: 4096,
                                ..Default::default()
                            }
                        } else {
                            FuseAttr {
                                ino: 2,
                                size: 4096,
                                blocks: 8,
                                mode: 0o100444,
                                nlink: 1,
                                blksize: 4096,
                                ..Default::default()
                            }
                        };
                        let out = FuseAttrOut {
                            attr_valid: 60,
                            attr_valid_nsec: 0,
                            dummy: 0,
                            attr,
                        };
                        send_reply(hdr.unique, 0, &out.to_bytes());
                    }
                    Some(FuseOpcode::Lookup) => {
                        let attr = FuseAttr {
                            ino: 2,
                            size: 4096,
                            blocks: 8,
                            mode: 0o100444,
                            nlink: 1,
                            blksize: 4096,
                            ..Default::default()
                        };
                        let entry = FuseEntryOut {
                            nodeid: 2,
                            generation: 1,
                            entry_valid: 60,
                            attr_valid: 60,
                            entry_valid_nsec: 0,
                            attr_valid_nsec: 0,
                            attr,
                        };
                        send_reply(hdr.unique, 0, &entry.to_bytes());
                    }
                    Some(FuseOpcode::Open) => {
                        let out = FuseOpenOut {
                            fh: 7,
                            open_flags: FOPEN_KEEP_CACHE,
                            backing_id: 0,
                        };
                        send_reply(hdr.unique, 0, &out.to_bytes());
                    }
                    Some(FuseOpcode::Read) => {
                        fuse_reads_c.fetch_add(1, Ordering::AcqRel);
                        send_reply(hdr.unique, 0, &payload);
                    }
                    Some(FuseOpcode::Release) | Some(FuseOpcode::Flush) => {
                        send_reply(hdr.unique, 0, &[]);
                    }
                    Some(FuseOpcode::Destroy) => {
                        send_reply(hdr.unique, 0, &[]);
                        break;
                    }
                    _ => send_reply(hdr.unique, -hypercage_fuse::errno::ENOSYS, &[]),
                }
            }
        });
        vfs.init().expect("FUSE_INIT");

        let bin_bytes = std::fs::read(&bin).expect("read bench binary");
        let argv = vec![bin.to_string_lossy().into_owned()];
        let mut cfg = SandboxConfig::transparent();
        cfg.stdio = StdioMode::Capture;
        cfg.timeout = Some(Duration::from_secs(30));
        cfg.tmpfs_mounts.push(PathBuf::from("/tmp"));
        cfg.fuse_broker = Some(broker);

        let report = run_elf_live(&bin_bytes, &argv, &[], &cfg).expect("run bench in KVM");
        let _ = vfs.destroy();
        transport.abort();
        let _ = daemon.join();

        let out = String::from_utf8_lossy(&report.captured_stdout);
        assert_eq!(
            report.exit_code,
            0,
            "bench failed: stdout={out:?} stderr={:?}",
            String::from_utf8_lossy(&report.captured_stderr)
        );
        assert_eq!(
            fuse_reads.load(Ordering::Acquire),
            1,
            "guest FUSE FOPEN_KEEP_CACHE pread x2001 must trigger ONLY 1 daemon FUSE_READ!"
        );
        eprintln!("[m5f] KVM live microbench (us/op): {}", out.trim());
    }
}
