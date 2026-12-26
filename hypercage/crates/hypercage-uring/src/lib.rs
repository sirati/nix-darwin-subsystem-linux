#![deny(unsafe_op_in_unsafe_fn)]
#![deny(unsafe_code)]

//! General-purpose cross-platform pure-Rust `io_uring` engine (`hypercage-uring`).
//!
//! Zero external crate dependencies (`std` only) and zero C code.
//! Every ring/engine/worker/reactor/UAPI module enforces `#![forbid(unsafe_code)]`;
//! minimal OS FFI (`epoll` on Linux, `kqueue` on macOS, POSIX `mmap`) is confined
//! strictly to [`sys`].

pub mod backend;
pub mod engine;
pub mod errno;
pub mod memory;
pub mod reactor;
#[allow(unsafe_code)]
pub mod sys;
pub mod uapi;
pub mod worker;

pub use backend::{NoopUringBackend, PollSource, RegisteredBufferDesc, UringBackend};
pub use engine::{IoUringEngine, UringMetrics};
pub use memory::{AtomicRingMemory, RingMemory};
#[cfg(unix)]
pub use sys::MmapRingMemory;
pub use sys::{OsReactor, ReactorEvent};
pub use uapi::*;
pub use worker::{InFlightTracker, UringWorkerPool, DEFAULT_WORKER_THREADS};

#[cfg(test)]
mod tests {
    #![forbid(unsafe_code)]

    use std::collections::HashMap;
    use std::fs::{File, OpenOptions};
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::os::unix::fs::FileExt;
    use std::os::unix::io::AsRawFd;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use super::*;

    const SQ_ADDR: u64 = 0x0000;
    const CQ_ADDR: u64 = 0x2000;
    const SQES_ADDR: u64 = 0x4000;
    const DATA_ADDR: u64 = 0x8000;

    fn setup_test_ring(
        entries: u32,
        flags: u32,
        sq_idle_ms: u32,
        backend: Arc<dyn UringBackend>,
    ) -> (IoUringEngine, Arc<AtomicRingMemory>) {
        let mem = Arc::new(AtomicRingMemory::new(64 * 1024));
        let params_in = IoUringParams {
            flags,
            sq_thread_idle: sq_idle_ms,
            ..Default::default()
        };
        let engine = IoUringEngine::new(entries, &params_in, backend).unwrap();
        let mem_dyn: Arc<dyn RingMemory> = mem.clone();
        engine
            .record_mmap(IORING_OFF_SQ_RING, SQ_ADDR, Arc::clone(&mem_dyn))
            .unwrap();
        engine
            .record_mmap(IORING_OFF_CQ_RING, CQ_ADDR, Arc::clone(&mem_dyn))
            .unwrap();
        engine
            .record_mmap(IORING_OFF_SQES, SQES_ADDR, mem_dyn)
            .unwrap();
        (engine, mem)
    }

    fn push_sqe(mem: &dyn RingMemory, sqe: &IoUringSqe, sqe128: bool) {
        let mask = mem.read_u32(SQ_ADDR + u64::from(SQ_RING_MASK_OFF)).unwrap();
        let tail = mem
            .atomic_load_u32(SQ_ADDR + u64::from(SQ_RING_TAIL_OFF), Ordering::Relaxed)
            .unwrap();
        let idx = tail & mask;
        let sqe_sz = if sqe128 { 128u64 } else { 64u64 };
        mem.write_bytes(SQES_ADDR + u64::from(idx) * sqe_sz, &sqe.encode(sqe128))
            .unwrap();
        mem.write_u32(SQ_ADDR + u64::from(SQ_RING_ARRAY_OFF) + u64::from(idx) * 4, idx)
            .unwrap();
        mem.atomic_store_u32(
            SQ_ADDR + u64::from(SQ_RING_TAIL_OFF),
            tail.wrapping_add(1),
            Ordering::Release,
        )
        .unwrap();
    }

    fn pop_cqe(mem: &dyn RingMemory) -> Option<IoUringCqe> {
        let head = mem
            .atomic_load_u32(CQ_ADDR + u64::from(CQ_RING_HEAD_OFF), Ordering::Relaxed)
            .unwrap();
        let tail = mem
            .atomic_load_u32(CQ_ADDR + u64::from(CQ_RING_TAIL_OFF), Ordering::Acquire)
            .unwrap();
        if head == tail {
            return None;
        }
        let mask = mem.read_u32(CQ_ADDR + u64::from(CQ_RING_MASK_OFF)).unwrap();
        let slot = head & mask;
        let mut raw = [0u8; 16];
        mem.read_bytes(
            CQ_ADDR + u64::from(CQ_RING_CQES_OFF) + u64::from(slot) * 16,
            &mut raw,
        )
        .unwrap();
        mem.atomic_store_u32(
            CQ_ADDR + u64::from(CQ_RING_HEAD_OFF),
            head.wrapping_add(1),
            Ordering::Release,
        )
        .unwrap();
        Some(IoUringCqe::decode(&raw).unwrap())
    }

    struct LocalFileBackend {
        root: PathBuf,
        files: Mutex<HashMap<i32, File>>,
        next_fd: AtomicUsize,
        extra_rings: Mutex<HashMap<i32, Arc<IoUringEngine>>>,
    }

    impl LocalFileBackend {
        fn new(root: PathBuf) -> Self {
            Self {
                root,
                files: Mutex::new(HashMap::new()),
                next_fd: AtomicUsize::new(10),
                extra_rings: Mutex::new(HashMap::new()),
            }
        }
    }

    impl UringBackend for LocalFileBackend {
        fn openat(&self, _dirfd: i32, path: &str, flags: i32, _mode: u32) -> Result<i32, i32> {
            let rel = path.trim_start_matches('/');
            let full = self.root.join(rel);
            let mut oo = OpenOptions::new();
            let acc = flags & 3;
            match acc {
                0 => {
                    oo.read(true);
                }
                1 => {
                    oo.write(true);
                }
                _ => {
                    oo.read(true).write(true);
                }
            }
            if (flags & 0o100) != 0 {
                oo.create(true);
            }
            if (flags & 0o1000) != 0 {
                oo.truncate(true);
            }
            let f = oo.open(full).map_err(|e| errno::from_io_error(&e))?;
            let fd = self.next_fd.fetch_add(1, Ordering::Relaxed) as i32;
            self.files.lock().unwrap().insert(fd, f);
            Ok(fd)
        }

        fn close(&self, fd: i32) -> Result<(), i32> {
            self.files
                .lock()
                .unwrap()
                .remove(&fd)
                .map(|_| ())
                .ok_or(errno::EBADF)
        }

        fn read(&self, fd: i32, offset: Option<u64>, buf: &mut [u8]) -> Result<usize, i32> {
            let mut guard = self.files.lock().unwrap();
            let f = guard.get_mut(&fd).ok_or(errno::EBADF)?;
            match offset {
                Some(off) => f.read_at(buf, off).map_err(|e| errno::from_io_error(&e)),
                None => f.read(buf).map_err(|e| errno::from_io_error(&e)),
            }
        }

        fn write(&self, fd: i32, offset: Option<u64>, data: &[u8]) -> Result<usize, i32> {
            let mut guard = self.files.lock().unwrap();
            let f = guard.get_mut(&fd).ok_or(errno::EBADF)?;
            match offset {
                Some(off) => f.write_at(data, off).map_err(|e| errno::from_io_error(&e)),
                None => f.write(data).map_err(|e| errno::from_io_error(&e)),
            }
        }

        fn fsync(&self, fd: i32, datasync: bool) -> Result<(), i32> {
            let guard = self.files.lock().unwrap();
            let f = guard.get(&fd).ok_or(errno::EBADF)?;
            let res = if datasync { f.sync_data() } else { f.sync_all() };
            res.map_err(|e| errno::from_io_error(&e))
        }

        fn statx(&self, _dirfd: i32, path: &str, _flags: i32, _mask: u32) -> Result<[u8; 256], i32> {
            let rel = path.trim_start_matches('/');
            let meta = std::fs::metadata(self.root.join(rel))
                .map_err(|e| errno::from_io_error(&e))?;
            let mut stx = [0u8; 256];
            stx[40..48].copy_from_slice(&meta.len().to_le_bytes());
            Ok(stx)
        }

        fn post_msg_ring(&self, target_fd: i32, cqe: IoUringCqe) -> Result<(), i32> {
            let ring = self
                .extra_rings
                .lock()
                .unwrap()
                .get(&target_fd)
                .cloned()
                .ok_or(errno::EBADF)?;
            ring.post_external_cqe(cqe)
        }
    }

    #[test]
    fn uapi_struct_sizes_and_roundtrips() {
        let p = IoUringParams {
            sq_entries: 16,
            cq_entries: 32,
            flags: IORING_SETUP_SQPOLL | IORING_SETUP_CQSIZE,
            sq_thread_idle: 250,
            features: HYPERCAGE_URING_FEATURES,
            sq_off: IoSqringOffsets::standard(),
            cq_off: IoCqringOffsets::standard(),
            ..Default::default()
        };
        let enc = p.encode();
        assert_eq!(enc.len(), 120);
        assert_eq!(IoUringParams::decode(&enc).unwrap(), p);

        let sqe = IoUringSqe {
            opcode: IORING_OP_READ,
            flags: IOSQE_IO_LINK | IOSQE_FIXED_FILE,
            fd: 2,
            off: 64,
            addr: 0x1000,
            len: 512,
            user_data: 0xDEAD_BEEF,
            ..Default::default()
        };
        let raw64 = sqe.encode(false);
        assert_eq!(raw64.len(), 64);
        assert_eq!(IoUringSqe::decode(&raw64).unwrap(), sqe);
    }

    #[test]
    fn sqpoll_zero_enter_batch_and_idle_wakeup() {
        let dir = std::env::temp_dir().join(format!(
            "hc_uring_sqpoll_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let backend = Arc::new(LocalFileBackend::new(dir.clone()));
        let fd = backend.openat(-100, "/sqpoll.bin", 0o102, 0o644).unwrap();

        let (engine, mem) = setup_test_ring(64, IORING_SETUP_SQPOLL, 25, backend);
        mem.write_bytes(DATA_ADDR, b"SQPOLL-ZERO-EXIT").unwrap();

        // Submit 16 NOPs + linked WRITE -> READ purely by advancing SQ tail (0 enter calls!).
        for i in 0..16u64 {
            push_sqe(
                mem.as_ref(),
                &IoUringSqe {
                    opcode: IORING_OP_NOP,
                    user_data: 100 + i,
                    ..Default::default()
                },
                false,
            );
        }
        push_sqe(
            mem.as_ref(),
            &IoUringSqe {
                opcode: IORING_OP_WRITE,
                flags: IOSQE_IO_LINK,
                fd,
                off: 0,
                addr: DATA_ADDR,
                len: 16,
                user_data: 200,
                ..Default::default()
            },
            false,
        );
        push_sqe(
            mem.as_ref(),
            &IoUringSqe {
                opcode: IORING_OP_READ,
                fd,
                off: 0,
                addr: DATA_ADDR + 64,
                len: 16,
                user_data: 201,
                ..Default::default()
            },
            false,
        );

        let deadline = Instant::now() + Duration::from_secs(3);
        let mut cqes = Vec::new();
        while cqes.len() < 18 {
            if let Some(c) = pop_cqe(mem.as_ref()) {
                cqes.push(c);
            } else {
                assert!(Instant::now() < deadline, "SQPOLL timed out");
                std::thread::sleep(Duration::from_millis(1));
            }
        }
        assert_eq!(cqes.len(), 18);
        assert!(cqes.iter().all(|c| c.res >= 0));
        let mut read_back = [0u8; 16];
        mem.read_bytes(DATA_ADDR + 64, &mut read_back).unwrap();
        assert_eq!(&read_back, b"SQPOLL-ZERO-EXIT");
        assert!(engine.metrics().sqpoll_submissions >= 18);

        // Wait past `sq_thread_idle` (25ms) -> verify `IORING_SQ_NEED_WAKEUP` is set!
        let idle_deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let flags = mem
                .atomic_load_u32(SQ_ADDR + u64::from(SQ_RING_FLAGS_OFF), Ordering::Acquire)
                .unwrap();
            if (flags & IORING_SQ_NEED_WAKEUP) != 0 {
                break;
            }
            assert!(
                Instant::now() < idle_deadline,
                "SQPOLL did not enter idle sleep with IORING_SQ_NEED_WAKEUP"
            );
            std::thread::sleep(Duration::from_millis(5));
        }

        // Submit one more NOP while parked and wake via IORING_ENTER_SQ_WAKEUP!
        push_sqe(
            mem.as_ref(),
            &IoUringSqe {
                opcode: IORING_OP_NOP,
                user_data: 999,
                ..Default::default()
            },
            false,
        );
        engine
            .enter(0, 1, IORING_ENTER_SQ_WAKEUP | IORING_ENTER_GETEVENTS)
            .unwrap();
        let c = pop_cqe(mem.as_ref()).unwrap();
        assert_eq!(c.user_data, 999);
        assert_eq!(c.res, 0);
        assert!(engine.metrics().sqpoll_idle_sleeps >= 1);
        assert!(engine.metrics().sqpoll_wakeups >= 1);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn link_error_cancellation_hardlink_drain_fixed_bufs_and_msg_ring() {
        let dir = std::env::temp_dir().join(format!(
            "hc_uring_link_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let backend = Arc::new(LocalFileBackend::new(dir.clone()));

        let (engine, mem) = setup_test_ring(32, 0, 0, backend.clone());

        // Register 2 fixed files (initially -1) and 1 fixed buffer at DATA_ADDR..DATA_ADDR+256
        mem.write_u32(DATA_ADDR + 1024, (-1i32) as u32).unwrap();
        mem.write_u32(DATA_ADDR + 1028, (-1i32) as u32).unwrap();
        assert_eq!(
            engine
                .register(IORING_REGISTER_FILES, DATA_ADDR + 1024, 2, mem.as_ref())
                .unwrap(),
            0
        );
        let iov = IoVec {
            iov_base: DATA_ADDR,
            iov_len: 256,
        };
        mem.write_bytes(DATA_ADDR + 1056, &iov.encode()).unwrap();
        assert_eq!(
            engine
                .register(IORING_REGISTER_BUFFERS, DATA_ADDR + 1056, 1, mem.as_ref())
                .unwrap(),
            0
        );

        // Write path "/hello.txt\0" and payload "FIXED-IOV!"
        mem.write_bytes(DATA_ADDR + 2000, b"/hello.txt\0").unwrap();
        mem.write_bytes(DATA_ADDR, b"FIXED-IOV!").unwrap();

        // Chain 1: OPENAT (into fixed slot 0 via file_index = 1) -> LINK -> WRITE_FIXED -> LINK -> FSYNC -> LINK -> READ_FIXED -> CLOSE(fixed slot 0)
        push_sqe(
            mem.as_ref(),
            &IoUringSqe {
                opcode: IORING_OP_OPENAT,
                flags: IOSQE_IO_LINK,
                fd: -100,
                addr: DATA_ADDR + 2000,
                len: 0o644,
                op_flags: 0o102,
                file_index: 1,
                user_data: 1,
                ..Default::default()
            },
            false,
        );
        push_sqe(
            mem.as_ref(),
            &IoUringSqe {
                opcode: IORING_OP_WRITE_FIXED,
                flags: IOSQE_FIXED_FILE | IOSQE_IO_LINK,
                fd: 0,
                off: 0,
                addr: DATA_ADDR,
                len: 10,
                buf_index: 0,
                user_data: 2,
                ..Default::default()
            },
            false,
        );
        push_sqe(
            mem.as_ref(),
            &IoUringSqe {
                opcode: IORING_OP_FSYNC,
                flags: IOSQE_FIXED_FILE | IOSQE_IO_LINK,
                fd: 0,
                user_data: 3,
                ..Default::default()
            },
            false,
        );
        push_sqe(
            mem.as_ref(),
            &IoUringSqe {
                opcode: IORING_OP_READ_FIXED,
                flags: IOSQE_FIXED_FILE | IOSQE_IO_LINK,
                fd: 0,
                off: 0,
                addr: DATA_ADDR + 64,
                len: 10,
                buf_index: 0,
                user_data: 4,
                ..Default::default()
            },
            false,
        );
        push_sqe(
            mem.as_ref(),
            &IoUringSqe {
                opcode: IORING_OP_CLOSE,
                file_index: 1,
                user_data: 5,
                ..Default::default()
            },
            false,
        );

        // Chain 2 (after DRAIN): OPENAT nonexistent -> LINK -> NOP (must be -ECANCELED!)
        mem.write_bytes(DATA_ADDR + 2100, b"/does_not_exist\0")
            .unwrap();
        push_sqe(
            mem.as_ref(),
            &IoUringSqe {
                opcode: IORING_OP_OPENAT,
                flags: IOSQE_IO_DRAIN | IOSQE_IO_LINK,
                fd: -100,
                addr: DATA_ADDR + 2100,
                op_flags: 0,
                user_data: 10,
                ..Default::default()
            },
            false,
        );
        push_sqe(
            mem.as_ref(),
            &IoUringSqe {
                opcode: IORING_OP_NOP,
                user_data: 11,
                ..Default::default()
            },
            false,
        );

        // Chain 3: MSG_RING self (fd = -1) posts user_data=777, res=42
        push_sqe(
            mem.as_ref(),
            &IoUringSqe {
                opcode: IORING_OP_MSG_RING,
                fd: -1,
                off: 777,
                len: 42,
                user_data: 20,
                ..Default::default()
            },
            false,
        );

        assert_eq!(engine.enter(8, 9, IORING_ENTER_GETEVENTS).unwrap(), 8);

        let mut map = HashMap::new();
        while let Some(c) = pop_cqe(mem.as_ref()) {
            map.insert(c.user_data, c.res);
        }
        assert_eq!(map.get(&1), Some(&0));
        assert_eq!(map.get(&2), Some(&10));
        assert_eq!(map.get(&3), Some(&0));
        assert_eq!(map.get(&4), Some(&10));
        assert_eq!(map.get(&5), Some(&0));
        assert_eq!(map.get(&10), Some(&-errno::ENOENT));
        assert_eq!(map.get(&11), Some(&-errno::ECANCELED));
        assert_eq!(map.get(&20), Some(&0));
        assert_eq!(map.get(&777), Some(&42));

        let mut out = [0u8; 10];
        mem.read_bytes(DATA_ADDR + 64, &mut out).unwrap();
        assert_eq!(&out, b"FIXED-IOV!");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn os_reactor_poll_add_remove_and_timeout_remove() {
        // Real TCP loopback socket pair to exercise `OsReactor` (`epoll` on Linux / `kqueue` on macOS)!
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = TcpStream::connect(addr).unwrap();
        let (server, _) = listener.accept().unwrap();
        server.set_nonblocking(true).unwrap();
        let srv_raw = server.as_raw_fd();

        struct PollBackend {
            raw_fd: i32,
        }
        impl UringBackend for PollBackend {
            fn poll_source(&self, fd: i32, _mask: u32) -> Result<PollSource, i32> {
                if fd == 5 {
                    Ok(PollSource::OsFd(self.raw_fd))
                } else {
                    Err(errno::EBADF)
                }
            }
        }

        let (engine, mem) = setup_test_ring(
            16,
            0,
            0,
            Arc::new(PollBackend { raw_fd: srv_raw }),
        );

        // 1) Submit POLL_ADD(POLLIN) on quiet server socket + long TIMEOUT (5s).
        let long_ts = KernelTimespec {
            tv_sec: 5,
            tv_nsec: 0,
        };
        mem.write_bytes(DATA_ADDR, &long_ts.encode()).unwrap();

        push_sqe(
            mem.as_ref(),
            &IoUringSqe {
                opcode: IORING_OP_POLL_ADD,
                fd: 5,
                op_flags: POLLIN,
                user_data: 50,
                ..Default::default()
            },
            false,
        );
        push_sqe(
            mem.as_ref(),
            &IoUringSqe {
                opcode: IORING_OP_TIMEOUT,
                addr: DATA_ADDR,
                user_data: 60,
                ..Default::default()
            },
            false,
        );
        assert_eq!(engine.enter(2, 0, 0).unwrap(), 2);

        // Cancel the 5-second timeout via TIMEOUT_REMOVE -> must complete immediately with -ECANCELED!
        push_sqe(
            mem.as_ref(),
            &IoUringSqe {
                opcode: IORING_OP_TIMEOUT_REMOVE,
                addr: 60,
                user_data: 61,
                ..Default::default()
            },
            false,
        );
        assert_eq!(engine.enter(1, 2, IORING_ENTER_GETEVENTS).unwrap(), 1);

        let mut got = HashMap::new();
        while let Some(c) = pop_cqe(mem.as_ref()) {
            got.insert(c.user_data, c.res);
        }
        assert_eq!(got.get(&60), Some(&-errno::ECANCELED));
        assert_eq!(got.get(&61), Some(&0));

        // Now write 4 bytes from client -> `OsReactor` (epoll/kqueue) wakes POLL_ADD(50) with POLLIN!
        client.write_all(b"PING").unwrap();
        engine.enter(0, 1, IORING_ENTER_GETEVENTS).unwrap();
        let c = pop_cqe(mem.as_ref()).unwrap();
        assert_eq!(c.user_data, 50);
        assert!((c.res as u32 & POLLIN) != 0);

        // Short 15ms TIMEOUT fires naturally with -ETIME (-62)!
        let short_ts = KernelTimespec {
            tv_sec: 0,
            tv_nsec: 15_000_000,
        };
        mem.write_bytes(DATA_ADDR + 32, &short_ts.encode()).unwrap();
        push_sqe(
            mem.as_ref(),
            &IoUringSqe {
                opcode: IORING_OP_TIMEOUT,
                addr: DATA_ADDR + 32,
                user_data: 70,
                ..Default::default()
            },
            false,
        );
        let t0 = Instant::now();
        engine.enter(1, 1, IORING_ENTER_GETEVENTS).unwrap();
        let c = pop_cqe(mem.as_ref()).unwrap();
        assert_eq!(c.user_data, 70);
        assert_eq!(c.res, -errno::ETIME);
        assert!(t0.elapsed() >= Duration::from_millis(10));
    }

    #[cfg(unix)]
    #[test]
    fn mmap_ring_memory_works_with_engine() {
        let mem = Arc::new(MmapRingMemory::new(64 * 1024).unwrap());
        let engine = IoUringEngine::new(
            8,
            &IoUringParams::default(),
            Arc::new(NoopUringBackend),
        )
        .unwrap();
        let mem_dyn: Arc<dyn RingMemory> = mem.clone();
        engine
            .record_mmap(IORING_OFF_SQ_RING, SQ_ADDR, Arc::clone(&mem_dyn))
            .unwrap();
        engine
            .record_mmap(IORING_OFF_CQ_RING, CQ_ADDR, Arc::clone(&mem_dyn))
            .unwrap();
        engine
            .record_mmap(IORING_OFF_SQES, SQES_ADDR, mem_dyn)
            .unwrap();
        push_sqe(
            mem.as_ref(),
            &IoUringSqe {
                opcode: IORING_OP_NOP,
                user_data: 42,
                ..Default::default()
            },
            false,
        );
        assert_eq!(engine.enter(1, 1, IORING_ENTER_GETEVENTS).unwrap(), 1);
        let c = pop_cqe(mem.as_ref()).unwrap();
        assert_eq!(c.user_data, 42);
        assert_eq!(c.res, 0);
    }

    #[test]
    fn readv_writev_statx_hardlink_files_update_ring_fds_and_probe() {
        let dir = std::env::temp_dir().join(format!(
            "hc_uring_adv_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let backend = Arc::new(LocalFileBackend::new(dir.clone()));
        let fd = backend.openat(-100, "/vec.bin", 0o102, 0o644).unwrap();
        let mem = Arc::new(AtomicRingMemory::new(64 * 1024));
        let params_in = IoUringParams {
            cq_entries: 128,
            flags: IORING_SETUP_CQSIZE | IORING_SETUP_CLAMP,
            ..Default::default()
        };
        let engine = IoUringEngine::new(32, &params_in, backend).unwrap();
        assert_eq!(engine.cq_entries(), 128);
        let mem_dyn: Arc<dyn RingMemory> = mem.clone();
        engine
            .record_mmap(IORING_OFF_SQ_RING, SQ_ADDR, Arc::clone(&mem_dyn))
            .unwrap();
        engine
            .record_mmap(IORING_OFF_CQ_RING, CQ_ADDR, Arc::clone(&mem_dyn))
            .unwrap();
        engine
            .record_mmap(IORING_OFF_SQES, SQES_ADDR, mem_dyn)
            .unwrap();

        // 1) REGISTER_PROBE verifies all 22 opcodes report IO_URING_OP_SUPPORTED
        assert_eq!(
            engine
                .register(IORING_REGISTER_PROBE, DATA_ADDR, 47, mem.as_ref())
                .unwrap(),
            0
        );
        for &op in SUPPORTED_OPCODES {
            let mut ent = [0u8; 8];
            mem.read_bytes(DATA_ADDR + 16 + u64::from(op) * 8, &mut ent)
                .unwrap();
            assert_eq!(ent[0], op);
            assert_eq!(u16::from_le_bytes([ent[2], ent[3]]), IO_URING_OP_SUPPORTED);
        }

        // 2) REGISTER_FILES + FILES_UPDATE + REGISTER_RING_FDS + UNREGISTER_RING_FDS
        mem.write_u32(DATA_ADDR + 512, (-1i32) as u32).unwrap();
        assert_eq!(
            engine
                .register(IORING_REGISTER_FILES, DATA_ADDR + 512, 1, mem.as_ref())
                .unwrap(),
            0
        );
        mem.write_u32(DATA_ADDR + 520, fd as u32).unwrap();
        let upd = IoUringFilesUpdate {
            offset: 0,
            resv: 0,
            data: DATA_ADDR + 520,
        };
        mem.write_bytes(DATA_ADDR + 528, &upd.encode()).unwrap();
        assert_eq!(
            engine
                .register(
                    IORING_REGISTER_FILES_UPDATE,
                    DATA_ADDR + 528,
                    1,
                    mem.as_ref()
                )
                .unwrap(),
            1
        );
        let ring_reg = IoUringFilesUpdate {
            offset: u32::MAX,
            resv: 0,
            data: 99,
        };
        mem.write_bytes(DATA_ADDR + 560, &ring_reg.encode()).unwrap();
        assert_eq!(
            engine
                .register(IORING_REGISTER_RING_FDS, DATA_ADDR + 560, 1, mem.as_ref())
                .unwrap(),
            1
        );
        let mut back = [0u8; 16];
        mem.read_bytes(DATA_ADDR + 560, &mut back).unwrap();
        assert_eq!(IoUringFilesUpdate::decode(&back).unwrap().offset, 0);
        assert_eq!(
            engine
                .register(IORING_UNREGISTER_RING_FDS, DATA_ADDR + 560, 1, mem.as_ref())
                .unwrap(),
            1
        );

        // 3) WRITEV (2 scatter-gather iovecs) + LINK -> READV + LINK -> STATX
        mem.write_bytes(DATA_ADDR + 1000, b"HELLO-").unwrap();
        mem.write_bytes(DATA_ADDR + 1016, b"WORLD!").unwrap();
        let w_iovs = [
            IoVec {
                iov_base: DATA_ADDR + 1000,
                iov_len: 6,
            },
            IoVec {
                iov_base: DATA_ADDR + 1016,
                iov_len: 6,
            },
        ];
        mem.write_bytes(DATA_ADDR + 1100, &w_iovs[0].encode()).unwrap();
        mem.write_bytes(DATA_ADDR + 1116, &w_iovs[1].encode()).unwrap();

        let r_iovs = [
            IoVec {
                iov_base: DATA_ADDR + 1200,
                iov_len: 4,
            },
            IoVec {
                iov_base: DATA_ADDR + 1216,
                iov_len: 8,
            },
        ];
        mem.write_bytes(DATA_ADDR + 1300, &r_iovs[0].encode()).unwrap();
        mem.write_bytes(DATA_ADDR + 1316, &r_iovs[1].encode()).unwrap();
        mem.write_bytes(DATA_ADDR + 1400, b"/vec.bin\0").unwrap();

        push_sqe(
            mem.as_ref(),
            &IoUringSqe {
                opcode: IORING_OP_WRITEV,
                flags: IOSQE_FIXED_FILE | IOSQE_IO_LINK,
                fd: 0,
                off: 0,
                addr: DATA_ADDR + 1100,
                len: 2,
                user_data: 1,
                ..Default::default()
            },
            false,
        );
        push_sqe(
            mem.as_ref(),
            &IoUringSqe {
                opcode: IORING_OP_READV,
                flags: IOSQE_FIXED_FILE | IOSQE_IO_LINK,
                fd: 0,
                off: 0,
                addr: DATA_ADDR + 1300,
                len: 2,
                user_data: 2,
                ..Default::default()
            },
            false,
        );
        push_sqe(
            mem.as_ref(),
            &IoUringSqe {
                opcode: IORING_OP_STATX,
                fd: -100,
                addr: DATA_ADDR + 1400,
                off: DATA_ADDR + 1500,
                len: 0x7FF,
                user_data: 3,
                ..Default::default()
            },
            false,
        );

        // 4) HARDLINK continues even after an error!
        mem.write_bytes(DATA_ADDR + 1900, b"/missing\0").unwrap();
        push_sqe(
            mem.as_ref(),
            &IoUringSqe {
                opcode: IORING_OP_OPENAT,
                flags: IOSQE_IO_HARDLINK,
                fd: -100,
                addr: DATA_ADDR + 1900,
                user_data: 4,
                ..Default::default()
            },
            false,
        );
        push_sqe(
            mem.as_ref(),
            &IoUringSqe {
                opcode: IORING_OP_NOP,
                user_data: 5,
                ..Default::default()
            },
            false,
        );

        assert_eq!(engine.enter(5, 5, IORING_ENTER_GETEVENTS).unwrap(), 5);
        let mut res = HashMap::new();
        while let Some(c) = pop_cqe(mem.as_ref()) {
            res.insert(c.user_data, c.res);
        }
        assert_eq!(res.get(&1), Some(&12));
        assert_eq!(res.get(&2), Some(&12));
        assert_eq!(res.get(&3), Some(&0));
        assert_eq!(res.get(&4), Some(&-errno::ENOENT));
        assert_eq!(res.get(&5), Some(&0)); // HARDLINK did NOT cancel NOP!

        let mut p1 = [0u8; 4];
        let mut p2 = [0u8; 8];
        mem.read_bytes(DATA_ADDR + 1200, &mut p1).unwrap();
        mem.read_bytes(DATA_ADDR + 1216, &mut p2).unwrap();
        assert_eq!(&p1, b"HELL");
        assert_eq!(&p2, b"O-WORLD!");
        let stx_size = mem.read_u64(DATA_ADDR + 1500 + 40).unwrap();
        assert_eq!(stx_size, 12);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn multishot_poll_timeout_cancel_and_register_validation() {
        use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
        use crate::uapi::{
            IORING_CQE_F_MORE, IORING_OP_ACCEPT, IORING_OP_ASYNC_CANCEL, IORING_OP_POLL_REMOVE,
            IORING_OP_RECV, IORING_POLL_ADD_MULTI, IORING_POLL_UPDATE_EVENTS,
            IORING_POLL_UPDATE_USER_DATA, IORING_TIMEOUT_MULTISHOT, IORING_UNREGISTER_BUFFERS,
            IORING_UNREGISTER_FILES,
        };

        struct MultishotBackend {
            mask: AtomicU32,
            accept_ready: AtomicBool,
        }
        impl UringBackend for MultishotBackend {
            fn poll_source(&self, fd: i32, _mask: u32) -> Result<PollSource, i32> {
                if fd == 7 || fd == 8 {
                    Ok(PollSource::Virtual)
                } else {
                    Err(errno::EBADF)
                }
            }
            fn check_virtual_poll(&self, fd: i32, mask: u32) -> Result<u32, i32> {
                if fd == 7 {
                    Ok(self.mask.load(Ordering::Acquire) & mask)
                } else if fd == 8 {
                    Ok(if self.accept_ready.load(Ordering::Acquire) {
                        POLLIN & mask
                    } else {
                        0
                    })
                } else {
                    Err(errno::EBADF)
                }
            }
            fn accept(&self, _fd: i32, _flags: u32) -> Result<(i32, Vec<u8>), i32> {
                Err(errno::EAGAIN)
            }
            fn recv(&self, _fd: i32, _max_len: usize, _flags: u32) -> Result<Vec<u8>, i32> {
                Err(errno::EAGAIN)
            }
        }

        let backend = Arc::new(MultishotBackend {
            mask: AtomicU32::new(POLLIN),
            accept_ready: AtomicBool::new(false),
        });
        let (engine, mem) = setup_test_ring(32, 0, 0, backend.clone());

        // 1) REGISTER_BUFFERS / REGISTER_FILES strict validation:
        //    - nr_args == 0 -> EINVAL
        //    - null arg -> EFAULT
        //    - unregister when empty -> ENXIO
        //    - invalid iov_base (0 with len > 0) -> EFAULT
        //    - double register -> EBUSY
        assert_eq!(
            engine.register(IORING_REGISTER_BUFFERS, DATA_ADDR, 0, mem.as_ref()),
            Err(errno::EINVAL)
        );
        assert_eq!(
            engine.register(IORING_REGISTER_BUFFERS, 0, 1, mem.as_ref()),
            Err(errno::EFAULT)
        );
        assert_eq!(
            engine.register(IORING_UNREGISTER_BUFFERS, 0, 0, mem.as_ref()),
            Err(errno::ENXIO)
        );
        assert_eq!(
            engine.register(IORING_UNREGISTER_FILES, 0, 0, mem.as_ref()),
            Err(errno::ENXIO)
        );
        let bad_iov = IoVec {
            iov_base: u64::MAX - 4,
            iov_len: 16,
        };
        mem.write_bytes(DATA_ADDR, &bad_iov.encode()).unwrap();
        assert_eq!(
            engine.register(IORING_REGISTER_BUFFERS, DATA_ADDR, 1, mem.as_ref()),
            Err(errno::EFAULT)
        );
        let good_iov = IoVec {
            iov_base: DATA_ADDR + 256,
            iov_len: 64,
        };
        mem.write_bytes(DATA_ADDR + 16, &good_iov.encode()).unwrap();
        assert_eq!(
            engine.register(IORING_REGISTER_BUFFERS, DATA_ADDR + 16, 1, mem.as_ref()),
            Ok(0)
        );
        assert_eq!(
            engine.register(IORING_REGISTER_BUFFERS, DATA_ADDR + 16, 1, mem.as_ref()),
            Err(errno::EBUSY)
        );
        assert_eq!(
            engine.register(IORING_UNREGISTER_BUFFERS, 0, 0, mem.as_ref()),
            Ok(0)
        );

        // 2) Multishot POLL_ADD (rising-edge, no infinite spin) + POLL_UPDATE + cancel!
        push_sqe(
            mem.as_ref(),
            &IoUringSqe {
                opcode: IORING_OP_POLL_ADD,
                fd: 7,
                len: IORING_POLL_ADD_MULTI,
                op_flags: POLLIN,
                user_data: 100,
                ..Default::default()
            },
            false,
        );
        assert_eq!(engine.enter(1, 1, IORING_ENTER_GETEVENTS).unwrap(), 1);
        let c1 = pop_cqe(mem.as_ref()).unwrap();
        assert_eq!(c1.user_data, 100);
        assert_eq!(c1.res as u32, POLLIN);
        assert_eq!(c1.flags & IORING_CQE_F_MORE, IORING_CQE_F_MORE);

        // No duplicate CQE while POLLIN stays high (rising-edge prevents busy-loop flood).
        std::thread::sleep(Duration::from_millis(10));
        assert!(pop_cqe(mem.as_ref()).is_none());

        // Clear then re-assert POLLIN -> fires a 2nd CQE with IORING_CQE_F_MORE!
        backend.mask.store(0, Ordering::Release);
        std::thread::sleep(Duration::from_millis(12));
        backend.mask.store(POLLIN, Ordering::Release);
        engine.enter(0, 1, IORING_ENTER_GETEVENTS).unwrap();
        let c2 = pop_cqe(mem.as_ref()).unwrap();
        assert_eq!(c2.user_data, 100);
        assert_eq!(c2.flags & IORING_CQE_F_MORE, IORING_CQE_F_MORE);

        // Update poll user_data (100 -> 101) and events (POLLOUT), then assert POLLOUT!
        push_sqe(
            mem.as_ref(),
            &IoUringSqe {
                opcode: IORING_OP_POLL_REMOVE,
                addr: 100,
                off: 101,
                op_flags: POLLOUT,
                len: IORING_POLL_UPDATE_EVENTS | IORING_POLL_UPDATE_USER_DATA,
                user_data: 102,
                ..Default::default()
            },
            false,
        );
        backend.mask.store(POLLOUT, Ordering::Release);
        engine.enter(1, 2, IORING_ENTER_GETEVENTS).unwrap();
        let mut seen = Vec::new();
        while let Some(c) = pop_cqe(mem.as_ref()) {
            seen.push((c.user_data, c.res, c.flags));
        }
        assert!(seen.iter().any(|&(u, r, _)| u == 102 && r == 0));
        assert!(seen
            .iter()
            .any(|&(u, r, f)| u == 101 && (r as u32 & POLLOUT) != 0 && (f & IORING_CQE_F_MORE) != 0));

        // Cancel updated multishot poll (101) -> terminal CQE without IORING_CQE_F_MORE!
        push_sqe(
            mem.as_ref(),
            &IoUringSqe {
                opcode: IORING_OP_POLL_REMOVE,
                addr: 101,
                user_data: 103,
                ..Default::default()
            },
            false,
        );
        engine.enter(1, 2, IORING_ENTER_GETEVENTS).unwrap();
        let mut cancel_seen = Vec::new();
        while let Some(c) = pop_cqe(mem.as_ref()) {
            cancel_seen.push((c.user_data, c.res, c.flags));
        }
        assert!(cancel_seen.iter().any(|&(u, r, _)| u == 103 && r == 0));
        assert!(cancel_seen
            .iter()
            .any(|&(u, r, f)| u == 101 && r == -errno::ECANCELED && (f & IORING_CQE_F_MORE) == 0));

        // 3) Multishot TIMEOUT (count = 2 -> 2 shots with MORE on 1st, no MORE on 2nd)
        let ms_ts = KernelTimespec {
            tv_sec: 0,
            tv_nsec: 8_000_000,
        };
        mem.write_bytes(DATA_ADDR + 64, &ms_ts.encode()).unwrap();
        push_sqe(
            mem.as_ref(),
            &IoUringSqe {
                opcode: IORING_OP_TIMEOUT,
                addr: DATA_ADDR + 64,
                off: 2,
                op_flags: IORING_TIMEOUT_MULTISHOT,
                user_data: 200,
                ..Default::default()
            },
            false,
        );
        engine.enter(1, 2, IORING_ENTER_GETEVENTS).unwrap();
        let t1 = pop_cqe(mem.as_ref()).unwrap();
        let t2 = pop_cqe(mem.as_ref()).unwrap();
        assert_eq!(t1.user_data, 200);
        assert_eq!(t1.res, -errno::ETIME);
        assert_eq!(t1.flags & IORING_CQE_F_MORE, IORING_CQE_F_MORE);
        assert_eq!(t2.user_data, 200);
        assert_eq!(t2.res, -errno::ETIME);
        assert_eq!(t2.flags & IORING_CQE_F_MORE, 0);

        // 4) Readiness-gated ACCEPT + RECV canceled cleanly via ASYNC_CANCEL with -ECANCELED!
        push_sqe(
            mem.as_ref(),
            &IoUringSqe {
                opcode: IORING_OP_ACCEPT,
                fd: 8,
                user_data: 300,
                ..Default::default()
            },
            false,
        );
        push_sqe(
            mem.as_ref(),
            &IoUringSqe {
                opcode: IORING_OP_RECV,
                fd: 8,
                addr: DATA_ADDR + 256,
                len: 32,
                user_data: 301,
                ..Default::default()
            },
            false,
        );
        engine.enter(2, 0, 0).unwrap();
        push_sqe(
            mem.as_ref(),
            &IoUringSqe {
                opcode: IORING_OP_ASYNC_CANCEL,
                addr: 300,
                user_data: 310,
                ..Default::default()
            },
            false,
        );
        push_sqe(
            mem.as_ref(),
            &IoUringSqe {
                opcode: IORING_OP_ASYNC_CANCEL,
                addr: 301,
                user_data: 311,
                ..Default::default()
            },
            false,
        );
        engine.enter(2, 4, IORING_ENTER_GETEVENTS).unwrap();
        let mut canceled = HashMap::new();
        while let Some(c) = pop_cqe(mem.as_ref()) {
            canceled.insert(c.user_data, c.res);
        }
        assert_eq!(canceled.get(&300), Some(&-errno::ECANCELED));
        assert_eq!(canceled.get(&301), Some(&-errno::ECANCELED));
        assert_eq!(canceled.get(&310), Some(&0));
        assert_eq!(canceled.get(&311), Some(&0));
    }
}
