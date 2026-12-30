#![forbid(unsafe_code)]

//! Pure-safe adapter wiring [`hypercage_sys::process`] into HyperCage's
//! `HostFileLockBackend` trait and re-exporting audited POSIX process/pipe
//! primitives with zero `unsafe` in `hypercage-kvm`.

use std::collections::HashMap;
use std::os::unix::fs::FileExt;
use std::sync::atomic::Ordering;
use std::sync::RwLock;

use hypercage_abi::syscall::{
    F_GETLK, F_OFD_GETLK, F_OFD_SETLK, F_OFD_SETLKW, F_SETLKW, F_UNLCK,
};
use hypercage_abi::{HostFileLockBackend, LinuxFlock};

pub use hypercage_sys::process::{
    exit_child_process_now, fork_child_process, host_clock_monotonic, host_clock_realtime,
    reap_host_pids_nonblocking, wait_any_child, ChildSignalReceiver, ChildStatusReader,
    ChildStatusWriter, ForkOutcome, ParentSignalSender,
};

const PID_MAP_HEADER_BYTES: u64 = 8;
const PID_MAP_CAPACITY: u64 = 65_536;
const PID_MAP_RECORD_BYTES: u64 = 8;
const PID_MAP_CHUNK_ENTRIES: usize = 512;
const PID_MAP_SHM_BYTES: usize =
    (PID_MAP_HEADER_BYTES + PID_MAP_CAPACITY * PID_MAP_RECORD_BYTES) as usize;

/// Real Linux/Unix host advisory file-locking, poll, cross-fork PID-map, and
/// `AF_UNIX` `SCM_RIGHTS`/`SO_PEERCRED` backend backed by Tier 1 `hypercage-sys`.
pub struct LinuxHostFileLockBackend {
    /// Zero-syscall cross-fork `MAP_SHARED | MAP_ANONYMOUS` atomic ring buffer storing
    /// an 8-byte atomic write cursor at offset 0 followed by 65,536 packed 8-byte
    /// `(host_pid: u32, guest_pid: u32)` records (`VmLck: 0 kB`, zero `flock` syscalls).
    pid_map_shm: Option<hypercage_sys::MmapRegion>,
    /// Fallback `memfd` ring buffer if `MAP_SHARED` allocation is unavailable.
    pid_map_file: Option<std::fs::File>,
    /// In-process O(1) cache of `(host_pid -> guest_pid)` mappings inherited across
    /// `fork()`, avoiding O(N) ring-buffer scans in `F_GETLK` / `SO_PEERCRED` (`fcntl14`).
    pid_cache: RwLock<HashMap<i32, i32>>,
}

impl std::fmt::Debug for LinuxHostFileLockBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LinuxHostFileLockBackend")
            .field("has_shm", &self.pid_map_shm.is_some())
            .field("has_file", &self.pid_map_file.is_some())
            .finish()
    }
}

impl Default for LinuxHostFileLockBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl LinuxHostFileLockBackend {
    pub fn new() -> Self {
        let pid_map_shm = hypercage_sys::MmapRegion::new_shared(PID_MAP_SHM_BYTES).ok();
        let pid_map_file = if pid_map_shm.is_some() {
            None
        } else {
            hypercage_sys::create_memfd("hypercage_pidmap")
        };
        Self {
            pid_map_shm,
            pid_map_file,
            pid_cache: RwLock::new(HashMap::new()),
        }
    }

    fn scan_shm_range_rev(
        shm: &hypercage_sys::MmapRegion,
        start_slot: usize,
        end_slot_exclusive: usize,
        target_host_pid: i32,
    ) -> Option<i32> {
        let mut idx = end_slot_exclusive;
        while idx > start_slot {
            idx -= 1;
            let off = PID_MAP_HEADER_BYTES + (idx as u64) * PID_MAP_RECORD_BYTES;
            if let Ok(packed) = shm.atomic_load_u64(off, Ordering::Acquire) {
                let hp = (packed & 0xFFFF_FFFF) as i32;
                let gp = (packed >> 32) as i32;
                if hp == target_host_pid && gp > 0 {
                    return Some(gp);
                }
            }
        }
        None
    }

    fn scan_pid_map_range_rev(
        file: &std::fs::File,
        start_slot: usize,
        end_slot_exclusive: usize,
        target_host_pid: i32,
        buf: &mut Vec<u8>,
    ) -> Option<i32> {
        let mut hi = end_slot_exclusive;
        while hi > start_slot {
            let lo = hi.saturating_sub(PID_MAP_CHUNK_ENTRIES).max(start_slot);
            let byte_len = (hi - lo) * PID_MAP_RECORD_BYTES as usize;
            if buf.len() < byte_len {
                buf.resize(byte_len, 0);
            }
            let off = PID_MAP_HEADER_BYTES + (lo as u64) * PID_MAP_RECORD_BYTES;
            let Ok(n) = file.read_at(&mut buf[..byte_len], off) else {
                return None;
            };
            let valid = n - (n % PID_MAP_RECORD_BYTES as usize);
            for chunk in buf[..valid].chunks_exact(8).rev() {
                let hp = i32::from_le_bytes(chunk[0..4].try_into().unwrap());
                let gp = i32::from_le_bytes(chunk[4..8].try_into().unwrap());
                if hp == target_host_pid {
                    return Some(gp);
                }
            }
            hi = lo;
        }
        None
    }

    fn translate_host_pid(&self, host_pid: i32) -> i32 {
        if host_pid <= 0 {
            return host_pid;
        }
        if let Some(&cached) = self.pid_cache.read().unwrap().get(&host_pid) {
            return cached;
        }
        if let Some(ref shm) = self.pid_map_shm {
            let next_idx = shm.atomic_load_u64(0, Ordering::Acquire).unwrap_or(0);
            let found = if next_idx == 0 {
                None
            } else if next_idx <= PID_MAP_CAPACITY {
                Self::scan_shm_range_rev(shm, 0, next_idx as usize, host_pid)
            } else {
                let split = (next_idx % PID_MAP_CAPACITY) as usize;
                Self::scan_shm_range_rev(shm, 0, split, host_pid)
                    .or_else(|| Self::scan_shm_range_rev(shm, split, PID_MAP_CAPACITY as usize, host_pid))
            };
            if let Some(gp) = found {
                let mut cache = self.pid_cache.write().unwrap();
                if cache.len() < PID_MAP_CAPACITY as usize {
                    cache.insert(host_pid, gp);
                }
                return gp;
            }
            return host_pid;
        }
        let Some(ref file) = self.pid_map_file else {
            return host_pid;
        };
        let locked = hypercage_sys::flock_file(file, 1 /* LOCK_SH */).is_ok();
        let mut hdr = [0u8; 8];
        let found = match file.read_at(&mut hdr, 0) {
            Ok(8) => {
                let next_idx = u64::from_le_bytes(hdr);
                if next_idx == 0 {
                    None
                } else {
                    let mut buf = Vec::new();
                    if next_idx <= PID_MAP_CAPACITY {
                        Self::scan_pid_map_range_rev(
                            file,
                            0,
                            next_idx as usize,
                            host_pid,
                            &mut buf,
                        )
                    } else {
                        let split = (next_idx % PID_MAP_CAPACITY) as usize;
                        // Newest entries live in [0..split), older entries in [split..CAP).
                        Self::scan_pid_map_range_rev(file, 0, split, host_pid, &mut buf).or_else(
                            || {
                                Self::scan_pid_map_range_rev(
                                    file,
                                    split,
                                    PID_MAP_CAPACITY as usize,
                                    host_pid,
                                    &mut buf,
                                )
                            },
                        )
                    }
                }
            }
            _ => None,
        };
        if locked {
            let _ = hypercage_sys::flock_file(file, 8 /* LOCK_UN */);
        }
        if let Some(gp) = found {
            let mut cache = self.pid_cache.write().unwrap();
            if cache.len() < PID_MAP_CAPACITY as usize {
                cache.insert(host_pid, gp);
            }
            gp
        } else {
            host_pid
        }
    }
}

impl HostFileLockBackend for LinuxHostFileLockBackend {
    fn register_pid_mapping(&self, host_pid: i32, guest_pid: i32) {
        if host_pid <= 0 || guest_pid <= 0 {
            return;
        }
        {
            let mut cache = self.pid_cache.write().unwrap();
            if cache.len() >= PID_MAP_CAPACITY as usize {
                cache.clear();
            }
            cache.insert(host_pid, guest_pid);
        }
        if let Some(ref shm) = self.pid_map_shm {
            let packed = u64::from(host_pid as u32) | (u64::from(guest_pid as u32) << 32);
            let cur = shm.atomic_load_u64(0, Ordering::Acquire).unwrap_or(0);
            if cur > 0 {
                let prev_slot = (cur - 1) % PID_MAP_CAPACITY;
                let prev_off = PID_MAP_HEADER_BYTES + prev_slot * PID_MAP_RECORD_BYTES;
                if shm.atomic_load_u64(prev_off, Ordering::Acquire).ok() == Some(packed) {
                    return;
                }
            }
            if let Ok(idx) = shm.atomic_fetch_add_u64(0, 1, Ordering::AcqRel) {
                let slot = idx % PID_MAP_CAPACITY;
                let off = PID_MAP_HEADER_BYTES + slot * PID_MAP_RECORD_BYTES;
                let _ = shm.atomic_store_u64(off, packed, Ordering::Release);
            }
            return;
        }
        let Some(ref file) = self.pid_map_file else {
            return;
        };
        let mut rec = [0u8; 8];
        rec[0..4].copy_from_slice(&host_pid.to_le_bytes());
        rec[4..8].copy_from_slice(&guest_pid.to_le_bytes());
        // Serialize cross-fork ring-buffer updates with an exclusive advisory lock so
        // concurrent children never race on the write cursor.
        let locked = hypercage_sys::flock_file(file, 2 /* LOCK_EX */).is_ok();
        let mut hdr = [0u8; 8];
        let next_idx = match file.read_at(&mut hdr, 0) {
            Ok(8) => u64::from_le_bytes(hdr),
            _ => 0,
        };
        let mut is_dup = false;
        if next_idx > 0 {
            let prev_slot = (next_idx - 1) % PID_MAP_CAPACITY;
            let mut prev_rec = [0u8; 8];
            if file
                .read_at(
                    &mut prev_rec,
                    PID_MAP_HEADER_BYTES + prev_slot * PID_MAP_RECORD_BYTES,
                )
                .ok()
                == Some(8)
                && prev_rec == rec
            {
                is_dup = true;
            }
        }
        if !is_dup {
            let slot = next_idx % PID_MAP_CAPACITY;
            let off = PID_MAP_HEADER_BYTES + slot * PID_MAP_RECORD_BYTES;
            if file.write_all_at(&rec, off).is_ok() {
                let _ = file.write_all_at(&(next_idx + 1).to_le_bytes(), 0);
            }
        }
        if locked {
            let _ = hypercage_sys::flock_file(file, 8 /* LOCK_UN */);
        }
    }

    fn create_memfd(&self, name: &str) -> Option<std::fs::File> {
        hypercage_sys::create_memfd(name)
    }

    fn fcntl_lock(
        &self,
        file: &std::fs::File,
        cmd: u64,
        req: LinuxFlock,
    ) -> Result<Option<LinuxFlock>, i32> {
        let is_ofd = matches!(cmd, F_OFD_GETLK | F_OFD_SETLK | F_OFD_SETLKW);
        let is_get = matches!(cmd, F_GETLK | F_OFD_GETLK);
        let is_wait = matches!(cmd, F_SETLKW | F_OFD_SETLKW);
        let raw_req = hypercage_sys::RawPosixFlock {
            l_type: req.l_type,
            l_whence: req.l_whence,
            l_start: req.l_start,
            l_len: req.l_len,
            l_pid: if is_ofd { 0 } else { req.l_pid },
        };
        let res = hypercage_sys::fcntl_lock_raw(file, cmd, is_get, is_wait, raw_req)?;
        Ok(res.map(|raw| {
            let translated_pid = if !is_ofd && raw.l_type != F_UNLCK && raw.l_pid > 0 {
                self.translate_host_pid(raw.l_pid)
            } else {
                raw.l_pid
            };
            LinuxFlock {
                l_type: raw.l_type,
                l_whence: raw.l_whence,
                l_start: raw.l_start,
                l_len: raw.l_len,
                l_pid: translated_pid,
            }
        }))
    }

    fn flock(&self, file: &std::fs::File, operation: u32) -> Result<(), i32> {
        hypercage_sys::flock_file(file, operation)
    }

    fn lseek_data_hole(
        &self,
        file: &std::fs::File,
        offset: i64,
        whence: i32,
    ) -> Option<Result<u64, i32>> {
        Some(hypercage_sys::lseek_data_hole(file, offset, whence))
    }

    fn poll_file(&self, file: &std::fs::File, default_events: u32) -> u32 {
        use std::os::unix::io::AsRawFd;
        hypercage_sys::poll_raw_fd(file.as_raw_fd(), default_events)
    }

    fn poll_raw_fd(&self, raw_fd: i32, default_events: u32) -> u32 {
        hypercage_sys::poll_raw_fd(raw_fd, default_events)
    }

    fn poll_raw_fd_timeout(&self, raw_fd: i32, events: u32, timeout_ms: i32) -> i32 {
        hypercage_sys::poll_raw_fd_timeout(raw_fd, events, timeout_ms)
    }

    fn unix_outq_bytes(&self, raw_fd: i32) -> Option<usize> {
        hypercage_sys::unix_socket_outq_bytes(raw_fd)
    }

    fn tune_pipe_fds(&self, r_fd: i32, w_fd: i32, size: usize) {
        hypercage_sys::set_unix_socket_buf_size(r_fd, size);
        if w_fd != r_fd {
            hypercage_sys::set_unix_socket_buf_size(w_fd, size);
        }
    }

    fn unix_sendmsg_fds(
        &self,
        sock_fd: i32,
        data: &[u8],
        raw_fds: &[i32],
        flags: u32,
    ) -> Result<usize, i32> {
        hypercage_sys::unix_sendmsg_fds(sock_fd, data, raw_fds, flags)
    }

    fn unix_recvmsg_fds(
        &self,
        sock_fd: i32,
        buf: &mut [u8],
        flags: u32,
    ) -> Result<(usize, bool, Vec<std::fs::File>), i32> {
        let (n, trunc, files, _cred) =
            hypercage_sys::unix_recvmsg_ancillary(sock_fd, buf, flags)?;
        Ok((n, trunc, files))
    }

    fn unix_set_passcred(&self, sock_fd: i32, enabled: bool) -> Result<(), i32> {
        hypercage_sys::unix_set_passcred(sock_fd, enabled)
    }

    fn unix_recvmsg_ancillary(
        &self,
        sock_fd: i32,
        buf: &mut [u8],
        flags: u32,
    ) -> Result<(usize, bool, Vec<std::fs::File>, Option<(i32, u32, u32)>), i32> {
        let (n, trunc, files, cred) = hypercage_sys::unix_recvmsg_ancillary(sock_fd, buf, flags)?;
        let translated_cred =
            cred.map(|(host_pid, uid, gid)| (self.translate_host_pid(host_pid), uid, gid));
        Ok((n, trunc, files, translated_cred))
    }

    fn unix_get_peercred(&self, sock_fd: i32) -> Option<(i32, u32, u32)> {
        let (host_pid, uid, gid) = hypercage_sys::unix_get_peercred(sock_fd)?;
        let guest_pid = self.translate_host_pid(host_pid);
        Some((guest_pid, uid, gid))
    }

    fn unix_socketpair_seqpacket(&self) -> Result<(std::fs::File, std::fs::File), i32> {
        hypercage_sys::unix_socketpair_seqpacket()
    }

    fn inspect_fd_kind(&self, raw_fd: i32) -> (Option<i32>, i32) {
        hypercage_sys::inspect_fd_kind(raw_fd)
    }

    fn with_fork_quiesce(&self, f: &mut dyn FnMut()) {
        let _cache = self.pid_cache.write().unwrap();
        f();
    }
}
