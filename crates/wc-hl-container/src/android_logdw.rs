//! Native Rust Android `/dev/socket/logdw` datagram receiver + `/dev/socket/logdr` reader.
//!
//! Android's `liblog` writes structured log packets to `/dev/socket/logdw`
//! (`AF_UNIX`, `SOCK_DGRAM`):
//!   `android_log_header_t` (11 bytes LE: `u8 id`, `u16 tid`, `u32 sec`, `u32 nsec`)
//!   followed by `u8 priority`, NUL-terminated `tag`, NUL-terminated `message`.
//!
//! `logcat` connects to `/dev/socket/logdr` (`SOCK_SEQPACKET`, mapped to
//! `SOCK_STREAM` on macOS by `hl`), sends a query such as
//! `"dumpAndClose lids=0,1,3,4 tail=50"` or `"stream lids=0,1,3,4"`, and reads
//! v4 binary `struct logger_entry` (28-byte header + payload) records.
//!
//! Because `liblog`'s `LogdRead()` calls `recvfrom(fd, &log_msg, 5120, 0, ...)`
//! expecting one `logger_entry` per packet and `android_logger_list_read()`
//! discards any remaining bytes in the `recvfrom` buffer after the first record,
//! writing compact records back-to-back onto a `SOCK_STREAM` socket causes the
//! kernel to coalesce multiple entries into one `recvfrom` (returning only 1
//! entry or `-EINVAL` on misaligned subsequent reads). Each record is therefore
//! framed as an exact `LOGGER_ENTRY_MAX_LEN` (5120-byte) zero-padded block with
//! `SO_SNDBUF` (a multiple of 5120) and `SO_SNDLOWAT = 5120` on macOS so every
//! `send()` and `recvfrom(5120)` aligns to exactly one record.
//!
//! Runs inside `wc-hl-manager` on a single event-driven `poll(..., -1)` thread
//! (0 wakeups/sec when idle, zero external processes, zero Python).

use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixDatagram, UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

/// `sizeof(struct logger_entry)` (v4 Android log entry header).
pub const LOGGER_ENTRY_HDR_SIZE: u16 = 28;
/// Maximum payload bytes per `logger_entry` (`LOGGER_ENTRY_MAX_PAYLOAD`).
pub const LOGGER_ENTRY_MAX_PAYLOAD: usize = 4068;
/// Exact `LOGGER_ENTRY_MAX_LEN` (`5 * 1024`) read size used by Android `liblog` `LogdRead`.
pub const LOGGER_ENTRY_MAX_LEN: usize = 5 * 1024;
const LOGDR_RING_CAPACITY: usize = 4096;
const LOGDR_MAX_CLIENTS: usize = 64;
const LOGDR_MAX_REQ_BYTES: usize = 1024;
/// Maximum pending records queued for a single streaming `logdr` reader.
const LOGDR_MAX_CLIENT_QUEUE: usize = 256;
/// Maximum time a newly accepted `logdr` client may sit idle before sending its
/// initial command (`dumpAndClose` / `stream`), preventing idle slot exhaustion.
const LOGDR_REQ_TIMEOUT: Duration = Duration::from_secs(5);
/// Maximum time a `logdr` client with pending output may make zero write progress
/// before being evicted so stalled `stream` readers cannot pin slots or memory.
const LOGDR_STALL_TIMEOUT: Duration = Duration::from_secs(5);
/// Maximum on-disk size of `android.log` before rotating to `android.log.1`.
const LOGDW_MAX_FILE_BYTES: u64 = 8 * 1024 * 1024;

fn priority_char(prio: u8) -> char {
    match prio {
        2 => 'V',
        3 => 'D',
        4 => 'I',
        5 => 'W',
        6 => 'E',
        7 => 'F',
        8 => 'S',
        _ => '?',
    }
}

/// Parsed raw `/dev/socket/logdw` entry kept in the in-memory ring buffer for `/dev/socket/logdr`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogRecord {
    pub lid: u32,
    pub pid: i32,
    pub tid: u32,
    pub sec: u32,
    pub nsec: u32,
    pub uid: u32,
    pub payload: Vec<u8>,
}

impl LogRecord {
    /// Parse a raw `/dev/socket/logdw` datagram into a [`LogRecord`].
    pub fn from_logdw_packet(data: &[u8]) -> Option<Self> {
        if data.len() < 12 {
            return None;
        }
        let lid = data[0] as u32;
        let tid = u16::from_le_bytes([data[1], data[2]]) as u32;
        let sec = u32::from_le_bytes([data[3], data[4], data[5], data[6]]);
        let nsec = u32::from_le_bytes([data[7], data[8], data[9], data[10]]);
        let payload_slice = &data[11..];
        let payload_len = payload_slice.len().min(LOGGER_ENTRY_MAX_PAYLOAD);
        Some(Self {
            lid,
            pid: tid as i32,
            tid,
            sec,
            nsec,
            uid: 0,
            payload: payload_slice[..payload_len].to_vec(),
        })
    }

    /// Encode this record as an Android v4 `struct logger_entry` (28-byte header + payload).
    pub fn encode_logger_entry(&self) -> Vec<u8> {
        let len = self.payload.len().min(LOGGER_ENTRY_MAX_PAYLOAD) as u16;
        let mut out = Vec::with_capacity(LOGGER_ENTRY_HDR_SIZE as usize + len as usize);
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&LOGGER_ENTRY_HDR_SIZE.to_le_bytes());
        out.extend_from_slice(&self.pid.to_le_bytes());
        out.extend_from_slice(&self.tid.to_le_bytes());
        out.extend_from_slice(&self.sec.to_le_bytes());
        out.extend_from_slice(&self.nsec.to_le_bytes());
        out.extend_from_slice(&self.lid.to_le_bytes());
        out.extend_from_slice(&self.uid.to_le_bytes());
        out.extend_from_slice(&self.payload[..len as usize]);
        out
    }

    /// Encode this record into a fixed `LOGGER_ENTRY_MAX_LEN` (5120-byte) zero-padded frame
    /// so `SOCK_STREAM` readers calling `recvfrom(..., 5120, ...)` receive exactly one entry
    /// per read without coalescing or mid-record misalignment.
    pub fn encode_logger_entry_frame(&self) -> [u8; LOGGER_ENTRY_MAX_LEN] {
        let mut frame = [0u8; LOGGER_ENTRY_MAX_LEN];
        let len = self.payload.len().min(LOGGER_ENTRY_MAX_PAYLOAD) as u16;
        frame[0..2].copy_from_slice(&len.to_le_bytes());
        frame[2..4].copy_from_slice(&LOGGER_ENTRY_HDR_SIZE.to_le_bytes());
        frame[4..8].copy_from_slice(&self.pid.to_le_bytes());
        frame[8..12].copy_from_slice(&self.tid.to_le_bytes());
        frame[12..16].copy_from_slice(&self.sec.to_le_bytes());
        frame[16..20].copy_from_slice(&self.nsec.to_le_bytes());
        frame[20..24].copy_from_slice(&self.lid.to_le_bytes());
        frame[24..28].copy_from_slice(&self.uid.to_le_bytes());
        let end = LOGGER_ENTRY_HDR_SIZE as usize + len as usize;
        frame[LOGGER_ENTRY_HDR_SIZE as usize..end].copy_from_slice(&self.payload[..len as usize]);
        frame
    }
}

/// Parsed `/dev/socket/logdr` client request (`dumpAndClose` or `stream`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LogdrQuery {
    pub dump_and_close: bool,
    pub lids_mask: u32,
    pub tail: Option<usize>,
    pub pid: Option<i32>,
}

impl LogdrQuery {
    pub fn matches(&self, rec: &LogRecord) -> bool {
        let lid_ok = if rec.lid < 32 {
            (self.lids_mask & (1u32 << rec.lid)) != 0
        } else {
            self.lids_mask == u32::MAX
        };
        let pid_ok = self.pid.is_none_or(|p| p == 0 || rec.pid == p);
        lid_ok && pid_ok
    }
}

/// Parse an Android `liblog` `/dev/socket/logdr` request command string.
pub fn parse_logdr_request(raw: &str) -> LogdrQuery {
    let mut dump_and_close = true;
    let mut lids_mask = 0u32;
    let mut saw_lids = false;
    let mut tail: Option<usize> = None;
    let mut pid: Option<i32> = None;

    for tok in raw.trim_matches('\0').split_whitespace() {
        if tok == "stream" {
            dump_and_close = false;
        } else if tok == "dumpAndClose" {
            dump_and_close = true;
        } else if let Some(rest) = tok.strip_prefix("lids=") {
            saw_lids = true;
            for part in rest.split(',') {
                if let Ok(lid) = part.parse::<u32>()
                    && lid < 32
                {
                    lids_mask |= 1u32 << lid;
                }
            }
        } else if let Some(rest) = tok.strip_prefix("tail=")
            && let Ok(n) = rest.parse::<usize>()
        {
            tail = Some(n);
        } else if let Some(rest) = tok.strip_prefix("pid=")
            && let Ok(p) = rest.parse::<i32>()
        {
            pid = Some(p);
        }
    }

    if !saw_lids || lids_mask == 0 {
        lids_mask = u32::MAX;
    }

    LogdrQuery {
        dump_and_close,
        lids_mask,
        tail,
        pid,
    }
}

/// Decode a single raw `/dev/socket/logdw` datagram into a printable line.
pub fn decode_logdw_packet(data: &[u8]) -> Option<String> {
    if data.len() < 12 {
        return None;
    }
    let tid = u16::from_le_bytes([data[1], data[2]]);
    let end = data.len().min(11 + LOGGER_ENTRY_MAX_PAYLOAD);
    let rest = &data[11..end];
    if rest.is_empty() {
        return None;
    }
    let prio = priority_char(rest[0]);
    let payload = &rest[1..];
    let (tag_bytes, msg_bytes) = match payload.iter().position(|&b| b == 0) {
        Some(idx) => (&payload[..idx], &payload[idx + 1..]),
        None => (payload, &[][..]),
    };
    let tag = String::from_utf8_lossy(tag_bytes);
    let msg_trimmed = match msg_bytes.iter().rposition(|&b| b != 0) {
        Some(last) => &msg_bytes[..=last],
        None => &[],
    };
    let msg = String::from_utf8_lossy(msg_trimmed)
        .replace('\0', "")
        .replace('\n', " | ");
    Some(format!("{prio}/{tag}({tid}): {msg}"))
}

fn rotated_log_path(log_path: &Path) -> PathBuf {
    let mut name = log_path
        .file_name()
        .map_or_else(|| std::ffi::OsString::from("android.log"), ToOwned::to_owned);
    name.push(".1");
    log_path.with_file_name(name)
}

fn write_log_line_bounded(
    out: &mut File,
    log_path: &Path,
    log_file_bytes: &mut u64,
    max_file_bytes: u64,
    line: &str,
) {
    let line_bytes = (line.len() as u64).saturating_add(1);
    if max_file_bytes > 0 && log_file_bytes.saturating_add(line_bytes) > max_file_bytes {
        let _ = out.flush();
        let backup = rotated_log_path(log_path);
        let rotated = std::fs::rename(log_path, &backup).is_ok()
            && OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(log_path)
                .map(|fresh| {
                    *out = fresh;
                })
                .is_ok();
        if !rotated {
            let _ = out.set_len(0);
            let _ = out.seek(SeekFrom::Start(0));
        }
        *log_file_bytes = 0;
    }
    if writeln!(out, "{line}").is_ok() {
        *log_file_bytes = log_file_bytes.saturating_add(line_bytes);
    }
}

struct LogdrClient {
    stream: UnixStream,
    accepted_at: Instant,
    in_buf: Vec<u8>,
    peer_read_eof: bool,
    query: Option<LogdrQuery>,
    out_queue: VecDeque<Arc<LogRecord>>,
    cur_frame: Option<(Box<[u8; LOGGER_ENTRY_MAX_LEN]>, usize)>,
    stalled_since: Option<Instant>,
    close_after_flush: bool,
}

impl LogdrClient {
    fn new(stream: UnixStream) -> io::Result<Self> {
        stream.set_nonblocking(true)?;
        #[cfg(target_os = "macos")]
        // SAFETY: The socket is live and each option points to a c_int of the supplied size.
        unsafe {
            let fd = stream.as_raw_fd();
            let one: libc::c_int = 1;
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_NOSIGPIPE,
                (&one as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
            // Set SO_SNDBUF to an exact multiple of LOGGER_ENTRY_MAX_LEN (5120) and
            // SO_SNDLOWAT = 5120. On XNU AF_UNIX SOCK_STREAM, this guarantees every
            // 5120-byte send() either enqueues one complete frame atomically or fails
            // with EAGAIN, and poll(POLLOUT) wakes only when >= 5120 bytes are free.
            for mult in [16usize, 8, 4, 2, 1] {
                let want = (LOGGER_ENTRY_MAX_LEN * mult) as libc::c_int;
                if libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_SNDBUF,
                    (&want as *const libc::c_int).cast(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                ) == 0
                {
                    let mut actual: libc::c_int = 0;
                    let mut actual_len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
                    if libc::getsockopt(
                        fd,
                        libc::SOL_SOCKET,
                        libc::SO_SNDBUF,
                        (&mut actual as *mut libc::c_int).cast(),
                        &mut actual_len,
                    ) == 0
                        && actual == want
                    {
                        break;
                    }
                }
            }
            let lowat = LOGGER_ENTRY_MAX_LEN as libc::c_int;
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_SNDLOWAT,
                (&lowat as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
        Ok(Self {
            stream,
            accepted_at: Instant::now(),
            in_buf: Vec::with_capacity(128),
            peer_read_eof: false,
            query: None,
            out_queue: VecDeque::new(),
            cur_frame: None,
            stalled_since: None,
            close_after_flush: false,
        })
    }

    fn has_pending_out(&self) -> bool {
        self.cur_frame.is_some() || !self.out_queue.is_empty()
    }

    fn flush_out(&mut self, now: Instant) -> bool {
        #[cfg(target_os = "linux")]
        let flags = libc::MSG_NOSIGNAL;
        #[cfg(not(target_os = "linux"))]
        let flags = 0;

        let mut wrote_any = false;
        loop {
            if let Some((ref frame, ref mut off)) = self.cur_frame {
                let rem = &frame[*off..];
                // SAFETY: The socket borrows the live byte slice for the duration of send.
                let n = unsafe {
                    libc::send(
                        self.stream.as_raw_fd(),
                        rem.as_ptr().cast(),
                        rem.len(),
                        flags,
                    )
                };
                if n > 0 {
                    wrote_any = true;
                    *off += n as usize;
                    if *off >= LOGGER_ENTRY_MAX_LEN {
                        self.cur_frame = None;
                    }
                    continue;
                } else if n == 0 {
                    return false;
                } else {
                    let err = io::Error::last_os_error();
                    match err.kind() {
                        io::ErrorKind::WouldBlock => break,
                        io::ErrorKind::Interrupted => continue,
                        _ => return false,
                    }
                }
            }

            let Some(rec) = self.out_queue.front() else {
                self.stalled_since = None;
                return true;
            };
            let frame = rec.encode_logger_entry_frame();
            // SAFETY: The socket borrows the live byte slice for the duration of send.
            let n = unsafe {
                libc::send(
                    self.stream.as_raw_fd(),
                    frame.as_ptr().cast(),
                    frame.len(),
                    flags,
                )
            };
            if n == LOGGER_ENTRY_MAX_LEN as isize {
                wrote_any = true;
                self.out_queue.pop_front();
            } else if n > 0 {
                // Partial send fallback (e.g. non-macOS SOCK_STREAM without SO_SNDLOWAT).
                wrote_any = true;
                self.out_queue.pop_front();
                self.cur_frame = Some((Box::new(frame), n as usize));
            } else if n == 0 {
                return false;
            } else {
                let err = io::Error::last_os_error();
                match err.kind() {
                    io::ErrorKind::WouldBlock => break,
                    io::ErrorKind::Interrupted => continue,
                    _ => return false,
                }
            }
        }

        if !self.has_pending_out() {
            self.stalled_since = None;
        } else if wrote_any {
            self.stalled_since = Some(now);
        } else {
            self.stalled_since.get_or_insert(now);
        }
        true
    }

    fn enqueue_record(&mut self, rec: &Arc<LogRecord>, max_queue: usize) {
        if max_queue == 0 {
            return;
        }
        while self.out_queue.len() >= max_queue {
            self.out_queue.pop_front();
        }
        self.out_queue.push_back(Arc::clone(rec));
    }
}

pub struct AndroidLogdwListener {
    socket_path: PathBuf,
    logdr_socket_path: PathBuf,
    stop: Arc<AtomicBool>,
    wake: Arc<wc_unix_ipc::WakePipe>,
    join: Option<thread::JoinHandle<()>>,
}

impl AndroidLogdwListener {
    /// Bind `AF_UNIX` `SOCK_DGRAM` at `socket_path` (`logdw`, `0600`), append
    /// decoded log lines to `log_path`, and serve a bounded in-memory ring buffer
    /// on sibling `logdr` (`AF_UNIX` `SOCK_STREAM`, `0600`) for Android `logcat`.
    pub fn spawn(socket_path: PathBuf, log_path: PathBuf) -> io::Result<Self> {
        Self::spawn_with_limits(
            socket_path,
            log_path,
            LOGDR_REQ_TIMEOUT,
            LOGDR_STALL_TIMEOUT,
            LOGDW_MAX_FILE_BYTES,
            LOGDR_MAX_CLIENTS,
        )
    }

    fn spawn_with_limits(
        socket_path: PathBuf,
        log_path: PathBuf,
        req_timeout: Duration,
        stall_timeout: Duration,
        max_file_bytes: u64,
        max_clients: usize,
    ) -> io::Result<Self> {
        if let Some(parent) = socket_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        if let Some(parent) = log_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let logdr_socket_path = socket_path.with_file_name("logdr");
        let _ = std::fs::remove_file(&socket_path);
        let _ = std::fs::remove_file(&logdr_socket_path);

        let sock = UnixDatagram::bind(&socket_path)?;
        std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600))?;
        sock.set_nonblocking(true)?;

        let logdr_listener = UnixListener::bind(&logdr_socket_path)?;
        std::fs::set_permissions(&logdr_socket_path, std::fs::Permissions::from_mode(0o600))?;
        logdr_listener.set_nonblocking(true)?;

        let expected_uid = wc_unix_ipc::current_euid();

        let mut out: File = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&log_path)?;
        let mut log_file_bytes: u64 = 0;

        let wake = Arc::new(wc_unix_ipc::WakePipe::new()?);
        let thread_wake = Arc::clone(&wake);

        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);

        let join = thread::Builder::new()
            .name("wc-android-logdw".into())
            .spawn(move || {
                let mut buf = vec![0u8; 65536];
                let mut read_tmp = [0u8; 512];
                let mut ring: VecDeque<Arc<LogRecord>> = VecDeque::with_capacity(256);
                let mut clients: Vec<LogdrClient> = Vec::new();

                while !stop_bg.load(Ordering::Acquire) {
                    // 1. Drain all pending logdw datagrams into file + ring buffer + streaming readers.
                    let mut wrote_any = false;
                    loop {
                        match sock.recv(&mut buf) {
                            Ok(n) => {
                                if let Some(line) = decode_logdw_packet(&buf[..n]) {
                                    write_log_line_bounded(
                                        &mut out,
                                        &log_path,
                                        &mut log_file_bytes,
                                        max_file_bytes,
                                        &line,
                                    );
                                    wrote_any = true;
                                }
                                if let Some(rec) = LogRecord::from_logdw_packet(&buf[..n]) {
                                    let rec = Arc::new(rec);
                                    for c in &mut clients {
                                        if let Some(q) = c.query
                                            && !q.dump_and_close
                                            && q.matches(&rec)
                                        {
                                            c.enqueue_record(&rec, LOGDR_MAX_CLIENT_QUEUE);
                                        }
                                    }
                                    if ring.len() >= LOGDR_RING_CAPACITY {
                                        ring.pop_front();
                                    }
                                    ring.push_back(rec);
                                }
                            }
                            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                            Err(_) => {
                                return;
                            }
                        }
                    }
                    if wrote_any {
                        let _ = out.flush();
                    }

                    // 2. Evict idle logdr clients that failed to send an initial query
                    //    within `req_timeout` and stalled readers with zero write progress
                    //    for `stall_timeout`, then accept pending same-UID connections.
                    let now = Instant::now();
                    clients.retain(|c| {
                        let req_ok = c.query.is_some()
                            || now.saturating_duration_since(c.accepted_at) < req_timeout;
                        let stall_ok = c.stalled_since.is_none_or(|t| {
                            now.saturating_duration_since(t) < stall_timeout
                        });
                        req_ok && stall_ok
                    });

                    loop {
                        match logdr_listener.accept() {
                            Ok((stream, _)) => {
                                let uid_ok = crate::protocol::peer_cred(stream.as_raw_fd())
                                    .is_ok_and(|cred| cred.uid == expected_uid);
                                if !uid_ok {
                                    continue;
                                }
                                if clients.len() < max_clients
                                    && let Ok(c) = LogdrClient::new(stream)
                                {
                                    clients.push(c);
                                }
                            }
                            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                            Err(_) => break,
                        }
                    }

                    // 3. Flush ready client writes and drop completed dumpAndClose / stalled / dead clients.
                    let now = Instant::now();
                    let mut idx = 0;
                    while idx < clients.len() {
                        let ok = clients[idx].flush_out(now);
                        let done = clients[idx].close_after_flush && !clients[idx].has_pending_out();
                        let stalled = clients[idx]
                            .stalled_since
                            .is_some_and(|t| now.saturating_duration_since(t) >= stall_timeout);
                        if !ok || done || stalled {
                            clients.swap_remove(idx);
                        } else {
                            idx += 1;
                        }
                    }

                    // 4. Block event-driven on [wake_rd, logdw, logdr_listener, ...clients].
                    //    Only arm a finite poll timeout while at least one client has not yet
                    //    sent its initial query or is currently write-stalled; healthy idle
                    //    streaming readers and idle daemons sleep with -1.
                    let now = Instant::now();
                    let poll_timeout_ms: libc::c_int = clients
                        .iter()
                        .filter_map(|c| {
                            if c.query.is_none() {
                                Some(
                                    req_timeout
                                        .saturating_sub(now.saturating_duration_since(c.accepted_at)),
                                )
                            } else {
                                c.stalled_since.map(|t| {
                                    stall_timeout.saturating_sub(now.saturating_duration_since(t))
                                })
                            }
                        })
                        .min()
                        .map_or(-1, |rem| {
                            let ms = rem.as_millis().clamp(1, libc::c_int::MAX as u128);
                            ms as libc::c_int
                        });

                    let mut pfds = Vec::with_capacity(clients.len() + 3);
                    pfds.push(wc_unix_ipc::PollEntry::new(
                        thread_wake.read_fd(),
                        libc::POLLIN,
                    ));
                    pfds.push(wc_unix_ipc::PollEntry::new(sock.as_fd(), libc::POLLIN));
                    pfds.push(wc_unix_ipc::PollEntry::new(
                        logdr_listener.as_fd(),
                        libc::POLLIN,
                    ));
                    for c in &clients {
                        let mut ev: libc::c_short = 0;
                        if !c.peer_read_eof {
                            ev |= libc::POLLIN;
                        }
                        if c.has_pending_out() {
                            ev |= libc::POLLOUT;
                        }
                        pfds.push(wc_unix_ipc::PollEntry::new(c.stream.as_fd(), ev));
                    }

                    if wc_unix_ipc::poll_fds(&mut pfds, poll_timeout_ms).is_err() {
                        break;
                    }
                    let ready: Vec<_> = pfds.into_iter().map(|p| p.revents).collect();

                    if (ready[0] & libc::POLLIN) != 0 {
                        let _ = thread_wake.drain();
                    }

                    // 5. Handle readable/writable/closed logdr clients.
                    let now = Instant::now();
                    let mut remove_indices: Vec<usize> = Vec::new();
                    for (ci, c) in clients.iter_mut().enumerate() {
                        let rev = ready[3 + ci];
                        if rev == 0 {
                            continue;
                        }
                        let mut alive = true;
                        if (rev & (libc::POLLERR | libc::POLLNVAL)) != 0 {
                            alive = false;
                        }
                        if alive && !c.peer_read_eof && (rev & (libc::POLLIN | libc::POLLHUP)) != 0 {
                            loop {
                                match c.stream.read(&mut read_tmp) {
                                    Ok(0) => {
                                        c.peer_read_eof = true;
                                        break;
                                    }
                                    Ok(n) => {
                                        if c.query.is_none() {
                                            let space = LOGDR_MAX_REQ_BYTES.saturating_sub(c.in_buf.len());
                                            c.in_buf.extend_from_slice(&read_tmp[..n.min(space)]);
                                        }
                                    }
                                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                                    Err(_) => {
                                        alive = false;
                                        break;
                                    }
                                }
                            }
                            if alive && c.query.is_none() {
                                if !c.in_buf.is_empty() {
                                    let req_str = String::from_utf8_lossy(&c.in_buf);
                                    let query = parse_logdr_request(&req_str);
                                    c.query = Some(query);
                                    c.close_after_flush = query.dump_and_close;
                                    let matching: Vec<&Arc<LogRecord>> =
                                        ring.iter().filter(|r| query.matches(r)).collect();
                                    let start = match query.tail {
                                        Some(t) if t < matching.len() => matching.len() - t,
                                        _ => 0,
                                    };
                                    let max_q = if query.dump_and_close {
                                        LOGDR_RING_CAPACITY
                                    } else {
                                        LOGDR_MAX_CLIENT_QUEUE
                                    };
                                    for rec in &matching[start..] {
                                        c.enqueue_record(rec, max_q);
                                    }
                                    if !c.flush_out(now) {
                                        alive = false;
                                    }
                                } else if c.peer_read_eof {
                                    alive = false;
                                }
                            } else if alive && c.peer_read_eof && !c.close_after_flush {
                                // Streaming client closed its side.
                                alive = false;
                            }
                        }
                        if alive && (rev & libc::POLLOUT) != 0 && !c.flush_out(now) {
                            alive = false;
                        }
                        let stalled = c
                            .stalled_since
                            .is_some_and(|t| now.saturating_duration_since(t) >= stall_timeout);
                        if !alive || stalled || (c.close_after_flush && !c.has_pending_out()) {
                            remove_indices.push(ci);
                        }
                    }
                    for ci in remove_indices.into_iter().rev() {
                        clients.swap_remove(ci);
                    }
                }
            })?;

        Ok(Self {
            socket_path,
            logdr_socket_path,
            stop,
            wake,
            join: Some(join),
        })
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub fn logdr_socket_path(&self) -> &Path {
        &self.logdr_socket_path
    }

    fn shutdown_inner(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = self.wake.wake();
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
        let _ = std::fs::remove_file(&self.socket_path);
        let _ = std::fs::remove_file(&self.logdr_socket_path);
    }

    pub fn stop(mut self) {
        self.shutdown_inner();
    }
}

impl Drop for AndroidLogdwListener {
    fn drop(&mut self) {
        self.shutdown_inner();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    fn make_logdw_pkt(lid: u8, tid: u16, sec: u32, nsec: u32, prio: u8, tag: &str, msg: &str) -> Vec<u8> {
        let mut pkt = Vec::with_capacity(32);
        pkt.push(lid);
        pkt.extend_from_slice(&tid.to_le_bytes());
        pkt.extend_from_slice(&sec.to_le_bytes());
        pkt.extend_from_slice(&nsec.to_le_bytes());
        pkt.push(prio);
        pkt.extend_from_slice(tag.as_bytes());
        pkt.push(0);
        pkt.extend_from_slice(msg.as_bytes());
        pkt.push(0);
        pkt
    }

    fn decode_one_logger_entry(data: &[u8]) -> LogRecord {
        assert!(
            data.len() >= LOGGER_ENTRY_HDR_SIZE as usize,
            "short logger_entry frame: {}",
            data.len()
        );
        let len = u16::from_le_bytes([data[0], data[1]]) as usize;
        let hdr_size = u16::from_le_bytes([data[2], data[3]]) as usize;
        assert_eq!(hdr_size, LOGGER_ENTRY_HDR_SIZE as usize);
        assert!(
            data.len() >= hdr_size + len,
            "truncated payload: frame {} < hdr {} + len {}",
            data.len(),
            hdr_size,
            len
        );
        let pid = i32::from_le_bytes(data[4..8].try_into().unwrap());
        let tid = u32::from_le_bytes(data[8..12].try_into().unwrap());
        let sec = u32::from_le_bytes(data[12..16].try_into().unwrap());
        let nsec = u32::from_le_bytes(data[16..20].try_into().unwrap());
        let lid = u32::from_le_bytes(data[20..24].try_into().unwrap());
        let uid = u32::from_le_bytes(data[24..28].try_into().unwrap());
        let payload = data[hdr_size..hdr_size + len].to_vec();
        LogRecord {
            lid,
            pid,
            tid,
            sec,
            nsec,
            uid,
            payload,
        }
    }

    /// Simulates Android `liblog` `LogdRead()` + `android_logger_list_read()`:
    /// reads a `LOGGER_ENTRY_MAX_LEN` (5120-byte) message and parses only the single
    /// `logger_entry` at offset 0 (discarding any remaining bytes in the chunk).
    fn read_one_logcat_record(stream: &mut UnixStream) -> Option<LogRecord> {
        let mut frame = [0u8; LOGGER_ENTRY_MAX_LEN];
        let mut got = 0usize;
        while got < LOGGER_ENTRY_MAX_LEN {
            match stream.read(&mut frame[got..]) {
                Ok(0) => {
                    assert_eq!(got, 0, "unexpected EOF mid-frame after {got} bytes");
                    return None;
                }
                Ok(n) => got += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => panic!("logdr read failed: {e}"),
            }
        }
        Some(decode_one_logger_entry(&frame))
    }

    fn read_all_logcat_records(stream: &mut UnixStream) -> Vec<LogRecord> {
        let mut out = Vec::new();
        while let Some(rec) = read_one_logcat_record(stream) {
            out.push(rec);
        }
        out
    }

    #[test]
    fn decodes_android_logdw_packet() {
        let pkt = make_logdw_pkt(0, 42, 100, 200, 6, "SurfaceFlinger", "line1\nline2");
        assert_eq!(
            decode_logdw_packet(&pkt).as_deref(),
            Some("E/SurfaceFlinger(42): line1 | line2")
        );
    }

    #[test]
    fn parses_logdr_request_options() {
        let q = parse_logdr_request("dumpAndClose lids=0,3,4 tail=25 pid=77");
        assert!(q.dump_and_close);
        assert_eq!(q.lids_mask, (1 << 0) | (1 << 3) | (1 << 4));
        assert_eq!(q.tail, Some(25));
        assert_eq!(q.pid, Some(77));

        let q2 = parse_logdr_request("stream lids=0");
        assert!(!q2.dump_and_close);
        assert_eq!(q2.lids_mask, 1);
        assert_eq!(q2.tail, None);
        assert_eq!(q2.pid, None);
    }

    #[test]
    fn listener_receives_datagram_and_stops_cleanly() {
        let dir = std::env::temp_dir().join(format!(
            "wc-logdw-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let sock_path = dir.join("logdw");
        let log_path = dir.join("android.log");
        let listener = AndroidLogdwListener::spawn(sock_path.clone(), log_path.clone()).unwrap();

        let client = UnixDatagram::unbound().unwrap();
        let pkt = make_logdw_pkt(0, 7, 10, 20, 4, "Zygote", "hello android");
        client.send_to(&pkt, &sock_path).unwrap();

        let deadline = Instant::now() + Duration::from_secs(2);
        let mut content = String::new();
        while Instant::now() < deadline {
            content = std::fs::read_to_string(&log_path).unwrap_or_default();
            if content.contains("I/Zygote(7): hello android") {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        listener.stop();
        assert!(
            content.contains("I/Zygote(7): hello android"),
            "unexpected log content: {content:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn logdr_dump_and_close_filters_lids_and_tail_and_streams_live() {
        let dir = std::env::temp_dir().join(format!(
            "wc-logdr-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let sock_path = dir.join("logdw");
        let log_path = dir.join("android.log");
        let listener = AndroidLogdwListener::spawn(sock_path.clone(), log_path.clone()).unwrap();
        let logdr_path = listener.logdr_socket_path().to_path_buf();

        let writer = UnixDatagram::unbound().unwrap();
        writer
            .send_to(&make_logdw_pkt(0, 10, 1000, 1, 4, "AppA", "first"), &sock_path)
            .unwrap();
        writer
            .send_to(&make_logdw_pkt(3, 11, 1001, 2, 5, "SysB", "system_msg"), &sock_path)
            .unwrap();
        writer
            .send_to(&make_logdw_pkt(0, 12, 1002, 3, 6, "AppC", "second"), &sock_path)
            .unwrap();

        // Wait until all 3 entries are ingested into android.log (and the ring buffer).
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            let text = std::fs::read_to_string(&log_path).unwrap_or_default();
            if text.contains("AppC(12): second") {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }

        // 1. dumpAndClose with lids=0 and tail=1 returns only the latest lid=0 record and closes cleanly.
        let mut dump_sock = UnixStream::connect(&logdr_path).unwrap();
        dump_sock.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        dump_sock.write_all(b"dumpAndClose lids=0 tail=1").unwrap();
        let entries = read_all_logcat_records(&mut dump_sock);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].lid, 0);
        assert_eq!(entries[0].tid, 12);
        assert_eq!(entries[0].sec, 1002);
        assert!(entries[0].payload.starts_with(&[6]));
        assert!(entries[0].payload.windows(6).any(|w| w == b"second"));

        // 2. stream mode delivers historical matching entry plus a newly written live entry.
        let mut stream_sock = UnixStream::connect(&logdr_path).unwrap();
        stream_sock.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        stream_sock.write_all(b"stream lids=3").unwrap();
        let e1 = read_one_logcat_record(&mut stream_sock).expect("historical stream entry");
        assert_eq!(e1.lid, 3);
        assert_eq!(e1.tid, 11);

        writer
            .send_to(&make_logdw_pkt(3, 99, 2000, 4, 4, "Live", "streamed"), &sock_path)
            .unwrap();
        let e2 = read_one_logcat_record(&mut stream_sock).expect("live stream entry");
        assert_eq!(e2.lid, 3);
        assert_eq!(e2.tid, 99);
        assert!(e2.payload.windows(8).any(|w| w == b"streamed"));

        drop(stream_sock);
        listener.stop();
        assert!(!logdr_path.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn logdr_multi_entry_dump_and_tail_do_not_coalesce() {
        let dir = std::env::temp_dir().join(format!(
            "wc-logdr-multi-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let sock_path = dir.join("logdw");
        let log_path = dir.join("android.log");
        let listener = AndroidLogdwListener::spawn(sock_path.clone(), log_path.clone()).unwrap();
        let logdr_path = listener.logdr_socket_path().to_path_buf();

        let writer = UnixDatagram::unbound().unwrap();
        let total = 50usize;
        let lids = [0u8, 1u8, 3u8, 4u8];
        for i in 0..total {
            let lid = lids[i % lids.len()];
            let msg = format!("entry-{i:03}");
            writer
                .send_to(
                    &make_logdw_pkt(lid, (100 + i) as u16, 5000 + i as u32, i as u32, 4, "MultiTag", &msg),
                    &sock_path,
                )
                .unwrap();
        }

        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            let text = std::fs::read_to_string(&log_path).unwrap_or_default();
            if text.contains("entry-049") {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }

        // 1. dumpAndClose lids=0,1,3,4 tail=30 must deliver all 30 entries (#20..#49) without coalescing.
        let mut tail_sock = UnixStream::connect(&logdr_path).unwrap();
        tail_sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        tail_sock.write_all(b"dumpAndClose lids=0,1,3,4 tail=30").unwrap();
        let tail_entries = read_all_logcat_records(&mut tail_sock);
        assert_eq!(tail_entries.len(), 30, "expected 30 tail entries");
        for (idx, rec) in tail_entries.iter().enumerate() {
            let orig = 20 + idx;
            assert_eq!(rec.tid, (100 + orig) as u32);
            assert_eq!(rec.sec, 5000 + orig as u32);
            assert_eq!(rec.lid, lids[orig % lids.len()] as u32);
            let needle = format!("entry-{orig:03}");
            assert!(
                rec.payload.windows(needle.len()).any(|w| w == needle.as_bytes()),
                "entry {idx} missing {needle:?}"
            );
        }

        // 2. dumpAndClose without tail must deliver all 50 entries (including after client write half-close).
        let mut all_sock = UnixStream::connect(&logdr_path).unwrap();
        all_sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        all_sock.write_all(b"dumpAndClose lids=0,1,3,4").unwrap();
        all_sock.shutdown(std::net::Shutdown::Write).unwrap();
        let all_entries = read_all_logcat_records(&mut all_sock);
        assert_eq!(all_entries.len(), total, "expected all {total} entries");
        for (i, rec) in all_entries.iter().enumerate() {
            assert_eq!(rec.tid, (100 + i) as u32);
            assert_eq!(rec.sec, 5000 + i as u32);
        }

        listener.stop();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn logdw_and_logdr_use_0600_mode_and_evict_idle_clients_after_timeout() {
        let dir = std::env::temp_dir().join(format!(
            "wc-logdr-r7-sec-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let sock_path = dir.join("logdw");
        let log_path = dir.join("android.log");
        let listener = AndroidLogdwListener::spawn_with_limits(
            sock_path.clone(),
            log_path.clone(),
            Duration::from_millis(120),
            LOGDR_STALL_TIMEOUT,
            LOGDW_MAX_FILE_BYTES,
            LOGDR_MAX_CLIENTS,
        )
        .unwrap();
        let logdr_path = listener.logdr_socket_path().to_path_buf();

        // Both sockets must be strictly 0600.
        assert_eq!(
            std::fs::metadata(&sock_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::metadata(&logdr_path).unwrap().permissions().mode() & 0o777,
            0o600
        );

        let writer = UnixDatagram::unbound().unwrap();
        writer
            .send_to(&make_logdw_pkt(0, 7, 100, 1, 4, "SecTag", "alive"), &sock_path)
            .unwrap();

        // One active streaming client + 63 idle clients fill all 64 logdr slots.
        let mut streamer = UnixStream::connect(&logdr_path).unwrap();
        streamer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        streamer.write_all(b"stream lids=0").unwrap();
        let first = read_one_logcat_record(&mut streamer).expect("initial stream entry");
        assert_eq!(first.tid, 7);

        let mut idle_clients = Vec::new();
        for _ in 0..(LOGDR_MAX_CLIENTS - 1) {
            idle_clients.push(UnixStream::connect(&logdr_path).unwrap());
        }

        // Wait past the 120ms request timeout: all 63 idle clients must be evicted,
        // freeing slots for a new dumpAndClose client while the streamer stays alive.
        thread::sleep(Duration::from_millis(250));

        let mut dump = UnixStream::connect(&logdr_path).unwrap();
        dump.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        dump.write_all(b"dumpAndClose lids=0").unwrap();
        let dumped = read_all_logcat_records(&mut dump);
        assert_eq!(dumped.len(), 1);
        assert_eq!(dumped[0].tid, 7);

        // Streaming client must still receive new live entries.
        writer
            .send_to(&make_logdw_pkt(0, 8, 101, 2, 4, "SecTag", "still-live"), &sock_path)
            .unwrap();
        let second = read_one_logcat_record(&mut streamer).expect("live stream entry");
        assert_eq!(second.tid, 8);

        drop(idle_clients);
        drop(streamer);
        listener.stop();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn round8_logdw_clamps_and_rotates_and_evicts_stalled_stream_readers() {
        let dir = std::env::temp_dir().join(format!(
            "wc-logdr-r8-stall-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let sock_path = dir.join("logdw");
        let log_path = dir.join("android.log");
        let max_file_bytes = 32 * 1024;
        let max_clients = 8usize;
        let listener = AndroidLogdwListener::spawn_with_limits(
            sock_path.clone(),
            log_path.clone(),
            Duration::from_millis(120),
            Duration::from_millis(180),
            max_file_bytes,
            max_clients,
        )
        .unwrap();
        let logdr_path = listener.logdr_socket_path().to_path_buf();

        // Oversized packet (> LOGGER_ENTRY_MAX_PAYLOAD) is clamped in decode_logdw_packet.
        let huge_msg = "X".repeat(12_000);
        let huge_pkt = make_logdw_pkt(0, 9, 100, 1, 4, "ClampTag", &huge_msg);
        let decoded = decode_logdw_packet(&huge_pkt).unwrap();
        assert!(decoded.len() <= LOGGER_ENTRY_MAX_PAYLOAD + 64);

        // One active streaming client + (max_clients - 1) stalled non-reading stream clients saturate all slots.
        let mut active = UnixStream::connect(&logdr_path).unwrap();
        active.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        active.write_all(b"stream lids=0").unwrap();

        let mut stalled = Vec::new();
        for _ in 0..(max_clients - 1) {
            let mut s = UnixStream::connect(&logdr_path).unwrap();
            s.write_all(b"stream lids=0").unwrap();
            stalled.push(s);
        }
        thread::sleep(Duration::from_millis(40));

        // Flood 120x 4 KiB datagrams to overflow stalled clients' socket send buffers and
        // trigger android.log rotation while draining the active reader continuously.
        let writer = UnixDatagram::unbound().unwrap();
        let big_msg = "A".repeat(3800);
        let active_drain = thread::spawn(move || {
            let mut count = 0usize;
            while count < 120 {
                if read_one_logcat_record(&mut active).is_some() {
                    count += 1;
                } else {
                    break;
                }
            }
            (active, count)
        });
        for i in 0..120u16 {
            let pkt = make_logdw_pkt(0, 200 + i, 1000 + u32::from(i), 0, 4, "Flood", &big_msg);
            writer.send_to(&pkt, &sock_path).unwrap();
        }
        let (mut active, drained) = active_drain.join().unwrap();
        assert_eq!(drained, 120, "active reader must receive all 120 flooded entries");

        // Verify android.log stayed bounded by rotation.
        let log_len = std::fs::metadata(&log_path).unwrap().len();
        assert!(
            log_len <= max_file_bytes + 4096,
            "android.log exceeded cap: {log_len} > {max_file_bytes}"
        );
        assert!(
            rotated_log_path(&log_path).exists(),
            "expected rotated android.log.1 backup file"
        );

        // Wait past the 180ms stall timeout: all 63 stalled stream readers must be evicted,
        // freeing slots for client 65 while the active reader remains alive.
        thread::sleep(Duration::from_millis(320));

        let mut client65 = UnixStream::connect(&logdr_path).unwrap();
        client65.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        client65.write_all(b"dumpAndClose lids=0 tail=2").unwrap();
        let dumped = read_all_logcat_records(&mut client65);
        assert_eq!(dumped.len(), 2);

        // Active healthy stream reader must still receive new entries.
        writer
            .send_to(&make_logdw_pkt(0, 777, 9999, 1, 4, "StillAlive", "ok"), &sock_path)
            .unwrap();
        let live = read_one_logcat_record(&mut active).expect("active reader still alive");
        assert_eq!(live.tid, 777);

        drop(stalled);
        drop(active);
        listener.stop();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
