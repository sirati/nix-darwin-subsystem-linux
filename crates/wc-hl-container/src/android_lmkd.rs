//! Native Rust Android `/dev/socket/lmkd` control socket listener.
//!
//! Android 13's `ActivityManager` (`ProcessList.java` / `LmkdConnection.java`)
//! connects to `/dev/socket/lmkd` using `LocalSocket.SOCKET_SEQPACKET` and
//! exchanges big-endian `i32[]` control packets. In Hyper Linux's virtual-root
//! container mode on macOS (which lacks kernel `AF_UNIX` `SOCK_SEQPACKET`),
//! `hl` emulates `AF_UNIX` `SOCK_SEQPACKET` over `AF_UNIX` `SOCK_STREAM`, so
//! this listener binds a standard `AF_UNIX` `SOCK_STREAM` socket at
//! `<socket_path>` (`chmod 0666`) and parses the LMKD big-endian `i32` command
//! stream across both single-packet and coalesced/split stream reads.
//!
//! Runs inside `wc-hl-manager` on a single event-driven `poll(..., -1)` thread
//! (0 wakeups/sec when idle, 0.0% idle CPU, zero external processes).

use std::io::{self, Read};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;

/// Associate `minfree` thresholds with `oom_adj_score` tiers (variable: `1 + 2*N` words, `1 <= N <= 6`).
pub const LMK_TARGET: i32 = 0;
/// Register a process or update its `oom_adj_score` (`4` words, or `5` words with optional `ptype`).
pub const LMK_PROCPRIO: i32 = 1;
/// Unregister a process (`2` words: `[cmd, pid]`).
pub const LMK_PROCREMOVE: i32 = 2;
/// Purge all registered processes (`1` word: `[cmd]`).
pub const LMK_PROCPURGE: i32 = 3;
/// Query kill count (`3` words: `[cmd, min_oomadj, max_oomadj]`; replies `[4, 0]`).
pub const LMK_GETKILLCNT: i32 = 4;
/// Subscribe to asynchronous LMKD events (`2` words: `[cmd, evt_type]`).
pub const LMK_SUBSCRIBE: i32 = 5;
/// Unsolicited server-to-client process kill notification.
pub const LMK_PROCKILL: i32 = 6;
/// Reload LMKD properties (`1` word: `[cmd]`; replies `[7, 0]` where `0` = success).
pub const LMK_UPDATE_PROPS: i32 = 7;
/// Unsolicited server-to-client statsd kill-occurred event.
pub const LMK_STAT_KILLOCCURRED: i32 = 8;
/// Unsolicited server-to-client statsd state-changed event.
pub const LMK_STAT_STATECHANGED: i32 = 9;

const MAX_TARGETS: usize = 6;
const MAX_PROC_TYPE: i32 = 2; // PROC_TYPE_FIRST=0, PROC_TYPE_APP=1, PROC_TYPE_SERVICE=2
const MAX_IN_BUF_BYTES: usize = 65536;
const MAX_CLIENTS: usize = 1024;

#[inline]
fn read_i32_be(buf: &[u8], word_idx: usize) -> i32 {
    let off = word_idx * 4;
    i32::from_be_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

#[inline]
fn push_reply(out: &mut Vec<u8>, cmd: i32, value: i32) {
    out.extend_from_slice(&cmd.to_be_bytes());
    out.extend_from_slice(&value.to_be_bytes());
}

/// Check whether `slice` can be completely parsed as one or more known LMKD commands.
/// Used to disambiguate variable-length `LMK_TARGET` and optional-5th-word `LMK_PROCPRIO`
/// when multiple commands coalesce inside a `SOCK_STREAM` read.
fn can_parse_known_stream(slice: &[u8]) -> bool {
    if slice.is_empty() {
        return true;
    }
    if slice.len() % 4 != 0 {
        return false;
    }
    let mut off = 0usize;
    while off < slice.len() {
        let rem = &slice[off..];
        let cmd = read_i32_be(rem, 0);
        match cmd {
            LMK_PROCPURGE | LMK_UPDATE_PROPS => off += 4,
            LMK_PROCREMOVE | LMK_SUBSCRIBE => {
                if rem.len() < 8 {
                    return false;
                }
                off += 8;
            }
            LMK_GETKILLCNT => {
                if rem.len() < 12 {
                    return false;
                }
                off += 12;
            }
            LMK_PROCPRIO => {
                if rem.len() < 16 {
                    return false;
                }
                if rem.len() >= 20 {
                    let w4 = read_i32_be(rem, 4);
                    if rem.len() == 20 && (0..=MAX_PROC_TYPE).contains(&w4) {
                        off += 20;
                    } else if can_parse_known_stream(&rem[16..]) {
                        return true;
                    } else if (0..=MAX_PROC_TYPE).contains(&w4) && can_parse_known_stream(&rem[20..])
                    {
                        return true;
                    } else {
                        return false;
                    }
                } else {
                    off += 16;
                }
            }
            LMK_TARGET => {
                let Some(consumed) = parse_target_len(rem) else {
                    return false;
                };
                off += consumed;
            }
            _ => return false,
        }
    }
    true
}

/// Determine the byte length of an `LMK_TARGET` packet at the start of `buf`,
/// returning `None` if fewer than 12 bytes (command + 1 pair) are available.
fn parse_target_len(buf: &[u8]) -> Option<usize> {
    if buf.len() < 12 {
        return None;
    }
    let max_pairs = ((buf.len() - 4) / 8).min(MAX_TARGETS);
    let mut pairs = 1usize;
    let mut prev_minfree = read_i32_be(buf, 1);

    while pairs < max_pairs {
        let next_off = 4 + pairs * 8;
        let next_minfree = read_i32_be(buf, 1 + pairs * 2);
        let next_adj = read_i32_be(buf, 2 + pairs * 2);

        // If the remaining bytes starting at `next_off` parse cleanly as known
        // subsequent commands AND the next word doesn't look like a continuing
        // `(minfree, oom_adj)` pair (e.g. a small command ID < previous minfree,
        // or out-of-range adj), end `LMK_TARGET` here.
        let looks_like_pair = next_minfree >= prev_minfree && (-1000..=1001).contains(&next_adj);
        if !looks_like_pair && can_parse_known_stream(&buf[next_off..]) {
            break;
        }
        // Also handle trailing single-word commands like `LMK_UPDATE_PROPS` (4 bytes)
        // or `LMK_GETKILLCNT` (12 bytes) when total length isn't `4 + 8*k`.
        if (buf.len() - 4) % 8 != 0 && can_parse_known_stream(&buf[next_off..]) {
            break;
        }
        prev_minfree = next_minfree;
        pairs += 1;
    }
    Some(4 + pairs * 8)
}

/// Parse complete big-endian LMKD commands from `in_buf`, draining consumed bytes
/// and appending any required 8-byte replies to `out_buf`.
///
/// Unknown commands are discarded safely without closing the client connection.
pub fn process_lmkd_bytes(in_buf: &mut Vec<u8>, out_buf: &mut Vec<u8>) {
    let mut off = 0usize;
    while in_buf.len() - off >= 4 {
        let rem = &in_buf[off..];
        let cmd = read_i32_be(rem, 0);
        match cmd {
            LMK_PROCPURGE => {
                off += 4;
            }
            LMK_UPDATE_PROPS => {
                off += 4;
                push_reply(out_buf, LMK_UPDATE_PROPS, 0);
            }
            LMK_PROCREMOVE | LMK_SUBSCRIBE => {
                if rem.len() < 8 {
                    break;
                }
                off += 8;
            }
            LMK_GETKILLCNT => {
                if rem.len() < 12 {
                    break;
                }
                off += 12;
                push_reply(out_buf, LMK_GETKILLCNT, 0);
            }
            LMK_PROCPRIO => {
                if rem.len() < 16 {
                    break;
                }
                if rem.len() == 16 {
                    off += 16;
                } else if rem.len() == 20 {
                    let w4 = read_i32_be(rem, 4);
                    if (0..=MAX_PROC_TYPE).contains(&w4) {
                        off += 20;
                    } else {
                        off += 16;
                    }
                } else {
                    let w4 = read_i32_be(rem, 4);
                    if can_parse_known_stream(&rem[16..]) {
                        off += 16;
                    } else if (0..=MAX_PROC_TYPE).contains(&w4)
                        && can_parse_known_stream(&rem[20..])
                    {
                        off += 20;
                    } else {
                        off += 16;
                    }
                }
            }
            LMK_TARGET => {
                let Some(consumed) = parse_target_len(rem) else {
                    break;
                };
                off += consumed;
            }
            _ => {
                // Unknown or unsolicited command ID: discard this packet safely
                // and keep the persistent LmkdConnection open.
                off = in_buf.len();
                break;
            }
        }
    }
    if off > 0 {
        in_buf.drain(..off);
    }
    if in_buf.len() > MAX_IN_BUF_BYTES {
        in_buf.clear();
    }
}

struct LmkdClient {
    stream: UnixStream,
    in_buf: Vec<u8>,
    out_buf: Vec<u8>,
}

impl LmkdClient {
    fn new(stream: UnixStream) -> io::Result<Self> {
        stream.set_nonblocking(true)?;
        #[cfg(target_os = "macos")]
        unsafe {
            let one: libc::c_int = 1;
            libc::setsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_NOSIGPIPE,
                (&one as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
        Ok(Self {
            stream,
            in_buf: Vec::with_capacity(128),
            out_buf: Vec::new(),
        })
    }

    /// Try to flush pending reply bytes without blocking. Returns `false` if the
    /// peer closed or errored fatally.
    fn flush_out(&mut self) -> bool {
        while !self.out_buf.is_empty() {
            #[cfg(target_os = "linux")]
            let flags = libc::MSG_NOSIGNAL;
            #[cfg(not(target_os = "linux"))]
            let flags = 0;

            let n = unsafe {
                libc::send(
                    self.stream.as_raw_fd(),
                    self.out_buf.as_ptr().cast(),
                    self.out_buf.len(),
                    flags,
                )
            };
            if n > 0 {
                self.out_buf.drain(..(n as usize));
            } else if n == 0 {
                return false;
            } else {
                let err = io::Error::last_os_error();
                match err.kind() {
                    io::ErrorKind::WouldBlock => return true,
                    io::ErrorKind::Interrupted => continue,
                    _ => return false,
                }
            }
        }
        true
    }
}

pub struct AndroidLmkdListener {
    socket_path: PathBuf,
    stop: Arc<AtomicBool>,
    wake_wr: RawFd,
    join: Option<thread::JoinHandle<()>>,
}

impl AndroidLmkdListener {
    /// Bind `AF_UNIX` `SOCK_STREAM` at `socket_path` (`0666`) and handle Android
    /// `lmkd` control connections in a single event-driven `poll` thread.
    pub fn spawn(socket_path: PathBuf) -> io::Result<Self> {
        if let Some(parent) = socket_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let _ = std::fs::remove_file(&socket_path);

        let listener = UnixListener::bind(&socket_path)?;
        // Android daemons run under multiple virtual/mapped UIDs; allow connect to lmkd.
        std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o666))?;
        listener.set_nonblocking(true)?;

        let mut wake_fds = [-1 as libc::c_int; 2];
        if unsafe { libc::pipe(wake_fds.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        for &fd in &wake_fds {
            unsafe {
                let flags = libc::fcntl(fd, libc::F_GETFL);
                if flags >= 0 {
                    libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
                }
                libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
            }
        }
        let wake_rd = wake_fds[0];
        let wake_wr = wake_fds[1];

        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);

        let join = thread::Builder::new()
            .name("wc-android-lmkd".into())
            .spawn(move || {
                let mut clients: Vec<LmkdClient> = Vec::new();
                let mut pfds: Vec<libc::pollfd> = Vec::new();
                let mut read_tmp = [0u8; 4096];

                while !stop_bg.load(Ordering::Acquire) {
                    pfds.clear();
                    pfds.push(libc::pollfd {
                        fd: wake_rd,
                        events: libc::POLLIN,
                        revents: 0,
                    });
                    pfds.push(libc::pollfd {
                        fd: listener.as_raw_fd(),
                        events: libc::POLLIN,
                        revents: 0,
                    });
                    for client in &clients {
                        let mut ev = libc::POLLIN;
                        if !client.out_buf.is_empty() {
                            ev |= libc::POLLOUT;
                        }
                        pfds.push(libc::pollfd {
                            fd: client.stream.as_raw_fd(),
                            events: ev,
                            revents: 0,
                        });
                    }

                    let rc = unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, -1) };
                    if rc < 0 {
                        let err = io::Error::last_os_error();
                        if err.kind() == io::ErrorKind::Interrupted {
                            continue;
                        }
                        break;
                    }

                    // 1. Shutdown wake pipe.
                    if (pfds[0].revents & libc::POLLIN) != 0 {
                        let mut drain = [0u8; 16];
                        unsafe {
                            libc::read(wake_rd, drain.as_mut_ptr().cast(), drain.len());
                        }
                        if stop_bg.load(Ordering::Acquire) {
                            break;
                        }
                    }

                    // 2. Service existing clients (reverse index for safe swap/remove).
                    let mut idx = clients.len();
                    while idx > 0 {
                        idx -= 1;
                        let revents = pfds[2 + idx].revents;
                        if revents == 0 {
                            continue;
                        }
                        let mut alive = true;
                        if (revents & libc::POLLNVAL) != 0 {
                            alive = false;
                        }
                        if alive && (revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0
                        {
                            let client = &mut clients[idx];
                            loop {
                                match client.stream.read(&mut read_tmp) {
                                    Ok(0) => {
                                        alive = false;
                                        break;
                                    }
                                    Ok(n) => {
                                        client.in_buf.extend_from_slice(&read_tmp[..n]);
                                        process_lmkd_bytes(&mut client.in_buf, &mut client.out_buf);
                                        if !client.flush_out() {
                                            alive = false;
                                            break;
                                        }
                                    }
                                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                                        if (revents & (libc::POLLHUP | libc::POLLERR)) != 0 {
                                            alive = false;
                                        }
                                        break;
                                    }
                                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                                    Err(_) => {
                                        alive = false;
                                        break;
                                    }
                                }
                            }
                        }
                        if alive && (revents & libc::POLLOUT) != 0 {
                            alive = clients[idx].flush_out();
                        }
                        if !alive {
                            clients.swap_remove(idx);
                        }
                    }

                    // 3. Accept newly arriving connections.
                    if (pfds[1].revents & libc::POLLIN) != 0 {
                        loop {
                            match listener.accept() {
                                Ok((stream, _)) => {
                                    if clients.len() >= MAX_CLIENTS {
                                        // Evict oldest client if somehow flooded.
                                        clients.remove(0);
                                    }
                                    if let Ok(client) = LmkdClient::new(stream) {
                                        clients.push(client);
                                    }
                                }
                                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                                Err(_) => break,
                            }
                        }
                    }
                }

                drop(clients);
                drop(listener);
                unsafe {
                    libc::close(wake_rd);
                }
            })?;

        Ok(Self {
            socket_path,
            stop,
            wake_wr,
            join: Some(join),
        })
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    fn shutdown_inner(&mut self) {
        self.stop.store(true, Ordering::Release);
        if self.wake_wr >= 0 {
            let b: u8 = 1;
            unsafe {
                libc::write(self.wake_wr, (&b as *const u8).cast(), 1);
            }
        }
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
        if self.wake_wr >= 0 {
            unsafe {
                libc::close(self.wake_wr);
            }
            self.wake_wr = -1;
        }
        let _ = std::fs::remove_file(&self.socket_path);
    }

    pub fn stop(mut self) {
        self.shutdown_inner();
    }
}

impl Drop for AndroidLmkdListener {
    fn drop(&mut self) {
        self.shutdown_inner();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::time::Duration;

    fn pack_i32s(words: &[i32]) -> Vec<u8> {
        let mut out = Vec::with_capacity(words.len() * 4);
        for &w in words {
            out.extend_from_slice(&w.to_be_bytes());
        }
        out
    }

    #[test]
    fn protocol_handles_fire_and_forget_and_replies() {
        let mut in_buf = Vec::new();
        let mut out_buf = Vec::new();

        // Fire-and-forget commands produce no reply.
        in_buf.extend_from_slice(&pack_i32s(&[
            LMK_TARGET, 18432, 0, 23040, 100, 27648, 200, 32256, 250, 55296, 900, 80640, 950,
        ]));
        process_lmkd_bytes(&mut in_buf, &mut out_buf);
        assert!(in_buf.is_empty());
        assert!(out_buf.is_empty());

        for pkt in [
            pack_i32s(&[LMK_PROCPRIO, 1234, 1000, 0]),
            pack_i32s(&[LMK_PROCPRIO, 1235, 10001, 200, 1]),
            pack_i32s(&[LMK_PROCREMOVE, 1234]),
            pack_i32s(&[LMK_PROCPURGE]),
            pack_i32s(&[LMK_SUBSCRIBE, 0]),
        ] {
            in_buf.extend_from_slice(&pkt);
            process_lmkd_bytes(&mut in_buf, &mut out_buf);
            assert!(in_buf.is_empty());
            assert!(out_buf.is_empty());
        }

        // LMK_GETKILLCNT -> [4, 0]
        in_buf.extend_from_slice(&pack_i32s(&[LMK_GETKILLCNT, 0, 1000]));
        process_lmkd_bytes(&mut in_buf, &mut out_buf);
        assert!(in_buf.is_empty());
        assert_eq!(out_buf, pack_i32s(&[LMK_GETKILLCNT, 0]));
        out_buf.clear();

        // LMK_UPDATE_PROPS -> [7, 0]
        in_buf.extend_from_slice(&pack_i32s(&[LMK_UPDATE_PROPS]));
        process_lmkd_bytes(&mut in_buf, &mut out_buf);
        assert!(in_buf.is_empty());
        assert_eq!(out_buf, pack_i32s(&[LMK_UPDATE_PROPS, 0]));
    }

    #[test]
    fn protocol_handles_coalesced_and_split_stream_reads() {
        let mut in_buf = Vec::new();
        let mut out_buf = Vec::new();

        // Coalesced: LMK_TARGET (2 pairs) + LMK_PROCPRIO (4 words) + LMK_SUBSCRIBE + LMK_UPDATE_PROPS
        in_buf.extend_from_slice(&pack_i32s(&[LMK_TARGET, 18432, 0, 23040, 100]));
        in_buf.extend_from_slice(&pack_i32s(&[LMK_PROCPRIO, 4242, 1000, 100]));
        in_buf.extend_from_slice(&pack_i32s(&[LMK_SUBSCRIBE, 1]));
        in_buf.extend_from_slice(&pack_i32s(&[LMK_UPDATE_PROPS]));
        process_lmkd_bytes(&mut in_buf, &mut out_buf);
        assert!(in_buf.is_empty());
        assert_eq!(out_buf, pack_i32s(&[LMK_UPDATE_PROPS, 0]));
        out_buf.clear();

        // Coalesced: LMK_PROCPRIO (4 words) + LMK_GETKILLCNT
        in_buf.extend_from_slice(&pack_i32s(&[LMK_PROCPRIO, 999, 1000, 0]));
        in_buf.extend_from_slice(&pack_i32s(&[LMK_GETKILLCNT, -1000, 1000]));
        process_lmkd_bytes(&mut in_buf, &mut out_buf);
        assert!(in_buf.is_empty());
        assert_eq!(out_buf, pack_i32s(&[LMK_GETKILLCNT, 0]));
        out_buf.clear();

        // Split write: LMK_GETKILLCNT arriving 6 bytes at a time
        let full = pack_i32s(&[LMK_GETKILLCNT, 0, 900]);
        in_buf.extend_from_slice(&full[..6]);
        process_lmkd_bytes(&mut in_buf, &mut out_buf);
        assert_eq!(in_buf.len(), 6);
        assert!(out_buf.is_empty());

        in_buf.extend_from_slice(&full[6..]);
        process_lmkd_bytes(&mut in_buf, &mut out_buf);
        assert!(in_buf.is_empty());
        assert_eq!(out_buf, pack_i32s(&[LMK_GETKILLCNT, 0]));
    }

    #[test]
    fn listener_handles_persistent_client_unknown_cmds_and_clean_stop() {
        let dir = std::env::temp_dir().join(format!(
            "wc-lmkd-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let sock_path = dir.join("lmkd");
        let listener = AndroidLmkdListener::spawn(sock_path.clone()).unwrap();

        let mode = std::fs::metadata(&sock_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o666);

        let mut client1 = UnixStream::connect(&sock_path).unwrap();
        client1
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();

        // Boot sequence: LMK_TARGET, LMK_PROCPURGE, LMK_SUBSCRIBE, LMK_PROCPRIO, LMK_UPDATE_PROPS
        client1
            .write_all(&pack_i32s(&[
                LMK_TARGET, 18432, 0, 23040, 100, 27648, 200, 32256, 250, 55296, 900, 80640, 950,
            ]))
            .unwrap();
        client1.write_all(&pack_i32s(&[LMK_PROCPURGE])).unwrap();
        client1.write_all(&pack_i32s(&[LMK_SUBSCRIBE, 0])).unwrap();
        client1
            .write_all(&pack_i32s(&[LMK_PROCPRIO, 1001, 1000, -900]))
            .unwrap();
        client1
            .write_all(&pack_i32s(&[LMK_UPDATE_PROPS]))
            .unwrap();

        let mut reply = [0u8; 8];
        client1.read_exact(&mut reply).unwrap();
        assert_eq!(reply, pack_i32s(&[LMK_UPDATE_PROPS, 0]).as_slice());

        // Unknown command should be ignored without closing the connection.
        client1.write_all(&pack_i32s(&[99, 123, 456])).unwrap();
        // Give the server a beat to drain the unknown packet separately, then query kill count.
        thread::sleep(Duration::from_millis(20));
        client1
            .write_all(&pack_i32s(&[LMK_GETKILLCNT, 0, 1000]))
            .unwrap();
        client1.read_exact(&mut reply).unwrap();
        assert_eq!(reply, pack_i32s(&[LMK_GETKILLCNT, 0]).as_slice());

        // Second concurrent client works independently.
        let mut client2 = UnixStream::connect(&sock_path).unwrap();
        client2
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        client2
            .write_all(&pack_i32s(&[LMK_UPDATE_PROPS]))
            .unwrap();
        client2.read_exact(&mut reply).unwrap();
        assert_eq!(reply, pack_i32s(&[LMK_UPDATE_PROPS, 0]).as_slice());

        // Stopping while clients are still connected exits promptly and removes the socket.
        listener.stop();
        assert!(!sock_path.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
