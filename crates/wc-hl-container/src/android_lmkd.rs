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
use std::os::fd::{AsFd, AsRawFd};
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
const MAX_OUT_BUF_BYTES: usize = 256 * 1024;
const MAX_CLIENTS: usize = 256;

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

#[inline]
fn procprio_fields_plausible(rem: &[u8], rem_words: usize) -> bool {
    if rem_words >= 2 && read_i32_be(rem, 1) <= 0 {
        return false;
    }
    if rem_words >= 3 && read_i32_be(rem, 2) < 0 {
        return false;
    }
    if rem_words >= 4 && !(-1000..=1001).contains(&read_i32_be(rem, 3)) {
        return false;
    }
    true
}

/// Build an O(N) bottom-up DP table over the 4-byte-aligned prefix of `slice`.
/// `dp[w]` is true iff `&slice[w * 4..]` parses as zero or more complete known
/// LMKD commands, optionally followed by a valid incomplete tail command when
/// `allow_partial_tail` is true (e.g. a 4,096-byte chunk boundary or an active
/// 5-word `LMK_PROCPRIO` stream).
fn build_lmkd_dp(slice: &[u8], allow_partial_tail: bool) -> Vec<bool> {
    let total_words = slice.len() / 4;
    let mut dp = vec![false; total_words + 1];
    dp[total_words] = true;

    for w in (0..total_words).rev() {
        let rem_words = total_words - w;
        let rem = &slice[w * 4..];
        let cmd = read_i32_be(rem, 0);
        dp[w] = match cmd {
            LMK_PROCPURGE | LMK_UPDATE_PROPS => dp[w + 1],
            LMK_PROCREMOVE | LMK_SUBSCRIBE => {
                if rem_words < 2 {
                    allow_partial_tail
                } else {
                    dp[w + 2]
                }
            }
            LMK_GETKILLCNT => {
                if rem_words < 3 {
                    allow_partial_tail
                } else {
                    dp[w + 3]
                }
            }
            LMK_PROCPRIO => {
                if !procprio_fields_plausible(rem, rem_words) {
                    false
                } else if rem_words < 4 {
                    allow_partial_tail
                } else if rem_words == 4 {
                    true
                } else {
                    let w4 = read_i32_be(rem, 4);
                    ((0..=MAX_PROC_TYPE).contains(&w4) && dp[w + 5]) || dp[w + 4]
                }
            }
            LMK_TARGET => {
                if rem_words < 3 {
                    allow_partial_tail
                } else if let Some(consumed) = parse_target_len_with_dp(rem, &dp[w..]) {
                    dp[w + consumed / 4]
                } else {
                    false
                }
            }
            _ => false,
        };
    }
    dp
}

fn parse_target_len_with_dp(buf: &[u8], dp_from_here: &[bool]) -> Option<usize> {
    if buf.len() < 12 {
        return None;
    }
    let max_pairs = ((buf.len() - 4) / 8).min(MAX_TARGETS);
    let mut pairs = 1usize;
    let mut prev_minfree = read_i32_be(buf, 1);

    while pairs < max_pairs {
        let next_word = 1 + pairs * 2;
        let next_minfree = read_i32_be(buf, next_word);
        let next_adj = read_i32_be(buf, next_word + 1);
        let tail_ok = dp_from_here.get(next_word).copied().unwrap_or(false);

        let looks_like_pair = next_minfree >= prev_minfree && (-1000..=1001).contains(&next_adj);
        if !looks_like_pair && tail_ok {
            break;
        }
        if !(buf.len() - 4).is_multiple_of(8) && tail_ok {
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
/// Runs in O(N) time with a single DP pass per call and preserves framing
/// across arbitrary chunk boundaries (including 5-word `LMK_PROCPRIO` records
/// split across 4,096-byte reads).
pub fn process_lmkd_bytes(in_buf: &mut Vec<u8>, out_buf: &mut Vec<u8>) {
    let mut saw_5word = false;
    process_lmkd_bytes_with_state(in_buf, out_buf, &mut saw_5word, true);
}

fn process_lmkd_bytes_with_state(
    in_buf: &mut Vec<u8>,
    out_buf: &mut Vec<u8>,
    saw_5word_procprio: &mut bool,
    eof: bool,
) {
    let total_words = in_buf.len() / 4;
    if total_words == 0 {
        return;
    }
    let dp_exact = build_lmkd_dp(in_buf, false);
    let dp_partial = if eof {
        None
    } else {
        Some(build_lmkd_dp(in_buf, true))
    };
    let dp_for_target = dp_partial.as_deref().unwrap_or(&dp_exact);
    let mut w = 0usize;
    while w < total_words {
        let off = w * 4;
        let rem = &in_buf[off..];
        let cmd = read_i32_be(rem, 0);
        match cmd {
            LMK_PROCPURGE => {
                w += 1;
            }
            LMK_UPDATE_PROPS => {
                w += 1;
                push_reply(out_buf, LMK_UPDATE_PROPS, 0);
            }
            LMK_PROCREMOVE | LMK_SUBSCRIBE => {
                if rem.len() < 8 {
                    break;
                }
                w += 2;
            }
            LMK_GETKILLCNT => {
                if rem.len() < 12 {
                    break;
                }
                w += 3;
                push_reply(out_buf, LMK_GETKILLCNT, 0);
            }
            LMK_PROCPRIO => {
                if rem.len() < 16 {
                    break;
                }
                if rem.len() < 20 {
                    // `LMK_PROCPRIO` has no reply. On a live stream (`!eof`),
                    // hold a trailing 16-byte record until the next word arrives
                    // so a split 5-word record's `ptype` is never misparsed as a
                    // new command; a genuine 4-word client's next command (or
                    // stream EOF) resolves the length unambiguously.
                    if !eof || rem.len() > 16 {
                        break;
                    }
                    w += 4;
                } else {
                    let w4 = read_i32_be(rem, 4);
                    let valid_ptype = (0..=MAX_PROC_TYPE).contains(&w4);
                    let partial_5 = dp_partial.as_deref().is_some_and(|d| d[w + 5]);
                    let partial_4 = dp_partial.as_deref().is_some_and(|d| d[w + 4]);
                    if valid_ptype && dp_exact[w + 5] {
                        *saw_5word_procprio = true;
                        w += 5;
                    } else if dp_exact[w + 4] {
                        w += 4;
                    } else if valid_ptype && partial_5 {
                        *saw_5word_procprio = true;
                        w += 5;
                    } else if partial_4 {
                        w += 4;
                    } else if valid_ptype && (*saw_5word_procprio || rem.len() == 20) {
                        *saw_5word_procprio = true;
                        w += 5;
                    } else {
                        w += 4;
                    }
                }
            }
            LMK_TARGET => {
                let Some(consumed) = parse_target_len_with_dp(rem, &dp_for_target[w..]) else {
                    break;
                };
                w += consumed / 4;
            }
            _ => {
                // Unknown or unsolicited command word: advance by one 4-byte word so
                // valid framed commands coalesced later in the stream are preserved.
                w += 1;
            }
        }
    }
    let off = w * 4;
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
    saw_5word_procprio: bool,
}

impl LmkdClient {
    fn new(stream: UnixStream) -> io::Result<Self> {
        stream.set_nonblocking(true)?;
        #[cfg(target_os = "macos")]
        // SAFETY: The socket is live and each option points to a c_int of the supplied size.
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
            saw_5word_procprio: false,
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

            // SAFETY: The socket borrows the live byte slice for the duration of send.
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
    wake: Arc<wc_unix_ipc::WakePipe>,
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
        // Rootless Hyper Linux runs all Android guest processes under the same
        // host UID; enforce owner-only 0600 permissions + same-UID peer cred.
        std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600))?;
        listener.set_nonblocking(true)?;

        let wake = Arc::new(wc_unix_ipc::WakePipe::new()?);
        let thread_wake = Arc::clone(&wake);

        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);

        let join = thread::Builder::new()
            .name("wc-android-lmkd".into())
            .spawn(move || {
                let mut clients: Vec<LmkdClient> = Vec::new();
                let mut read_tmp = [0u8; 4096];

                while !stop_bg.load(Ordering::Acquire) {
                    let mut pfds = Vec::with_capacity(clients.len() + 3);
                    pfds.push(wc_unix_ipc::PollEntry::new(
                        thread_wake.read_fd(),
                        libc::POLLIN,
                    ));
                    pfds.push(wc_unix_ipc::PollEntry::new(listener.as_fd(), libc::POLLIN));
                    for client in &clients {
                        let mut ev = libc::POLLIN;
                        if !client.out_buf.is_empty() {
                            ev |= libc::POLLOUT;
                        }
                        pfds.push(wc_unix_ipc::PollEntry::new(client.stream.as_fd(), ev));
                    }

                    if wc_unix_ipc::poll_fds(&mut pfds, -1).is_err() {
                        break;
                    }
                    let ready: Vec<_> = pfds.into_iter().map(|p| p.revents).collect();

                    // 1. Shutdown wake pipe.
                    if (ready[0] & libc::POLLIN) != 0 {
                        let _ = thread_wake.drain();
                        if stop_bg.load(Ordering::Acquire) {
                            break;
                        }
                    }

                    // 2. Service existing clients (reverse index for safe swap/remove).
                    let mut idx = clients.len();
                    while idx > 0 {
                        idx -= 1;
                        let revents = ready[2 + idx];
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
                                        if !client.in_buf.is_empty() {
                                            process_lmkd_bytes_with_state(
                                                &mut client.in_buf,
                                                &mut client.out_buf,
                                                &mut client.saw_5word_procprio,
                                                true,
                                            );
                                            let _ = client.flush_out();
                                        }
                                        alive = false;
                                        break;
                                    }
                                    Ok(n) => {
                                        client.in_buf.extend_from_slice(&read_tmp[..n]);
                                        if client.in_buf.len() >= MAX_IN_BUF_BYTES {
                                            process_lmkd_bytes_with_state(
                                                &mut client.in_buf,
                                                &mut client.out_buf,
                                                &mut client.saw_5word_procprio,
                                                false,
                                            );
                                            if !client.flush_out()
                                                || client.out_buf.len() > MAX_OUT_BUF_BYTES
                                            {
                                                alive = false;
                                                break;
                                            }
                                        }
                                    }
                                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                                        if !client.in_buf.is_empty() {
                                            process_lmkd_bytes_with_state(
                                                &mut client.in_buf,
                                                &mut client.out_buf,
                                                &mut client.saw_5word_procprio,
                                                false,
                                            );
                                            if !client.flush_out()
                                                || client.out_buf.len() > MAX_OUT_BUF_BYTES
                                            {
                                                alive = false;
                                            }
                                        }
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
                    if (ready[1] & libc::POLLIN) != 0 {
                        loop {
                            match listener.accept() {
                                Ok((stream, _)) => {
                                    if wc_unix_ipc::verify_same_uid(stream.as_fd()).is_err() {
                                        continue;
                                    }
                                    if clients.len() >= MAX_CLIENTS {
                                        // Reject new connections at capacity; never evict an active client.
                                        drop(stream);
                                        continue;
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
            })?;

        Ok(Self {
            socket_path,
            stop,
            wake,
            join: Some(join),
        })
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    fn shutdown_inner(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = self.wake.wake();
        if let Some(j) = self.join.take() {
            let _ = j.join();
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
        assert_eq!(mode, 0o600);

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

    #[test]
    fn repeated_procprio_stream_does_not_exponentially_backtrack() {
        // 256 words of LMK_PROCPRIO (1) terminated by an invalid command (99)
        // previously triggered O(2^N) recursive backtracking in can_parse_known_stream.
        let mut words = vec![LMK_PROCPRIO; 256];
        words.push(99);
        let mut in_buf = pack_i32s(&words);
        let mut out_buf = Vec::new();
        let started = std::time::Instant::now();
        process_lmkd_bytes(&mut in_buf, &mut out_buf);
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "process_lmkd_bytes took too long: {:?}",
            started.elapsed()
        );
        assert!(in_buf.is_empty());
        assert!(out_buf.is_empty());
    }

    #[test]
    fn unknown_command_word_preserves_subsequent_coalesced_commands() {
        let mut in_buf = pack_i32s(&[99, LMK_UPDATE_PROPS, 123, 456, LMK_GETKILLCNT, 0, 1000]);
        let mut out_buf = Vec::new();
        process_lmkd_bytes(&mut in_buf, &mut out_buf);
        assert!(in_buf.is_empty());
        assert_eq!(
            out_buf,
            pack_i32s(&[LMK_UPDATE_PROPS, 0, LMK_GETKILLCNT, 0])
        );
    }

    #[test]
    fn thousand_five_word_procprio_across_4096_chunks_plus_update_props() {
        let mut stream_bytes = Vec::with_capacity(1000 * 20 + 4);
        for i in 0..1000i32 {
            stream_bytes.extend_from_slice(&pack_i32s(&[
                LMK_PROCPRIO,
                1000 + i,
                10000 + i,
                (i % 1000) - 500,
                i % 3, // ptype in 0..=2 (collides with LMK_TARGET/LMK_PROCPRIO/LMK_PROCREMOVE)
            ]));
        }
        stream_bytes.extend_from_slice(&pack_i32s(&[LMK_UPDATE_PROPS]));

        // Feed in 4,096-byte chunks (4096 % 20 == 16) to exercise the exact chunk boundary.
        let mut in_buf = Vec::new();
        let mut out_buf = Vec::new();
        let mut saw_5word = false;
        let started = std::time::Instant::now();
        for chunk in stream_bytes.chunks(4096) {
            in_buf.extend_from_slice(chunk);
            process_lmkd_bytes_with_state(&mut in_buf, &mut out_buf, &mut saw_5word, false);
        }
        let elapsed = started.elapsed();
        assert!(in_buf.is_empty(), "leftover bytes: {}", in_buf.len());
        assert_eq!(out_buf, pack_i32s(&[LMK_UPDATE_PROPS, 0]));
        assert!(
            elapsed < Duration::from_millis(50),
            "1000x 5-word LMK_PROCPRIO took too long: {elapsed:?}"
        );
    }

    #[test]
    fn split_first_five_word_and_four_word_procprio_preserve_framing() {
        // 1. Fresh connection receives first 16 bytes of a 5-word LMK_PROCPRIO,
        //    then the 5th word (ptype = 1) + LMK_UPDATE_PROPS in the next read.
        let mut in_buf = Vec::new();
        let mut out_buf = Vec::new();
        let mut saw_5word = false;
        in_buf.extend_from_slice(&pack_i32s(&[LMK_PROCPRIO, 1234, 10001, 200]));
        process_lmkd_bytes_with_state(&mut in_buf, &mut out_buf, &mut saw_5word, false);
        assert_eq!(in_buf.len(), 16);
        assert!(out_buf.is_empty());

        in_buf.extend_from_slice(&pack_i32s(&[1, LMK_UPDATE_PROPS]));
        process_lmkd_bytes_with_state(&mut in_buf, &mut out_buf, &mut saw_5word, false);
        assert!(in_buf.is_empty());
        assert!(saw_5word);
        assert_eq!(out_buf, pack_i32s(&[LMK_UPDATE_PROPS, 0]));

        // 2. Fresh connection receives first 16 bytes of a 5-word LMK_PROCPRIO,
        //    then ONLY word 5 (ptype = 1), then LMK_UPDATE_PROPS separately.
        out_buf.clear();
        saw_5word = false;
        in_buf.extend_from_slice(&pack_i32s(&[LMK_PROCPRIO, 2000, 10002, 100]));
        process_lmkd_bytes_with_state(&mut in_buf, &mut out_buf, &mut saw_5word, false);
        assert_eq!(in_buf.len(), 16);
        in_buf.extend_from_slice(&pack_i32s(&[1]));
        process_lmkd_bytes_with_state(&mut in_buf, &mut out_buf, &mut saw_5word, false);
        assert!(in_buf.is_empty());
        assert!(saw_5word);
        in_buf.extend_from_slice(&pack_i32s(&[LMK_UPDATE_PROPS]));
        process_lmkd_bytes_with_state(&mut in_buf, &mut out_buf, &mut saw_5word, false);
        assert!(in_buf.is_empty());
        assert_eq!(out_buf, pack_i32s(&[LMK_UPDATE_PROPS, 0]));

        // 3. Genuine 4-word LMK_PROCPRIO followed by LMK_UPDATE_PROPS in a later read.
        out_buf.clear();
        saw_5word = false;
        in_buf.extend_from_slice(&pack_i32s(&[LMK_PROCPRIO, 3000, 1000, -900]));
        process_lmkd_bytes_with_state(&mut in_buf, &mut out_buf, &mut saw_5word, false);
        assert_eq!(in_buf.len(), 16);
        in_buf.extend_from_slice(&pack_i32s(&[LMK_UPDATE_PROPS]));
        process_lmkd_bytes_with_state(&mut in_buf, &mut out_buf, &mut saw_5word, false);
        assert!(in_buf.is_empty());
        assert!(!saw_5word);
        assert_eq!(out_buf, pack_i32s(&[LMK_UPDATE_PROPS, 0]));

        // 4. Genuine 4-word LMK_PROCPRIO followed by another 4-word LMK_PROCPRIO + LMK_GETKILLCNT.
        out_buf.clear();
        saw_5word = false;
        in_buf.extend_from_slice(&pack_i32s(&[LMK_PROCPRIO, 3001, 1000, -900]));
        process_lmkd_bytes_with_state(&mut in_buf, &mut out_buf, &mut saw_5word, false);
        in_buf.extend_from_slice(&pack_i32s(&[LMK_PROCPRIO, 2, 1000, 0]));
        process_lmkd_bytes_with_state(&mut in_buf, &mut out_buf, &mut saw_5word, false);
        assert_eq!(in_buf.len(), 16);
        in_buf.extend_from_slice(&pack_i32s(&[LMK_GETKILLCNT, 0, 1000]));
        process_lmkd_bytes_with_state(&mut in_buf, &mut out_buf, &mut saw_5word, false);
        assert!(in_buf.is_empty());
        assert_eq!(out_buf, pack_i32s(&[LMK_GETKILLCNT, 0]));
    }

    #[test]
    fn listener_handles_split_first_five_word_procprio_over_socket() {
        let dir = std::env::temp_dir().join(format!(
            "wc-lmkd-split5-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let sock_path = dir.join("lmkd");
        let listener = AndroidLmkdListener::spawn(sock_path.clone()).unwrap();

        let mut client = UnixStream::connect(&sock_path).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        client
            .write_all(&pack_i32s(&[LMK_PROCPRIO, 4242, 10001, 200]))
            .unwrap();
        thread::sleep(Duration::from_millis(25));
        client
            .write_all(&pack_i32s(&[1, LMK_UPDATE_PROPS]))
            .unwrap();
        let mut reply = [0u8; 8];
        client.read_exact(&mut reply).unwrap();
        assert_eq!(reply, pack_i32s(&[LMK_UPDATE_PROPS, 0]).as_slice());

        listener.stop();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn listener_rejects_overflow_without_evicting_oldest_active_client() {
        let dir = std::env::temp_dir().join(format!(
            "wc-lmkd-cap-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let sock_path = dir.join("lmkd");
        let listener = AndroidLmkdListener::spawn(sock_path.clone()).unwrap();

        let mut oldest = UnixStream::connect(&sock_path).unwrap();
        oldest.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        oldest.write_all(&pack_i32s(&[LMK_UPDATE_PROPS])).unwrap();
        let mut reply = [0u8; 8];
        oldest.read_exact(&mut reply).unwrap();
        assert_eq!(reply, pack_i32s(&[LMK_UPDATE_PROPS, 0]).as_slice());

        // Fill remaining MAX_CLIENTS - 1 slots plus 16 overflow attempts.
        let mut held = Vec::with_capacity(MAX_CLIENTS + 16);
        for _ in 0..(MAX_CLIENTS + 16) {
            if let Ok(s) = UnixStream::connect(&sock_path) {
                held.push(s);
            }
        }
        thread::sleep(Duration::from_millis(50));

        // Oldest client must STILL be alive and answering requests!
        oldest
            .write_all(&pack_i32s(&[LMK_GETKILLCNT, 0, 1000]))
            .unwrap();
        oldest.read_exact(&mut reply).unwrap();
        assert_eq!(reply, pack_i32s(&[LMK_GETKILLCNT, 0]).as_slice());

        drop(held);
        drop(oldest);
        listener.stop();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
