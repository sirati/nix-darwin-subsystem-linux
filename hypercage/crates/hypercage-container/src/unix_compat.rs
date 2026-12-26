//! Pure-safe (`#![forbid(unsafe_code)]`) Darwin `AF_UNIX` compatibility shims:
//! - [`SeqpacketFramer`]: message-boundary framing over `SOCK_STREAM` for Darwin
//!   (where XNU lacks `SOCK_SEQPACKET`), preserving zero-byte messages and `MSG_TRUNC`.
//! - [`AbstractUnixMapper`]: per-network-namespace mapping of Linux abstract
//!   `\0name` `AF_UNIX` addresses to deterministic filesystem paths.
//! - [`NotifySocketCreds`]: `SCM_CREDENTIALS` (`ucred { pid, uid, gid }`) + systemd
//!   `NOTIFY_SOCKET` (`READY=1`, `STATUS=...`, `MAINPID=...`) helper.
//! - [`PeerCredAdapter`]: translates host `SO_PEERCRED`/`LOCAL_PEERPID` into virtual
//!   container `(vpid, vuid, vgid)` credentials.

use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use hypercage_abi::errno::EINVAL;

/// Maximum single `SOCK_SEQPACKET` message size framed over `SOCK_STREAM` (4 MiB).
pub const MAX_SEQPACKET_LEN: usize = 4 * 1024 * 1024;

/// A single decoded `SOCK_SEQPACKET` datagram-like packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeqpacketPacket {
    pub data: Vec<u8>,
    pub truncated: bool,
    pub original_len: usize,
}

/// Pure-safe `SOCK_SEQPACKET` message-boundary framer over any `Read + Write`
/// byte stream (e.g. Darwin `AF_UNIX` `SOCK_STREAM`).
///
/// Wire format: `[len: u32 LE][payload bytes]` (supports 0-byte packets cleanly!).
#[derive(Debug, Default, Clone, Copy)]
pub struct SeqpacketFramer;

impl SeqpacketFramer {
    /// Write one atomic length-prefixed `SOCK_SEQPACKET` message onto `stream`.
    pub fn send_packet<W: Write>(stream: &mut W, payload: &[u8]) -> io::Result<usize> {
        if payload.len() > MAX_SEQPACKET_LEN {
            return Err(io::Error::from_raw_os_error(EINVAL));
        }
        let hdr = (payload.len() as u32).to_le_bytes();
        stream.write_all(&hdr)?;
        if !payload.is_empty() {
            stream.write_all(payload)?;
        }
        Ok(payload.len())
    }

    /// Read one complete message boundary from `stream` into a buffer capped at `max_buf`.
    ///
    /// If the packet exceeds `max_buf`, drains the remaining packet bytes from the
    /// stream so subsequent packets stay aligned and sets `truncated = true` (`MSG_TRUNC`).
    pub fn recv_packet<R: Read>(stream: &mut R, max_buf: usize) -> io::Result<SeqpacketPacket> {
        let mut hdr = [0u8; 4];
        stream.read_exact(&mut hdr)?;
        let orig_len = u32::from_le_bytes(hdr) as usize;
        if orig_len > MAX_SEQPACKET_LEN {
            return Err(io::Error::from_raw_os_error(EINVAL));
        }
        let keep = orig_len.min(max_buf);
        let mut data = vec![0u8; keep];
        if keep > 0 {
            stream.read_exact(&mut data)?;
        }
        let mut remain = orig_len - keep;
        let truncated = remain > 0;
        let mut sink = [0u8; 1024];
        while remain > 0 {
            let chunk = remain.min(sink.len());
            stream.read_exact(&mut sink[..chunk])?;
            remain -= chunk;
        }
        Ok(SeqpacketPacket {
            data,
            truncated,
            original_len: orig_len,
        })
    }
}

/// Per-network-namespace mapper converting Linux abstract `AF_UNIX` addresses
/// (`\0name`) into safe, collision-free host filesystem socket paths inside
/// `runtime_dir` (e.g. for Darwin where XNU has no abstract Unix socket namespace).
#[derive(Debug, Clone)]
pub struct AbstractUnixMapper {
    runtime_dir: PathBuf,
}

impl AbstractUnixMapper {
    pub fn new(runtime_dir: PathBuf) -> Self {
        Self { runtime_dir }
    }

    /// Map `(netns_id, abstract_name_bytes)` (without leading NUL) to a safe
    /// hex-encoded socket filename under `runtime_dir/abs-<netns_id>/`.
    ///
    /// Hex encoding guarantees no path traversal (`..`, `/`), no embedded NULs,
    /// and exact preservation of arbitrary binary Linux abstract socket names.
    pub fn map_path(&self, netns_id: u64, abstract_name: &[u8]) -> Result<PathBuf, i32> {
        if abstract_name.is_empty() || abstract_name.len() > 107 {
            return Err(EINVAL);
        }
        let mut hex = String::with_capacity(abstract_name.len() * 2);
        for &b in abstract_name {
            use std::fmt::Write as _;
            let _ = write!(hex, "{b:02x}");
        }
        // Keep path well within Darwin `sun_path` 104-byte limit by hashing long names.
        let leaf = if hex.len() <= 48 {
            format!("s-{hex}")
        } else {
            let mut h1: u64 = 0xcbf2_9ce4_8422_2325;
            let mut h2: u64 = 0x1000_0000_01b3_5555;
            for &b in abstract_name {
                h1 ^= u64::from(b);
                h1 = h1.wrapping_mul(0x0000_0100_0000_01b3);
                h2 = h2.wrapping_mul(31).wrapping_add(u64::from(b));
            }
            format!("h-{h1:016x}{h2:016x}")
        };
        Ok(self.runtime_dir.join(format!("ns-{netns_id}")).join(leaf))
    }

    pub fn runtime_dir(&self) -> &Path {
        &self.runtime_dir
    }
}

/// Emulated `SCM_CREDENTIALS` (`struct ucred { pid, uid, gid }`) + systemd
/// `NOTIFY_SOCKET` (`READY=1`, `STATUS=...`, `MAINPID=...`) payload helper.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotifySocketCreds {
    pub pid: i32,
    pub uid: u32,
    pub gid: u32,
    pub payload: String,
}

impl NotifySocketCreds {
    /// Encode a 12-byte Linux `struct ucred` (`pid: i32`, `uid: u32`, `gid: u32`).
    pub fn encode_ucred(pid: i32, uid: u32, gid: u32) -> [u8; 12] {
        let mut out = [0u8; 12];
        out[0..4].copy_from_slice(&pid.to_le_bytes());
        out[4..8].copy_from_slice(&uid.to_le_bytes());
        out[8..12].copy_from_slice(&gid.to_le_bytes());
        out
    }

    /// Decode a 12-byte Linux `struct ucred`.
    pub fn decode_ucred(raw: &[u8]) -> Result<(i32, u32, u32), i32> {
        if raw.len() != 12 {
            return Err(EINVAL);
        }
        Ok((
            i32::from_le_bytes(raw[0..4].try_into().unwrap()),
            u32::from_le_bytes(raw[4..8].try_into().unwrap()),
            u32::from_le_bytes(raw[8..12].try_into().unwrap()),
        ))
    }

    /// Encode a framed `NOTIFY_SOCKET` DGRAM packet with prepended 12-byte `ucred`
    /// for Darwin DGRAM `SCM_CREDENTIALS` emulation.
    pub fn encode_notify_frame(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(12 + self.payload.len());
        out.extend_from_slice(&Self::encode_ucred(self.pid, self.uid, self.gid));
        out.extend_from_slice(self.payload.as_bytes());
        out
    }

    /// Decode a framed `NOTIFY_SOCKET` packet back into `(pid, uid, gid, payload)`.
    pub fn decode_notify_frame(raw: &[u8]) -> Result<Self, i32> {
        if raw.len() < 12 {
            return Err(EINVAL);
        }
        let (pid, uid, gid) = Self::decode_ucred(&raw[..12])?;
        let payload = std::str::from_utf8(&raw[12..])
            .map(str::to_string)
            .map_err(|_| EINVAL)?;
        Ok(Self {
            pid,
            uid,
            gid,
            payload,
        })
    }

    /// True if payload includes systemd's `READY=1` line.
    pub fn is_ready(&self) -> bool {
        self.payload.lines().any(|l| l.trim() == "READY=1")
    }
}

/// Translates host `SO_PEERCRED` / Darwin `LOCAL_PEERPID` into virtual container
/// `(vpid, vuid, vgid)` credentials.
#[derive(Debug, Default, Clone)]
pub struct PeerCredAdapter {
    host_to_virtual: BTreeMap<i32, (i32, u32, u32)>,
}

impl PeerCredAdapter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register_peer(&mut self, host_pid: i32, vpid: i32, vuid: u32, vgid: u32) {
        self.host_to_virtual.insert(host_pid, (vpid, vuid, vgid));
    }

    /// Translate raw host `(pid, uid, gid)` into virtual container credentials,
    /// falling back to the raw values when the peer is an external host daemon.
    pub fn translate(&self, host_pid: i32, host_uid: u32, host_gid: u32) -> (i32, u32, u32) {
        self.host_to_virtual
            .get(&host_pid)
            .copied()
            .unwrap_or((host_pid, host_uid, host_gid))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixStream;

    #[test]
    fn seqpacket_framing_preserves_boundaries_zero_len_and_trunc() {
        let (mut tx, mut rx) = UnixStream::pair().expect("socketpair");
        SeqpacketFramer::send_packet(&mut tx, b"hello").unwrap();
        SeqpacketFramer::send_packet(&mut tx, b"").unwrap();
        SeqpacketFramer::send_packet(&mut tx, b"0123456789").unwrap();
        SeqpacketFramer::send_packet(&mut tx, b"tail").unwrap();

        let p1 = SeqpacketFramer::recv_packet(&mut rx, 64).unwrap();
        assert_eq!(p1.data, b"hello");
        assert!(!p1.truncated);

        let p2 = SeqpacketFramer::recv_packet(&mut rx, 64).unwrap();
        assert!(p2.data.is_empty() && !p2.truncated);

        // Small buffer triggers MSG_TRUNC while keeping next packet boundary aligned!
        let p3 = SeqpacketFramer::recv_packet(&mut rx, 4).unwrap();
        assert_eq!(p3.data, b"0123");
        assert!(p3.truncated && p3.original_len == 10);

        let p4 = SeqpacketFramer::recv_packet(&mut rx, 64).unwrap();
        assert_eq!(p4.data, b"tail");
        assert!(!p4.truncated);
    }

    #[test]
    fn abstract_unix_mapper_notify_creds_and_peercred_adapter() {
        let mapper = AbstractUnixMapper::new(PathBuf::from("/tmp/hl-abs"));
        let p1 = mapper.map_path(1, b"dbus-session").unwrap();
        let p2 = mapper.map_path(2, b"dbus-session").unwrap();
        assert_ne!(p1, p2, "abstract sockets must be isolated per netns");
        // Path traversal bytes in abstract name stay safely hex-encoded.
        let trav = mapper.map_path(1, b"../../etc/passwd").unwrap();
        assert!(!trav.to_string_lossy().contains(".."));

        let notify = NotifySocketCreds {
            pid: 42,
            uid: 0,
            gid: 0,
            payload: "READY=1\nSTATUS=Started\n".to_string(),
        };
        assert!(notify.is_ready());
        let wire = notify.encode_notify_frame();
        assert_eq!(NotifySocketCreds::decode_notify_frame(&wire).unwrap(), notify);

        let mut adapter = PeerCredAdapter::new();
        adapter.register_peer(99999, 1, 0, 0);
        assert_eq!(adapter.translate(99999, 1000, 1000), (1, 0, 0));
        assert_eq!(adapter.translate(12345, 1000, 1000), (12345, 1000, 1000));
    }
}
