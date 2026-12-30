//! Native PRIME registration, without a claim of Darwin kernel seals.
//!
//! The authenticated runtime registers a token file and canonical bounded
//! metadata. Registration validates the header, maps the optional read-only
//! sync page, and drops the token descriptor immediately so zero long-lived
//! token FDs are pinned per registration. Import uses the frozen snapshot,
//! never a fresh mutable decode, verifying `(dev, ino)`, size, and exact
//! header match on each import. Consumers must hold `Arc<Imported>` through
//! their actual completion, alongside the resolved allocation/IOSurface guard.
//! Only control metadata is copied here. No frame payload is read or copied.
use crate::token_wire::Token;
use std::collections::{HashMap, HashSet};
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Mutex};

mod connections;
pub use connections::{ACCEPT_BUDGET, AcceptReport, Connections, MAX_CONNECTIONS};

pub const MAX_HEADER: usize = 448;
/// Resource budget for discoverable control metadata, independent of image
/// allocation size or backing. An owner can register up to 4096 distinct
/// exported images over one multiplexed connection with zero retained token
/// FDs (at most ~1.8 MiB of frozen headers plus decoded metadata). Repeated
/// registration is idempotent. No backing slots are preallocated.
pub const MAX_OWNER_REGISTRATIONS: usize = 4096;
/// The whole registry retains at most 8192 discoverable token entries (~3.5 MiB
/// of frozen header bytes, zero retained token FDs). Consumer guards already
/// handed out retain their original mappings independently. Reject excess;
/// never evict live registrations.
pub const MAX_REGISTRATIONS: usize = 8192;
/// Fixed wire request: little-endian header length `n`, then payload padded
/// with zeroes.
/// - `1 <= n <= MAX_HEADER`: register token header (`[4..4+n]`), accompanied
///   by exactly one `SCM_RIGHTS` descriptor on byte 0.
/// - `n == 0`: unregister all entries owned by this connection matching the
///   16-byte nonce in `[4..20]`, with `[20..]` zeroed and zero `SCM_RIGHTS`
///   descriptors.
///
/// ACK is `0` (ok) or `1` (rejected).
pub const REQUEST_LEN: usize = MAX_HEADER + 4;

fn invalid(reason: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
struct Identity {
    dev: libc::dev_t,
    ino: libc::ino_t,
}
fn identity(fd: BorrowedFd<'_>) -> io::Result<(Identity, u64)> {
    let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: valid borrowed descriptor and writable stat storage.
    if unsafe { libc::fstat(fd.as_raw_fd(), st.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let st = unsafe { st.assume_init() };
    if st.st_mode & libc::S_IFMT != libc::S_IFREG || st.st_size < 0 {
        return Err(invalid("token is not a regular file"));
    }
    Ok((
        Identity {
            dev: st.st_dev,
            ino: st.st_ino,
        },
        st.st_size as u64,
    ))
}
fn compare(fd: BorrowedFd<'_>, expected: &[u8]) -> io::Result<()> {
    let mut got = [0u8; MAX_HEADER];
    let mut offset = 0;
    while offset < expected.len() {
        // SAFETY: bounded writable slice, explicit offset does not alter fd position.
        let n = unsafe {
            libc::pread(
                fd.as_raw_fd(),
                got[offset..expected.len()].as_mut_ptr().cast(),
                expected.len() - offset,
                offset as libc::off_t,
            )
        };
        if n < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        if n == 0 {
            return Err(invalid("truncated token header"));
        }
        offset += n as usize;
    }
    if &got[..expected.len()] != expected {
        return Err(invalid("mutated token header"));
    }
    Ok(())
}
/// Immutable metadata and optional read-only sync page mapping for a
/// registered native PRIME token. Retains zero open file descriptors.
pub struct Imported {
    token: Token,
    header: Box<[u8]>,
    len: u64,
    sync: Option<Arc<SyncPage>>,
}
impl Imported {
    pub fn token(&self) -> &Token {
        &self.token
    }
    /// Optional read-only sync page mapped once during registration (v2 tokens
    /// with a non-empty fence `record`). Holds no open FD and no back-reference
    /// to `Imported`.
    pub fn sync(&self) -> Option<Arc<SyncPage>> {
        self.sync.clone()
    }
    /// Compatibility no-op for callers not yet updated after FD retention was
    /// removed; header and size validation already ran at registration and
    /// `Registry::import`.
    pub fn validate(&self) -> io::Result<()> {
        Ok(())
    }
}
struct Entry {
    imported: Arc<Imported>,
    owners: HashSet<u64>,
}
struct State {
    next: u64,
    entries: HashMap<Identity, Entry>,
    owner_counts: HashMap<u64, usize>,
    owner_limit: usize,
    entry_limit: usize,
}
impl Default for State {
    fn default() -> Self {
        Self {
            next: 0,
            entries: HashMap::new(),
            owner_counts: HashMap::new(),
            owner_limit: MAX_OWNER_REGISTRATIONS,
            entry_limit: MAX_REGISTRATIONS,
        }
    }
}
#[derive(Clone, Default)]
pub struct Registry(Arc<Mutex<State>>);
impl Registry {
    #[cfg(all(test, target_os = "linux"))]
    fn limited(owner_limit: usize, entry_limit: usize) -> Self {
        Self(Arc::new(Mutex::new(State {
            owner_limit,
            entry_limit,
            ..State::default()
        })))
    }
    pub fn register(&self, fd: BorrowedFd<'_>, canonical: &[u8]) -> io::Result<Owner> {
        let owner = self.owner()?;
        owner.register_borrowed(fd, canonical)?;
        Ok(owner)
    }
    /// Transport callers authenticate the native connection UID first. This
    /// owner controls token discovery only. Import consumers must separately
    /// resolve section names through the existing broker-owned section table.
    pub fn owner(&self) -> io::Result<Owner> {
        let mut s = self.0.lock().map_err(|_| invalid("registry poisoned"))?;
        s.next = s
            .next
            .checked_add(1)
            .ok_or_else(|| invalid("owner generation exhausted"))?;
        let id = s.next;
        s.owner_counts.insert(id, 0);
        Ok(Owner {
            registry: self.clone(),
            id,
        })
    }
    pub fn import(&self, fd: BorrowedFd<'_>) -> io::Result<Arc<Imported>> {
        let (id, len) = identity(fd)?;
        let value = self
            .0
            .lock()
            .map_err(|_| invalid("registry poisoned"))?
            .entries
            .get(&id)
            .map(|e| e.imported.clone())
            .ok_or_else(|| invalid("unregistered token"))?;
        if len != value.len {
            return Err(invalid("token size changed"));
        }
        compare(fd, &value.header)?;
        Ok(value)
    }
}
pub struct Owner {
    registry: Registry,
    id: u64,
}
impl Owner {
    pub fn register(&self, fd: OwnedFd, header: &[u8]) -> io::Result<()> {
        let result = self.register_borrowed(fd.as_fd(), header);
        drop(fd);
        result
    }

    fn register_borrowed(&self, fd: BorrowedFd<'_>, header: &[u8]) -> io::Result<()> {
        if header.is_empty() || header.len() > MAX_HEADER {
            return Err(invalid("token header length"));
        }
        let token = Token::decode(header).map_err(|e| invalid(&e.to_string()))?;
        if token.encode() != header {
            return Err(invalid("noncanonical token header"));
        }
        let (id, len) = identity(fd)?;
        let minimum = if token.record.is_empty() {
            header.len() as u64
        } else {
            8192
        };
        if len != token.size.max(minimum) {
            return Err(invalid("token allocation length mismatch"));
        }
        compare(fd, header)?;
        let sync = if token.record.is_empty() {
            None
        } else {
            Some(Arc::new(SyncPage::map_fd(fd, len)?))
        };
        let mut state = self
            .registry
            .0
            .lock()
            .map_err(|_| invalid("registry poisoned"))?;
        let new_identity = state
            .entries
            .get(&id)
            .is_none_or(|e| !e.owners.contains(&self.id));
        if new_identity
            && state.owner_counts.get(&self.id).copied().unwrap_or(0) >= state.owner_limit
        {
            return Err(io::Error::other(format!(
                "native PRIME owner registration limit reached ({})",
                state.owner_limit
            )));
        }
        if !state.entries.contains_key(&id) && state.entries.len() >= state.entry_limit {
            return Err(io::Error::other(format!(
                "native PRIME registry registration limit reached ({})",
                state.entry_limit
            )));
        }
        if let Some(existing) = state.entries.get_mut(&id) {
            if existing.imported.header.as_ref() != header || existing.imported.len != len {
                return Err(invalid("identity already registered differently"));
            }
            existing.owners.insert(self.id);
        } else {
            state.entries.insert(
                id,
                Entry {
                    imported: Arc::new(Imported {
                        token,
                        header: header.into(),
                        len,
                        sync,
                    }),
                    owners: HashSet::from([self.id]),
                },
            );
        }
        if new_identity {
            *state
                .owner_counts
                .get_mut(&self.id)
                .ok_or_else(|| invalid("missing registration owner"))? += 1;
        }
        Ok(())
    }

    /// Revoke registrations owned by this owner whose token nonce matches
    /// `nonce`, without affecting sibling tokens or other owners.
    pub fn unregister(&self, nonce: &[u8; 16]) -> io::Result<()> {
        let mut state = self
            .registry
            .0
            .lock()
            .map_err(|_| invalid("registry poisoned"))?;
        let mut removed = 0usize;
        state.entries.retain(|_, entry| {
            if entry.imported.token.nonce == *nonce && entry.owners.remove(&self.id) {
                removed += 1;
            }
            !entry.owners.is_empty()
        });
        if removed > 0
            && let Some(count) = state.owner_counts.get_mut(&self.id)
        {
            *count = count.saturating_sub(removed);
        }
        Ok(())
    }
}
impl Drop for Owner {
    fn drop(&mut self) {
        if let Ok(mut s) = self.registry.0.lock() {
            s.owner_counts.remove(&self.id);
            s.entries.retain(|_, e| {
                e.owners.remove(&self.id);
                !e.owners.is_empty()
            });
        }
    }
}

fn peer_uid(stream: &UnixStream) -> io::Result<libc::uid_t> {
    #[cfg(target_os = "linux")]
    {
        let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of_val(&cred) as libc::socklen_t;
        if unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut cred as *mut libc::ucred).cast(),
                &mut len,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        if len as usize != std::mem::size_of_val(&cred) {
            return Err(invalid("peer credentials length"));
        }
        Ok(cred.uid)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let mut uid = 0;
        let mut gid = 0;
        if unsafe { libc::getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(uid)
    }
}
#[cfg(target_os = "macos")]
fn no_sigpipe(stream: &UnixStream) -> io::Result<()> {
    let enabled: libc::c_int = 1;
    if unsafe {
        libc::setsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_NOSIGPIPE,
            (&enabled as *const libc::c_int).cast(),
            std::mem::size_of_val(&enabled) as _,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub(crate) fn dispatch_frame(
    owner: &Owner,
    fd: Option<OwnedFd>,
    request: &[u8; REQUEST_LEN],
) -> io::Result<()> {
    let n = u32::from_le_bytes(request[..4].try_into().unwrap()) as usize;
    if n == 0 {
        if fd.is_some() || request[20..].iter().any(|b| *b != 0) {
            return Err(invalid("invalid unregister frame"));
        }
        let nonce: [u8; 16] = request[4..20].try_into().unwrap();
        owner.unregister(&nonce)
    } else if n > MAX_HEADER || request[4 + n..].iter().any(|b| *b != 0) {
        Err(invalid("invalid registration frame"))
    } else {
        let Some(fd) = fd else {
            return Err(invalid("expected token FD for registration frame"));
        };
        owner.register(fd, &request[4..4 + n])
    }
}

fn receive(stream: &mut UnixStream) -> io::Result<Option<(Option<OwnedFd>, [u8; REQUEST_LEN])>> {
    let mut bytes = [0u8; REQUEST_LEN];
    // Aligned, bounded control buffer. Adopt every received FD before checking
    // count/truncation, so malformed requests cannot leak descriptor rights.
    let mut control = [0usize; 64];
    let mut iov = libc::iovec {
        iov_base: bytes.as_mut_ptr().cast(),
        iov_len: 1,
    };
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    msg.msg_controllen = std::mem::size_of_val(&control) as _;
    #[cfg(target_os = "linux")]
    let recv_flags = libc::MSG_CMSG_CLOEXEC;
    #[cfg(not(target_os = "linux"))]
    let recv_flags = 0;
    let n = loop {
        let n = unsafe { libc::recvmsg(stream.as_raw_fd(), &mut msg, recv_flags) };
        if n < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
            continue;
        }
        break n;
    };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut fds = Vec::new();
    let mut bad = false;
    unsafe {
        let mut c = libc::CMSG_FIRSTHDR(&msg);
        while !c.is_null() {
            if (*c).cmsg_level == libc::SOL_SOCKET && (*c).cmsg_type == libc::SCM_RIGHTS {
                let base = libc::CMSG_LEN(0) as usize;
                let len = (*c).cmsg_len as usize;
                if len < base || !(len - base).is_multiple_of(std::mem::size_of::<libc::c_int>()) {
                    bad = true;
                    break;
                }
                for i in 0..(len - base) / std::mem::size_of::<libc::c_int>() {
                    fds.push(OwnedFd::from_raw_fd(std::ptr::read_unaligned(
                        libc::CMSG_DATA(c).cast::<libc::c_int>().add(i),
                    )));
                }
            } else {
                bad = true;
            }
            c = libc::CMSG_NXTHDR(&msg, c);
        }
    }
    if n == 0 && fds.is_empty() {
        return Ok(None);
    }
    if bad
        || n == 0
        || msg.msg_flags & (libc::MSG_CTRUNC | libc::MSG_TRUNC) != 0
        || fds.len() > 1
    {
        return Err(invalid("expected at most one token FD"));
    }
    let fd = fds.pop();
    if let Some(ref fd) = fd
        && unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } < 0
    {
        return Err(io::Error::last_os_error());
    }
    stream.read_exact(&mut bytes[1..])?;
    Ok(Some((fd, bytes)))
}
/// Run in the existing native server's UID-authenticated connection worker.
/// Token discovery follows connection lifetime. This does not authorize the
/// section name; the native consumer resolves it through the existing broker
/// owner-generation table. EOF revokes discovery; imported guards survive.
pub fn serve_connection(
    mut stream: UnixStream,
    expected_uid: libc::uid_t,
    registry: &Registry,
) -> io::Result<()> {
    #[cfg(target_os = "macos")]
    no_sigpipe(&stream)?;
    if peer_uid(&stream)? != expected_uid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "native PRIME peer uid",
        ));
    }
    let owner = registry.owner()?;
    while let Some((fd, request)) = receive(&mut stream)? {
        let result = dispatch_frame(&owner, fd, &request);
        stream.write_all(&[u8::from(result.is_err())])?;
        // The bounded frame was consumed completely. A rejected registration
        // does not revoke this owner's previously accepted live allocations.
    }
    Ok(())
}
/// Synchronous registration. Keep this connection alive until another owner
/// has registered its alias or the allocation is no longer discoverable.
pub fn register(stream: &mut UnixStream, fd: BorrowedFd<'_>, header: &[u8]) -> io::Result<()> {
    #[cfg(target_os = "macos")]
    no_sigpipe(stream)?;
    if peer_uid(stream)? != unsafe { libc::geteuid() } {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "native PRIME server uid",
        ));
    }
    if header.is_empty() || header.len() > MAX_HEADER {
        return Err(invalid("token header length"));
    }
    let mut request = [0u8; REQUEST_LEN];
    request[..4].copy_from_slice(&(header.len() as u32).to_le_bytes());
    request[4..4 + header.len()].copy_from_slice(header);
    let mut control = [0usize; 8];
    let mut iov = libc::iovec {
        iov_base: request.as_mut_ptr().cast(),
        iov_len: 1,
    };
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    msg.msg_controllen = unsafe { libc::CMSG_SPACE(std::mem::size_of::<libc::c_int>() as _) } as _;
    unsafe {
        let c = libc::CMSG_FIRSTHDR(&msg);
        (*c).cmsg_level = libc::SOL_SOCKET;
        (*c).cmsg_type = libc::SCM_RIGHTS;
        (*c).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<libc::c_int>() as _) as _;
        std::ptr::write_unaligned(libc::CMSG_DATA(c).cast::<libc::c_int>(), fd.as_raw_fd());
    }
    #[cfg(target_os = "linux")]
    let send_flags = libc::MSG_NOSIGNAL;
    #[cfg(not(target_os = "linux"))]
    let send_flags = 0;
    let n = loop {
        let n = unsafe { libc::sendmsg(stream.as_raw_fd(), &msg, send_flags) };
        if n < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
            continue;
        }
        break n;
    };
    if n != 1 {
        return Err(if n < 0 {
            io::Error::last_os_error()
        } else {
            invalid("short registration send")
        });
    }
    stream.write_all(&request[1..])?;
    let mut ack = [1];
    stream.read_exact(&mut ack)?;
    if ack != [0] {
        return Err(invalid("registration rejected"));
    }
    Ok(())
}

/// Synchronously unregister entries matching `nonce` on a live multiplexed
/// owner connection without closing the connection or affecting sibling tokens.
pub fn unregister(stream: &mut UnixStream, nonce: &[u8; 16]) -> io::Result<()> {
    #[cfg(target_os = "macos")]
    no_sigpipe(stream)?;
    if peer_uid(stream)? != unsafe { libc::geteuid() } {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "native PRIME server uid",
        ));
    }
    let mut request = [0u8; REQUEST_LEN];
    request[4..20].copy_from_slice(nonce);
    #[cfg(target_os = "linux")]
    let send_flags = libc::MSG_NOSIGNAL;
    #[cfg(not(target_os = "linux"))]
    let send_flags = 0;
    let mut sent = 0;
    while sent < request.len() {
        let n = unsafe {
            libc::send(
                stream.as_raw_fd(),
                request[sent..].as_ptr().cast(),
                request.len() - sent,
                send_flags,
            )
        };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if n == 0 {
            return Err(invalid("short unregister send"));
        }
        sent += n as usize;
    }
    let mut ack = [1];
    stream.read_exact(&mut ack)?;
    if ack != [0] {
        return Err(invalid("unregistration rejected"));
    }
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    fn fixture() -> (OwnedFd, Vec<u8>) {
        let token = Token {
            size: 16384,
            nonce: [7; 16],
            name: "/tmp/sv-shared-test".into(),
            record: String::new(),
        };
        let bytes = token.encode();
        let fd = unsafe { libc::memfd_create(c"native-prime-test".as_ptr(), libc::MFD_CLOEXEC) };
        assert!(fd >= 0);
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        assert_eq!(
            unsafe { libc::ftruncate(fd.as_raw_fd(), token.size as _) },
            0
        );
        assert_eq!(
            unsafe { libc::pwrite(fd.as_raw_fd(), bytes.as_ptr().cast(), bytes.len(), 0) },
            bytes.len() as _
        );
        (fd, bytes)
    }
    #[test]
    fn retained_identity_aliases_and_completion_outlive_revocation() {
        let registry = Registry::default();
        let owner = registry.owner().unwrap();
        let (fd, bytes) = fixture();
        let alias = fd.try_clone().unwrap();
        assert!(registry.import(fd.as_fd()).is_err());
        owner.register(fd, &bytes).unwrap();
        let consumer = registry.import(alias.as_fd()).unwrap();
        drop(owner);
        assert!(registry.import(alias.as_fd()).is_err());
        drop(alias);
        assert_eq!(consumer.token().encode(), bytes);
    }
    #[test]
    fn mutated_header_and_truncated_file_rejected() {
        let registry = Registry::default();
        let owner = registry.owner().unwrap();
        let (fd, bytes) = fixture();
        owner.register(fd.try_clone().unwrap(), &bytes).unwrap();
        assert_eq!(
            unsafe { libc::pwrite(fd.as_raw_fd(), b"X".as_ptr().cast(), 1, 0) },
            1
        );
        assert!(registry.import(fd.as_fd()).is_err());
        assert!(owner.register(fd.try_clone().unwrap(), &bytes).is_err());
        assert_eq!(
            unsafe { libc::pwrite(fd.as_raw_fd(), bytes.as_ptr().cast(), bytes.len(), 0) },
            bytes.len() as _
        );
        assert_eq!(unsafe { libc::ftruncate(fd.as_raw_fd(), 9000) }, 0);
        assert!(registry.import(fd.as_fd()).is_err());
    }
    #[test]
    fn copied_header_does_not_authorize_different_identity() {
        let registry = Registry::default();
        let owner = registry.owner().unwrap();
        let (fd, bytes) = fixture();
        let (other, _) = fixture();
        owner.register(fd, &bytes).unwrap();
        assert!(registry.import(other.as_fd()).is_err());
        let mut extra = bytes.clone();
        extra.push(0);
        assert!(owner.register(other, &extra).is_err());
    }
    #[test]
    fn scm_rights_and_multiple_owner_disconnect() {
        let registry = Registry::default();
        let (fd, bytes) = fixture();
        let owner = registry.owner().unwrap();
        owner.register(fd.try_clone().unwrap(), &bytes).unwrap();
        let (mut client, server) = UnixStream::pair().unwrap();
        let copy = registry.clone();
        let worker =
            std::thread::spawn(move || serve_connection(server, unsafe { libc::getuid() }, &copy));
        register(&mut client, fd.as_fd(), &bytes).unwrap();
        drop(owner);
        let consumer = registry.import(fd.as_fd()).unwrap();
        drop(client);
        worker.join().unwrap().unwrap();
        assert!(registry.import(fd.as_fd()).is_err());
        assert_eq!(consumer.token().encode(), bytes);
    }
    #[test]
    fn owner_registration_limit_rejects_without_evicting_live_tokens() {
        let registry = Registry::limited(4, 8);
        let owner = registry.owner().unwrap();
        let mut aliases = Vec::new();
        for _ in 0..4 {
            let (fd, bytes) = fixture();
            owner.register(fd.try_clone().unwrap(), &bytes).unwrap();
            aliases.push((fd, bytes));
        }
        let (extra, bytes) = fixture();
        let error = owner
            .register(extra.try_clone().unwrap(), &bytes)
            .unwrap_err();
        assert!(error.to_string().contains("registration limit"));
        assert!(registry.import(extra.as_fd()).is_err());
        for (fd, bytes) in &aliases {
            // Idempotent registration at the cap does not consume a slot.
            owner.register(fd.try_clone().unwrap(), bytes).unwrap();
            assert!(registry.import(fd.as_fd()).is_ok());
        }
        let other = registry.register(extra.as_fd(), &bytes).unwrap();
        assert!(registry.import(extra.as_fd()).is_ok());
        drop(other);
        assert!(registry.import(aliases[0].0.as_fd()).is_ok());
    }

    #[test]
    fn registry_fd_budget_rejects_without_eviction_and_recovers_on_owner_close() {
        let registry = Registry::limited(2, 3);
        let first = registry.owner().unwrap();
        let second = registry.owner().unwrap();
        let mut keep = Vec::new();
        for owner in [&first, &first, &second] {
            let (fd, header) = fixture();
            owner.register(fd.try_clone().unwrap(), &header).unwrap();
            keep.push(fd);
        }
        let (extra, header) = fixture();
        let error = second
            .register(extra.try_clone().unwrap(), &header)
            .unwrap_err();
        assert!(error.to_string().contains("registry registration limit"));
        for fd in &keep {
            assert!(registry.import(fd.as_fd()).is_ok());
        }
        drop(first);
        assert!(registry.import(keep[2].as_fd()).is_ok());
        second
            .register(extra.try_clone().unwrap(), &header)
            .unwrap();
        assert!(registry.import(extra.as_fd()).is_ok());
    }

    #[test]
    fn rejected_bounded_frame_keeps_previous_owner_registrations_alive() {
        let registry = Registry::default();
        let (fd, bytes) = fixture();
        let (mut client, server) = UnixStream::pair().unwrap();
        let copy = registry.clone();
        let worker =
            std::thread::spawn(move || serve_connection(server, unsafe { libc::geteuid() }, &copy));
        register(&mut client, fd.as_fd(), &bytes).unwrap();
        assert!(register(&mut client, fd.as_fd(), &[0]).is_err());
        assert!(registry.import(fd.as_fd()).is_ok());
        register(&mut client, fd.as_fd(), &bytes).unwrap();
        drop(client);
        worker.join().unwrap().unwrap();
        assert!(registry.import(fd.as_fd()).is_err());
    }

    #[test]
    fn wrong_native_uid_is_rejected() {
        let registry = Registry::default();
        let (_client, server) = UnixStream::pair().unwrap();
        let wrong_uid = unsafe { libc::getuid() }.wrapping_add(1);
        assert_eq!(
            serve_connection(server, wrong_uid, &registry)
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
    }

    fn fixture_with_nonce(nonce: [u8; 16]) -> (OwnedFd, Vec<u8>) {
        let token = Token {
            size: 16384,
            nonce,
            name: "/tmp/sv-shared-test".into(),
            record: String::new(),
        };
        let bytes = token.encode();
        let fd = unsafe { libc::memfd_create(c"native-prime-test".as_ptr(), libc::MFD_CLOEXEC) };
        assert!(fd >= 0);
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        assert_eq!(
            unsafe { libc::ftruncate(fd.as_raw_fd(), token.size as _) },
            0
        );
        assert_eq!(
            unsafe { libc::pwrite(fd.as_raw_fd(), bytes.as_ptr().cast(), bytes.len(), 0) },
            bytes.len() as _
        );
        (fd, bytes)
    }

    fn open_fd_count() -> usize {
        std::fs::read_dir("/proc/self/fd").unwrap().count()
    }

    fn send_raw_frame(stream: &mut UnixStream, frame: &[u8; REQUEST_LEN], fd: Option<BorrowedFd<'_>>) -> u8 {
        if let Some(fd) = fd {
            let mut control = [0usize; 8];
            let mut iov = libc::iovec {
                iov_base: frame.as_ptr() as *mut libc::c_void,
                iov_len: 1,
            };
            let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = control.as_mut_ptr().cast();
            msg.msg_controllen =
                unsafe { libc::CMSG_SPACE(std::mem::size_of::<libc::c_int>() as _) } as _;
            unsafe {
                let c = libc::CMSG_FIRSTHDR(&msg);
                (*c).cmsg_level = libc::SOL_SOCKET;
                (*c).cmsg_type = libc::SCM_RIGHTS;
                (*c).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<libc::c_int>() as _) as _;
                std::ptr::write_unaligned(libc::CMSG_DATA(c).cast::<libc::c_int>(), fd.as_raw_fd());
                assert_eq!(libc::sendmsg(stream.as_raw_fd(), &msg, libc::MSG_NOSIGNAL), 1);
            }
            stream.write_all(&frame[1..]).unwrap();
        } else {
            stream.write_all(frame).unwrap();
        }
        let mut ack = [255u8; 1];
        stream.read_exact(&mut ack).unwrap();
        ack[0]
    }

    #[test]
    fn registering_4000_tokens_on_one_connection_does_not_pin_token_fds() {
        const COUNT: usize = 4000;
        let registry = Registry::default();
        let (mut client, server) = UnixStream::pair().unwrap();
        let copy = registry.clone();
        let worker =
            std::thread::spawn(move || serve_connection(server, unsafe { libc::geteuid() }, &copy));

        let before = open_fd_count();
        let mut imported = Vec::with_capacity(COUNT);
        for i in 0..COUNT {
            let mut nonce = [0u8; 16];
            nonce[..8].copy_from_slice(&(i as u64 + 1).to_le_bytes());
            let (fd, header) = fixture_with_nonce(nonce);
            register(&mut client, fd.as_fd(), &header).unwrap();
            let imp = registry.import(fd.as_fd()).unwrap();
            assert_eq!(imp.token().nonce, nonce);
            imported.push(imp);
            // Drop the caller's memfd immediately; neither Registry nor
            // Imported should retain a copy of the descriptor.
            drop(fd);
        }
        let after = open_fd_count();
        // Before C3, 4000 registrations pinned 4000 token FDs. With FD-free
        // Imported, FD delta stays near zero (allow small slack for parallel tests).
        assert!(
            after <= before + 64,
            "FD count grew unexpectedly across {COUNT} registrations: before={before}, after={after}"
        );
        assert_eq!(imported.len(), COUNT);
        drop(imported);
        drop(client);
        worker.join().unwrap().unwrap();
    }

    #[test]
    fn unregister_frame_revokes_single_nonce_and_rejects_malformed_frames() {
        let registry = Registry::limited(2, 4);
        let (mut client, server) = UnixStream::pair().unwrap();
        let copy = registry.clone();
        let worker =
            std::thread::spawn(move || serve_connection(server, unsafe { libc::geteuid() }, &copy));

        let nonce_a = [0x11; 16];
        let nonce_b = [0x22; 16];
        let nonce_c = [0x33; 16];
        let (fd_a, hdr_a) = fixture_with_nonce(nonce_a);
        let (fd_b, hdr_b) = fixture_with_nonce(nonce_b);
        let (fd_c, hdr_c) = fixture_with_nonce(nonce_c);

        register(&mut client, fd_a.as_fd(), &hdr_a).unwrap();
        register(&mut client, fd_b.as_fd(), &hdr_b).unwrap();
        assert!(registry.import(fd_a.as_fd()).is_ok());
        assert!(registry.import(fd_b.as_fd()).is_ok());
        // Owner cap (2) is full.
        assert!(register(&mut client, fd_c.as_fd(), &hdr_c).is_err());

        // Malformed 1: n == 0 unregister frame with an attached FD must be rejected.
        let mut bad_with_fd = [0u8; REQUEST_LEN];
        bad_with_fd[4..20].copy_from_slice(&nonce_b);
        assert_eq!(send_raw_frame(&mut client, &bad_with_fd, Some(fd_b.as_fd())), 1);
        assert!(registry.import(fd_b.as_fd()).is_ok());

        // Malformed 2: n == 0 unregister frame with non-zero trailing padding must be rejected.
        let mut bad_padding = [0u8; REQUEST_LEN];
        bad_padding[4..20].copy_from_slice(&nonce_b);
        bad_padding[20] = 1;
        assert_eq!(send_raw_frame(&mut client, &bad_padding, None), 1);
        assert!(registry.import(fd_b.as_fd()).is_ok());

        // Malformed 3: n > 0 registration frame without an attached FD must be rejected.
        let mut bad_no_fd = [0u8; REQUEST_LEN];
        bad_no_fd[..4].copy_from_slice(&(hdr_c.len() as u32).to_le_bytes());
        bad_no_fd[4..4 + hdr_c.len()].copy_from_slice(&hdr_c);
        assert_eq!(send_raw_frame(&mut client, &bad_no_fd, None), 1);
        assert!(registry.import(fd_c.as_fd()).is_err());

        // Valid FD-less unregister revokes nonce_a, leaves nonce_b intact, and frees 1 owner slot.
        unregister(&mut client, &nonce_a).unwrap();
        assert!(registry.import(fd_a.as_fd()).is_err());
        assert!(registry.import(fd_b.as_fd()).is_ok());

        // Freed slot allows registering nonce_c on the same live connection.
        register(&mut client, fd_c.as_fd(), &hdr_c).unwrap();
        assert!(registry.import(fd_c.as_fd()).is_ok());

        drop(client);
        worker.join().unwrap().unwrap();
        assert!(registry.import(fd_b.as_fd()).is_err());
        assert!(registry.import(fd_c.as_fd()).is_err());
    }
}

struct SyncMapping {
    base: *mut u8,
}
// SAFETY: read-only `MAP_SHARED` 8 KiB mapping; valid until `munmap` in `Drop`.
unsafe impl Send for SyncMapping {}
unsafe impl Sync for SyncMapping {}
impl Drop for SyncMapping {
    fn drop(&mut self) {
        // SAFETY: `base` was returned by `mmap(NULL, 8192, ...)` in `SyncPage::map_fd`.
        unsafe {
            libc::munmap(self.base.cast(), 8192);
        }
    }
}

/// The original token's producer-owned sync page. Owns only the 8 KiB read-only
/// `MAP_SHARED` mapping (no open FD and no back-reference to `Imported`, so
/// `Imported` holding `Arc<SyncPage>` has no reference cycle).
#[derive(Clone)]
pub struct SyncPage {
    mapping: Arc<SyncMapping>,
}
impl SyncPage {
    fn map_fd(fd: BorrowedFd<'_>, len: u64) -> io::Result<Self> {
        if len < 8192 {
            return Err(invalid("sync page length changed"));
        }
        // Map from offset zero, including on Darwin with 16 KiB native pages.
        // SAFETY: `fd` is a verified regular file of at least 8192 bytes.
        let base = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                8192,
                libc::PROT_READ,
                libc::MAP_SHARED,
                fd.as_raw_fd(),
                0,
            )
        };
        if base == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        let page = Self {
            mapping: Arc::new(SyncMapping { base: base.cast() }),
        };
        // SAFETY: `[4096..4104]` lies within the 8192-byte mapping.
        if unsafe { std::slice::from_raw_parts(page.mapping.base.add(4096), 8) }
            != crate::token_wire::SYNC_MAGIC
        {
            return Err(invalid("sync page magic"));
        }
        Ok(page)
    }

    /// Compatibility wrapper for callers not yet updated to [`Imported::sync`].
    /// Clones the already-mapped sync page without calling `mmap` or retaining
    /// any file descriptor or `Arc<Imported>` back-reference.
    pub fn open(token: Arc<Imported>) -> io::Result<Option<Self>> {
        Ok(token.sync.as_ref().map(|s| (**s).clone()))
    }

    pub fn load(&self) -> u64 {
        // SAFETY: `[4104..4112]` is 8-byte aligned inside the 8192-byte mapping.
        unsafe {
            &*self
                .mapping
                .base
                .add(4104)
                .cast::<std::sync::atomic::AtomicU64>()
        }
        .load(std::sync::atomic::Ordering::Acquire)
    }
}

#[cfg(all(test, target_os = "linux"))]
mod alias_tests {
    use super::*;
    #[test]
    fn independent_registration_guards_and_sync_page_keep_original_fd() {
        let token = Token {
            size: 16384,
            nonce: [3; 16],
            name: "/sv-shared-native".into(),
            record: "/sv-fence-test".into(),
        };
        let header = token.encode();
        let raw = unsafe { libc::memfd_create(c"prime-sync-alias".as_ptr(), libc::MFD_CLOEXEC) };
        assert!(raw >= 0);
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        assert_eq!(unsafe { libc::ftruncate(raw, token.size as _) }, 0);
        assert_eq!(
            unsafe { libc::pwrite(raw, header.as_ptr().cast(), header.len(), 0) },
            header.len() as _
        );
        let mut sync = [0u8; 16];
        sync[..8].copy_from_slice(&crate::token_wire::SYNC_MAGIC);
        sync[8..].copy_from_slice(&42u64.to_ne_bytes());
        assert_eq!(
            unsafe { libc::pwrite(raw, sync.as_ptr().cast(), sync.len(), 4096) },
            16
        );
        let registry = Registry::default();
        let first = registry.register(fd.as_fd(), &header).unwrap();
        let second = registry.register(fd.as_fd(), &header).unwrap();
        drop(first);
        let consumer = registry.import(fd.as_fd()).unwrap();
        let page = SyncPage::open(consumer.clone()).unwrap().unwrap();
        drop(second);
        assert!(registry.import(fd.as_fd()).is_err());
        drop(fd);
        drop(consumer);
        assert_eq!(page.load(), 42);
    }

    #[test]
    fn sync_page_and_imported_have_no_arc_cycle_and_drop_cleanly() {
        let token = Token {
            size: 16384,
            nonce: [5; 16],
            name: "/sv-shared-cycle-test".into(),
            record: "/sv-fence-cycle-test".into(),
        };
        let header = token.encode();
        let raw = unsafe { libc::memfd_create(c"prime-sync-cycle".as_ptr(), libc::MFD_CLOEXEC) };
        assert!(raw >= 0);
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        assert_eq!(unsafe { libc::ftruncate(raw, token.size as _) }, 0);
        assert_eq!(
            unsafe { libc::pwrite(raw, header.as_ptr().cast(), header.len(), 0) },
            header.len() as _
        );
        let mut sync_bytes = [0u8; 16];
        sync_bytes[..8].copy_from_slice(&crate::token_wire::SYNC_MAGIC);
        sync_bytes[8..].copy_from_slice(&99u64.to_ne_bytes());
        assert_eq!(
            unsafe { libc::pwrite(raw, sync_bytes.as_ptr().cast(), sync_bytes.len(), 4096) },
            16
        );

        let registry = Registry::default();
        let owner = registry.register(fd.as_fd(), &header).unwrap();
        let imported = registry.import(fd.as_fd()).unwrap();
        let sync_arc = imported.sync().expect("v2 token should map SyncPage");
        let compat_page = SyncPage::open(imported.clone())
            .unwrap()
            .expect("compat SyncPage::open should clone mapping");
        assert_eq!(sync_arc.load(), 99);
        assert_eq!(compat_page.load(), 99);

        let weak_imported = Arc::downgrade(&imported);
        let weak_sync = Arc::downgrade(&sync_arc);

        drop(owner);
        drop(fd);
        drop(imported);
        // If SyncPage held an Arc<Imported>, weak_imported would still upgrade.
        assert!(
            weak_imported.upgrade().is_none(),
            "Imported must drop immediately once owner and consumer drop (no Arc cycle)"
        );
        // Independent SyncPage handles stay readable until dropped.
        assert_eq!(sync_arc.load(), 99);
        assert_eq!(compat_page.load(), 99);

        drop(sync_arc);
        assert!(
            weak_sync.upgrade().is_none(),
            "Arc<SyncPage> must drop cleanly once all handles are released"
        );
        assert_eq!(compat_page.load(), 99);
        drop(compat_page);
    }
}

#[cfg(all(test, target_os = "linux"))]
mod fork_tests {
    use super::*;
    #[test]
    fn inherited_native_fd_keeps_registered_identity_after_fork() {
        let token = Token {
            size: 16384,
            nonce: [9; 16],
            name: "/sv-shared-fork".into(),
            record: String::new(),
        };
        let header = token.encode();
        let raw = unsafe { libc::memfd_create(c"prime-fork".as_ptr(), libc::MFD_CLOEXEC) };
        assert!(raw >= 0);
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        assert_eq!(unsafe { libc::ftruncate(raw, token.size as _) }, 0);
        assert_eq!(
            unsafe { libc::pwrite(raw, header.as_ptr().cast(), header.len(), 0) },
            header.len() as _
        );
        let registry = Registry::default();
        let _owner = registry.register(fd.as_fd(), &header).unwrap();
        let (expected, len) = identity(fd.as_fd()).unwrap();
        let child = unsafe { libc::fork() };
        assert!(child >= 0);
        if child == 0 {
            // Only async-signal-safe syscalls in the forked test child. This
            // checks kernel identity, not guest/runtime fork reconstruction.
            let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
            let okay = unsafe { libc::fstat(raw, st.as_mut_ptr()) } == 0;
            let status = if okay {
                let st = unsafe { st.assume_init() };
                i32::from(
                    st.st_dev != expected.dev
                        || st.st_ino != expected.ino
                        || st.st_size as u64 != len,
                )
            } else {
                1
            };
            unsafe { libc::_exit(status) };
        }
        let mut status = 0;
        assert_eq!(unsafe { libc::waitpid(child, &mut status, 0) }, child);
        assert!(libc::WIFEXITED(status));
        assert_eq!(libc::WEXITSTATUS(status), 0);
        assert!(registry.import(fd.as_fd()).is_ok());
    }
}
