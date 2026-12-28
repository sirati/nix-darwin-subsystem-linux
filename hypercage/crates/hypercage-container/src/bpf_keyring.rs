//! Pure-safe (`#![forbid(unsafe_code)]`) virtual `/sys/fs/bpf` (`BPF_FS_MAGIC`),
//! `SYS_BPF` map/program/pin engine (including `BPF_MAP_TYPE_RINGBUF` backed by
//! [`QuietWaitPipe`] so `epoll_ctl(ADD)` returns `0`), and Linux session/user/process
//! keyring subsystem (`add_key`, `request_key`, `keyctl`) used by Podman and systemd.

use std::collections::{BTreeMap, VecDeque};
use std::path::{Path, PathBuf};

use hypercage_abi::errno::{EEXIST, EINVAL, EKEYREVOKED, ENOENT, ENOMEM, ENOSPC};
use hypercage_safety::ValidatedPath;

use crate::quiet_poll::QuietWaitPipe;

/// Linux `bpffs` filesystem magic number (`0xcafe4a11`).
pub const BPF_FS_MAGIC: i64 = 0xCAFE_4A11;

// `SYS_bpf` command opcodes (`linux/bpf.h`).
pub const BPF_MAP_CREATE: u32 = 0;
pub const BPF_MAP_LOOKUP_ELEM: u32 = 1;
pub const BPF_MAP_UPDATE_ELEM: u32 = 2;
pub const BPF_MAP_DELETE_ELEM: u32 = 3;
pub const BPF_MAP_GET_NEXT_KEY: u32 = 4;
pub const BPF_PROG_LOAD: u32 = 5;
pub const BPF_OBJ_PIN: u32 = 6;
pub const BPF_OBJ_GET: u32 = 7;
pub const BPF_PROG_ATTACH: u32 = 8;
pub const BPF_PROG_DETACH: u32 = 9;
pub const BPF_PROG_TEST_RUN: u32 = 10;
pub const BPF_OBJ_GET_INFO_BY_FD: u32 = 15;
pub const BPF_MAP_LOOKUP_BATCH: u32 = 24;
pub const BPF_MAP_UPDATE_BATCH: u32 = 26;
pub const BPF_MAP_DELETE_BATCH: u32 = 27;

// Common `bpf_map_type` values.
pub const BPF_MAP_TYPE_HASH: u32 = 1;
pub const BPF_MAP_TYPE_ARRAY: u32 = 2;
pub const BPF_MAP_TYPE_PROG_ARRAY: u32 = 3;
pub const BPF_MAP_TYPE_PERCPU_HASH: u32 = 5;
pub const BPF_MAP_TYPE_PERCPU_ARRAY: u32 = 6;
pub const BPF_MAP_TYPE_RINGBUF: u32 = 27;

/// Supported BPF map types.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BpfMapType {
    Hash,
    Array,
    ProgArray,
    PerCpuHash,
    PerCpuArray,
    RingBuf,
    Other(u32),
}

impl BpfMapType {
    pub const fn from_raw(raw: u32) -> Self {
        match raw {
            BPF_MAP_TYPE_HASH => Self::Hash,
            BPF_MAP_TYPE_ARRAY => Self::Array,
            BPF_MAP_TYPE_PROG_ARRAY => Self::ProgArray,
            BPF_MAP_TYPE_PERCPU_HASH => Self::PerCpuHash,
            BPF_MAP_TYPE_PERCPU_ARRAY => Self::PerCpuArray,
            BPF_MAP_TYPE_RINGBUF => Self::RingBuf,
            other => Self::Other(other),
        }
    }

    pub const fn to_raw(self) -> u32 {
        match self {
            Self::Hash => BPF_MAP_TYPE_HASH,
            Self::Array => BPF_MAP_TYPE_ARRAY,
            Self::ProgArray => BPF_MAP_TYPE_PROG_ARRAY,
            Self::PerCpuHash => BPF_MAP_TYPE_PERCPU_HASH,
            Self::PerCpuArray => BPF_MAP_TYPE_PERCPU_ARRAY,
            Self::RingBuf => BPF_MAP_TYPE_RINGBUF,
            Self::Other(raw) => raw,
        }
    }
}

/// Metadata returned by `BPF_OBJ_GET_INFO_BY_FD` for a BPF map.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BpfMapInfo {
    pub id: u32,
    pub map_type: BpfMapType,
    pub key_size: u32,
    pub value_size: u32,
    pub max_entries: u32,
    pub name: String,
}

#[derive(Debug)]
struct BpfMapObject {
    info: BpfMapInfo,
    entries: BTreeMap<Vec<u8>, Vec<u8>>,
    ringbuf_samples: VecDeque<Vec<u8>>,
    ringbuf_pipe: Option<QuietWaitPipe>,
}

#[derive(Debug, Clone)]
pub struct BpfProgObject {
    pub id: u32,
    pub prog_type: u32,
    pub name: String,
    pub insn_count: u32,
    pub attached_targets: Vec<(u32, u32)>,
}

/// Identifier of a pinned BPF object under `/sys/fs/bpf`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BpfObjHandle {
    Map(u32),
    Prog(u32),
}

/// Batch `(key, value)` entry vector returned by `BPF_MAP_LOOKUP_BATCH`.
pub type BpfBatchEntries = Vec<(Vec<u8>, Vec<u8>)>;

/// Pure-safe virtual `/sys/fs/bpf` and `SYS_BPF` engine.
#[derive(Debug, Default)]
pub struct BpfSubsystem {
    next_id: u32,
    maps: BTreeMap<u32, BpfMapObject>,
    progs: BTreeMap<u32, BpfProgObject>,
    pinned: BTreeMap<PathBuf, BpfObjHandle>,
    mounted_bpffs: bool,
}

impl BpfSubsystem {
    pub fn new() -> Self {
        Self {
            next_id: 1,
            maps: BTreeMap::new(),
            progs: BTreeMap::new(),
            pinned: BTreeMap::new(),
            mounted_bpffs: true,
        }
    }

    pub fn is_bpffs_path(&self, path: &str) -> bool {
        self.mounted_bpffs && (path == "/sys/fs/bpf" || path.starts_with("/sys/fs/bpf/"))
    }

    pub fn statfs_magic(&self, path: &str) -> Option<i64> {
        if self.is_bpffs_path(path) {
            Some(BPF_FS_MAGIC)
        } else {
            None
        }
    }

    fn alloc_id(&mut self) -> u32 {
        let id = self.next_id.max(1);
        self.next_id = id.wrapping_add(1).max(1);
        id
    }

    /// `BPF_MAP_CREATE`: creates a map object (and attaches a zero-CPU
    /// [`QuietWaitPipe`] for `BPF_MAP_TYPE_RINGBUF` so `epoll_ctl(ADD)` returns `0`).
    pub fn map_create(
        &mut self,
        map_type_raw: u32,
        key_size: u32,
        value_size: u32,
        max_entries: u32,
        name: &str,
    ) -> Result<u32, i32> {
        let map_type = BpfMapType::from_raw(map_type_raw);
        if max_entries == 0 || max_entries > 1_048_576 {
            return Err(EINVAL);
        }
        let ringbuf_pipe = if map_type == BpfMapType::RingBuf {
            // Ringbuf requires key_size == 0, value_size == 0, and power-of-two page-aligned size.
            if key_size != 0 || value_size != 0 || !max_entries.is_power_of_two() {
                return Err(EINVAL);
            }
            Some(QuietWaitPipe::new().map_err(|_| ENOMEM)?)
        } else {
            if key_size == 0 || key_size > 4096 || value_size > 65536 {
                return Err(EINVAL);
            }
            None
        };

        let id = self.alloc_id();
        let mut entries = BTreeMap::new();
        if map_type == BpfMapType::Array || map_type == BpfMapType::PerCpuArray {
            if key_size != 4 {
                return Err(EINVAL);
            }
            // Pre-zero small arrays lazily on lookup; keep memory bounded.
            entries.clear();
        }
        self.maps.insert(
            id,
            BpfMapObject {
                info: BpfMapInfo {
                    id,
                    map_type,
                    key_size,
                    value_size,
                    max_entries,
                    name: name.chars().take(15).collect(),
                },
                entries,
                ringbuf_samples: VecDeque::new(),
                ringbuf_pipe,
            },
        );
        Ok(id)
    }

    /// Return the pollable `QuietWaitPipe` for a `BPF_MAP_TYPE_RINGBUF` map so
    /// `epoll_ctl(EPOLL_CTL_ADD)` and `poll(2)` work at 0% idle CPU.
    pub fn ringbuf_wait_pipe(&self, map_id: u32) -> Option<QuietWaitPipe> {
        self.maps.get(&map_id)?.ringbuf_pipe.clone()
    }

    /// Push a sample into a `BPF_MAP_TYPE_RINGBUF` map, waking any `epoll`/`kqueue` waiters.
    pub fn ringbuf_push(&mut self, map_id: u32, sample: Vec<u8>) -> Result<(), i32> {
        let map = self.maps.get_mut(&map_id).ok_or(ENOENT)?;
        if map.info.map_type != BpfMapType::RingBuf {
            return Err(EINVAL);
        }
        map.ringbuf_samples.push_back(sample);
        if let Some(ref pipe) = map.ringbuf_pipe {
            pipe.notify();
        }
        Ok(())
    }

    /// Pop the next queued ringbuf sample (draining the quiet wait-pipe when empty).
    pub fn ringbuf_pop(&mut self, map_id: u32) -> Result<Option<Vec<u8>>, i32> {
        let map = self.maps.get_mut(&map_id).ok_or(ENOENT)?;
        if map.info.map_type != BpfMapType::RingBuf {
            return Err(EINVAL);
        }
        let sample = map.ringbuf_samples.pop_front();
        if map.ringbuf_samples.is_empty() {
            if let Some(ref pipe) = map.ringbuf_pipe {
                pipe.acknowledge();
            }
        }
        Ok(sample)
    }

    pub fn map_info(&self, map_id: u32) -> Result<BpfMapInfo, i32> {
        self.maps
            .get(&map_id)
            .map(|m| m.info.clone())
            .ok_or(ENOENT)
    }

    pub fn map_update(&mut self, map_id: u32, key: &[u8], val: &[u8], flags: u64) -> Result<(), i32> {
        let map = self.maps.get_mut(&map_id).ok_or(ENOENT)?;
        if key.len() != map.info.key_size as usize || val.len() != map.info.value_size as usize {
            return Err(EINVAL);
        }
        let exists = map.entries.contains_key(key);
        const BPF_NOEXIST: u64 = 1;
        const BPF_EXIST: u64 = 2;
        if flags == BPF_NOEXIST && exists {
            return Err(EEXIST);
        }
        if flags == BPF_EXIST && !exists {
            return Err(ENOENT);
        }
        if !exists && map.entries.len() >= map.info.max_entries as usize {
            return Err(ENOSPC);
        }
        map.entries.insert(key.to_vec(), val.to_vec());
        Ok(())
    }

    pub fn map_lookup(&self, map_id: u32, key: &[u8]) -> Result<Vec<u8>, i32> {
        let map = self.maps.get(&map_id).ok_or(ENOENT)?;
        if key.len() != map.info.key_size as usize {
            return Err(EINVAL);
        }
        if let Some(val) = map.entries.get(key) {
            return Ok(val.clone());
        }
        if matches!(map.info.map_type, BpfMapType::Array | BpfMapType::PerCpuArray) && key.len() == 4
        {
            let idx = u32::from_le_bytes(key.try_into().unwrap());
            if idx < map.info.max_entries {
                return Ok(vec![0u8; map.info.value_size as usize]);
            }
        }
        Err(ENOENT)
    }

    pub fn map_delete(&mut self, map_id: u32, key: &[u8]) -> Result<(), i32> {
        let map = self.maps.get_mut(&map_id).ok_or(ENOENT)?;
        map.entries.remove(key).map(|_| ()).ok_or(ENOENT)
    }

    pub fn map_get_next_key(&self, map_id: u32, prev_key: Option<&[u8]>) -> Result<Vec<u8>, i32> {
        let map = self.maps.get(&map_id).ok_or(ENOENT)?;
        match prev_key {
            None => map.entries.keys().next().cloned().ok_or(ENOENT),
            Some(k) => {
                use std::ops::Bound;
                map.entries
                    .range::<[u8], _>((Bound::Excluded(k), Bound::Unbounded))
                    .next()
                    .map(|(nk, _)| nk.clone())
                    .ok_or(ENOENT)
            }
        }
    }

    /// `BPF_MAP_UPDATE_BATCH`: updates `(key, value)` pairs in one pass.
    pub fn map_update_batch(
        &mut self,
        map_id: u32,
        pairs: &[(&[u8], &[u8])],
        flags: u64,
    ) -> Result<usize, i32> {
        let mut count = 0usize;
        for &(k, v) in pairs {
            self.map_update(map_id, k, v, flags)?;
            count += 1;
        }
        Ok(count)
    }

    /// `BPF_MAP_LOOKUP_BATCH`: returns up to `max_count` entries from the map.
    pub fn map_lookup_batch(
        &self,
        map_id: u32,
        max_count: usize,
    ) -> Result<BpfBatchEntries, i32> {
        let map = self.maps.get(&map_id).ok_or(ENOENT)?;
        Ok(map
            .entries
            .iter()
            .take(max_count)
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect())
    }

    /// `BPF_MAP_DELETE_BATCH`: deletes all keys in `keys`, returning deleted count.
    pub fn map_delete_batch(&mut self, map_id: u32, keys: &[&[u8]]) -> Result<usize, i32> {
        let map = self.maps.get_mut(&map_id).ok_or(ENOENT)?;
        let mut removed = 0usize;
        for &k in keys {
            if map.entries.remove(k).is_some() {
                removed += 1;
            }
        }
        Ok(removed)
    }

    /// `BPF_PROG_LOAD`: registers a validated eBPF program object.
    pub fn prog_load(&mut self, prog_type: u32, insn_count: u32, name: &str) -> Result<u32, i32> {
        if insn_count == 0 || insn_count > 1_000_000 {
            return Err(EINVAL);
        }
        let id = self.alloc_id();
        self.progs.insert(
            id,
            BpfProgObject {
                id,
                prog_type,
                name: name.chars().take(15).collect(),
                insn_count,
                attached_targets: Vec::new(),
            },
        );
        Ok(id)
    }

    /// `BPF_PROG_ATTACH`: records a cgroup/target attachment.
    pub fn prog_attach(&mut self, prog_id: u32, target_id: u32, attach_type: u32) -> Result<(), i32> {
        let prog = self.progs.get_mut(&prog_id).ok_or(ENOENT)?;
        if !prog.attached_targets.contains(&(target_id, attach_type)) {
            prog.attached_targets.push((target_id, attach_type));
        }
        Ok(())
    }

    /// `BPF_PROG_DETACH`.
    pub fn prog_detach(&mut self, prog_id: u32, target_id: u32, attach_type: u32) -> Result<(), i32> {
        let prog = self.progs.get_mut(&prog_id).ok_or(ENOENT)?;
        let before = prog.attached_targets.len();
        prog.attached_targets
            .retain(|&pair| pair != (target_id, attach_type));
        if prog.attached_targets.len() == before {
            Err(ENOENT)
        } else {
            Ok(())
        }
    }

    /// `BPF_PROG_TEST_RUN`: runs a deterministic dry-run check, returning `retval = 0`.
    pub fn prog_test_run(&self, prog_id: u32, data_in: &[u8]) -> Result<(u32, Vec<u8>), i32> {
        let _prog = self.progs.get(&prog_id).ok_or(ENOENT)?;
        Ok((0, data_in.to_vec()))
    }

    /// `BPF_OBJ_PIN`: pins a map or program object under `/sys/fs/bpf/...`.
    pub fn obj_pin(&mut self, path: &str, handle: BpfObjHandle) -> Result<(), i32> {
        let canon = ValidatedPath::canonicalize(path).map_err(|_| EINVAL)?;
        if !self.is_bpffs_path(canon.as_str()) {
            return Err(EINVAL);
        }
        match handle {
            BpfObjHandle::Map(id) if !self.maps.contains_key(&id) => return Err(ENOENT),
            BpfObjHandle::Prog(id) if !self.progs.contains_key(&id) => return Err(ENOENT),
            _ => {}
        }
        let pb = PathBuf::from(canon.as_str());
        if self.pinned.contains_key(&pb) {
            return Err(EEXIST);
        }
        self.pinned.insert(pb, handle);
        Ok(())
    }

    /// `BPF_OBJ_GET`: retrieves a previously pinned map or program handle.
    pub fn obj_get(&self, path: &str) -> Result<BpfObjHandle, i32> {
        let canon = ValidatedPath::canonicalize(path).map_err(|_| EINVAL)?;
        self.pinned
            .get(Path::new(canon.as_str()))
            .copied()
            .ok_or(ENOENT)
    }
}

// Special keyring IDs (`linux/keyctl.h`).
pub const KEY_SPEC_THREAD_KEYRING: i32 = -1;
pub const KEY_SPEC_PROCESS_KEYRING: i32 = -2;
pub const KEY_SPEC_SESSION_KEYRING: i32 = -3;
pub const KEY_SPEC_USER_KEYRING: i32 = -4;
pub const KEY_SPEC_USER_SESSION_KEYRING: i32 = -5;

// `keyctl(2)` commands.
pub const KEYCTL_GET_KEYRING_ID: u32 = 0;
pub const KEYCTL_JOIN_SESSION_KEYRING: u32 = 1;
pub const KEYCTL_UPDATE: u32 = 2;
pub const KEYCTL_REVOKE: u32 = 3;
pub const KEYCTL_DESCRIBE: u32 = 6;
pub const KEYCTL_CLEAR: u32 = 7;
pub const KEYCTL_LINK: u32 = 8;
pub const KEYCTL_UNLINK: u32 = 9;
pub const KEYCTL_SEARCH: u32 = 10;
pub const KEYCTL_READ: u32 = 11;
pub const KEYCTL_SET_TIMEOUT: u32 = 15;
pub const KEYCTL_INVALIDATE: u32 = 21;

#[derive(Debug, Clone)]
struct KeyEntry {
    key_type: String,
    description: String,
    payload: Vec<u8>,
    revoked: bool,
    links: Vec<i32>,
}

/// Pure-safe Linux kernel keyring (`add_key`, `request_key`, `keyctl`) subsystem
/// supporting session, user, process, and thread keyrings for Podman and systemd.
#[derive(Debug)]
pub struct KeyringSubsystem {
    next_serial: i32,
    keys: BTreeMap<i32, KeyEntry>,
    thread_keyring: i32,
    process_keyring: i32,
    session_keyring: i32,
    user_keyring: i32,
    user_session_keyring: i32,
}

impl Default for KeyringSubsystem {
    fn default() -> Self {
        Self::new()
    }
}

impl KeyringSubsystem {
    pub fn new() -> Self {
        let mut s = Self {
            next_serial: 100,
            keys: BTreeMap::new(),
            thread_keyring: 0,
            process_keyring: 0,
            session_keyring: 0,
            user_keyring: 0,
            user_session_keyring: 0,
        };
        s.thread_keyring = s.create_keyring("_tid");
        s.process_keyring = s.create_keyring("_pid");
        s.session_keyring = s.create_keyring("_ses");
        s.user_keyring = s.create_keyring("_uid.0");
        s.user_session_keyring = s.create_keyring("_uid_ses.0");
        s
    }

    fn alloc_serial(&mut self) -> i32 {
        let id = self.next_serial;
        self.next_serial = self.next_serial.saturating_add(1);
        id
    }

    fn create_keyring(&mut self, name: &str) -> i32 {
        let id = self.alloc_serial();
        self.keys.insert(
            id,
            KeyEntry {
                key_type: "keyring".to_string(),
                description: name.to_string(),
                payload: Vec::new(),
                revoked: false,
                links: Vec::new(),
            },
        );
        id
    }

    /// Resolve a special keyring constant (`KEY_SPEC_*`) or explicit positive serial ID.
    pub fn resolve_keyring_id(&mut self, spec: i32, create: bool) -> Result<i32, i32> {
        let id = match spec {
            KEY_SPEC_THREAD_KEYRING => self.thread_keyring,
            KEY_SPEC_PROCESS_KEYRING => self.process_keyring,
            KEY_SPEC_SESSION_KEYRING => self.session_keyring,
            KEY_SPEC_USER_KEYRING => self.user_keyring,
            KEY_SPEC_USER_SESSION_KEYRING => self.user_session_keyring,
            positive if positive > 0 => positive,
            _ => return Err(EINVAL),
        };
        if self.keys.contains_key(&id) {
            Ok(id)
        } else if create {
            Ok(self.create_keyring("_anon"))
        } else {
            Err(ENOENT)
        }
    }

    /// `SYS_add_key(type, description, payload, dest_keyring)`.
    pub fn add_key(
        &mut self,
        key_type: &str,
        description: &str,
        payload: &[u8],
        dest_keyring: i32,
    ) -> Result<i32, i32> {
        if key_type.is_empty() || description.is_empty() || payload.len() > 1024 * 1024 {
            return Err(EINVAL);
        }
        let ring_id = self.resolve_keyring_id(dest_keyring, true)?;
        // Update existing key with matching (type, description) inside destination keyring.
        if let Ok(existing_id) = self.search(ring_id, key_type, description) {
            if let Some(entry) = self.keys.get_mut(&existing_id) {
                entry.payload = payload.to_vec();
                entry.revoked = false;
                return Ok(existing_id);
            }
        }
        let id = self.alloc_serial();
        self.keys.insert(
            id,
            KeyEntry {
                key_type: key_type.to_string(),
                description: description.to_string(),
                payload: payload.to_vec(),
                revoked: false,
                links: Vec::new(),
            },
        );
        if let Some(ring) = self.keys.get_mut(&ring_id) {
            if !ring.links.contains(&id) {
                ring.links.push(id);
            }
        }
        Ok(id)
    }

    /// `SYS_request_key(type, description, callout_info, dest_keyring)`.
    pub fn request_key(
        &mut self,
        key_type: &str,
        description: &str,
        dest_keyring: i32,
    ) -> Result<i32, i32> {
        for ring in [
            self.thread_keyring,
            self.process_keyring,
            self.session_keyring,
            self.user_keyring,
            self.user_session_keyring,
        ] {
            if let Ok(found) = self.search(ring, key_type, description) {
                if dest_keyring != 0 {
                    if let Ok(dst) = self.resolve_keyring_id(dest_keyring, false) {
                        let _ = self.link(found, dst);
                    }
                }
                return Ok(found);
            }
        }
        Err(ENOENT)
    }

    pub fn join_session_keyring(&mut self, name: Option<&str>) -> i32 {
        let label = name.unwrap_or("_ses");
        let id = self.create_keyring(label);
        self.session_keyring = id;
        id
    }

    fn resolve_existing_id(&self, spec: i32) -> Result<i32, i32> {
        let id = match spec {
            KEY_SPEC_THREAD_KEYRING => self.thread_keyring,
            KEY_SPEC_PROCESS_KEYRING => self.process_keyring,
            KEY_SPEC_SESSION_KEYRING => self.session_keyring,
            KEY_SPEC_USER_KEYRING => self.user_keyring,
            KEY_SPEC_USER_SESSION_KEYRING => self.user_session_keyring,
            positive if positive > 0 => positive,
            _ => return Err(EINVAL),
        };
        if self.keys.contains_key(&id) {
            Ok(id)
        } else {
            Err(ENOENT)
        }
    }

    pub fn update(&mut self, serial: i32, payload: &[u8]) -> Result<(), i32> {
        let id = self.resolve_existing_id(serial)?;
        let entry = self.keys.get_mut(&id).ok_or(ENOENT)?;
        if entry.revoked {
            return Err(EKEYREVOKED);
        }
        entry.payload = payload.to_vec();
        Ok(())
    }

    pub fn read(&self, serial: i32) -> Result<Vec<u8>, i32> {
        let id = self.resolve_existing_id(serial)?;
        let entry = self.keys.get(&id).ok_or(ENOENT)?;
        if entry.revoked {
            return Err(EKEYREVOKED);
        }
        if entry.key_type == "keyring" {
            let mut out = Vec::with_capacity(entry.links.len() * 4);
            for &child in &entry.links {
                out.extend_from_slice(&child.to_le_bytes());
            }
            Ok(out)
        } else {
            Ok(entry.payload.clone())
        }
    }

    pub fn describe(&self, serial: i32) -> Result<String, i32> {
        let id = self.resolve_existing_id(serial)?;
        let entry = self.keys.get(&id).ok_or(ENOENT)?;
        if entry.revoked {
            return Err(EKEYREVOKED);
        }
        Ok(format!("{};0;0;3f010000;{}", entry.key_type, entry.description))
    }

    pub fn revoke(&mut self, serial: i32) -> Result<(), i32> {
        let id = self.resolve_existing_id(serial)?;
        let entry = self.keys.get_mut(&id).ok_or(ENOENT)?;
        entry.revoked = true;
        Ok(())
    }

    pub fn invalidate(&mut self, serial: i32) -> Result<(), i32> {
        let id = self.resolve_existing_id(serial)?;
        self.keys.remove(&id).ok_or(ENOENT)?;
        for entry in self.keys.values_mut() {
            entry.links.retain(|&cid| cid != id);
        }
        Ok(())
    }

    pub fn clear(&mut self, keyring: i32) -> Result<(), i32> {
        let id = self.resolve_keyring_id(keyring, false)?;
        let entry = self.keys.get_mut(&id).ok_or(ENOENT)?;
        entry.links.clear();
        Ok(())
    }

    pub fn link(&mut self, key: i32, keyring: i32) -> Result<(), i32> {
        if !self.keys.contains_key(&key) {
            return Err(ENOENT);
        }
        let ring_id = self.resolve_keyring_id(keyring, false)?;
        let ring = self.keys.get_mut(&ring_id).ok_or(ENOENT)?;
        if !ring.links.contains(&key) {
            ring.links.push(key);
        }
        Ok(())
    }

    pub fn unlink(&mut self, key: i32, keyring: i32) -> Result<(), i32> {
        let ring_id = self.resolve_keyring_id(keyring, false)?;
        let ring = self.keys.get_mut(&ring_id).ok_or(ENOENT)?;
        let before = ring.links.len();
        ring.links.retain(|&id| id != key);
        if ring.links.len() == before {
            Err(ENOENT)
        } else {
            Ok(())
        }
    }

    pub fn search(&mut self, keyring: i32, key_type: &str, description: &str) -> Result<i32, i32> {
        let ring_id = self.resolve_keyring_id(keyring, false)?;
        let ring = self.keys.get(&ring_id).ok_or(ENOENT)?;
        for &child_id in &ring.links {
            if let Some(child) = self.keys.get(&child_id) {
                if !child.revoked && child.key_type == key_type && child.description == description
                {
                    return Ok(child_id);
                }
            }
        }
        Err(ENOENT)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hypercage_sys::{OsReactor, POLLIN};

    #[test]
    fn bpf_ringbuf_epoll_pin_get_and_batch_ops() {
        let mut bpf = BpfSubsystem::new();
        assert_eq!(bpf.statfs_magic("/sys/fs/bpf"), Some(BPF_FS_MAGIC));

        // 1. BPF_MAP_TYPE_RINGBUF registers cleanly with epoll/kqueue (0% CPU until pushed).
        let rb_id = bpf
            .map_create(BPF_MAP_TYPE_RINGBUF, 0, 0, 4096, "events")
            .unwrap();
        let wait_pipe = bpf.ringbuf_wait_pipe(rb_id).expect("ringbuf quiet wait-pipe");
        let reactor = OsReactor::new().unwrap();
        reactor
            .register_fd(wait_pipe.poll_fd(), POLLIN, 99, false)
            .unwrap();
        let mut evs = Vec::new();
        assert_eq!(reactor.wait(&mut evs, 10).unwrap(), 0);
        bpf.ringbuf_push(rb_id, b"sample-1".to_vec()).unwrap();
        assert_eq!(reactor.wait(&mut evs, 100).unwrap(), 1);
        assert_eq!(bpf.ringbuf_pop(rb_id).unwrap(), Some(b"sample-1".to_vec()));

        // 2. Hash map + BPF_OBJ_PIN + BPF_OBJ_GET + batch ops.
        let h_id = bpf.map_create(BPF_MAP_TYPE_HASH, 4, 8, 16, "cfg").unwrap();
        bpf.obj_pin("/sys/fs/bpf/my_cfg", BpfObjHandle::Map(h_id))
            .unwrap();
        assert_eq!(bpf.obj_get("/sys/fs/bpf/my_cfg").unwrap(), BpfObjHandle::Map(h_id));
        bpf.map_update_batch(
            h_id,
            &[
                (&1u32.to_le_bytes(), &100u64.to_le_bytes()),
                (&2u32.to_le_bytes(), &200u64.to_le_bytes()),
            ],
            0,
        )
        .unwrap();
        assert_eq!(
            bpf.map_lookup(h_id, &1u32.to_le_bytes()).unwrap(),
            100u64.to_le_bytes()
        );
        assert_eq!(bpf.map_lookup_batch(h_id, 10).unwrap().len(), 2);
        assert_eq!(bpf.map_delete_batch(h_id, &[&1u32.to_le_bytes()]).unwrap(), 1);

        // 3. BPF_PROG_LOAD + ATTACH + TEST_RUN.
        let p_id = bpf.prog_load(1, 8, "cgroup_skb").unwrap();
        bpf.prog_attach(p_id, 42, 0).unwrap();
        let (rc, out) = bpf.prog_test_run(p_id, b"pkt").unwrap();
        assert_eq!(rc, 0);
        assert_eq!(out, b"pkt");
    }

    #[test]
    fn keyring_session_add_request_read_revoke_and_invalidate() {
        let mut kr = KeyringSubsystem::new();
        let ses = kr.join_session_keyring(Some("podman-ses"));
        assert!(ses >= 100);
        let key_id = kr
            .add_key("user", "invocation_id", b"12345678", KEY_SPEC_SESSION_KEYRING)
            .unwrap();
        assert_eq!(
            kr.request_key("user", "invocation_id", 0).unwrap(),
            key_id
        );
        assert_eq!(kr.read(key_id).unwrap(), b"12345678");
        assert!(kr.describe(key_id).unwrap().contains("invocation_id"));

        kr.update(key_id, b"updated").unwrap();
        assert_eq!(kr.read(key_id).unwrap(), b"updated");

        kr.revoke(key_id).unwrap();
        assert_eq!(kr.read(key_id), Err(EKEYREVOKED));
        kr.invalidate(key_id).unwrap();
        assert_eq!(kr.read(key_id), Err(ENOENT));
    }
}
