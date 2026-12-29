//! Pure-safe (`#![forbid(unsafe_code)]`) virtual `/sys/fs/bpf` (`BPF_FS_MAGIC`),
//! `SYS_BPF` map/program/pin engine (including `BPF_MAP_TYPE_RINGBUF` backed by
//! [`QuietWaitPipe`] so `epoll_ctl(ADD)` returns `0`), and Linux session/user/process
//! keyring subsystem (`add_key`, `request_key`, `keyctl`) used by Podman and systemd.

use std::collections::{BTreeMap, VecDeque};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use hypercage_abi::errno::{
    EACCES, EEXIST, EINVAL, EKEYEXPIRED, EKEYREVOKED, ENOENT, ENOKEY, ENOMEM, ENOSPC, ENOTDIR,
    EOPNOTSUPP, EPERM,
};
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
    pub insns: Vec<[u8; 8]>,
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
                insns: Vec::new(),
                attached_targets: Vec::new(),
            },
        );
        Ok(id)
    }

    /// `BPF_PROG_LOAD` retaining validated eBPF instructions (with `BPF_PSEUDO_MAP_FD`
    /// already resolved to internal `map_id`s) so `SO_ATTACH_BPF` socket filters execute
    /// in pure-safe Rust.
    pub fn prog_load_with_insns(
        &mut self,
        prog_type: u32,
        insns: Vec<[u8; 8]>,
        name: &str,
    ) -> Result<u32, i32> {
        let insn_count = insns.len() as u32;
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
                insns,
                attached_targets: Vec::new(),
            },
        );
        Ok(id)
    }

    /// Execute a loaded eBPF `SOCKET_FILTER` program in a bounded pure-safe VM,
    /// supporting ALU32 (zero-extending) / ALU64, `LD_IMM64`, stack/map/context
    /// memory loads & stores, `JMP`/`JMP32`, and `map_{lookup,update,delete}_elem`.
    pub fn run_socket_filter(&mut self, prog_id: u32, pkt: &[u8]) -> Result<u32, i32> {
        let insns = self.progs.get(&prog_id).ok_or(ENOENT)?.insns.clone();
        if insns.is_empty() {
            return Ok(0);
        }

        const STACK_BASE: u64 = 0x1000_0000_0000_0000;
        const MAP_PTR_BASE: u64 = 0x2000_0000_0000_0000;
        const MAP_VAL_BASE: u64 = 0x3000_0000_0000_0000;
        const CTX_BASE: u64 = 0x4000_0000_0000_0000;
        const MASK_TAG: u64 = 0xF000_0000_0000_0000;
        const MAX_STEPS: usize = 10_000;

        let mut regs = [0u64; 11];
        let mut stack = [0u8; 512];
        regs[1] = CTX_BASE;
        regs[10] = STACK_BASE + 512;

        // Synthetic `__sk_buff` context (offset 0 = pkt.len() as u32).
        let mut ctx = [0u8; 128];
        ctx[0..4].copy_from_slice(&(pkt.len() as u32).to_le_bytes());

        // Live mutable map-value handles: `(map_id, key, value_buf)`.
        let mut map_vals: Vec<(u32, Vec<u8>, Vec<u8>)> = Vec::new();

        let flush_map_vals = |maps: &mut BTreeMap<u32, BpfMapObject>,
                              handles: &[(u32, Vec<u8>, Vec<u8>)]| {
            for (mid, key, val) in handles {
                if let Some(m) = maps.get_mut(mid) {
                    m.entries.insert(key.clone(), val.clone());
                }
            }
        };

        let read_mem = |addr: u64,
                        size: usize,
                        stack: &[u8; 512],
                        ctx: &[u8; 128],
                        handles: &[(u32, Vec<u8>, Vec<u8>)]|
         -> Option<u64> {
            let slice: &[u8] = match addr & MASK_TAG {
                STACK_BASE => {
                    let off = (addr - STACK_BASE) as usize;
                    stack.get(off..off.checked_add(size)?)?
                }
                MAP_VAL_BASE => {
                    let idx = ((addr - MAP_VAL_BASE) >> 32) as usize;
                    let off = (addr & 0xFFFF_FFFF) as usize;
                    handles.get(idx)?.2.get(off..off.checked_add(size)?)?
                }
                CTX_BASE => {
                    let off = (addr - CTX_BASE) as usize;
                    ctx.get(off..off.checked_add(size)?)?
                }
                _ => return None,
            };
            let mut tmp = [0u8; 8];
            tmp[..size].copy_from_slice(slice);
            Some(u64::from_le_bytes(tmp))
        };

        let write_mem = |addr: u64,
                         size: usize,
                         val: u64,
                         stack: &mut [u8; 512],
                         handles: &mut [(u32, Vec<u8>, Vec<u8>)]|
         -> bool {
            let bytes = val.to_le_bytes();
            match addr & MASK_TAG {
                STACK_BASE => {
                    let off = (addr - STACK_BASE) as usize;
                    if let Some(end) = off.checked_add(size) {
                        if end <= stack.len() {
                            stack[off..end].copy_from_slice(&bytes[..size]);
                            return true;
                        }
                    }
                    false
                }
                MAP_VAL_BASE => {
                    let idx = ((addr - MAP_VAL_BASE) >> 32) as usize;
                    let off = (addr & 0xFFFF_FFFF) as usize;
                    if let Some(h) = handles.get_mut(idx) {
                        if let Some(end) = off.checked_add(size) {
                            if end <= h.2.len() {
                                h.2[off..end].copy_from_slice(&bytes[..size]);
                                return true;
                            }
                        }
                    }
                    false
                }
                _ => false,
            }
        };

        let read_bytes_from = |addr: u64,
                               len: usize,
                               stack: &[u8; 512],
                               handles: &[(u32, Vec<u8>, Vec<u8>)]|
         -> Option<Vec<u8>> {
            match addr & MASK_TAG {
                STACK_BASE => {
                    let off = (addr - STACK_BASE) as usize;
                    Some(stack.get(off..off.checked_add(len)?)?.to_vec())
                }
                MAP_VAL_BASE => {
                    let idx = ((addr - MAP_VAL_BASE) >> 32) as usize;
                    let off = (addr & 0xFFFF_FFFF) as usize;
                    Some(handles.get(idx)?.2.get(off..off.checked_add(len)?)?.to_vec())
                }
                _ => None,
            }
        };

        let mut pc: usize = 0;
        for _ in 0..MAX_STEPS {
            if pc >= insns.len() {
                break;
            }
            let insn = insns[pc];
            let code = insn[0];
            let dst = (insn[1] & 0x0F) as usize;
            let src = ((insn[1] >> 4) & 0x0F) as usize;
            let off = i16::from_le_bytes([insn[2], insn[3]]);
            let imm = i32::from_le_bytes([insn[4], insn[5], insn[6], insn[7]]);
            if dst > 10 || src > 10 {
                break;
            }
            let class = code & 0x07;
            let op = code & 0xF0;
            let is_reg = (code & 0x08) != 0;

            match class {
                // BPF_LD (LD_IMM64 = 0x18)
                0x00 => {
                    if code == 0x18 && pc + 1 < insns.len() {
                        let next = insns[pc + 1];
                        let imm2 = i32::from_le_bytes([next[4], next[5], next[6], next[7]]);
                        if src == 1 {
                            // BPF_PSEUDO_MAP_FD (resolved to map_id at prog_load time)
                            regs[dst] = MAP_PTR_BASE | u64::from(imm as u32);
                        } else {
                            regs[dst] = u64::from(imm as u32) | (u64::from(imm2 as u32) << 32);
                        }
                        pc += 2;
                        continue;
                    }
                    pc += 1;
                }
                // BPF_LDX (MEM load)
                0x01 => {
                    if (code & 0xE0) == 0x60 {
                        let sz = match code & 0x18 {
                            0x10 => 1,
                            0x08 => 2,
                            0x00 => 4,
                            0x18 => 8,
                            _ => break,
                        };
                        let addr = regs[src].wrapping_add(i64::from(off) as u64);
                        regs[dst] = read_mem(addr, sz, &stack, &ctx, &map_vals).unwrap_or(0);
                    }
                    pc += 1;
                }
                // BPF_ST (MEM store immediate)
                0x02 => {
                    if (code & 0xE0) == 0x60 {
                        let sz = match code & 0x18 {
                            0x10 => 1,
                            0x08 => 2,
                            0x00 => 4,
                            0x18 => 8,
                            _ => break,
                        };
                        let addr = regs[dst].wrapping_add(i64::from(off) as u64);
                        let _ = write_mem(addr, sz, i64::from(imm) as u64, &mut stack, &mut map_vals);
                    }
                    pc += 1;
                }
                // BPF_STX (MEM store register / ATOMIC XADD)
                0x03 => {
                    let mode = code & 0xE0;
                    let sz = match code & 0x18 {
                        0x10 => 1,
                        0x08 => 2,
                        0x00 => 4,
                        0x18 => 8,
                        _ => break,
                    };
                    let addr = regs[dst].wrapping_add(i64::from(off) as u64);
                    if mode == 0x60 {
                        let _ = write_mem(addr, sz, regs[src], &mut stack, &mut map_vals);
                    } else if mode == 0xC0 && imm == 0 {
                        let cur = read_mem(addr, sz, &stack, &ctx, &map_vals).unwrap_or(0);
                        let _ = write_mem(
                            addr,
                            sz,
                            cur.wrapping_add(regs[src]),
                            &mut stack,
                            &mut map_vals,
                        );
                    }
                    pc += 1;
                }
                // BPF_ALU (32-bit, zero-extending into 64-bit register)
                0x04 => {
                    let a = regs[dst] as u32;
                    let b = if is_reg { regs[src] as u32 } else { imm as u32 };
                    let res: u32 = match op {
                        0x00 => a.wrapping_add(b),
                        0x10 => a.wrapping_sub(b),
                        0x20 => a.wrapping_mul(b),
                        0x30 => if b == 0 { 0 } else { a / b },
                        0x40 => a | b,
                        0x50 => a & b,
                        0x60 => a.wrapping_shl(b & 31),
                        0x70 => a.wrapping_shr(b & 31),
                        0x80 => (a as i32).wrapping_neg() as u32,
                        0x90 => if b == 0 { a } else { a % b },
                        0xA0 => a ^ b,
                        0xB0 => b,
                        0xC0 => (a as i32).wrapping_shr(b & 31) as u32,
                        0xD0 => {
                            let to_be = is_reg;
                            let v = regs[dst];
                            regs[dst] = match imm {
                                16 => u64::from(if to_be { (v as u16).to_be() } else { (v as u16).to_le() }),
                                32 => u64::from(if to_be { (v as u32).to_be() } else { (v as u32).to_le() }),
                                64 => if to_be { v.to_be() } else { v.to_le() },
                                _ => v,
                            };
                            pc += 1;
                            continue;
                        }
                        _ => a,
                    };
                    regs[dst] = u64::from(res);
                    pc += 1;
                }
                // BPF_ALU64 (64-bit)
                0x07 => {
                    let a = regs[dst];
                    let b = if is_reg {
                        regs[src]
                    } else {
                        i64::from(imm) as u64
                    };
                    regs[dst] = match op {
                        0x00 => a.wrapping_add(b),
                        0x10 => a.wrapping_sub(b),
                        0x20 => a.wrapping_mul(b),
                        0x30 => if b == 0 { 0 } else { a / b },
                        0x40 => a | b,
                        0x50 => a & b,
                        0x60 => a.wrapping_shl((b as u32) & 63),
                        0x70 => a.wrapping_shr((b as u32) & 63),
                        0x80 => (a as i64).wrapping_neg() as u64,
                        0x90 => if b == 0 { a } else { a % b },
                        0xA0 => a ^ b,
                        0xB0 => b,
                        0xC0 => (a as i64).wrapping_shr((b as u32) & 63) as u64,
                        _ => a,
                    };
                    pc += 1;
                }
                // BPF_JMP (64-bit) and BPF_JMP32 (32-bit)
                0x05 | 0x06 => {
                    if class == 0x05 && op == 0x90 {
                        // BPF_EXIT
                        flush_map_vals(&mut self.maps, &map_vals);
                        return Ok(regs[0] as u32);
                    }
                    if class == 0x05 && op == 0x80 {
                        // BPF_CALL helper
                        flush_map_vals(&mut self.maps, &map_vals);
                        regs[0] = match imm {
                            1 => {
                                // BPF_FUNC_map_lookup_elem(map, key)
                                if (regs[1] & MASK_TAG) == MAP_PTR_BASE {
                                    let map_id = (regs[1] & 0xFFFF_FFFF) as u32;
                                    if let Ok(info) = self.map_info(map_id) {
                                        if let Some(key) = read_bytes_from(
                                            regs[2],
                                            info.key_size as usize,
                                            &stack,
                                            &map_vals,
                                        ) {
                                            if let Ok(val) = self.map_lookup(map_id, &key) {
                                                let idx = map_vals.len() as u64;
                                                map_vals.push((map_id, key, val));
                                                MAP_VAL_BASE | (idx << 32)
                                            } else {
                                                0
                                            }
                                        } else {
                                            0
                                        }
                                    } else {
                                        0
                                    }
                                } else {
                                    0
                                }
                            }
                            2 => {
                                // BPF_FUNC_map_update_elem(map, key, value, flags)
                                if (regs[1] & MASK_TAG) == MAP_PTR_BASE {
                                    let map_id = (regs[1] & 0xFFFF_FFFF) as u32;
                                    if let Ok(info) = self.map_info(map_id) {
                                        if let (Some(k), Some(v)) = (
                                            read_bytes_from(regs[2], info.key_size as usize, &stack, &map_vals),
                                            read_bytes_from(regs[3], info.value_size as usize, &stack, &map_vals),
                                        ) {
                                            match self.map_update(map_id, &k, &v, regs[4]) {
                                                Ok(()) => 0,
                                                Err(e) => (-(e as i64)) as u64,
                                            }
                                        } else {
                                            (-22i64) as u64
                                        }
                                    } else {
                                        (-2i64) as u64
                                    }
                                } else {
                                    (-22i64) as u64
                                }
                            }
                            3 => {
                                // BPF_FUNC_map_delete_elem(map, key)
                                if (regs[1] & MASK_TAG) == MAP_PTR_BASE {
                                    let map_id = (regs[1] & 0xFFFF_FFFF) as u32;
                                    if let Ok(info) = self.map_info(map_id) {
                                        if let Some(k) = read_bytes_from(
                                            regs[2],
                                            info.key_size as usize,
                                            &stack,
                                            &map_vals,
                                        ) {
                                            match self.map_delete(map_id, &k) {
                                                Ok(()) => 0,
                                                Err(e) => (-(e as i64)) as u64,
                                            }
                                        } else {
                                            (-22i64) as u64
                                        }
                                    } else {
                                        (-2i64) as u64
                                    }
                                } else {
                                    (-22i64) as u64
                                }
                            }
                            5 => 1_000_000_000, // ktime_get_ns
                            7 => 0x1234_5678,   // get_prandom_u32
                            14 => (1000u64 << 32) | 1000u64, // get_current_pid_tgid
                            _ => 0,
                        };
                        pc += 1;
                        continue;
                    }
                    if op == 0x00 {
                        // JA
                        let next_pc = (pc as isize) + 1 + (off as isize);
                        if next_pc < 0 {
                            break;
                        }
                        pc = next_pc as usize;
                        continue;
                    }
                    let taken = if class == 0x05 {
                        let a = regs[dst];
                        let b = if is_reg { regs[src] } else { i64::from(imm) as u64 };
                        match op {
                            0x10 => a == b,
                            0x20 => a > b,
                            0x30 => a >= b,
                            0x40 => (a & b) != 0,
                            0x50 => a != b,
                            0x60 => (a as i64) > (b as i64),
                            0x70 => (a as i64) >= (b as i64),
                            0xA0 => a < b,
                            0xB0 => a <= b,
                            0xC0 => (a as i64) < (b as i64),
                            0xD0 => (a as i64) <= (b as i64),
                            _ => false,
                        }
                    } else {
                        let a = regs[dst] as u32;
                        let b = if is_reg { regs[src] as u32 } else { imm as u32 };
                        match op {
                            0x10 => a == b,
                            0x20 => a > b,
                            0x30 => a >= b,
                            0x40 => (a & b) != 0,
                            0x50 => a != b,
                            0x60 => (a as i32) > (b as i32),
                            0x70 => (a as i32) >= (b as i32),
                            0xA0 => a < b,
                            0xB0 => a <= b,
                            0xC0 => (a as i32) < (b as i32),
                            0xD0 => (a as i32) <= (b as i32),
                            _ => false,
                        }
                    };
                    if taken {
                        let next_pc = (pc as isize) + 1 + (off as isize);
                        if next_pc < 0 {
                            break;
                        }
                        pc = next_pc as usize;
                    } else {
                        pc += 1;
                    }
                }
                _ => pc += 1,
            }
        }
        flush_map_vals(&mut self.maps, &map_vals);
        Ok(regs[0] as u32)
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
pub const KEYCTL_CHOWN: u32 = 4;
pub const KEYCTL_SETPERM: u32 = 5;
pub const KEYCTL_DESCRIBE: u32 = 6;
pub const KEYCTL_CLEAR: u32 = 7;
pub const KEYCTL_LINK: u32 = 8;
pub const KEYCTL_UNLINK: u32 = 9;
pub const KEYCTL_SEARCH: u32 = 10;
pub const KEYCTL_READ: u32 = 11;
pub const KEYCTL_SET_REQKEY_KEYRING: u32 = 14;
pub const KEYCTL_SET_TIMEOUT: u32 = 15;
pub const KEYCTL_GET_SECURITY: u32 = 17;
pub const KEYCTL_SESSION_TO_PARENT: u32 = 18;
pub const KEYCTL_INVALIDATE: u32 = 21;
pub const KEYCTL_RESTRICT_KEYRING: u32 = 29;
pub const KEYCTL_MOVE: u32 = 30;
pub const KEYCTL_CAPABILITIES: u32 = 31;

// Key permission bitmasks (`linux/keyctl.h`).
const KEY_POS_VIEW: u32 = 0x0100_0000;
const KEY_POS_READ: u32 = 0x0200_0000;
const KEY_POS_WRITE: u32 = 0x0400_0000;
const KEY_POS_SEARCH: u32 = 0x0800_0000;
const KEY_POS_LINK: u32 = 0x1000_0000;
const KEY_POS_SETATTR: u32 = 0x2000_0000;
const KEY_USR_VIEW: u32 = 0x0001_0000;
const KEY_USR_READ: u32 = 0x0002_0000;
const KEY_USR_WRITE: u32 = 0x0004_0000;
const KEY_USR_SEARCH: u32 = 0x0008_0000;
const KEY_USR_LINK: u32 = 0x0010_0000;
const KEY_USR_SETATTR: u32 = 0x0020_0000;
const KEY_VALID_PERM_MASK: u32 = 0x3f3f_3f3f;
const KEY_DEFAULT_PERM: u32 = 0x3f01_0000;

#[derive(Debug, Clone)]
struct KeyEntry {
    key_type: String,
    description: String,
    payload: Vec<u8>,
    uid: u32,
    gid: u32,
    perm: u32,
    revoked: bool,
    negative: bool,
    restricted: bool,
    expiry: Option<Instant>,
    links: Vec<i32>,
}

impl KeyEntry {
    fn is_expired(&self) -> bool {
        self.expiry.is_some_and(|exp| Instant::now() >= exp)
    }

    fn check_state(&self) -> Result<(), i32> {
        if self.revoked {
            return Err(EKEYREVOKED);
        }
        if self.is_expired() {
            return Err(EKEYEXPIRED);
        }
        Ok(())
    }

    fn has_perm(&self, pos_bit: u32, usr_bit: u32) -> bool {
        (self.perm & (pos_bit | usr_bit)) != 0
    }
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
    default_reqkey_keyring: i32,
    owner_uid: u32,
    owner_gid: u32,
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
            default_reqkey_keyring: 0, // KEY_REQKEY_DEFL_DEFAULT
            owner_uid: 0,
            owner_gid: 0,
        };
        s.thread_keyring = s.create_keyring("_tid");
        s.process_keyring = s.create_keyring("_pid");
        s.session_keyring = s.create_keyring("_ses");
        s.user_keyring = s.create_keyring("_uid.0");
        s.user_session_keyring = s.create_keyring("_uid_ses.0");
        s
    }

    /// Update default owner UID/GID for newly created keys and built-in keyrings.
    pub fn set_owner_creds(&mut self, uid: u32, gid: u32) {
        if self.owner_uid == uid && self.owner_gid == gid {
            return;
        }
        self.owner_uid = uid;
        self.owner_gid = gid;
        for id in [
            self.thread_keyring,
            self.process_keyring,
            self.session_keyring,
            self.user_keyring,
            self.user_session_keyring,
        ] {
            if let Some(k) = self.keys.get_mut(&id) {
                if k.uid == 0 && k.gid == 0 {
                    k.uid = uid;
                    k.gid = gid;
                }
            }
        }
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
                uid: self.owner_uid,
                gid: self.owner_gid,
                perm: KEY_DEFAULT_PERM,
                revoked: false,
                negative: false,
                restricted: false,
                expiry: None,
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
        if let Some(entry) = self.keys.get(&id) {
            if entry.key_type != "keyring" {
                return Err(ENOTDIR);
            }
            Ok(id)
        } else if create {
            Ok(self.create_keyring("_anon"))
        } else {
            Err(ENOKEY)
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
        if key_type.starts_with('.') {
            return Err(EPERM);
        }
        let ring_id = self.resolve_keyring_id(dest_keyring, true)?;
        {
            let ring = self.keys.get(&ring_id).ok_or(ENOKEY)?;
            ring.check_state()?;
            if !ring.has_perm(KEY_POS_WRITE, KEY_USR_WRITE) {
                return Err(EACCES);
            }
            if ring.restricted {
                return Err(EPERM);
            }
        }
        // Update existing key with matching (type, description) inside destination keyring.
        if let Ok(existing_id) = self.search_raw(ring_id, key_type, description) {
            if let Some(entry) = self.keys.get_mut(&existing_id) {
                entry.payload = payload.to_vec();
                entry.revoked = false;
                entry.negative = false;
                entry.expiry = None;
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
                uid: self.owner_uid,
                gid: self.owner_gid,
                perm: KEY_DEFAULT_PERM,
                revoked: false,
                negative: false,
                restricted: false,
                expiry: None,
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
        self.request_key_with_callout(key_type, description, None, dest_keyring)
    }

    pub fn request_key_with_callout(
        &mut self,
        key_type: &str,
        description: &str,
        callout_info: Option<&str>,
        dest_keyring: i32,
    ) -> Result<i32, i32> {
        if key_type.is_empty() || description.is_empty() {
            return Err(EINVAL);
        }
        let mut last_err = ENOKEY;
        for ring in [
            self.thread_keyring,
            self.process_keyring,
            self.session_keyring,
            self.user_keyring,
            self.user_session_keyring,
        ] {
            match self.search(ring, key_type, description) {
                Ok(found) => {
                    if dest_keyring != 0 {
                        if let Ok(dst) = self.resolve_keyring_id(dest_keyring, true) {
                            let _ = self.link(found, dst);
                        }
                    }
                    return Ok(found);
                }
                Err(e) if e == EKEYREVOKED || e == EKEYEXPIRED => {
                    last_err = e;
                }
                Err(_) => {}
            }
        }
        // Linux checks destination keyring WRITE permission even when negatively
        // instantiating (CVE-2017-17807 / request_key04) and creates a negatively
        // instantiated key when `callout_info` is non-NULL and `/sbin/request-key` is absent.
        if callout_info.is_some() {
            let target_spec = if dest_keyring != 0 {
                dest_keyring
            } else {
                match self.default_reqkey_keyring {
                    1 => KEY_SPEC_THREAD_KEYRING,
                    2 => KEY_SPEC_PROCESS_KEYRING,
                    3 => KEY_SPEC_SESSION_KEYRING,
                    4 => KEY_SPEC_USER_KEYRING,
                    5 => KEY_SPEC_USER_SESSION_KEYRING,
                    _ => KEY_SPEC_SESSION_KEYRING,
                }
            };
            let ring_id = self.resolve_keyring_id(target_spec, true)?;
            {
                let ring = self.keys.get(&ring_id).ok_or(ENOKEY)?;
                ring.check_state()?;
                if !ring.has_perm(KEY_POS_WRITE, KEY_USR_WRITE) {
                    return Err(EACCES);
                }
                if ring.restricted {
                    return Err(EPERM);
                }
            }
            let neg_id = self.alloc_serial();
            self.keys.insert(
                neg_id,
                KeyEntry {
                    key_type: key_type.to_string(),
                    description: description.to_string(),
                    payload: Vec::new(),
                    uid: self.owner_uid,
                    gid: self.owner_gid,
                    perm: KEY_DEFAULT_PERM,
                    revoked: false,
                    negative: true,
                    restricted: false,
                    expiry: Some(Instant::now() + Duration::from_secs(60)),
                    links: Vec::new(),
                },
            );
            if let Some(ring) = self.keys.get_mut(&ring_id) {
                ring.links.push(neg_id);
            }
        }
        Err(last_err)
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
            Err(ENOKEY)
        }
    }

    pub fn update(&mut self, serial: i32, payload: &[u8]) -> Result<(), i32> {
        let id = self.resolve_existing_id(serial)?;
        let entry = self.keys.get_mut(&id).ok_or(ENOKEY)?;
        entry.check_state()?;
        if entry.key_type == "keyring" {
            return Err(EOPNOTSUPP);
        }
        if !entry.has_perm(KEY_POS_WRITE, KEY_USR_WRITE) {
            return Err(EACCES);
        }
        entry.payload = payload.to_vec();
        entry.negative = false;
        Ok(())
    }

    pub fn read(&self, serial: i32) -> Result<Vec<u8>, i32> {
        let id = self.resolve_existing_id(serial)?;
        let entry = self.keys.get(&id).ok_or(ENOKEY)?;
        entry.check_state()?;
        if entry.negative {
            return Err(ENOKEY);
        }
        if !entry.has_perm(KEY_POS_READ, KEY_USR_READ) {
            return Err(EACCES);
        }
        if entry.key_type == "keyring" {
            let mut out = Vec::with_capacity(entry.links.len() * 4);
            for &child in &entry.links {
                if self.keys.contains_key(&child) {
                    out.extend_from_slice(&child.to_le_bytes());
                }
            }
            Ok(out)
        } else {
            Ok(entry.payload.clone())
        }
    }

    pub fn describe(&self, serial: i32) -> Result<String, i32> {
        let id = self.resolve_existing_id(serial)?;
        let entry = self.keys.get(&id).ok_or(ENOKEY)?;
        entry.check_state()?;
        if !entry.has_perm(KEY_POS_VIEW, KEY_USR_VIEW) {
            return Err(EACCES);
        }
        Ok(format!(
            "{};{};{};{:08x};{}",
            entry.key_type, entry.uid, entry.gid, entry.perm, entry.description
        ))
    }

    pub fn get_security(&self, serial: i32) -> Result<String, i32> {
        let id = self.resolve_existing_id(serial)?;
        let entry = self.keys.get(&id).ok_or(ENOKEY)?;
        entry.check_state()?;
        // Linux lookup_user_key(KEY_NEED_VIEW) returns -ENOKEY if key lacks View permission
        // unless possessed (matches keyctl17).
        if !entry.has_perm(KEY_POS_VIEW, KEY_USR_VIEW) {
            return Err(ENOKEY);
        }
        Ok(String::new())
    }

    pub fn setperm(&mut self, serial: i32, perm: u32) -> Result<(), i32> {
        if (perm & !KEY_VALID_PERM_MASK) != 0 {
            return Err(EINVAL);
        }
        let id = self.resolve_existing_id(serial)?;
        let entry = self.keys.get_mut(&id).ok_or(ENOKEY)?;
        entry.check_state()?;
        if !entry.has_perm(KEY_POS_SETATTR, KEY_USR_SETATTR) {
            return Err(EACCES);
        }
        entry.perm = perm;
        Ok(())
    }

    pub fn chown(&mut self, serial: i32, uid: u32, gid: u32) -> Result<(), i32> {
        let id = self.resolve_existing_id(serial)?;
        let entry = self.keys.get_mut(&id).ok_or(ENOKEY)?;
        entry.check_state()?;
        if !entry.has_perm(KEY_POS_SETATTR, KEY_USR_SETATTR) {
            return Err(EACCES);
        }
        if uid != u32::MAX {
            if uid != entry.uid && self.owner_uid != 0 {
                return Err(EACCES);
            }
            entry.uid = uid;
        }
        if gid != u32::MAX {
            if gid != entry.gid && self.owner_uid != 0 {
                return Err(EACCES);
            }
            entry.gid = gid;
        }
        Ok(())
    }

    pub fn set_timeout(&mut self, serial: i32, timeout_secs: u32) -> Result<(), i32> {
        let id = self.resolve_existing_id(serial)?;
        let entry = self.keys.get_mut(&id).ok_or(ENOKEY)?;
        entry.check_state()?;
        if !entry.has_perm(KEY_POS_SETATTR, KEY_USR_SETATTR) {
            return Err(EACCES);
        }
        entry.expiry = if timeout_secs == 0 {
            None
        } else {
            Some(Instant::now() + Duration::from_secs(u64::from(timeout_secs)))
        };
        Ok(())
    }

    pub fn set_reqkey_keyring(&mut self, reqkey_defl: i32) -> Result<i32, i32> {
        // -1 = KEY_REQKEY_DEFL_NO_CHANGE
        let prev = self.default_reqkey_keyring;
        if reqkey_defl == -1 {
            return Ok(prev);
        }
        if !(0..=7).contains(&reqkey_defl) {
            return Err(EINVAL);
        }
        self.default_reqkey_keyring = reqkey_defl;
        Ok(prev)
    }

    pub fn restrict_keyring(&mut self, keyring: i32, key_type: Option<&str>) -> Result<(), i32> {
        let ring_id = self.resolve_keyring_id(keyring, false)?;
        let ring = self.keys.get_mut(&ring_id).ok_or(ENOKEY)?;
        ring.check_state()?;
        if !ring.has_perm(KEY_POS_SETATTR, KEY_USR_SETATTR) {
            return Err(EACCES);
        }
        if ring.restricted {
            return Err(EEXIST);
        }
        if let Some(kt) = key_type {
            if kt.is_empty() {
                return Err(EINVAL);
            }
            // Known built-in key types without `lookup_restriction` return ENOENT;
            // unknown key types return ENOKEY (`keyctl24`).
            if matches!(kt, "user" | "logon" | "keyring" | "big_key") {
                return Err(ENOENT);
            }
            return Err(ENOKEY);
        }
        ring.restricted = true;
        Ok(())
    }

    fn keyring_contains_recursive(&self, ring_id: i32, target_id: i32, depth: usize) -> bool {
        if ring_id == target_id {
            return true;
        }
        if depth >= 16 {
            return false;
        }
        let Some(ring) = self.keys.get(&ring_id) else {
            return false;
        };
        if ring.key_type != "keyring" {
            return false;
        }
        for &child in &ring.links {
            if self.keyring_contains_recursive(child, target_id, depth + 1) {
                return true;
            }
        }
        false
    }

    pub fn move_key(
        &mut self,
        key: i32,
        from_keyring: i32,
        to_keyring: i32,
        flags: u32,
    ) -> Result<(), i32> {
        const KEYCTL_MOVE_EXCL: u32 = 0x0000_0001;
        if (flags & !KEYCTL_MOVE_EXCL) != 0 {
            return Err(EINVAL);
        }
        let key_id = self.resolve_existing_id(key)?;
        let from_id = self.resolve_keyring_id(from_keyring, false)?;
        let to_id = self.resolve_keyring_id(to_keyring, false)?;
        let (key_is_ring, kt, kd) = {
            let k = self.keys.get(&key_id).ok_or(ENOKEY)?;
            k.check_state()?;
            if !k.has_perm(KEY_POS_LINK, KEY_USR_LINK) {
                return Err(EACCES);
            }
            (
                k.key_type == "keyring",
                k.key_type.clone(),
                k.description.clone(),
            )
        };
        {
            let from_ring = self.keys.get(&from_id).ok_or(ENOKEY)?;
            from_ring.check_state()?;
            if !from_ring.has_perm(KEY_POS_WRITE, KEY_USR_WRITE) {
                return Err(EACCES);
            }
            if !from_ring.links.contains(&key_id) {
                return Err(ENOENT);
            }
        }
        // Prevent moving a keyring into itself or any descendant keyring (keyctl21).
        if key_is_ring && self.keyring_contains_recursive(key_id, to_id, 0) {
            return Err(hypercage_abi::errno::EDEADLK);
        }
        if from_id == to_id {
            return Ok(());
        }
        let mut replace_ids: Vec<i32> = Vec::new();
        {
            let to_ring = self.keys.get(&to_id).ok_or(ENOKEY)?;
            to_ring.check_state()?;
            if !to_ring.has_perm(KEY_POS_WRITE, KEY_USR_WRITE) {
                return Err(EACCES);
            }
            if to_ring.restricted {
                return Err(EPERM);
            }
            for &cid in &to_ring.links {
                if cid != key_id {
                    if let Some(c) = self.keys.get(&cid) {
                        if c.key_type == kt && c.description == kd {
                            if (flags & KEYCTL_MOVE_EXCL) != 0 {
                                return Err(EEXIST);
                            }
                            replace_ids.push(cid);
                        }
                    }
                }
            }
        }
        if let Some(from_ring) = self.keys.get_mut(&from_id) {
            from_ring.links.retain(|&id| id != key_id);
        }
        if let Some(to_ring) = self.keys.get_mut(&to_id) {
            if !replace_ids.is_empty() {
                to_ring.links.retain(|id| !replace_ids.contains(id));
            }
            if !to_ring.links.contains(&key_id) {
                to_ring.links.push(key_id);
            }
        }
        Ok(())
    }

    pub fn capabilities(&self) -> [u8; 2] {
        // KEYCTL_CAPS0_CAPABILITIES (0x01) | KEYCTL_CAPS0_MOVE (0x20)
        [0x01 | 0x20, 0x00]
    }

    pub fn revoke(&mut self, serial: i32) -> Result<(), i32> {
        let id = self.resolve_existing_id(serial)?;
        let entry = self.keys.get_mut(&id).ok_or(ENOKEY)?;
        if !entry.has_perm(KEY_POS_WRITE | KEY_POS_SETATTR, KEY_USR_WRITE | KEY_USR_SETATTR) {
            return Err(EACCES);
        }
        entry.revoked = true;
        Ok(())
    }

    pub fn invalidate(&mut self, serial: i32) -> Result<(), i32> {
        let id = self.resolve_existing_id(serial)?;
        self.keys.remove(&id).ok_or(ENOKEY)?;
        for entry in self.keys.values_mut() {
            entry.links.retain(|&cid| cid != id);
        }
        Ok(())
    }

    pub fn clear(&mut self, keyring: i32) -> Result<(), i32> {
        let id = self.resolve_keyring_id(keyring, false)?;
        let entry = self.keys.get_mut(&id).ok_or(ENOKEY)?;
        entry.check_state()?;
        if !entry.has_perm(KEY_POS_WRITE, KEY_USR_WRITE) {
            return Err(EACCES);
        }
        entry.links.clear();
        Ok(())
    }

    pub fn link(&mut self, key: i32, keyring: i32) -> Result<(), i32> {
        let key_id = self.resolve_existing_id(key)?;
        {
            let k = self.keys.get(&key_id).ok_or(ENOKEY)?;
            k.check_state()?;
            if !k.has_perm(KEY_POS_LINK, KEY_USR_LINK) {
                return Err(EACCES);
            }
        }
        let ring_id = self.resolve_keyring_id(keyring, false)?;
        let ring = self.keys.get_mut(&ring_id).ok_or(ENOKEY)?;
        ring.check_state()?;
        if !ring.has_perm(KEY_POS_WRITE, KEY_USR_WRITE) {
            return Err(EACCES);
        }
        if ring.restricted {
            return Err(EPERM);
        }
        if !ring.links.contains(&key_id) {
            ring.links.push(key_id);
        }
        Ok(())
    }

    pub fn unlink(&mut self, key: i32, keyring: i32) -> Result<(), i32> {
        let ring_id = self.resolve_keyring_id(keyring, false)?;
        let ring = self.keys.get_mut(&ring_id).ok_or(ENOKEY)?;
        ring.check_state()?;
        if !ring.has_perm(KEY_POS_WRITE, KEY_USR_WRITE) {
            return Err(EACCES);
        }
        let before = ring.links.len();
        ring.links.retain(|&id| id != key);
        if ring.links.len() == before {
            Err(ENOENT)
        } else {
            Ok(())
        }
    }

    fn search_raw(&self, ring_id: i32, key_type: &str, description: &str) -> Result<i32, i32> {
        let ring = self.keys.get(&ring_id).ok_or(ENOKEY)?;
        for &child_id in &ring.links {
            if let Some(child) = self.keys.get(&child_id) {
                if child.key_type == key_type && child.description == description {
                    return Ok(child_id);
                }
            }
        }
        Err(ENOKEY)
    }

    pub fn search(&mut self, keyring: i32, key_type: &str, description: &str) -> Result<i32, i32> {
        let ring_id = self.resolve_keyring_id(keyring, false)?;
        let ring = self.keys.get(&ring_id).ok_or(ENOKEY)?;
        ring.check_state()?;
        if !ring.has_perm(KEY_POS_SEARCH, KEY_USR_SEARCH) {
            return Err(EACCES);
        }
        let mut last_err = ENOKEY;
        for &child_id in &ring.links {
            if let Some(child) = self.keys.get(&child_id) {
                if child.key_type == key_type && child.description == description {
                    if child.revoked {
                        last_err = EKEYREVOKED;
                        continue;
                    }
                    if child.is_expired() {
                        last_err = EKEYEXPIRED;
                        continue;
                    }
                    if child.negative {
                        last_err = ENOKEY;
                        continue;
                    }
                    if !child.has_perm(KEY_POS_SEARCH, KEY_USR_SEARCH) {
                        last_err = EACCES;
                        continue;
                    }
                    return Ok(child_id);
                }
            }
        }
        Err(last_err)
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

        // 3. BPF_PROG_LOAD + ATTACH + TEST_RUN + pure-safe SOCKET_FILTER execution.
        let p_id = bpf.prog_load(1, 8, "cgroup_skb").unwrap();
        bpf.prog_attach(p_id, 42, 0).unwrap();
        let (rc, out) = bpf.prog_test_run(p_id, b"pkt").unwrap();
        assert_eq!(rc, 0);
        assert_eq!(out, b"pkt");

        // Socket filter executing ALU32 zero-extension + map_lookup_elem + STX_MEM
        let arr_id = bpf
            .map_create(BPF_MAP_TYPE_ARRAY, 4, 8, 2, "arr")
            .unwrap();
        let insn = |code: u8, dst: u8, src: u8, off: i16, imm: i32| -> [u8; 8] {
            let mut b = [0u8; 8];
            b[0] = code;
            b[1] = (dst & 0xF) | ((src & 0xF) << 4);
            b[2..4].copy_from_slice(&off.to_le_bytes());
            b[4..8].copy_from_slice(&imm.to_le_bytes());
            b
        };
        let prog = vec![
            // r6 = 1; r6 <<= 32 -> 0x1_0000_0000; r7 = -1; w7 %= w6(0) -> 0xFFFF_FFFF
            insn(0xB7, 6, 0, 0, 1),
            insn(0x67, 6, 0, 0, 32),
            insn(0xB7, 7, 0, 0, -1),
            insn(0x9C, 7, 6, 0, 0),
            // *(u32*)(r10 - 4) = 0 (key = 0)
            insn(0x62, 10, 0, -4, 0),
            // r2 = r10; r2 += -4
            insn(0xBF, 2, 10, 0, 0),
            insn(0x07, 2, 0, 0, -4),
            // r1 = LD_IMM64(map_id)
            insn(0x18, 1, 1, 0, arr_id as i32),
            insn(0x00, 0, 0, 0, 0),
            // r0 = map_lookup_elem(r1, r2)
            insn(0x85, 0, 0, 0, 1),
            // if r0 == 0 goto +1 (exit)
            insn(0x15, 0, 0, 1, 0),
            // *(u64*)(r0 + 0) = r7
            insn(0x7B, 0, 7, 0, 0),
            // r0 = 0; exit
            insn(0xB7, 0, 0, 0, 0),
            insn(0x95, 0, 0, 0, 0),
        ];
        let sf_id = bpf.prog_load_with_insns(1, prog, "sf").unwrap();
        assert_eq!(bpf.run_socket_filter(sf_id, b"hi").unwrap(), 0);
        let got = bpf.map_lookup(arr_id, &0u32.to_le_bytes()).unwrap();
        assert_eq!(u64::from_le_bytes(got.try_into().unwrap()), u64::from(u32::MAX));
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
        assert_eq!(kr.read(key_id), Err(ENOKEY));

        // Negative key instantiation + ENOKEY read
        assert_eq!(
            kr.request_key_with_callout("user", "neg_desc", Some("callout"), KEY_SPEC_PROCESS_KEYRING),
            Err(ENOKEY)
        );
        let raw_ring = kr.read(KEY_SPEC_PROCESS_KEYRING).unwrap();
        assert_eq!(raw_ring.len(), 4);
        let neg_id = i32::from_le_bytes(raw_ring[..4].try_into().unwrap());
        assert_eq!(kr.read(neg_id), Err(ENOKEY));

        // KEYCTL_SETPERM, KEYCTL_SET_REQKEY_KEYRING, KEYCTL_RESTRICT_KEYRING, KEYCTL_MOVE
        let k2 = kr.add_key("user", "k2", b"v2", KEY_SPEC_SESSION_KEYRING).unwrap();
        kr.setperm(k2, 0x3f01_0000).unwrap();
        assert_eq!(kr.set_reqkey_keyring(1).unwrap(), 0);
        assert_eq!(kr.set_reqkey_keyring(-1).unwrap(), 1);
        kr.move_key(k2, KEY_SPEC_SESSION_KEYRING, KEY_SPEC_SESSION_KEYRING, 0).unwrap();

        // KEYCTL_GET_SECURITY without View permission -> ENOKEY (`keyctl17`)
        let k_noview = kr.add_key("user", "nv", b"v", KEY_SPEC_SESSION_KEYRING).unwrap();
        kr.setperm(k_noview, 0x3e00_0000).unwrap();
        assert_eq!(kr.get_security(k_noview), Err(ENOKEY));

        // KEYCTL_MOVE replaces matching (type, desc) without KEYCTL_MOVE_EXCL (`keyctl20`)
        let r_a = kr.add_key("keyring", "ring_a", &[], KEY_SPEC_SESSION_KEYRING).unwrap();
        let r_b = kr.add_key("keyring", "ring_b", &[], KEY_SPEC_SESSION_KEYRING).unwrap();
        let ka = kr.add_key("user", "dup", b"a", r_a).unwrap();
        let _kb = kr.add_key("user", "dup", b"b", r_b).unwrap();
        assert_eq!(kr.move_key(ka, r_a, r_b, 1), Err(EEXIST));
        kr.move_key(ka, r_a, r_b, 0).unwrap();
        assert_eq!(kr.search(r_b, "user", "dup"), Ok(ka));

        // KEYCTL_MOVE keyring into itself -> EDEADLK (`keyctl21`)
        let r_self = kr.add_key("keyring", "r_self", &[], r_a).unwrap();
        assert_eq!(
            kr.move_key(r_self, r_a, r_self, 0),
            Err(hypercage_abi::errno::EDEADLK)
        );

        // KEYCTL_RESTRICT_KEYRING reject-all (`keyctl22` / `keyctl24`)
        assert_eq!(kr.restrict_keyring(r_a, Some("unknown_type")), Err(ENOKEY));
        assert_eq!(kr.restrict_keyring(r_a, Some("user")), Err(ENOENT));
        kr.restrict_keyring(KEY_SPEC_SESSION_KEYRING, None).unwrap();
        assert_eq!(kr.restrict_keyring(KEY_SPEC_SESSION_KEYRING, None), Err(EEXIST));
        assert_eq!(kr.add_key("user", "k3", b"v3", KEY_SPEC_SESSION_KEYRING), Err(EPERM));

        // request_key into read-only keyring -> EACCES (`request_key04`)
        let r_ro = kr.add_key("keyring", "r_ro", &[], r_b).unwrap();
        kr.setperm(r_ro, 0x0b00_0000).unwrap(); // VIEW|READ|SEARCH, no WRITE
        assert_eq!(
            kr.request_key_with_callout("user", "missing", Some("info"), r_ro),
            Err(EACCES)
        );
    }
}
