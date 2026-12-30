//! Pure-safe (`#![forbid(unsafe_code)]`) Linux classic-BPF (`cBPF`) guest seccomp
//! filter validator, evaluator, and multi-thread `SECCOMP_FILTER_FLAG_TSYNC` store.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use hypercage_abi::errno::{EFAULT, EINVAL};
use hypercage_abi::memory::GuestMemory;
use hypercage_abi::syscall::{
    AUDIT_ARCH_AARCH64, AUDIT_ARCH_X86_64, SECCOMP_RET_ACTION_FULL, SECCOMP_RET_ALLOW,
    SECCOMP_RET_ERRNO, SECCOMP_RET_KILL_PROCESS, SECCOMP_RET_KILL_THREAD, SECCOMP_RET_LOG,
    SECCOMP_RET_TRACE, SECCOMP_RET_TRAP,
};

pub const BPF_MAXINSNS: usize = 4096;
/// Linux `MAX_INSNS_PER_PATH` cumulative filter instruction cap across stacked filters.
pub const MAX_INSNS_PER_PATH: usize = 32_768;
const SECCOMP_DATA_LEN: u32 = 64;

// BPF instruction classes (code & 0x07)
const BPF_LD: u16 = 0x00;
const BPF_LDX: u16 = 0x01;
const BPF_ST: u16 = 0x02;
const BPF_STX: u16 = 0x03;
const BPF_ALU: u16 = 0x04;
const BPF_JMP: u16 = 0x05;
const BPF_RET: u16 = 0x06;
const BPF_MISC: u16 = 0x07;

// Size & mode masks
const BPF_SIZE_MASK: u16 = 0x18;
const BPF_W: u16 = 0x00;
const BPF_H: u16 = 0x08;
const BPF_B: u16 = 0x10;
const BPF_MODE_MASK: u16 = 0xE0;
const BPF_IMM: u16 = 0x00;
const BPF_ABS: u16 = 0x20;
const BPF_IND: u16 = 0x40;
const BPF_MEM: u16 = 0x60;
const BPF_LEN: u16 = 0x80;
const BPF_MSH: u16 = 0xA0;

// ALU/JMP op & source masks
const BPF_OP_MASK: u16 = 0xF0;
const BPF_SRC_MASK: u16 = 0x08;
const BPF_K: u16 = 0x00;
const BPF_X: u16 = 0x08;

const BPF_ADD: u16 = 0x00;
const BPF_SUB: u16 = 0x10;
const BPF_MUL: u16 = 0x20;
const BPF_DIV: u16 = 0x30;
const BPF_OR: u16 = 0x40;
const BPF_AND: u16 = 0x50;
const BPF_LSH: u16 = 0x60;
const BPF_RSH: u16 = 0x70;
const BPF_NEG: u16 = 0x80;
const BPF_MOD: u16 = 0x90;
const BPF_XOR: u16 = 0xA0;

const BPF_JA: u16 = 0x00;
const BPF_JEQ: u16 = 0x10;
const BPF_JGT: u16 = 0x20;
const BPF_JGE: u16 = 0x30;
const BPF_JSET: u16 = 0x40;

const BPF_RVAL_MASK: u16 = 0x18;
const BPF_A: u16 = 0x10;

const BPF_MISCOP_MASK: u16 = 0xF8;
const BPF_TAX: u16 = 0x00;
const BPF_TXA: u16 = 0x80;

/// Single 8-byte Linux `struct sock_filter` classic-BPF instruction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SockFilterInsn {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

impl SockFilterInsn {
    pub const SIZE: usize = 8;

    pub fn from_bytes(raw: &[u8; 8]) -> Self {
        Self {
            code: u16::from_le_bytes([raw[0], raw[1]]),
            jt: raw[2],
            jf: raw[3],
            k: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
        }
    }
}

/// 64-byte Linux `struct seccomp_data` passed to classic-BPF seccomp filters.
#[derive(Debug, Clone, Copy)]
pub struct SeccompData {
    bytes: [u8; 64],
}

impl SeccompData {
    pub fn new(nr: u64, ip: u64, args: [u64; 6]) -> Self {
        Self::new_for_arch(nr, AUDIT_ARCH_X86_64, ip, args)
    }

    pub fn new_for_arch(nr: u64, audit_arch: u32, ip: u64, args: [u64; 6]) -> Self {
        let mut bytes = [0u8; 64];
        bytes[0..4].copy_from_slice(&(nr as i32).to_le_bytes());
        bytes[4..8].copy_from_slice(&audit_arch.to_le_bytes());
        bytes[8..16].copy_from_slice(&ip.to_le_bytes());
        for (i, a) in args.iter().enumerate() {
            let off = 16 + i * 8;
            bytes[off..off + 8].copy_from_slice(&a.to_le_bytes());
        }
        Self { bytes }
    }

    #[inline]
    pub const fn audit_arch_for(arch: hypercage_abi::hypervisor::Arch) -> u32 {
        match arch {
            hypercage_abi::hypervisor::Arch::X86_64 => AUDIT_ARCH_X86_64,
            hypercage_abi::hypervisor::Arch::Aarch64 => AUDIT_ARCH_AARCH64,
        }
    }

    #[inline]
    fn load_u32(&self, offset: u32) -> Option<u32> {
        if (offset & 3) != 0 || offset as usize + 4 > self.bytes.len() {
            return None;
        }
        let o = offset as usize;
        Some(u32::from_le_bytes([
            self.bytes[o],
            self.bytes[o + 1],
            self.bytes[o + 2],
            self.bytes[o + 3],
        ]))
    }
}

/// Validated classic-BPF seccomp filter program.
#[derive(Debug, Clone)]
pub struct GuestSeccompProgram {
    insns: Vec<SockFilterInsn>,
}

impl GuestSeccompProgram {
    /// Read a guest `struct sock_fprog` (`u16 len`, pad, `*const sock_filter`) and
    /// validate its classic-BPF instruction stream per Linux `seccomp_check_filter`.
    pub fn read_from_guest<M: GuestMemory>(mem: &M, fprog_ptr: u64) -> Result<Self, i32> {
        if fprog_ptr == 0 {
            return Err(EFAULT);
        }
        let mut raw_fprog = [0u8; 16];
        mem.read_bytes(fprog_ptr, &mut raw_fprog)
            .map_err(|_| EFAULT)?;
        let len = u16::from_le_bytes([raw_fprog[0], raw_fprog[1]]) as usize;
        let filter_ptr = u64::from_le_bytes(raw_fprog[8..16].try_into().unwrap());
        if len == 0 || len > BPF_MAXINSNS {
            return Err(EINVAL);
        }
        if filter_ptr == 0 {
            return Err(EFAULT);
        }
        let mut raw = vec![0u8; len * SockFilterInsn::SIZE];
        mem.read_bytes(filter_ptr, &mut raw).map_err(|_| EFAULT)?;
        let mut insns = Vec::with_capacity(len);
        for chunk in raw.chunks_exact(SockFilterInsn::SIZE) {
            insns.push(SockFilterInsn::from_bytes(chunk.try_into().unwrap()));
        }
        Self::validate(insns)
    }

    /// Validate a classic-BPF filter instruction slice (bounded forward jumps, valid
    /// memory/seccomp_data offsets, terminating `BPF_RET`, no divide-by-zero constant).
    pub fn validate(insns: Vec<SockFilterInsn>) -> Result<Self, i32> {
        let n = insns.len();
        if n == 0 || n > BPF_MAXINSNS {
            return Err(EINVAL);
        }
        for (pc, insn) in insns.iter().enumerate() {
            // Classic BPF opcodes live strictly in bits 0..8; reject any stray upper bits.
            if (insn.code & 0xFF00) != 0 {
                return Err(EINVAL);
            }
            let class = insn.code & 0x07;
            match class {
                BPF_LD => {
                    let size = insn.code & BPF_SIZE_MASK;
                    let mode = insn.code & BPF_MODE_MASK;
                    match (mode, size) {
                        (BPF_ABS, BPF_W) => {
                            if (insn.k & 3) != 0 || insn.k >= SECCOMP_DATA_LEN {
                                return Err(EINVAL);
                            }
                        }
                        (BPF_IMM, BPF_W) | (BPF_LEN, BPF_W) => {}
                        (BPF_MEM, BPF_W) => {
                            if insn.k >= 16 {
                                return Err(EINVAL);
                            }
                        }
                        _ => return Err(EINVAL),
                    }
                }
                BPF_LDX => {
                    let size = insn.code & BPF_SIZE_MASK;
                    let mode = insn.code & BPF_MODE_MASK;
                    match (mode, size) {
                        (BPF_IMM, BPF_W) | (BPF_LEN, BPF_W) => {}
                        (BPF_MEM, BPF_W) => {
                            if insn.k >= 16 {
                                return Err(EINVAL);
                            }
                        }
                        _ => return Err(EINVAL),
                    }
                }
                BPF_ST | BPF_STX => {
                    if insn.code != class || insn.k >= 16 {
                        return Err(EINVAL);
                    }
                }
                BPF_ALU => {
                    let op = insn.code & BPF_OP_MASK;
                    let src = insn.code & BPF_SRC_MASK;
                    match op {
                        BPF_ADD | BPF_SUB | BPF_MUL | BPF_OR | BPF_AND | BPF_XOR => {}
                        BPF_LSH | BPF_RSH => {
                            if src == BPF_K && insn.k >= 32 {
                                return Err(EINVAL);
                            }
                        }
                        BPF_DIV | BPF_MOD => {
                            if src == BPF_K && insn.k == 0 {
                                return Err(EINVAL);
                            }
                        }
                        BPF_NEG => {
                            if src != BPF_K {
                                return Err(EINVAL);
                            }
                        }
                        _ => return Err(EINVAL),
                    }
                }
                BPF_JMP => {
                    let op = insn.code & BPF_OP_MASK;
                    let src = insn.code & BPF_SRC_MASK;
                    match op {
                        BPF_JA => {
                            if src != BPF_K {
                                return Err(EINVAL);
                            }
                            if pc.checked_add(1).and_then(|p| p.checked_add(insn.k as usize))
                                .is_none_or(|dst| dst >= n)
                            {
                                return Err(EINVAL);
                            }
                        }
                        BPF_JEQ | BPF_JGT | BPF_JGE | BPF_JSET => {
                            let t = pc + 1 + usize::from(insn.jt);
                            let f = pc + 1 + usize::from(insn.jf);
                            if t >= n || f >= n {
                                return Err(EINVAL);
                            }
                        }
                        _ => return Err(EINVAL),
                    }
                }
                BPF_RET => {
                    let rval = insn.code & BPF_RVAL_MASK;
                    if (insn.code & !(0x07 | BPF_RVAL_MASK)) != 0
                        || (rval != BPF_K && rval != BPF_A)
                    {
                        return Err(EINVAL);
                    }
                }
                BPF_MISC => {
                    let op = insn.code & BPF_MISCOP_MASK;
                    if op != BPF_TAX && op != BPF_TXA {
                        return Err(EINVAL);
                    }
                }
                _ => return Err(EINVAL),
            }
        }
        // Final instruction must be a return.
        if (insns[n - 1].code & 0x07) != BPF_RET {
            return Err(EINVAL);
        }
        Ok(Self { insns })
    }

    /// Execute this validated classic-BPF program over `data`, returning a `SECCOMP_RET_*` action.
    pub fn evaluate(&self, data: &SeccompData) -> u32 {
        let mut a: u32 = 0;
        let mut x: u32 = 0;
        let mut mem = [0u32; 16];
        let mut pc = 0usize;

        while pc < self.insns.len() {
            let insn = self.insns[pc];
            let class = insn.code & 0x07;
            match class {
                BPF_LD => match insn.code & BPF_MODE_MASK {
                    BPF_ABS => a = data.load_u32(insn.k).unwrap_or(0),
                    BPF_IMM => a = insn.k,
                    BPF_LEN => a = SECCOMP_DATA_LEN,
                    BPF_MEM => a = mem[insn.k as usize],
                    _ => return SECCOMP_RET_KILL_PROCESS,
                },
                BPF_LDX => match insn.code & BPF_MODE_MASK {
                    BPF_IMM => x = insn.k,
                    BPF_LEN => x = SECCOMP_DATA_LEN,
                    BPF_MEM => x = mem[insn.k as usize],
                    _ => return SECCOMP_RET_KILL_PROCESS,
                },
                BPF_ST => mem[insn.k as usize] = a,
                BPF_STX => mem[insn.k as usize] = x,
                BPF_ALU => {
                    let operand = if (insn.code & BPF_SRC_MASK) == BPF_X {
                        x
                    } else {
                        insn.k
                    };
                    match insn.code & BPF_OP_MASK {
                        BPF_ADD => a = a.wrapping_add(operand),
                        BPF_SUB => a = a.wrapping_sub(operand),
                        BPF_MUL => a = a.wrapping_mul(operand),
                        BPF_DIV => {
                            if operand == 0 {
                                return SECCOMP_RET_KILL_PROCESS;
                            }
                            a /= operand;
                        }
                        BPF_MOD => {
                            if operand == 0 {
                                return SECCOMP_RET_KILL_PROCESS;
                            }
                            a %= operand;
                        }
                        BPF_OR => a |= operand,
                        BPF_AND => a &= operand,
                        BPF_LSH => a = a.wrapping_shl(operand),
                        BPF_RSH => a = a.wrapping_shr(operand),
                        BPF_XOR => a ^= operand,
                        BPF_NEG => a = (a as i32).wrapping_neg() as u32,
                        _ => return SECCOMP_RET_KILL_PROCESS,
                    }
                }
                BPF_JMP => {
                    let op = insn.code & BPF_OP_MASK;
                    if op == BPF_JA {
                        pc += 1 + insn.k as usize;
                        continue;
                    }
                    let operand = if (insn.code & BPF_SRC_MASK) == BPF_X {
                        x
                    } else {
                        insn.k
                    };
                    let cond = match op {
                        BPF_JEQ => a == operand,
                        BPF_JGT => a > operand,
                        BPF_JGE => a >= operand,
                        BPF_JSET => (a & operand) != 0,
                        _ => false,
                    };
                    pc += 1 + usize::from(if cond { insn.jt } else { insn.jf });
                    continue;
                }
                BPF_RET => {
                    return if (insn.code & BPF_RVAL_MASK) == BPF_A {
                        a
                    } else {
                        insn.k
                    };
                }
                BPF_MISC => match insn.code & BPF_MISCOP_MASK {
                    BPF_TAX => x = a,
                    BPF_TXA => a = x,
                    _ => return SECCOMP_RET_KILL_PROCESS,
                },
                _ => return SECCOMP_RET_KILL_PROCESS,
            }
            pc += 1;
        }
        SECCOMP_RET_KILL_PROCESS
    }
}

/// Thread-group-wide registry of guest seccomp filters supporting per-thread monotonic
/// stacking, `fork()`/`clone(CLONE_THREAD)` inheritance, `execve()` preservation, and
/// `SECCOMP_FILTER_FLAG_TSYNC` synchronization across all sibling threads.
#[derive(Debug, Default)]
pub struct SharedSeccompState {
    any_active: AtomicBool,
    threads: Mutex<BTreeMap<u32, ThreadSeccompEntry>>,
}

#[derive(Debug, Default, Clone)]
struct ThreadSeccompEntry {
    mode: u32,
    filter_count: usize,
    programs: Vec<Arc<GuestSeccompProgram>>,
}

impl SharedSeccompState {
    pub fn new(main_tid: u32) -> Arc<Self> {
        let mut map = BTreeMap::new();
        map.insert(main_tid, ThreadSeccompEntry::default());
        Arc::new(Self {
            any_active: AtomicBool::new(false),
            threads: Mutex::new(map),
        })
    }

    /// Hold the internal threads table mutex across host `fork()` so no sibling
    /// thread can leave `SharedSeccompState::threads` locked in the child.
    pub fn with_locked<R>(&self, f: impl FnOnce() -> R) -> R {
        let _guard = self.threads.lock().unwrap();
        f()
    }

    pub fn register_child_thread(&self, parent_tid: u32, child_tid: u32) {
        let mut map = self.threads.lock().unwrap();
        let cloned = map.get(&parent_tid).cloned().unwrap_or_default();
        if cloned.mode != 0 {
            self.any_active.store(true, Ordering::Release);
        }
        map.insert(child_tid, cloned);
    }

    pub fn unregister_thread(&self, tid: u32) {
        self.threads.lock().unwrap().remove(&tid);
    }

    /// Create an independent child `SharedSeccompState` inheriting the calling thread's
    /// stacked filters across `fork()`.
    pub fn fork_for_child(&self, calling_tid: u32, child_tid: u32) -> Arc<Self> {
        let entry = self
            .threads
            .lock()
            .unwrap()
            .get(&calling_tid)
            .cloned()
            .unwrap_or_default();
        let active = entry.mode != 0;
        let mut map = BTreeMap::new();
        map.insert(child_tid, entry);
        Arc::new(Self {
            any_active: AtomicBool::new(active),
            threads: Mutex::new(map),
        })
    }

    #[inline]
    pub fn mode_for(&self, tid: u32) -> u32 {
        if !self.any_active.load(Ordering::Acquire) {
            return 0;
        }
        self.threads
            .lock()
            .unwrap()
            .get(&tid)
            .map_or(0, |e| e.mode)
    }

    pub fn filter_count_for(&self, tid: u32) -> usize {
        if !self.any_active.load(Ordering::Acquire) {
            return 0;
        }
        self.threads
            .lock()
            .unwrap()
            .get(&tid)
            .map_or(0, |e| e.filter_count)
    }

    pub fn set_strict(&self, tid: u32) {
        let mut map = self.threads.lock().unwrap();
        let entry = map.entry(tid).or_default();
        entry.mode = hypercage_abi::syscall::SECCOMP_MODE_STRICT as u32;
        entry.filter_count += 1;
        self.any_active.store(true, Ordering::Release);
    }

    /// Push a filter onto `tid` (and synchronize all live sibling threads if `tsync` is true).
    ///
    /// Enforces Linux's cumulative `MAX_INSNS_PER_PATH` (32,768) instruction budget
    /// (returning `Err(0)` to indicate `-ENOMEM`) and ancestor-chain compatibility on `tsync`
    /// (returning `Err(divergent_tid)` when a sibling holds a non-prefix chain).
    pub fn push_filter(
        &self,
        tid: u32,
        prog: Option<Arc<GuestSeccompProgram>>,
        tsync: bool,
    ) -> Result<(), u32> {
        let mut map = self.threads.lock().unwrap();
        let caller_old = map.get(&tid).cloned().unwrap_or_default();
        if let Some(ref new_prog) = prog {
            let mut total_insns: usize = caller_old
                .programs
                .iter()
                .map(|p| p.insns.len().saturating_add(4))
                .sum();
            total_insns = total_insns.saturating_add(new_prog.insns.len().saturating_add(4));
            if total_insns > MAX_INSNS_PER_PATH {
                return Err(0);
            }
        }
        if tsync {
            for (&other_tid, other_entry) in map.iter() {
                if other_tid == tid {
                    continue;
                }
                let is_ancestor = other_entry.programs.len() <= caller_old.programs.len()
                    && other_entry
                        .programs
                        .iter()
                        .zip(caller_old.programs.iter())
                        .all(|(a, b)| Arc::ptr_eq(a, b));
                if !is_ancestor {
                    return Err(other_tid);
                }
            }
        }
        let updated = {
            let entry = map.entry(tid).or_default();
            entry.mode = hypercage_abi::syscall::SECCOMP_MODE_FILTER as u32;
            entry.filter_count += 1;
            if let Some(p) = prog {
                entry.programs.push(p);
            }
            entry.clone()
        };
        if tsync {
            for (&other_tid, other_entry) in map.iter_mut() {
                if other_tid != tid {
                    *other_entry = updated.clone();
                }
            }
        }
        self.any_active.store(true, Ordering::Release);
        Ok(())
    }

    /// Evaluate all stacked filters for `tid` in reverse (newest-to-oldest) order,
    /// returning the strictest `SECCOMP_RET_*` action (unknown actions fail closed
    /// to `SECCOMP_RET_KILL_PROCESS`).
    pub fn evaluate(&self, tid: u32, data: &SeccompData) -> u32 {
        let progs: Vec<Arc<GuestSeccompProgram>> = {
            let map = self.threads.lock().unwrap();
            let Some(entry) = map.get(&tid) else {
                return SECCOMP_RET_ALLOW;
            };
            if entry.programs.is_empty() {
                return SECCOMP_RET_ALLOW;
            }
            entry.programs.clone()
        };
        let mut best = SECCOMP_RET_ALLOW;
        let mut best_prio = action_precedence(SECCOMP_RET_ALLOW);
        for prog in progs.iter().rev() {
            let raw = prog.evaluate(data);
            let ret = normalize_seccomp_action(raw);
            let prio = action_precedence(ret);
            if prio < best_prio {
                best = ret;
                best_prio = prio;
            }
        }
        best
    }
}

/// Normalize any unknown `SECCOMP_RET_*` action fail-closed to `SECCOMP_RET_KILL_PROCESS`.
#[inline]
const fn normalize_seccomp_action(ret: u32) -> u32 {
    match ret & SECCOMP_RET_ACTION_FULL {
        SECCOMP_RET_KILL_PROCESS
        | SECCOMP_RET_KILL_THREAD
        | SECCOMP_RET_TRAP
        | SECCOMP_RET_ERRNO
        | SECCOMP_RET_TRACE
        | SECCOMP_RET_LOG
        | SECCOMP_RET_ALLOW => ret,
        _ => SECCOMP_RET_KILL_PROCESS,
    }
}

/// Linux seccomp return-value precedence (lower value = strictly higher priority).
const fn action_precedence(ret: u32) -> u8 {
    match ret & SECCOMP_RET_ACTION_FULL {
        SECCOMP_RET_KILL_PROCESS => 0,
        SECCOMP_RET_KILL_THREAD => 1,
        SECCOMP_RET_TRAP => 2,
        SECCOMP_RET_ERRNO => 3,
        SECCOMP_RET_TRACE => 4,
        SECCOMP_RET_LOG => 5,
        SECCOMP_RET_ALLOW => 6,
        _ => 0,
    }
}

/// True if `action` is supported by `SECCOMP_GET_ACTION_AVAIL`.
pub const fn is_action_available(action: u32) -> bool {
    matches!(
        action,
        SECCOMP_RET_KILL_PROCESS
            | SECCOMP_RET_KILL_THREAD
            | SECCOMP_RET_TRAP
            | SECCOMP_RET_ERRNO
            | SECCOMP_RET_LOG
            | SECCOMP_RET_ALLOW
    )
}

/// Validated classic-BPF (`SO_ATTACH_FILTER`) socket filter program (`struct sock_fprog`).
#[derive(Debug, Clone)]
pub struct GuestSocketFilter {
    insns: Vec<SockFilterInsn>,
}

impl GuestSocketFilter {
    /// Read a guest `struct sock_fprog` (`u16 len`, pad, `*const sock_filter`) and validate it.
    pub fn read_from_guest<M: GuestMemory>(mem: &M, fprog_ptr: u64) -> Result<Self, i32> {
        if fprog_ptr == 0 {
            return Err(EFAULT);
        }
        let mut raw_fprog = [0u8; 16];
        mem.read_bytes(fprog_ptr, &mut raw_fprog)
            .map_err(|_| EFAULT)?;
        let len = u16::from_le_bytes([raw_fprog[0], raw_fprog[1]]) as usize;
        let filter_ptr = u64::from_le_bytes(raw_fprog[8..16].try_into().unwrap());
        if len == 0 || len > BPF_MAXINSNS {
            return Err(EINVAL);
        }
        if filter_ptr == 0 {
            return Err(EFAULT);
        }
        let mut raw = vec![0u8; len * SockFilterInsn::SIZE];
        mem.read_bytes(filter_ptr, &mut raw).map_err(|_| EFAULT)?;
        let mut insns = Vec::with_capacity(len);
        for chunk in raw.chunks_exact(SockFilterInsn::SIZE) {
            insns.push(SockFilterInsn::from_bytes(chunk.try_into().unwrap()));
        }
        Self::validate(insns)
    }

    pub fn validate(insns: Vec<SockFilterInsn>) -> Result<Self, i32> {
        let n = insns.len();
        if n == 0 || n > BPF_MAXINSNS {
            return Err(EINVAL);
        }
        for (pc, insn) in insns.iter().enumerate() {
            let class = insn.code & 0x07;
            match class {
                BPF_LD => {
                    let size = insn.code & BPF_SIZE_MASK;
                    let mode = insn.code & BPF_MODE_MASK;
                    match (mode, size) {
                        (BPF_ABS | BPF_IND, BPF_W | BPF_H | BPF_B)
                        | (BPF_IMM | BPF_LEN, BPF_W) => {}
                        (BPF_MEM, BPF_W) if insn.k < 16 => {}
                        _ => return Err(EINVAL),
                    }
                }
                BPF_LDX => {
                    let size = insn.code & BPF_SIZE_MASK;
                    let mode = insn.code & BPF_MODE_MASK;
                    match (mode, size) {
                        (BPF_IMM | BPF_LEN, BPF_W) | (BPF_MSH, BPF_B) => {}
                        (BPF_MEM, BPF_W) if insn.k < 16 => {}
                        _ => return Err(EINVAL),
                    }
                }
                BPF_ST | BPF_STX => {
                    if insn.code != class || insn.k >= 16 {
                        return Err(EINVAL);
                    }
                }
                BPF_ALU => {
                    let op = insn.code & BPF_OP_MASK;
                    let src = insn.code & BPF_SRC_MASK;
                    match op {
                        BPF_ADD | BPF_SUB | BPF_MUL | BPF_OR | BPF_AND | BPF_LSH | BPF_RSH
                        | BPF_XOR => {}
                        BPF_DIV | BPF_MOD => {
                            if src == BPF_K && insn.k == 0 {
                                return Err(EINVAL);
                            }
                        }
                        BPF_NEG if src == BPF_K => {}
                        _ => return Err(EINVAL),
                    }
                }
                BPF_JMP => {
                    let op = insn.code & BPF_OP_MASK;
                    match op {
                        BPF_JA => {
                            if pc
                                .checked_add(1)
                                .and_then(|p| p.checked_add(insn.k as usize))
                                .is_none_or(|dst| dst >= n)
                            {
                                return Err(EINVAL);
                            }
                        }
                        BPF_JEQ | BPF_JGT | BPF_JGE | BPF_JSET => {
                            let t = pc + 1 + usize::from(insn.jt);
                            let f = pc + 1 + usize::from(insn.jf);
                            if t >= n || f >= n {
                                return Err(EINVAL);
                            }
                        }
                        _ => return Err(EINVAL),
                    }
                }
                BPF_RET => {
                    let rval = insn.code & BPF_RVAL_MASK;
                    if rval != BPF_K && rval != BPF_A {
                        return Err(EINVAL);
                    }
                }
                BPF_MISC => {
                    let op = insn.code & BPF_MISCOP_MASK;
                    if op != BPF_TAX && op != BPF_TXA {
                        return Err(EINVAL);
                    }
                }
                _ => return Err(EINVAL),
            }
        }
        if (insns[n - 1].code & 0x07) != BPF_RET {
            return Err(EINVAL);
        }
        Ok(Self { insns })
    }

    /// Evaluate the classic-BPF socket filter against packet `pkt`, returning the number
    /// of bytes to keep (`0` = drop packet).
    pub fn evaluate(&self, pkt: &[u8]) -> u32 {
        let mut a: u32 = 0;
        let mut x: u32 = 0;
        let mut mem = [0u32; 16];
        let mut pc = 0usize;
        while pc < self.insns.len() {
            let insn = self.insns[pc];
            let class = insn.code & 0x07;
            pc += 1;
            match class {
                BPF_LD => {
                    let size = insn.code & BPF_SIZE_MASK;
                    let mode = insn.code & BPF_MODE_MASK;
                    match mode {
                        BPF_IMM => a = insn.k,
                        BPF_LEN => a = pkt.len() as u32,
                        BPF_MEM => a = mem[insn.k as usize],
                        BPF_ABS | BPF_IND => {
                            let off = if mode == BPF_IND {
                                match x.checked_add(insn.k) {
                                    Some(o) => o as usize,
                                    None => return 0,
                                }
                            } else {
                                insn.k as usize
                            };
                            match size {
                                BPF_W => {
                                    if off + 4 > pkt.len() {
                                        return 0;
                                    }
                                    a = u32::from_be_bytes([
                                        pkt[off],
                                        pkt[off + 1],
                                        pkt[off + 2],
                                        pkt[off + 3],
                                    ]);
                                }
                                BPF_H => {
                                    if off + 2 > pkt.len() {
                                        return 0;
                                    }
                                    a = u32::from(u16::from_be_bytes([pkt[off], pkt[off + 1]]));
                                }
                                BPF_B => {
                                    if off >= pkt.len() {
                                        return 0;
                                    }
                                    a = u32::from(pkt[off]);
                                }
                                _ => return 0,
                            }
                        }
                        _ => return 0,
                    }
                }
                BPF_LDX => {
                    let mode = insn.code & BPF_MODE_MASK;
                    match mode {
                        BPF_IMM => x = insn.k,
                        BPF_LEN => x = pkt.len() as u32,
                        BPF_MEM => x = mem[insn.k as usize],
                        BPF_MSH => {
                            let off = insn.k as usize;
                            if off >= pkt.len() {
                                return 0;
                            }
                            x = u32::from(pkt[off] & 0x0F) << 2;
                        }
                        _ => return 0,
                    }
                }
                BPF_ST => mem[insn.k as usize] = a,
                BPF_STX => mem[insn.k as usize] = x,
                BPF_ALU => {
                    let op = insn.code & BPF_OP_MASK;
                    let val = if (insn.code & BPF_SRC_MASK) == BPF_X {
                        x
                    } else {
                        insn.k
                    };
                    match op {
                        BPF_ADD => a = a.wrapping_add(val),
                        BPF_SUB => a = a.wrapping_sub(val),
                        BPF_MUL => a = a.wrapping_mul(val),
                        BPF_DIV => {
                            if val == 0 {
                                return 0;
                            }
                            a /= val;
                        }
                        BPF_MOD => {
                            if val == 0 {
                                return 0;
                            }
                            a %= val;
                        }
                        BPF_OR => a |= val,
                        BPF_AND => a &= val,
                        BPF_LSH => a = a.wrapping_shl(val & 31),
                        BPF_RSH => a = a.wrapping_shr(val & 31),
                        BPF_NEG => a = (a as i32).wrapping_neg() as u32,
                        BPF_XOR => a ^= val,
                        _ => return 0,
                    }
                }
                BPF_JMP => {
                    let op = insn.code & BPF_OP_MASK;
                    if op == BPF_JA {
                        pc += insn.k as usize;
                    } else {
                        let val = if (insn.code & BPF_SRC_MASK) == BPF_X {
                            x
                        } else {
                            insn.k
                        };
                        let cond = match op {
                            BPF_JEQ => a == val,
                            BPF_JGT => a > val,
                            BPF_JGE => a >= val,
                            BPF_JSET => (a & val) != 0,
                            _ => false,
                        };
                        pc += usize::from(if cond { insn.jt } else { insn.jf });
                    }
                }
                BPF_RET => {
                    return if (insn.code & BPF_RVAL_MASK) == BPF_A {
                        a
                    } else {
                        insn.k
                    };
                }
                BPF_MISC => {
                    if (insn.code & BPF_MISCOP_MASK) == BPF_TAX {
                        x = a;
                    } else {
                        a = x;
                    }
                }
                _ => return 0,
            }
        }
        0
    }
}

#[cfg(test)]
mod socket_filter_tests {
    use super::*;

    #[test]
    fn cbpf_socket_filter_accepts_drops_and_truncates() {
        // Accept packets whose first byte is b'A' (0x41), truncating to 4 bytes; drop others.
        let insns = vec![
            SockFilterInsn { code: BPF_LD | BPF_B | BPF_ABS, jt: 0, jf: 0, k: 0 },
            SockFilterInsn { code: BPF_JMP | BPF_JEQ | BPF_K, jt: 0, jf: 1, k: u32::from(b'A') },
            SockFilterInsn { code: BPF_RET | BPF_K, jt: 0, jf: 0, k: 4 },
            SockFilterInsn { code: BPF_RET | BPF_K, jt: 0, jf: 0, k: 0 },
        ];
        let prog = GuestSocketFilter::validate(insns).unwrap();
        assert_eq!(prog.evaluate(b"ABCDEF"), 4);
        assert_eq!(prog.evaluate(b"BCDEF"), 0);
        assert_eq!(prog.evaluate(b""), 0);
    }
}
