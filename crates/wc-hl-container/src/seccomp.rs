//! Restricted classic BPF validator, evaluator, and filter stack for Linux
//! seccomp-BPF (`PR_SET_SECCOMP` / `seccomp(2)`).
//!
//! Matches the Linux `struct sock_filter` (8 bytes) and `struct seccomp_data`
//! (64 bytes) ABI and both reachable-path and linear-order scratch-memory
//! initialization rules enforced by Linux `seccomp_check_filter`.

use std::sync::Arc;

pub const SECCOMP_MAX_INSNS: usize = 4096;
pub const SECCOMP_MAX_PATH: usize = 32768;

pub const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
pub const SECCOMP_RET_KILL_THREAD: u32 = 0x0000_0000;
pub const SECCOMP_RET_TRAP: u32 = 0x0003_0000;
pub const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
pub const SECCOMP_RET_USER_NOTIF: u32 = 0x7fc0_0000;
pub const SECCOMP_RET_TRACE: u32 = 0x7ff0_0000;
pub const SECCOMP_RET_LOG: u32 = 0x7ffc_0000;
pub const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
pub const SECCOMP_RET_ACTION_FULL: u32 = 0xffff_0000;
pub const SECCOMP_RET_DATA: u32 = 0x0000_ffff;

pub const SECCOMP_SET_MODE_STRICT: u32 = 0;
pub const SECCOMP_SET_MODE_FILTER: u32 = 1;
pub const SECCOMP_GET_ACTION_AVAIL: u32 = 2;

pub const SECCOMP_FILTER_FLAG_TSYNC: u32 = 1 << 0;

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SockFilter {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SeccompData {
    pub nr: i32,
    pub arch: u32,
    pub instruction_pointer: u64,
    pub args: [u64; 6],
}

const _: () = assert!(std::mem::size_of::<SockFilter>() == 8);
const _: () = assert!(std::mem::size_of::<SeccompData>() == 64);

impl SeccompData {
    fn load_u32(&self, offset: usize) -> Option<u32> {
        // SAFETY: SeccompData is repr(C) and 64 bytes with no padding bytes
        // between fields (i32 + u32 + u64 + [u64; 6]).
        let bytes = unsafe {
            std::slice::from_raw_parts(
                (self as *const Self).cast::<u8>(),
                std::mem::size_of::<Self>(),
            )
        };
        Some(u32::from_ne_bytes(*bytes.get(offset..)?.first_chunk()?))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ValidateError {
    Invalid,
}

fn merge_mask(masks: &mut [u32], idx: usize, state: u32) {
    if (masks[idx] & 0x1_0000) != 0 {
        masks[idx] &= state | 0x1_0000;
    } else {
        masks[idx] = state | 0x1_0000;
    }
}

/// Validate a classic BPF program under Linux seccomp rules.
pub fn validate(prog: &[SockFilter]) -> Result<(), ValidateError> {
    let n = prog.len();
    if n == 0 || n > SECCOMP_MAX_INSNS {
        return Err(ValidateError::Invalid);
    }
    if prog[n - 1].code != 0x06 && prog[n - 1].code != 0x16 {
        return Err(ValidateError::Invalid);
    }

    let mut masks = vec![0u32; n];
    masks[0] = 0x1_0000;

    for (i, s) in prog.iter().enumerate() {
        let mut m = masks[i] & 0xffff;
        let reachable = (masks[i] & 0x1_0000) != 0;
        let mut a = i + 1;
        let mut b = a;

        match s.code {
            // LD W ABS: aligned 32-bit seccomp_data load only
            0x20 => {
                if (s.k & 3) != 0 || (s.k as usize) > std::mem::size_of::<SeccompData>() - 4 {
                    return Err(ValidateError::Invalid);
                }
            }
            // LD/LDX IMM, LD/LDX W LEN, ALU, MISC TAX/TXA
            0x00 | 0x01 | 0x80 | 0x81 | 0x04 | 0x0c | 0x14 | 0x1c | 0x24 | 0x2c | 0x44
            | 0x4c | 0x54 | 0x5c | 0xa4 | 0xac | 0x84 | 0x3c | 0x9c | 0x6c | 0x7c | 0x07
            | 0x87 => {}
            // DIV/MOD K: static zero divisor rejected
            0x34 | 0x94 => {
                if s.k == 0 {
                    return Err(ValidateError::Invalid);
                }
            }
            // LSH/RSH K: shift >= 32 rejected
            0x64 | 0x74 => {
                if s.k >= 32 {
                    return Err(ValidateError::Invalid);
                }
            }
            // LD/LDX MEM
            0x60 | 0x61 => {
                if s.k >= 16 || (reachable && (m & (1u32 << s.k)) == 0) {
                    return Err(ValidateError::Invalid);
                }
            }
            // ST/STX MEM
            0x02 | 0x03 => {
                if s.k >= 16 {
                    return Err(ValidateError::Invalid);
                }
                m |= 1u32 << s.k;
            }
            // JA
            0x05 => {
                let jump = s.k as usize;
                if jump >= n - i - 1 {
                    return Err(ValidateError::Invalid);
                }
                a = i + 1 + jump;
                b = a;
            }
            // Conditional jumps
            0x15 | 0x1d | 0x25 | 0x2d | 0x35 | 0x3d | 0x45 | 0x4d => {
                a += s.jt as usize;
                b += s.jf as usize;
                if a >= n || b >= n {
                    return Err(ValidateError::Invalid);
                }
            }
            // RET K / RET A
            0x06 | 0x16 => continue,
            _ => return Err(ValidateError::Invalid),
        }

        if a >= n || b >= n {
            return Err(ValidateError::Invalid);
        }
        if reachable {
            merge_mask(&mut masks, a, m);
            merge_mask(&mut masks, b, m);
        }
    }

    // Linux additionally checks scratch initialization in linear instruction
    // order (including dead code following RET).
    masks.fill(0xffff);
    let mut m: u32 = 0;
    for (i, s) in prog.iter().enumerate() {
        m &= masks[i];
        match s.code {
            0x02 | 0x03 => m |= 1u32 << s.k,
            0x60 | 0x61 => {
                if (m & (1u32 << s.k)) == 0 {
                    return Err(ValidateError::Invalid);
                }
            }
            0x05 => {
                masks[i + 1 + (s.k as usize)] &= m;
                m = 0xffff;
            }
            code if (code & 7) == 5 => {
                masks[i + 1 + (s.jt as usize)] &= m;
                masks[i + 1 + (s.jf as usize)] &= m;
                m = 0xffff;
            }
            _ => {}
        }
    }

    Ok(())
}

/// Execute a validated classic BPF program against `data`.
pub fn run(prog: &[SockFilter], data: &SeccompData) -> u32 {
    let mut a: u32 = 0;
    let mut x: u32 = 0;
    let mut mem = [0u32; 16];
    let mut pc: usize = 0;

    while pc < prog.len() {
        let s = prog[pc];
        let v = if (s.code & 8) != 0 { x } else { s.k };
        match s.code {
            0x20 => {
                let Some(word) = data.load_u32(s.k as usize) else {
                    return 0;
                };
                a = word;
            }
            0x00 => a = s.k,
            0x01 => x = s.k,
            0x80 => a = std::mem::size_of::<SeccompData>() as u32,
            0x81 => x = std::mem::size_of::<SeccompData>() as u32,
            0x60 | 0x61 | 0x02 | 0x03 => {
                let Some(slot) = mem.get_mut(s.k as usize) else {
                    return 0;
                };
                match s.code {
                    0x60 => a = *slot,
                    0x61 => x = *slot,
                    0x02 => *slot = a,
                    _ => *slot = x,
                }
            }
            0x04 | 0x0c => a = a.wrapping_add(v),
            0x14 | 0x1c => a = a.wrapping_sub(v),
            0x24 | 0x2c => a = a.wrapping_mul(v),
            0x34 | 0x3c => {
                if v == 0 {
                    return 0;
                }
                a /= v;
            }
            0x94 | 0x9c => {
                if v == 0 {
                    return 0;
                }
                a %= v;
            }
            0x44 | 0x4c => a |= v,
            0x54 | 0x5c => a &= v,
            0xa4 | 0xac => a ^= v,
            0x64 | 0x6c => a = a.wrapping_shl(v & 31),
            0x74 | 0x7c => a = a.wrapping_shr(v & 31),
            0x84 => a = 0u32.wrapping_sub(a),
            0x07 => x = a,
            0x87 => a = x,
            0x05 => pc += s.k as usize,
            0x15 | 0x1d => pc += if a == v { s.jt } else { s.jf } as usize,
            0x25 | 0x2d => pc += if a > v { s.jt } else { s.jf } as usize,
            0x35 | 0x3d => pc += if a >= v { s.jt } else { s.jf } as usize,
            0x45 | 0x4d => pc += if (a & v) != 0 { s.jt } else { s.jf } as usize,
            0x06 => return s.k,
            0x16 => return a,
            _ => return 0,
        }
        pc += 1;
    }
    0
}

pub fn normalize_action(v: u32) -> u32 {
    match v & SECCOMP_RET_ACTION_FULL {
        SECCOMP_RET_KILL_THREAD
        | SECCOMP_RET_KILL_PROCESS
        | SECCOMP_RET_TRAP
        | SECCOMP_RET_ERRNO
        | SECCOMP_RET_USER_NOTIF
        | SECCOMP_RET_TRACE
        | SECCOMP_RET_LOG
        | SECCOMP_RET_ALLOW => v,
        _ => SECCOMP_RET_KILL_PROCESS,
    }
}

pub fn action_available(action: u32) -> bool {
    matches!(
        action,
        SECCOMP_RET_KILL_THREAD
            | SECCOMP_RET_KILL_PROCESS
            | SECCOMP_RET_TRAP
            | SECCOMP_RET_ERRNO
            | SECCOMP_RET_TRACE
            | SECCOMP_RET_LOG
            | SECCOMP_RET_ALLOW
    )
}

/// Immutable linked node in a thread's seccomp filter stack.
#[derive(Debug)]
pub struct FilterNode {
    pub prev: Option<Arc<FilterNode>>,
    pub insns: Box<[SockFilter]>,
    pub path_cost: usize,
}

impl FilterNode {
    pub fn count(&self) -> usize {
        let mut n = 0usize;
        let mut cur = Some(self);
        while let Some(node) = cur {
            n += 1;
            cur = node.prev.as_deref();
        }
        n
    }

    /// True if `old` is an ancestor of `self` (used by `SECCOMP_FILTER_FLAG_TSYNC`).
    pub fn is_ancestor(old: Option<&Arc<FilterNode>>, current: Option<&Arc<FilterNode>>) -> bool {
        let Some(target) = old else {
            return true;
        };
        let mut cur = current;
        while let Some(node) = cur {
            if Arc::ptr_eq(node, target) {
                return true;
            }
            cur = node.prev.as_ref();
        }
        false
    }
}

/// Per-thread seccomp state.
#[derive(Clone, Debug, Default)]
pub struct ThreadSeccomp {
    pub no_new_privs: bool,
    pub head: Option<Arc<FilterNode>>,
}

impl ThreadSeccomp {
    pub fn install(
        &mut self,
        insns: Vec<SockFilter>,
        has_cap_sys_admin: bool,
    ) -> Result<(), i32> {
        if !self.no_new_privs && !has_cap_sys_admin {
            return Err(-libc::EACCES);
        }
        validate(&insns).map_err(|_| -libc::EINVAL)?;
        let prev_cost = self.head.as_ref().map_or(0, |p| p.path_cost + 4);
        let new_cost = insns.len().saturating_add(prev_cost);
        if new_cost > SECCOMP_MAX_PATH {
            return Err(-libc::ENOMEM);
        }
        let node = Arc::new(FilterNode {
            prev: self.head.clone(),
            insns: insns.into_boxed_slice(),
            path_cost: new_cost,
        });
        self.head = Some(node);
        Ok(())
    }

    pub fn evaluate(&self, data: &SeccompData) -> u32 {
        let mut ret = SECCOMP_RET_ALLOW;
        let mut cur = self.head.as_deref();
        while let Some(node) = cur {
            let v = run(&node.insns, data);
            if ((v & SECCOMP_RET_ACTION_FULL) as i32) < ((ret & SECCOMP_RET_ACTION_FULL) as i32) {
                ret = v;
            }
            cur = node.prev.as_deref();
        }
        normalize_action(ret)
    }

    pub fn filter_count(&self) -> usize {
        self.head.as_deref().map_or(0, FilterNode::count)
    }

    pub fn status_lines(&self) -> String {
        let nnp = u8::from(self.no_new_privs);
        let count = self.filter_count();
        let mode = if count > 0 { 2 } else { 0 };
        format!("NoNewPrivs:\t{nnp}\nSeccomp:\t{mode}\nSeccomp_filters:\t{count}\n")
    }

    /// Pointer-free bounded binary snapshot for `fork` IPC.
    pub fn serialize(&self) -> Vec<u8> {
        let mut filters: Vec<&[SockFilter]> = Vec::new();
        let mut cur = self.head.as_deref();
        while let Some(node) = cur {
            filters.push(&node.insns);
            cur = node.prev.as_deref();
        }
        let mut body = Vec::new();
        for insns in &filters {
            body.extend_from_slice(&(insns.len() as u32).to_ne_bytes());
            for f in *insns {
                body.extend_from_slice(&f.code.to_ne_bytes());
                body.push(f.jt);
                body.push(f.jf);
                body.extend_from_slice(&f.k.to_ne_bytes());
            }
        }
        let mut out = Vec::with_capacity(12 + body.len());
        out.extend_from_slice(&(u32::from(self.no_new_privs)).to_ne_bytes());
        out.extend_from_slice(&(filters.len() as u32).to_ne_bytes());
        out.extend_from_slice(&(body.len() as u32).to_ne_bytes());
        out.extend_from_slice(&body);
        out
    }

    pub fn deserialize(bytes: &[u8]) -> Result<Self, i32> {
        if bytes.len() < 12 {
            return Err(-libc::EINVAL);
        }
        let nnp = u32::from_ne_bytes(bytes[0..4].try_into().map_err(|_| -libc::EINVAL)?);
        let count = u32::from_ne_bytes(bytes[4..8].try_into().map_err(|_| -libc::EINVAL)?) as usize;
        let body_len =
            u32::from_ne_bytes(bytes[8..12].try_into().map_err(|_| -libc::EINVAL)?) as usize;
        if nnp > 1 || count > SECCOMP_MAX_PATH || bytes.len() - 12 != body_len {
            return Err(-libc::EINVAL);
        }
        let mut pos = 12usize;
        let mut layers: Vec<Vec<SockFilter>> = Vec::with_capacity(count);
        let mut path_cost = 0usize;
        for i in 0..count {
            if bytes.len() - pos < 4 {
                return Err(-libc::EINVAL);
            }
            let len = u32::from_ne_bytes(bytes[pos..pos + 4].try_into().map_err(|_| -libc::EINVAL)?)
                as usize;
            pos += 4;
            if len == 0 || len > SECCOMP_MAX_INSNS || bytes.len() - pos < len * 8 {
                return Err(-libc::EINVAL);
            }
            path_cost = path_cost
                .saturating_add(len)
                .saturating_add(if i > 0 { 4 } else { 0 });
            if path_cost > SECCOMP_MAX_PATH {
                return Err(-libc::EINVAL);
            }
            let mut insns = Vec::with_capacity(len);
            for _ in 0..len {
                let code =
                    u16::from_ne_bytes(bytes[pos..pos + 2].try_into().map_err(|_| -libc::EINVAL)?);
                let jt = bytes[pos + 2];
                let jf = bytes[pos + 3];
                let k = u32::from_ne_bytes(
                    bytes[pos + 4..pos + 8]
                        .try_into()
                        .map_err(|_| -libc::EINVAL)?,
                );
                pos += 8;
                insns.push(SockFilter { code, jt, jf, k });
            }
            validate(&insns).map_err(|_| -libc::EINVAL)?;
            layers.push(insns);
        }
        if pos != bytes.len() {
            return Err(-libc::EINVAL);
        }
        // Layers are stored newest-first; rebuild oldest-first.
        let mut head: Option<Arc<FilterNode>> = None;
        for insns in layers.into_iter().rev() {
            let prev_cost = head.as_ref().map_or(0, |p| p.path_cost + 4);
            let node = Arc::new(FilterNode {
                prev: head,
                path_cost: insns.len() + prev_cost,
                insns: insns.into_boxed_slice(),
            });
            head = Some(node);
        }
        Ok(Self {
            no_new_privs: nnp != 0,
            head,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_loads_and_stores_fail_closed_even_without_validation() {
        let data = SeccompData {
            nr: 0,
            arch: 0,
            instruction_pointer: 0,
            args: [0; 6],
        };
        for code in [0x20, 0x60, 0x61, 0x02, 0x03] {
            let insn = SockFilter {
                code,
                k: u32::MAX,
                jt: 0,
                jf: 0,
            };
            assert_eq!(run(&[insn, ret_k(SECCOMP_RET_ALLOW)], &data), 0);
        }
    }

    fn ret_k(k: u32) -> SockFilter {
        SockFilter {
            code: 0x06,
            jt: 0,
            jf: 0,
            k,
        }
    }

    fn ld_nr() -> SockFilter {
        SockFilter {
            code: 0x20,
            jt: 0,
            jf: 0,
            k: 0,
        }
    }

    fn jeq(k: u32, jt: u8, jf: u8) -> SockFilter {
        SockFilter {
            code: 0x15,
            jt,
            jf,
            k,
        }
    }

    #[test]
    fn validates_and_runs_syscall_errno_filter() {
        let prog = vec![
            ld_nr(),
            jeq(39, 0, 1),
            ret_k(SECCOMP_RET_ERRNO | 1),
            ret_k(SECCOMP_RET_ALLOW),
        ];
        assert!(validate(&prog).is_ok());
        let blocked = SeccompData {
            nr: 39,
            arch: 0xc000_00b7,
            instruction_pointer: 0x1000,
            args: [0; 6],
        };
        assert_eq!(run(&prog, &blocked), SECCOMP_RET_ERRNO | 1);
        let allowed = SeccompData { nr: 64, ..blocked };
        assert_eq!(run(&prog, &allowed), SECCOMP_RET_ALLOW);
    }

    #[test]
    fn rejects_uninitialized_scratch_and_unaligned_load() {
        let bad_scratch = vec![
            SockFilter {
                code: 0x60,
                jt: 0,
                jf: 0,
                k: 0,
            },
            ret_k(SECCOMP_RET_ALLOW),
        ];
        assert!(validate(&bad_scratch).is_err());

        let bad_align = vec![
            SockFilter {
                code: 0x20,
                jt: 0,
                jf: 0,
                k: 2,
            },
            ret_k(SECCOMP_RET_ALLOW),
        ];
        assert!(validate(&bad_align).is_err());
    }

    #[test]
    fn stacked_filters_pick_highest_priority_and_roundtrip_fork_snapshot() {
        let mut st = ThreadSeccomp::default();
        assert_eq!(st.install(vec![ret_k(SECCOMP_RET_ALLOW)], false), Err(-libc::EACCES));
        st.no_new_privs = true;
        st.install(
            vec![
                ld_nr(),
                jeq(100, 0, 1),
                ret_k(SECCOMP_RET_ERRNO | 13),
                ret_k(SECCOMP_RET_ALLOW),
            ],
            false,
        )
        .unwrap();
        st.install(
            vec![
                ld_nr(),
                jeq(100, 0, 1),
                ret_k(SECCOMP_RET_TRAP),
                ret_k(SECCOMP_RET_ALLOW),
            ],
            false,
        )
        .unwrap();

        let data = SeccompData {
            nr: 100,
            arch: 0xc000_00b7,
            instruction_pointer: 0,
            args: [0; 6],
        };
        assert_eq!(st.evaluate(&data), SECCOMP_RET_TRAP);
        assert_eq!(
            st.status_lines(),
            "NoNewPrivs:\t1\nSeccomp:\t2\nSeccomp_filters:\t2\n"
        );

        let snap = st.serialize();
        let restored = ThreadSeccomp::deserialize(&snap).unwrap();
        assert_eq!(restored.evaluate(&data), SECCOMP_RET_TRAP);
        assert_eq!(restored.filter_count(), 2);
        assert!(restored.no_new_privs);
    }
}
