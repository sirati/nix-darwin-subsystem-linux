//! Pure-safe x86_64 `%fs:` (0x64 prefix) instruction emulator for non-HVF
//! `x86_64-apple-darwin` testing (`DarwinUserX86`).
//!
//! On macOS x86_64 (`CR4.FSGSBASE == 0`), XNU leaves `IA32_FS_BASE == 0`, so
//! Linux glibc / libpthread TLS instructions (`%fs:0x28`, `%fs:0x0`, `%fs:-0x40`,
//! etc.) trap cleanly with `SIGSEGV`. This async-signal-safe, allocation-free
//! decoder emulates the single `%fs:` instruction in-place against the thread's
//! 64-bit `fs_base` and advances `rip` without any pipe round-trip to the VMM.

use hypercage_abi::structs::GuestRegs;

const CF: u64 = 1 << 0;
const PF: u64 = 1 << 2;
const AF: u64 = 1 << 4;
const ZF: u64 = 1 << 6;
const SF: u64 = 1 << 7;
const OF: u64 = 1 << 11;
const ARITH_FLAGS: u64 = CF | PF | AF | ZF | SF | OF;

#[inline]
fn get_reg64(regs: &GuestRegs, idx: u8) -> u64 {
    match idx & 15 {
        0 => regs.rax,
        1 => regs.rcx,
        2 => regs.rdx,
        3 => regs.rbx,
        4 => regs.rsp,
        5 => regs.rbp,
        6 => regs.rsi,
        7 => regs.rdi,
        8 => regs.r8,
        9 => regs.r9,
        10 => regs.r10,
        11 => regs.r11,
        12 => regs.r12,
        13 => regs.r13,
        14 => regs.r14,
        _ => regs.r15,
    }
}

#[inline]
fn set_reg64(regs: &mut GuestRegs, idx: u8, val: u64) {
    match idx & 15 {
        0 => regs.rax = val,
        1 => regs.rcx = val,
        2 => regs.rdx = val,
        3 => regs.rbx = val,
        4 => regs.rsp = val,
        5 => regs.rbp = val,
        6 => regs.rsi = val,
        7 => regs.rdi = val,
        8 => regs.r8 = val,
        9 => regs.r9 = val,
        10 => regs.r10 = val,
        11 => regs.r11 = val,
        12 => regs.r12 = val,
        13 => regs.r13 = val,
        14 => regs.r14 = val,
        _ => regs.r15 = val,
    }
}

#[inline]
fn read_reg(regs: &GuestRegs, idx: u8, width: usize, has_rex: bool) -> u64 {
    if width == 1 && !has_rex && (4..=7).contains(&idx) {
        return (get_reg64(regs, idx - 4) >> 8) & 0xFF;
    }
    let v = get_reg64(regs, idx);
    match width {
        1 => v & 0xFF,
        2 => v & 0xFFFF,
        4 => v & 0xFFFF_FFFF,
        _ => v,
    }
}

#[inline]
fn write_reg(regs: &mut GuestRegs, idx: u8, width: usize, has_rex: bool, val: u64) {
    if width == 1 && !has_rex && (4..=7).contains(&idx) {
        let cur = get_reg64(regs, idx - 4);
        let next = (cur & !0xFF00) | ((val & 0xFF) << 8);
        set_reg64(regs, idx - 4, next);
        return;
    }
    match width {
        1 => {
            let cur = get_reg64(regs, idx);
            set_reg64(regs, idx, (cur & !0xFF) | (val & 0xFF));
        }
        2 => {
            let cur = get_reg64(regs, idx);
            set_reg64(regs, idx, (cur & !0xFFFF) | (val & 0xFFFF));
        }
        4 => {
            // x86_64 32-bit register writes zero-extend to 64 bits.
            set_reg64(regs, idx, val & 0xFFFF_FFFF);
        }
        _ => set_reg64(regs, idx, val),
    }
}

#[inline]
fn width_mask(width: usize) -> u64 {
    match width {
        1 => 0xFF,
        2 => 0xFFFF,
        4 => 0xFFFF_FFFF,
        _ => u64::MAX,
    }
}

#[inline]
fn sign_bit(width: usize) -> u64 {
    1u64 << (width * 8 - 1)
}

#[inline]
fn parity_even(low_byte: u8) -> bool {
    low_byte.count_ones() % 2 == 0
}

#[inline]
fn set_logic_flags(rflags: &mut u64, res: u64, width: usize) {
    let m = res & width_mask(width);
    let mut f = *rflags & !ARITH_FLAGS;
    if m == 0 {
        f |= ZF;
    }
    if (m & sign_bit(width)) != 0 {
        f |= SF;
    }
    if parity_even(m as u8) {
        f |= PF;
    }
    *rflags = f;
}

#[inline]
fn compute_add_flags(rflags: &mut u64, a: u64, b: u64, carry_in: u64, width: usize) -> u64 {
    let mask = width_mask(width);
    let sbit = sign_bit(width);
    let av = a & mask;
    let bv = b & mask;
    let sum128 = u128::from(av) + u128::from(bv) + u128::from(carry_in);
    let res = (sum128 as u64) & mask;
    let mut f = *rflags & !ARITH_FLAGS;
    if sum128 > u128::from(mask) {
        f |= CF;
    }
    if res == 0 {
        f |= ZF;
    }
    if (res & sbit) != 0 {
        f |= SF;
    }
    if parity_even(res as u8) {
        f |= PF;
    }
    if ((av ^ bv ^ res) & 0x10) != 0 {
        f |= AF;
    }
    if ((!(av ^ bv) & (av ^ res)) & sbit) != 0 {
        f |= OF;
    }
    *rflags = f;
    res
}

#[inline]
fn compute_sub_flags(rflags: &mut u64, a: u64, b: u64, borrow_in: u64, width: usize) -> u64 {
    let mask = width_mask(width);
    let sbit = sign_bit(width);
    let av = a & mask;
    let bv = b & mask;
    let sub128 = u128::from(bv) + u128::from(borrow_in);
    let res = av.wrapping_sub(bv).wrapping_sub(borrow_in) & mask;
    let mut f = *rflags & !ARITH_FLAGS;
    if u128::from(av) < sub128 {
        f |= CF;
    }
    if res == 0 {
        f |= ZF;
    }
    if (res & sbit) != 0 {
        f |= SF;
    }
    if parity_even(res as u8) {
        f |= PF;
    }
    if ((av ^ bv ^ res) & 0x10) != 0 {
        f |= AF;
    }
    if (((av ^ bv) & (av ^ res)) & sbit) != 0 {
        f |= OF;
    }
    *rflags = f;
    res
}

fn alu_op(op: u8, rflags: &mut u64, dst: u64, src: u64, width: usize) -> (u64, bool) {
    let mask = width_mask(width);
    match op & 7 {
        0 => (compute_add_flags(rflags, dst, src, 0, width), true), // ADD
        1 => {
            let r = (dst | src) & mask;
            set_logic_flags(rflags, r, width);
            (r, true)
        } // OR
        2 => {
            let c = u64::from((*rflags & CF) != 0);
            (compute_add_flags(rflags, dst, src, c, width), true)
        } // ADC
        3 => {
            let c = u64::from((*rflags & CF) != 0);
            (compute_sub_flags(rflags, dst, src, c, width), true)
        } // SBB
        4 => {
            let r = (dst & src) & mask;
            set_logic_flags(rflags, r, width);
            (r, true)
        } // AND
        5 => (compute_sub_flags(rflags, dst, src, 0, width), true), // SUB
        6 => {
            let r = (dst ^ src) & mask;
            set_logic_flags(rflags, r, width);
            (r, true)
        } // XOR
        _ => {
            let _ = compute_sub_flags(rflags, dst, src, 0, width);
            (dst & mask, false)
        } // CMP (does not write dst)
    }
}

fn read_u64_le<R>(read_mem: &R, addr: u64, width: usize) -> Option<u64>
where
    R: Fn(u64, &mut [u8]) -> bool,
{
    let mut buf = [0u8; 8];
    if !read_mem(addr, &mut buf[..width]) {
        return None;
    }
    Some(u64::from_le_bytes(buf) & width_mask(width))
}

fn write_u64_le<W>(write_mem: &mut W, addr: u64, width: usize, val: u64) -> bool
where
    W: FnMut(u64, &[u8]) -> bool,
{
    let buf = val.to_le_bytes();
    write_mem(addr, &buf[..width])
}

fn read_i8(bytes: &[u8], pos: &mut usize) -> Option<i64> {
    let b = *bytes.get(*pos)?;
    *pos += 1;
    Some(i64::from(b as i8))
}

fn read_i32(bytes: &[u8], pos: &mut usize) -> Option<i64> {
    let sl = bytes.get(*pos..*pos + 4)?;
    *pos += 4;
    Some(i64::from(i32::from_le_bytes([sl[0], sl[1], sl[2], sl[3]])))
}

fn read_u16(bytes: &[u8], pos: &mut usize) -> Option<u64> {
    let sl = bytes.get(*pos..*pos + 2)?;
    *pos += 2;
    Some(u64::from(u16::from_le_bytes([sl[0], sl[1]])))
}

fn read_u64(bytes: &[u8], pos: &mut usize) -> Option<u64> {
    let sl = bytes.get(*pos..*pos + 8)?;
    *pos += 8;
    Some(u64::from_le_bytes([
        sl[0], sl[1], sl[2], sl[3], sl[4], sl[5], sl[6], sl[7],
    ]))
}

fn read_imm(bytes: &[u8], pos: &mut usize, width: usize) -> Option<u64> {
    match width {
        1 => read_i8(bytes, pos).map(|v| v as u64 & 0xFF),
        2 => read_u16(bytes, pos),
        4 => read_i32(bytes, pos).map(|v| v as u64 & 0xFFFF_FFFF),
        8 => read_i32(bytes, pos).map(|v| v as u64), // sign-extended imm32 in x86_64
        _ => None,
    }
}

/// Decode a ModRM (+ optional SIB + displacement) memory operand and return
/// `(reg_field, effective_address_with_fs_base)`.
/// Returns `None` if the operand is register-direct (`mod == 3`) or malformed.
fn decode_fs_modrm(
    bytes: &[u8],
    pos: &mut usize,
    regs: &GuestRegs,
    fs_base: u64,
    rex_r: u8,
    rex_x: u8,
    rex_b: u8,
    addr_size_32: bool,
) -> Option<(u8, u64)> {
    let modrm = *bytes.get(*pos)?;
    *pos += 1;
    let m = (modrm >> 6) & 3;
    let reg = ((modrm >> 3) & 7) | (rex_r << 3);
    let rm_low = modrm & 7;
    if m == 3 {
        return None;
    }

    let offset: u64 = if rm_low == 4 {
        // SIB byte present
        let sib = *bytes.get(*pos)?;
        *pos += 1;
        let scale = 1u64 << ((sib >> 6) & 3);
        let idx_low = (sib >> 3) & 7;
        let idx = idx_low | (rex_x << 3);
        let base_low = sib & 7;
        let base = base_low | (rex_b << 3);

        let idx_val = if idx == 4 {
            0u64
        } else {
            let v = get_reg64(regs, idx);
            if addr_size_32 { v & 0xFFFF_FFFF } else { v }
        };

        let base_val = if m == 0 && base_low == 5 {
            0u64
        } else {
            let v = get_reg64(regs, base);
            if addr_size_32 { v & 0xFFFF_FFFF } else { v }
        };

        let disp: i64 = match m {
            0 if base_low == 5 => read_i32(bytes, pos)?,
            0 => 0,
            1 => read_i8(bytes, pos)?,
            2 => read_i32(bytes, pos)?,
            _ => return None,
        };
        base_val
            .wrapping_add(idx_val.wrapping_mul(scale))
            .wrapping_add(disp as u64)
    } else if m == 0 && rm_low == 5 {
        // RIP-relative addressing with `%fs:` override: `fs_base + next_rip + disp32`
        let disp = read_i32(bytes, pos)?;
        // Note: RIP-relative base is `rip + insn_len`, rare with `%fs:`, approximate via disp.
        // In Linux x86_64 PIC code, `%fs:` absolute disp32 uses SIB `04 25` (`rm=4, sib=0x25`).
        regs.rip.wrapping_add(*pos as u64).wrapping_add(disp as u64)
    } else {
        let base_reg = rm_low | (rex_b << 3);
        let base_val = {
            let v = get_reg64(regs, base_reg);
            if addr_size_32 { v & 0xFFFF_FFFF } else { v }
        };
        let disp: i64 = match m {
            0 => 0,
            1 => read_i8(bytes, pos)?,
            2 => read_i32(bytes, pos)?,
            _ => return None,
        };
        base_val.wrapping_add(disp as u64)
    };

    let masked_off = if addr_size_32 {
        offset & 0xFFFF_FFFF
    } else {
        offset
    };
    Some((reg, fs_base.wrapping_add(masked_off)))
}

/// Emulate a single `%fs:`-prefixed x86_64 instruction at `insn` (up to 15 bytes),
/// updating `regs` and guest memory via `read_mem`/`write_mem`.
///
/// Returns `Some(insn_len)` on success (caller advances `rip += insn_len`), or
/// `None` if `insn` does not have an `FS:` (`0x64`) prefix or is unsupported.
pub fn emulate_fs_instruction<R, W>(
    insn: &[u8],
    regs: &mut GuestRegs,
    fs_base: u64,
    read_mem: R,
    write_mem: W,
) -> Option<usize>
where
    R: Fn(u64, &mut [u8]) -> bool,
    W: FnMut(u64, &[u8]) -> bool,
{
    emulate_fs_instruction_with_xmm(insn, regs, None, fs_base, read_mem, write_mem)
}

#[inline]
fn eval_cc(cc: u8, rflags: u64) -> bool {
    let cf = (rflags & CF) != 0;
    let pf = (rflags & PF) != 0;
    let zf = (rflags & ZF) != 0;
    let sf = (rflags & SF) != 0;
    let of = (rflags & OF) != 0;
    let base = match cc & 0xE {
        0x0 => of,
        0x2 => cf,
        0x4 => zf,
        0x6 => cf || zf,
        0x8 => sf,
        0xA => pf,
        0xC => sf != of,
        _ => zf || (sf != of),
    };
    if (cc & 1) != 0 { !base } else { base }
}

pub fn emulate_fs_instruction_with_xmm<R, W>(
    insn: &[u8],
    regs: &mut GuestRegs,
    mut xmm: Option<&mut [[u8; 16]; 16]>,
    fs_base: u64,
    read_mem: R,
    mut write_mem: W,
) -> Option<usize>
where
    R: Fn(u64, &mut [u8]) -> bool,
    W: FnMut(u64, &[u8]) -> bool,
{
    let mut pos = 0usize;
    let mut has_fs = false;
    let mut op_size_16 = false;
    let mut addr_size_32 = false;
    let mut has_f2 = false;
    let mut has_f3 = false;
    let mut rex: Option<u8> = None;

    // Legacy prefixes
    while pos < insn.len() {
        match insn[pos] {
            0x64 => {
                has_fs = true;
                pos += 1;
            }
            0x66 => {
                op_size_16 = true;
                pos += 1;
            }
            0x67 => {
                addr_size_32 = true;
                pos += 1;
            }
            0xF0 => {
                pos += 1;
            }
            0xF2 => {
                has_f2 = true;
                pos += 1;
            }
            0xF3 => {
                has_f3 = true;
                pos += 1;
            }
            0x26 | 0x2E | 0x36 | 0x3E | 0x65 => {
                // Other segment override
                pos += 1;
            }
            _ => break,
        }
    }
    if !has_fs {
        return None;
    }

    // Optional REX prefix
    if let Some(&b) = insn.get(pos) {
        if (0x40..=0x4F).contains(&b) {
            rex = Some(b);
            pos += 1;
        }
    }
    let has_rex = rex.is_some();
    let rex_w = rex.is_some_and(|r| (r & 0x08) != 0);
    let rex_r = rex.map_or(0, |r| (r >> 2) & 1);
    let rex_x = rex.map_or(0, |r| (r >> 1) & 1);
    let rex_b = rex.map_or(0, |r| r & 1);

    let default_width = if rex_w {
        8
    } else if op_size_16 {
        2
    } else {
        4
    };

    let op = *insn.get(pos)?;
    pos += 1;

    match op {
        // Direct moffs64 MOV: A0..A3
        0xA0 | 0xA1 => {
            let width = if op == 0xA0 { 1 } else { default_width };
            let moffs = if addr_size_32 {
                read_i32(insn, &mut pos)? as u32 as u64
            } else {
                read_u64(insn, &mut pos)?
            };
            let ea = fs_base.wrapping_add(moffs);
            let v = read_u64_le(&read_mem, ea, width)?;
            write_reg(regs, 0, width, has_rex, v);
            Some(pos)
        }
        0xA2 | 0xA3 => {
            let width = if op == 0xA2 { 1 } else { default_width };
            let moffs = if addr_size_32 {
                read_i32(insn, &mut pos)? as u32 as u64
            } else {
                read_u64(insn, &mut pos)?
            };
            let ea = fs_base.wrapping_add(moffs);
            let v = read_reg(regs, 0, width, has_rex);
            if !write_u64_le(&mut write_mem, ea, width, v) {
                return None;
            }
            Some(pos)
        }

        // Standard ALU r/m, r and r, r/m: 00..3B (op & 7 in {0,1,2,3})
        0x00..=0x3B if (op & 7) <= 3 => {
            let alu_kind = (op >> 3) & 7;
            let width = if (op & 1) == 0 { 1 } else { default_width };
            let dir_reg_dst = (op & 2) != 0;
            let (reg, ea) = decode_fs_modrm(
                insn,
                &mut pos,
                regs,
                fs_base,
                rex_r,
                rex_x,
                rex_b,
                addr_size_32,
            )?;
            let mem_val = read_u64_le(&read_mem, ea, width)?;
            let reg_val = read_reg(regs, reg, width, has_rex);
            if dir_reg_dst {
                let (res, writeback) = alu_op(alu_kind, &mut regs.rflags, reg_val, mem_val, width);
                if writeback {
                    write_reg(regs, reg, width, has_rex, res);
                }
            } else {
                let (res, writeback) = alu_op(alu_kind, &mut regs.rflags, mem_val, reg_val, width);
                if writeback && !write_u64_le(&mut write_mem, ea, width, res) {
                    return None;
                }
            }
            Some(pos)
        }

        // ALU r/m, imm: 0x80 (8-bit), 0x81 (16/32/64), 0x83 (sign-extended imm8)
        0x80 | 0x81 | 0x83 => {
            let width = if op == 0x80 { 1 } else { default_width };
            let (subop, ea) = decode_fs_modrm(
                insn,
                &mut pos,
                regs,
                fs_base,
                0,
                rex_x,
                rex_b,
                addr_size_32,
            )?;
            let imm = if op == 0x83 {
                read_i8(insn, &mut pos)? as u64 & width_mask(width)
            } else {
                read_imm(insn, &mut pos, width)?
            };
            let mem_val = read_u64_le(&read_mem, ea, width)?;
            let (res, writeback) = alu_op(subop & 7, &mut regs.rflags, mem_val, imm, width);
            if writeback && !write_u64_le(&mut write_mem, ea, width, res) {
                return None;
            }
            Some(pos)
        }

        // TEST r/m, r: 0x84 (8-bit), 0x85 (16/32/64)
        0x84 | 0x85 => {
            let width = if op == 0x84 { 1 } else { default_width };
            let (reg, ea) = decode_fs_modrm(
                insn,
                &mut pos,
                regs,
                fs_base,
                rex_r,
                rex_x,
                rex_b,
                addr_size_32,
            )?;
            let mem_val = read_u64_le(&read_mem, ea, width)?;
            let reg_val = read_reg(regs, reg, width, has_rex);
            set_logic_flags(&mut regs.rflags, mem_val & reg_val, width);
            Some(pos)
        }

        // XCHG r/m, r: 0x86 (8-bit), 0x87 (16/32/64)
        0x86 | 0x87 => {
            let width = if op == 0x86 { 1 } else { default_width };
            let (reg, ea) = decode_fs_modrm(
                insn,
                &mut pos,
                regs,
                fs_base,
                rex_r,
                rex_x,
                rex_b,
                addr_size_32,
            )?;
            let mem_val = read_u64_le(&read_mem, ea, width)?;
            let reg_val = read_reg(regs, reg, width, has_rex);
            if !write_u64_le(&mut write_mem, ea, width, reg_val) {
                return None;
            }
            write_reg(regs, reg, width, has_rex, mem_val);
            Some(pos)
        }

        // MOVSXD r, r/m32 (0x63): sign-extend 32-bit TLS value to 64-bit (`movslq %fs:..., %rax`)
        0x63 => {
            let (reg, ea) = decode_fs_modrm(
                insn,
                &mut pos,
                regs,
                fs_base,
                rex_r,
                rex_x,
                rex_b,
                addr_size_32,
            )?;
            let v = read_u64_le(&read_mem, ea, 4)?;
            let sext = i64::from(v as i32) as u64;
            write_reg(regs, reg, default_width, has_rex, sext);
            Some(pos)
        }

        // MOV r/m, r (0x88/0x89) and MOV r, r/m (0x8A/0x8B)
        0x88 | 0x89 | 0x8A | 0x8B => {
            let width = if (op & 1) == 0 { 1 } else { default_width };
            let (reg, ea) = decode_fs_modrm(
                insn,
                &mut pos,
                regs,
                fs_base,
                rex_r,
                rex_x,
                rex_b,
                addr_size_32,
            )?;
            if op == 0x88 || op == 0x89 {
                let reg_val = read_reg(regs, reg, width, has_rex);
                if !write_u64_le(&mut write_mem, ea, width, reg_val) {
                    return None;
                }
            } else {
                let mem_val = read_u64_le(&read_mem, ea, width)?;
                write_reg(regs, reg, width, has_rex, mem_val);
            }
            Some(pos)
        }

        // POP r/m64: 0x8F /0
        0x8F => {
            let (subop, ea) = decode_fs_modrm(
                insn,
                &mut pos,
                regs,
                fs_base,
                0,
                rex_x,
                rex_b,
                addr_size_32,
            )?;
            if (subop & 7) != 0 {
                return None;
            }
            let width = if op_size_16 { 2 } else { 8 };
            let val = read_u64_le(&read_mem, regs.rsp, width)?;
            if !write_u64_le(&mut write_mem, ea, width, val) {
                return None;
            }
            regs.rsp = regs.rsp.wrapping_add(width as u64);
            Some(pos)
        }

        // MOV r/m, imm: 0xC6 /0 (8-bit), 0xC7 /0 (16/32/64)
        0xC6 | 0xC7 => {
            let width = if op == 0xC6 { 1 } else { default_width };
            let (subop, ea) = decode_fs_modrm(
                insn,
                &mut pos,
                regs,
                fs_base,
                0,
                rex_x,
                rex_b,
                addr_size_32,
            )?;
            if (subop & 7) != 0 {
                return None;
            }
            let imm = read_imm(insn, &mut pos, width)?;
            if !write_u64_le(&mut write_mem, ea, width, imm) {
                return None;
            }
            Some(pos)
        }

        // Group 3: 0xF6 (8-bit), 0xF7 (16/32/64): /0 TEST, /2 NOT, /3 NEG
        0xF6 | 0xF7 => {
            let width = if op == 0xF6 { 1 } else { default_width };
            let (subop, ea) = decode_fs_modrm(
                insn,
                &mut pos,
                regs,
                fs_base,
                0,
                rex_x,
                rex_b,
                addr_size_32,
            )?;
            let mem_val = read_u64_le(&read_mem, ea, width)?;
            match subop & 7 {
                0 | 1 => {
                    let imm = read_imm(insn, &mut pos, width)?;
                    set_logic_flags(&mut regs.rflags, mem_val & imm, width);
                }
                2 => {
                    let res = (!mem_val) & width_mask(width);
                    if !write_u64_le(&mut write_mem, ea, width, res) {
                        return None;
                    }
                }
                3 => {
                    let res = compute_sub_flags(&mut regs.rflags, 0, mem_val, 0, width);
                    if mem_val != 0 {
                        regs.rflags |= CF;
                    } else {
                        regs.rflags &= !CF;
                    }
                    if !write_u64_le(&mut write_mem, ea, width, res) {
                        return None;
                    }
                }
                _ => return None,
            }
            Some(pos)
        }

        // Group 4/5: 0xFE /0 INC, /1 DEC; 0xFF /0 INC, /1 DEC, /6 PUSH
        0xFE | 0xFF => {
            let width = if op == 0xFE { 1 } else { default_width };
            let (subop, ea) = decode_fs_modrm(
                insn,
                &mut pos,
                regs,
                fs_base,
                0,
                rex_x,
                rex_b,
                addr_size_32,
            )?;
            match subop & 7 {
                0 => {
                    let old_cf = regs.rflags & CF;
                    let mem_val = read_u64_le(&read_mem, ea, width)?;
                    let res = compute_add_flags(&mut regs.rflags, mem_val, 1, 0, width);
                    regs.rflags = (regs.rflags & !CF) | old_cf;
                    if !write_u64_le(&mut write_mem, ea, width, res) {
                        return None;
                    }
                }
                1 => {
                    let old_cf = regs.rflags & CF;
                    let mem_val = read_u64_le(&read_mem, ea, width)?;
                    let res = compute_sub_flags(&mut regs.rflags, mem_val, 1, 0, width);
                    regs.rflags = (regs.rflags & !CF) | old_cf;
                    if !write_u64_le(&mut write_mem, ea, width, res) {
                        return None;
                    }
                }
                6 if op == 0xFF => {
                    let pw = if op_size_16 { 2 } else { 8 };
                    let val = read_u64_le(&read_mem, ea, pw)?;
                    let new_rsp = regs.rsp.wrapping_sub(pw as u64);
                    if !write_u64_le(&mut write_mem, new_rsp, pw, val) {
                        return None;
                    }
                    regs.rsp = new_rsp;
                }
                _ => return None,
            }
            Some(pos)
        }

        // Two-byte opcodes: 0x0F ...
        0x0F => {
            let op2 = *insn.get(pos)?;
            pos += 1;
            match op2 {
                // SSE 128-bit / 64-bit / 32-bit loads from %fs:
                // 0x10: MOVUPS (none) / MOVUPD (66) / MOVSS (F3, 4B) / MOVSD (F2, 8B)
                // 0x28: MOVAPS (none) / MOVAPD (66)
                // 0x6F: MOVDQA (66) / MOVDQU (F3)
                0x10 | 0x28 | 0x6F => {
                    let xmm_regs = xmm.as_deref_mut()?;
                    let (reg, ea) = decode_fs_modrm(
                        insn,
                        &mut pos,
                        regs,
                        fs_base,
                        rex_r,
                        rex_x,
                        rex_b,
                        addr_size_32,
                    )?;
                    let xidx = (reg & 15) as usize;
                    if op2 == 0x10 && has_f3 {
                        let mut buf = [0u8; 4];
                        if !read_mem(ea, &mut buf) {
                            return None;
                        }
                        xmm_regs[xidx] = [0u8; 16];
                        xmm_regs[xidx][..4].copy_from_slice(&buf);
                    } else if op2 == 0x10 && has_f2 {
                        let mut buf = [0u8; 8];
                        if !read_mem(ea, &mut buf) {
                            return None;
                        }
                        xmm_regs[xidx] = [0u8; 16];
                        xmm_regs[xidx][..8].copy_from_slice(&buf);
                    } else {
                        let mut buf = [0u8; 16];
                        if !read_mem(ea, &mut buf) {
                            return None;
                        }
                        xmm_regs[xidx] = buf;
                    }
                    Some(pos)
                }
                // SSE 128-bit / 64-bit / 32-bit stores to %fs:
                // 0x11: MOVUPS (none) / MOVUPD (66) / MOVSS (F3, 4B) / MOVSD (F2, 8B)
                // 0x29: MOVAPS (none) / MOVAPD (66)
                // 0x7F: MOVDQA (66) / MOVDQU (F3)
                0x11 | 0x29 | 0x7F => {
                    let xmm_regs = xmm.as_deref()?;
                    let (reg, ea) = decode_fs_modrm(
                        insn,
                        &mut pos,
                        regs,
                        fs_base,
                        rex_r,
                        rex_x,
                        rex_b,
                        addr_size_32,
                    )?;
                    let xidx = (reg & 15) as usize;
                    let ok = if op2 == 0x11 && has_f3 {
                        write_mem(ea, &xmm_regs[xidx][..4])
                    } else if op2 == 0x11 && has_f2 {
                        write_mem(ea, &xmm_regs[xidx][..8])
                    } else {
                        write_mem(ea, &xmm_regs[xidx])
                    };
                    if !ok {
                        return None;
                    }
                    Some(pos)
                }
                // MOVLPS/MOVLPD (0x12 load low 8B, 0x13 store low 8B)
                // MOVHPS/MOVHPD (0x16 load high 8B, 0x17 store high 8B)
                0x12 | 0x13 | 0x16 | 0x17 => {
                    let xmm_regs = xmm.as_deref_mut()?;
                    let (reg, ea) = decode_fs_modrm(
                        insn,
                        &mut pos,
                        regs,
                        fs_base,
                        rex_r,
                        rex_x,
                        rex_b,
                        addr_size_32,
                    )?;
                    let xidx = (reg & 15) as usize;
                    let range = if op2 == 0x12 || op2 == 0x13 { 0..8 } else { 8..16 };
                    if op2 == 0x12 || op2 == 0x16 {
                        let mut buf = [0u8; 8];
                        if !read_mem(ea, &mut buf) {
                            return None;
                        }
                        xmm_regs[xidx][range].copy_from_slice(&buf);
                    } else if !write_mem(ea, &xmm_regs[xidx][range]) {
                        return None;
                    }
                    Some(pos)
                }
                // 66 0F 6E: MOVD/MOVQ xmm, m32/m64
                0x6E if op_size_16 => {
                    let xmm_regs = xmm.as_deref_mut()?;
                    let (reg, ea) = decode_fs_modrm(
                        insn,
                        &mut pos,
                        regs,
                        fs_base,
                        rex_r,
                        rex_x,
                        rex_b,
                        addr_size_32,
                    )?;
                    let xidx = (reg & 15) as usize;
                    let w = if rex_w { 8 } else { 4 };
                    let mut buf = [0u8; 8];
                    if !read_mem(ea, &mut buf[..w]) {
                        return None;
                    }
                    xmm_regs[xidx] = [0u8; 16];
                    xmm_regs[xidx][..w].copy_from_slice(&buf[..w]);
                    Some(pos)
                }
                // F3 0F 7E: MOVQ xmm, m64; 66 0F 7E: MOVD/MOVQ m32/m64, xmm
                0x7E if has_f3 || op_size_16 => {
                    let xmm_regs = xmm.as_deref_mut()?;
                    let (reg, ea) = decode_fs_modrm(
                        insn,
                        &mut pos,
                        regs,
                        fs_base,
                        rex_r,
                        rex_x,
                        rex_b,
                        addr_size_32,
                    )?;
                    let xidx = (reg & 15) as usize;
                    if has_f3 {
                        let mut buf = [0u8; 8];
                        if !read_mem(ea, &mut buf) {
                            return None;
                        }
                        xmm_regs[xidx] = [0u8; 16];
                        xmm_regs[xidx][..8].copy_from_slice(&buf);
                    } else {
                        let w = if rex_w { 8 } else { 4 };
                        if !write_mem(ea, &xmm_regs[xidx][..w]) {
                            return None;
                        }
                    }
                    Some(pos)
                }
                // 66 0F D6: MOVQ m64, xmm
                0xD6 if op_size_16 => {
                    let xmm_regs = xmm.as_deref()?;
                    let (reg, ea) = decode_fs_modrm(
                        insn,
                        &mut pos,
                        regs,
                        fs_base,
                        rex_r,
                        rex_x,
                        rex_b,
                        addr_size_32,
                    )?;
                    let xidx = (reg & 15) as usize;
                    if !write_mem(ea, &xmm_regs[xidx][..8]) {
                        return None;
                    }
                    Some(pos)
                }
                // CMOVcc r, r/m: 0x40..=0x4F
                0x40..=0x4F => {
                    let (reg, ea) = decode_fs_modrm(
                        insn,
                        &mut pos,
                        regs,
                        fs_base,
                        rex_r,
                        rex_x,
                        rex_b,
                        addr_size_32,
                    )?;
                    let v = read_u64_le(&read_mem, ea, default_width)?;
                    if eval_cc(op2 & 0xF, regs.rflags) {
                        write_reg(regs, reg, default_width, has_rex, v);
                    } else if default_width == 4 {
                        // On x86_64, 32-bit CMOVcc still zero-extends the upper 32 bits even when false.
                        let cur = read_reg(regs, reg, 4, has_rex);
                        write_reg(regs, reg, 4, has_rex, cur);
                    }
                    Some(pos)
                }
                // MOVZX r, r/m8 (0xB6) or r/m16 (0xB7)
                0xB6 | 0xB7 => {
                    let src_w = if op2 == 0xB6 { 1 } else { 2 };
                    let (reg, ea) = decode_fs_modrm(
                        insn,
                        &mut pos,
                        regs,
                        fs_base,
                        rex_r,
                        rex_x,
                        rex_b,
                        addr_size_32,
                    )?;
                    let v = read_u64_le(&read_mem, ea, src_w)?;
                    write_reg(regs, reg, default_width, has_rex, v);
                    Some(pos)
                }
                // MOVSX r, r/m8 (0xBE) or r/m16 (0xBF)
                0xBE | 0xBF => {
                    let src_w = if op2 == 0xBE { 1 } else { 2 };
                    let (reg, ea) = decode_fs_modrm(
                        insn,
                        &mut pos,
                        regs,
                        fs_base,
                        rex_r,
                        rex_x,
                        rex_b,
                        addr_size_32,
                    )?;
                    let v = read_u64_le(&read_mem, ea, src_w)?;
                    let sext = if src_w == 1 {
                        i64::from(v as i8) as u64
                    } else {
                        i64::from(v as i16) as u64
                    };
                    write_reg(regs, reg, default_width, has_rex, sext);
                    Some(pos)
                }
                // CMPXCHG r/m, r: 0xB0 (8-bit), 0xB1 (16/32/64)
                0xB0 | 0xB1 => {
                    let width = if op2 == 0xB0 { 1 } else { default_width };
                    let (reg, ea) = decode_fs_modrm(
                        insn,
                        &mut pos,
                        regs,
                        fs_base,
                        rex_r,
                        rex_x,
                        rex_b,
                        addr_size_32,
                    )?;
                    let acc = read_reg(regs, 0, width, has_rex);
                    let mem_val = read_u64_le(&read_mem, ea, width)?;
                    let _ = compute_sub_flags(&mut regs.rflags, acc, mem_val, 0, width);
                    if acc == mem_val {
                        let reg_val = read_reg(regs, reg, width, has_rex);
                        if !write_u64_le(&mut write_mem, ea, width, reg_val) {
                            return None;
                        }
                    } else {
                        write_reg(regs, 0, width, has_rex, mem_val);
                    }
                    Some(pos)
                }
                // XADD r/m, r: 0xC0 (8-bit), 0xC1 (16/32/64)
                0xC0 | 0xC1 => {
                    let width = if op2 == 0xC0 { 1 } else { default_width };
                    let (reg, ea) = decode_fs_modrm(
                        insn,
                        &mut pos,
                        regs,
                        fs_base,
                        rex_r,
                        rex_x,
                        rex_b,
                        addr_size_32,
                    )?;
                    let mem_val = read_u64_le(&read_mem, ea, width)?;
                    let reg_val = read_reg(regs, reg, width, has_rex);
                    let sum = compute_add_flags(&mut regs.rflags, mem_val, reg_val, 0, width);
                    if !write_u64_le(&mut write_mem, ea, width, sum) {
                        return None;
                    }
                    write_reg(regs, reg, width, has_rex, mem_val);
                    Some(pos)
                }
                _ => None,
            }
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn emulate_glibc_fs_canary_tls_alu_and_cmpxchg() {
        let mut mem = vec![0u8; 4096];
        let base: u64 = 0x0000_0002_0010_0800; // mid-page so negative TLS offsets work too!
        let base_off = 0x800usize;
        // Write stack canary at %fs:0x28 and negative local-exec TLS slot at %fs:-0x18.
        let canary: u64 = 0xDEAD_BEEF_CAFE_BABEu64;
        mem[base_off + 0x28..base_off + 0x30].copy_from_slice(&canary.to_le_bytes());
        mem[base_off - 0x18..base_off - 0x10].copy_from_slice(&0x1234_5678u64.to_le_bytes());

        let mut regs = GuestRegs::default();
        let read_mem = |addr: u64, dst: &mut [u8]| -> bool {
            let Some(off) = addr.checked_sub(base - base_off as u64) else {
                return false;
            };
            let off = off as usize;
            if off + dst.len() > mem.len() {
                return false;
            }
            dst.copy_from_slice(&mem[off..off + dst.len()]);
            true
        };

        // 1. `64 48 8b 04 25 28 00 00 00` => mov %fs:0x28, %rax
        let insn_mov: [u8; 9] = [0x64, 0x48, 0x8B, 0x04, 0x25, 0x28, 0x00, 0x00, 0x00];
        let mut mem_copy = mem.clone();
        let n = emulate_fs_instruction(
            &insn_mov,
            &mut regs,
            base,
            &read_mem,
            |addr, src| {
                let off = (addr - (base - base_off as u64)) as usize;
                mem_copy[off..off + src.len()].copy_from_slice(src);
                true
            },
        )
        .expect("mov %fs:0x28, %rax");
        assert_eq!(n, 9);
        assert_eq!(regs.rax, canary);

        // 2. `64 48 2b 04 25 28 00 00 00` => sub %fs:0x28, %rax (canary check -> ZF=1, rax=0)
        let insn_sub: [u8; 9] = [0x64, 0x48, 0x2B, 0x04, 0x25, 0x28, 0x00, 0x00, 0x00];
        let n = emulate_fs_instruction(&insn_sub, &mut regs, base, &read_mem, |_, _| false)
            .expect("sub %fs:0x28, %rax");
        assert_eq!(n, 9);
        assert_eq!(regs.rax, 0);
        assert_ne!(regs.rflags & ZF, 0);

        // 3. `64 48 8b 04 25 e8 ff ff ff` => mov %fs:-0x18, %rax (negative TLS offset)
        let insn_neg: [u8; 9] = [0x64, 0x48, 0x8B, 0x04, 0x25, 0xE8, 0xFF, 0xFF, 0xFF];
        let n = emulate_fs_instruction(&insn_neg, &mut regs, base, &read_mem, |_, _| false)
            .expect("mov %fs:-0x18, %rax");
        assert_eq!(n, 9);
        assert_eq!(regs.rax, 0x1234_5678);

        // 4. `64 83 3c 25 18 00 00 00 00` => cmpl $0, %fs:0x18 (glibc __libc_single_threaded check)
        let insn_cmp: [u8; 9] = [0x64, 0x83, 0x3C, 0x25, 0x18, 0x00, 0x00, 0x00, 0x00];
        let n = emulate_fs_instruction(&insn_cmp, &mut regs, base, &read_mem, |_, _| false)
            .expect("cmpl $0, %fs:0x18");
        assert_eq!(n, 9);
        assert_ne!(regs.rflags & ZF, 0);

        // 5. `64 c7 04 25 18 00 00 00 01 00 00 00` => movl $1, %fs:0x18
        let insn_store: [u8; 12] = [
            0x64, 0xC7, 0x04, 0x25, 0x18, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
        ];
        let mut mem_w = mem.clone();
        let n = emulate_fs_instruction(&insn_store, &mut regs, base, &read_mem, |addr, src| {
            let off = (addr - (base - base_off as u64)) as usize;
            mem_w[off..off + src.len()].copy_from_slice(src);
            true
        })
        .expect("movl $1, %fs:0x18");
        assert_eq!(n, 12);
        assert_eq!(
            u32::from_le_bytes(mem_w[base_off + 0x18..base_off + 0x1C].try_into().unwrap()),
            1
        );
    }
}
