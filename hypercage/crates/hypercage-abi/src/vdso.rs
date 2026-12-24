//! Pure-safe (`#![forbid(unsafe_code)]`) Ring-3 guest vDSO (`linux-vdso.so.1`)
//! and `vvar` shared data page synthesizer.
//!
//! Zero guest kernel code runs inside KVM: the host VMM populates the 4 KiB
//! `USER_RO` `vvar` page immediately preceding the 4 KiB `USER_RX` `linux-vdso.so.1`
//! ELF64 shared object (referenced by `AT_SYSINFO_EHDR` in `auxv`).
//!
//! Ring-3 callers invoke `__vdso_clock_gettime`, `clock_gettime`, `__vdso_gettimeofday`,
//! `gettimeofday`, `__vdso_time`, `time`, and `__vdso_getcpu` directly using
//! `RDTSC` + RIP-relative `vvar` loads with ZERO `#VMEXIT`s (~15-25 ns/call).
//! Unsupported clocks fall back cleanly to `syscall`.

use crate::elf::{ELFCLASS64, ELFDATA2LSB, ELF_MAGIC, EM_X86_64, ET_DYN, PF_R, PF_X, PT_DYNAMIC, PT_LOAD};
use crate::syscall::{
    CLOCK_MONOTONIC, CLOCK_MONOTONIC_COARSE, CLOCK_MONOTONIC_RAW, CLOCK_REALTIME,
    CLOCK_REALTIME_COARSE, SYS_CLOCK_GETTIME, SYS_GETTIMEOFDAY, SYS_RT_SIGRETURN, SYS_TIME,
};

pub const VDSO_PAGE_SIZE: usize = 4096;
pub const VVAR_PAGE_SIZE: usize = 4096;

/// Bit 0 in `VvarData::flags`: TSC calibration is valid and Ring-3 fast path is active.
pub const VVAR_FLAG_TSC_VALID: u32 = 1 << 0;

// Fixed byte offsets inside the 4 KiB `vvar` page.
pub const VVAR_OFF_SEQ: usize = 0x00;
pub const VVAR_OFF_PID: usize = 0x04;
pub const VVAR_OFF_TID: usize = 0x08;
pub const VVAR_OFF_CPU_ID: usize = 0x0C;
pub const VVAR_OFF_NODE_ID: usize = 0x10;
pub const VVAR_OFF_TSC_SHIFT: usize = 0x14;
pub const VVAR_OFF_TSC_MULT: usize = 0x18;
pub const VVAR_OFF_FLAGS: usize = 0x1C;
pub const VVAR_OFF_BASE_TSC: usize = 0x20;
pub const VVAR_OFF_MONO_SEC: usize = 0x28;
pub const VVAR_OFF_MONO_NSEC: usize = 0x30;
pub const VVAR_OFF_REAL_SEC: usize = 0x38;
pub const VVAR_OFF_REAL_NSEC: usize = 0x40;

/// Host-populated read-only `vvar` data page mapped immediately before `vdso`
/// (`vvar_va == vdso_va - 0x1000`).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct VvarData {
    pub seq: u32,
    pub pid: u32,
    pub tid: u32,
    pub cpu_id: u32,
    pub node_id: u32,
    pub tsc_shift: u32,
    pub tsc_mult: u32,
    pub flags: u32,
    pub base_tsc: u64,
    pub mono_sec: i64,
    pub mono_nsec: i64,
    pub real_sec: i64,
    pub real_nsec: i64,
}

impl VvarData {
    /// Compute `(mult, shift)` for `delta_ns = (delta_tsc * mult) >> shift`
    /// given a TSC frequency in kHz (e.g. `3_500_000` for 3.5 GHz).
    pub fn mult_shift_from_khz(tsc_khz: u64) -> (u32, u32) {
        let khz = tsc_khz.max(1);
        let shift: u32 = 22;
        // ns = delta_tsc * 1_000_000 / khz
        let mult_u128 = ((1_000_000u128 << shift) + (u128::from(khz) / 2)) / u128::from(khz);
        let mult = mult_u128.min(u128::from(u32::MAX)) as u32;
        (mult, shift)
    }

    /// Serialize into a 4 KiB page image ready to write into guest `vvar` RAM.
    pub fn to_page(&self) -> [u8; VVAR_PAGE_SIZE] {
        let mut page = [0u8; VVAR_PAGE_SIZE];
        page[VVAR_OFF_SEQ..VVAR_OFF_SEQ + 4].copy_from_slice(&self.seq.to_le_bytes());
        page[VVAR_OFF_PID..VVAR_OFF_PID + 4].copy_from_slice(&self.pid.to_le_bytes());
        page[VVAR_OFF_TID..VVAR_OFF_TID + 4].copy_from_slice(&self.tid.to_le_bytes());
        page[VVAR_OFF_CPU_ID..VVAR_OFF_CPU_ID + 4].copy_from_slice(&self.cpu_id.to_le_bytes());
        page[VVAR_OFF_NODE_ID..VVAR_OFF_NODE_ID + 4].copy_from_slice(&self.node_id.to_le_bytes());
        page[VVAR_OFF_TSC_SHIFT..VVAR_OFF_TSC_SHIFT + 4]
            .copy_from_slice(&self.tsc_shift.to_le_bytes());
        page[VVAR_OFF_TSC_MULT..VVAR_OFF_TSC_MULT + 4]
            .copy_from_slice(&self.tsc_mult.to_le_bytes());
        page[VVAR_OFF_FLAGS..VVAR_OFF_FLAGS + 4].copy_from_slice(&self.flags.to_le_bytes());
        page[VVAR_OFF_BASE_TSC..VVAR_OFF_BASE_TSC + 8]
            .copy_from_slice(&self.base_tsc.to_le_bytes());
        page[VVAR_OFF_MONO_SEC..VVAR_OFF_MONO_SEC + 8]
            .copy_from_slice(&self.mono_sec.to_le_bytes());
        page[VVAR_OFF_MONO_NSEC..VVAR_OFF_MONO_NSEC + 8]
            .copy_from_slice(&self.mono_nsec.to_le_bytes());
        page[VVAR_OFF_REAL_SEC..VVAR_OFF_REAL_SEC + 8]
            .copy_from_slice(&self.real_sec.to_le_bytes());
        page[VVAR_OFF_REAL_NSEC..VVAR_OFF_REAL_NSEC + 8]
            .copy_from_slice(&self.real_nsec.to_le_bytes());
        page
    }
}

/// Synthesized 4 KiB `linux-vdso.so.1` ELF64 shared object and entry offsets.
#[derive(Debug, Clone)]
pub struct VdsoImage {
    pub bytes: [u8; VDSO_PAGE_SIZE],
    pub clock_gettime_off: u64,
    pub gettimeofday_off: u64,
    pub time_off: u64,
    pub getcpu_off: u64,
    /// Offset of the W^X-safe Ring-3 `rt_sigreturn` restorer stub (`mov eax, 15; syscall`).
    pub rt_sigreturn_off: u64,
}

// Dynamic section tags
const DT_NULL: u64 = 0;
const DT_HASH: u64 = 4;
const DT_STRTAB: u64 = 5;
const DT_SYMTAB: u64 = 6;
const DT_STRSZ: u64 = 10;
const DT_SYMENT: u64 = 11;
const DT_SONAME: u64 = 14;
const DT_VERSYM: u64 = 0x6FFF_FFF0;
const DT_VERDEF: u64 = 0x6FFF_FFFC;
const DT_VERDEFNUM: u64 = 0x6FFF_FFFD;

// Symbol binding / type
const STB_GLOBAL: u8 = 1;
const STB_WEAK: u8 = 2;
const STT_FUNC: u8 = 2;

/// Classic SysV ELF symbol hash function.
pub fn elf_sysv_hash(name: &[u8]) -> u32 {
    let mut h: u32 = 0;
    for &b in name {
        h = (h << 4).wrapping_add(u32::from(b));
        let g = h & 0xF000_0000;
        if g != 0 {
            h ^= g >> 24;
        }
        h &= !g;
    }
    h
}

/// Minimal pure-safe x86_64 emitter with forward jump patching for vDSO code.
struct VdsoAsm {
    base_off: usize,
    buf: Vec<u8>,
}

impl VdsoAsm {
    fn new(base_off: usize) -> Self {
        Self {
            base_off,
            buf: Vec::with_capacity(512),
        }
    }

    fn cur_off(&self) -> usize {
        self.base_off + self.buf.len()
    }

    fn align16(&mut self) {
        while !self.cur_off().is_multiple_of(16) {
            self.buf.push(0x90); // nop
        }
    }

    fn emit(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    /// `lea r8, [rip + disp32]` pointing to `vvar` at `vdso_base - 0x1000`.
    fn lea_r8_vvar(&mut self) {
        let next_off = self.cur_off() + 7;
        let disp = -(VVAR_PAGE_SIZE as i32) - (next_off as i32);
        self.emit(&[0x4C, 0x8D, 0x05]);
        self.emit(&disp.to_le_bytes());
    }

    fn jz_rel32_placeholder(&mut self) -> usize {
        self.emit(&[0x0F, 0x84, 0, 0, 0, 0]);
        self.buf.len() - 4
    }

    fn je_rel32_placeholder(&mut self) -> usize {
        self.jz_rel32_placeholder()
    }

    fn jnz_rel32_placeholder(&mut self) -> usize {
        self.emit(&[0x0F, 0x85, 0, 0, 0, 0]);
        self.buf.len() - 4
    }

    fn jb_rel32_placeholder(&mut self) -> usize {
        self.emit(&[0x0F, 0x82, 0, 0, 0, 0]);
        self.buf.len() - 4
    }

    fn jmp_rel32_placeholder(&mut self) -> usize {
        self.emit(&[0xE9, 0, 0, 0, 0]);
        self.buf.len() - 4
    }

    fn patch_rel32(&mut self, patch_pos: usize) {
        let target = self.buf.len();
        let rel = (target as isize - (patch_pos as isize + 4)) as i32;
        self.buf[patch_pos..patch_pos + 4].copy_from_slice(&rel.to_le_bytes());
    }

    /// Emit `RDTSC` + 128-bit `(delta_tsc * mult) >> shift` + `base_nsec` -> `(r9 = sec, rax = nsec)`.
    /// Expects `r8 = vvar_base`, `r9 = base_sec`, `r10 = base_nsec`.
    fn emit_tsc_to_sec_nsec(&mut self) {
        // rdtsc -> edx:eax
        self.emit(&[0x0F, 0x31]);
        // shl rdx, 32
        self.emit(&[0x48, 0xC1, 0xE2, 0x20]);
        // or rax, rdx
        self.emit(&[0x48, 0x09, 0xD0]);
        // sub rax, [r8 + VVAR_OFF_BASE_TSC]
        self.emit(&[0x49, 0x2B, 0x40, VVAR_OFF_BASE_TSC as u8]);
        // jnb +2 (if cur_tsc >= base_tsc, keep rax; else clamp to 0)
        self.emit(&[0x73, 0x02]);
        // xor eax, eax
        self.emit(&[0x31, 0xC0]);
        // mov ecx, [r8 + VVAR_OFF_TSC_MULT]
        self.emit(&[0x41, 0x8B, 0x48, VVAR_OFF_TSC_MULT as u8]);
        // mul rcx -> rdx:rax = delta_tsc * mult
        self.emit(&[0x48, 0xF7, 0xE1]);
        // mov ecx, [r8 + VVAR_OFF_TSC_SHIFT]
        self.emit(&[0x41, 0x8B, 0x48, VVAR_OFF_TSC_SHIFT as u8]);
        // shrd rax, rdx, cl -> rax = delta_ns
        self.emit(&[0x48, 0x0F, 0xAD, 0xD0]);
        // add rax, r10 (base_nsec)
        self.emit(&[0x4C, 0x01, 0xD0]);
        // mov ecx, 1_000_000_000
        self.emit(&[0xB9]);
        self.emit(&1_000_000_000u32.to_le_bytes());
        // cmp rax, rcx
        self.emit(&[0x48, 0x39, 0xC8]);
        let jb_done = self.jb_rel32_placeholder();
        // xor edx, edx; div rcx; add r9, rax; mov rax, rdx
        self.emit(&[0x31, 0xD2]);
        self.emit(&[0x48, 0xF7, 0xF1]);
        self.emit(&[0x49, 0x01, 0xC1]);
        self.emit(&[0x48, 0x89, 0xD0]);
        self.patch_rel32(jb_done);
    }
}

/// Build the 4 KiB valid ELF64 `linux-vdso.so.1` image.
pub fn build_vdso_image() -> VdsoImage {
    const CODE_BASE: usize = 0x800;
    let mut asm = VdsoAsm::new(CODE_BASE);

    // === 1. __vdso_clock_gettime(int clk_id [edi], struct timespec *tp [rsi]) ===
    asm.align16();
    let clock_gettime_off = asm.cur_off() as u64;
    // test rsi, rsi; jnz .nonnull; mov rax, -14 (-EFAULT); ret
    asm.emit(&[0x48, 0x85, 0xF6]);
    let jnz_nonnull = asm.jnz_rel32_placeholder();
    asm.emit(&[0x48, 0xC7, 0xC0, 0xF2, 0xFF, 0xFF, 0xFF, 0xC3]);
    asm.patch_rel32(jnz_nonnull);

    asm.lea_r8_vvar();
    // test byte ptr [r8 + VVAR_OFF_FLAGS], 1; jz .fallback
    asm.emit(&[0x41, 0xF6, 0x40, VVAR_OFF_FLAGS as u8, VVAR_FLAG_TSC_VALID as u8]);
    let jz_fallback_flag = asm.jz_rel32_placeholder();

    // cmp edi, CLOCK_MONOTONIC / CLOCK_MONOTONIC_RAW / CLOCK_MONOTONIC_COARSE
    asm.emit(&[0x83, 0xFF, CLOCK_MONOTONIC as u8]);
    let je_mono1 = asm.je_rel32_placeholder();
    asm.emit(&[0x83, 0xFF, CLOCK_MONOTONIC_RAW as u8]);
    let je_mono2 = asm.je_rel32_placeholder();
    asm.emit(&[0x83, 0xFF, CLOCK_MONOTONIC_COARSE as u8]);
    let je_mono3 = asm.je_rel32_placeholder();
    // cmp edi, CLOCK_REALTIME / CLOCK_REALTIME_COARSE
    asm.emit(&[0x83, 0xFF, CLOCK_REALTIME as u8]);
    let je_real1 = asm.je_rel32_placeholder();
    asm.emit(&[0x83, 0xFF, CLOCK_REALTIME_COARSE as u8]);
    let je_real2 = asm.je_rel32_placeholder();

    // Fallback to host syscall for unsupported clock IDs.
    asm.patch_rel32(jz_fallback_flag);
    asm.emit(&[0xB8]);
    asm.emit(&(SYS_CLOCK_GETTIME as u32).to_le_bytes());
    asm.emit(&[0x0F, 0x05, 0xC3]); // syscall; ret

    // Monotonic base
    asm.patch_rel32(je_mono1);
    asm.patch_rel32(je_mono2);
    asm.patch_rel32(je_mono3);
    asm.emit(&[0x4D, 0x8B, 0x48, VVAR_OFF_MONO_SEC as u8]); // mov r9, [r8 + mono_sec]
    asm.emit(&[0x4D, 0x8B, 0x50, VVAR_OFF_MONO_NSEC as u8]); // mov r10, [r8 + mono_nsec]
    let jmp_compute = asm.jmp_rel32_placeholder();

    // Realtime base
    asm.patch_rel32(je_real1);
    asm.patch_rel32(je_real2);
    asm.emit(&[0x4D, 0x8B, 0x48, VVAR_OFF_REAL_SEC as u8]); // mov r9, [r8 + real_sec]
    asm.emit(&[0x4D, 0x8B, 0x50, VVAR_OFF_REAL_NSEC as u8]); // mov r10, [r8 + real_nsec]

    asm.patch_rel32(jmp_compute);
    asm.emit_tsc_to_sec_nsec();
    // mov [rsi], r9; mov [rsi+8], rax; xor eax, eax; ret
    asm.emit(&[0x4C, 0x89, 0x0E]);
    asm.emit(&[0x48, 0x89, 0x46, 0x08]);
    asm.emit(&[0x31, 0xC0, 0xC3]);
    let clock_gettime_size = (asm.cur_off() as u64) - clock_gettime_off;

    // === 2. __vdso_gettimeofday(struct timeval *tv [rdi], struct timezone *tz [rsi]) ===
    asm.align16();
    let gettimeofday_off = asm.cur_off() as u64;
    // If tz != NULL, zero [rsi] (8 bytes UTC timezone).
    asm.emit(&[0x48, 0x85, 0xF6]);
    let jz_no_tz = asm.jz_rel32_placeholder();
    asm.emit(&[0x48, 0xC7, 0x06, 0, 0, 0, 0]);
    asm.patch_rel32(jz_no_tz);
    // If tv == NULL, return 0.
    asm.emit(&[0x48, 0x85, 0xFF]);
    let jnz_has_tv = asm.jnz_rel32_placeholder();
    asm.emit(&[0x31, 0xC0, 0xC3]);
    asm.patch_rel32(jnz_has_tv);

    asm.lea_r8_vvar();
    asm.emit(&[0x41, 0xF6, 0x40, VVAR_OFF_FLAGS as u8, VVAR_FLAG_TSC_VALID as u8]);
    let jnz_gtod_fast = asm.jnz_rel32_placeholder();
    asm.emit(&[0xB8]);
    asm.emit(&(SYS_GETTIMEOFDAY as u32).to_le_bytes());
    asm.emit(&[0x0F, 0x05, 0xC3]);
    asm.patch_rel32(jnz_gtod_fast);

    asm.emit(&[0x4D, 0x8B, 0x48, VVAR_OFF_REAL_SEC as u8]);
    asm.emit(&[0x4D, 0x8B, 0x50, VVAR_OFF_REAL_NSEC as u8]);
    asm.emit_tsc_to_sec_nsec();
    // Convert nsec (rax) -> usec: div by 1000.
    asm.emit(&[0xB9]);
    asm.emit(&1000u32.to_le_bytes());
    asm.emit(&[0x31, 0xD2, 0x48, 0xF7, 0xF1]);
    // mov [rdi], r9; mov [rdi+8], rax; xor eax, eax; ret
    asm.emit(&[0x4C, 0x89, 0x0F]);
    asm.emit(&[0x48, 0x89, 0x47, 0x08]);
    asm.emit(&[0x31, 0xC0, 0xC3]);
    let gettimeofday_size = (asm.cur_off() as u64) - gettimeofday_off;

    // === 3. __vdso_time(time_t *tloc [rdi]) -> time_t [rax] ===
    asm.align16();
    let time_off = asm.cur_off() as u64;
    asm.lea_r8_vvar();
    asm.emit(&[0x41, 0xF6, 0x40, VVAR_OFF_FLAGS as u8, VVAR_FLAG_TSC_VALID as u8]);
    let jnz_time_fast = asm.jnz_rel32_placeholder();
    asm.emit(&[0xB8]);
    asm.emit(&(SYS_TIME as u32).to_le_bytes());
    asm.emit(&[0x0F, 0x05, 0xC3]);
    asm.patch_rel32(jnz_time_fast);

    asm.emit(&[0x4D, 0x8B, 0x48, VVAR_OFF_REAL_SEC as u8]);
    asm.emit(&[0x4D, 0x8B, 0x50, VVAR_OFF_REAL_NSEC as u8]);
    asm.emit_tsc_to_sec_nsec();
    // mov rax, r9
    asm.emit(&[0x4C, 0x89, 0xC8]);
    // test rdi, rdi; jz .done; mov [rdi], rax
    asm.emit(&[0x48, 0x85, 0xFF]);
    let jz_no_tloc = asm.jz_rel32_placeholder();
    asm.emit(&[0x48, 0x89, 0x07]);
    asm.patch_rel32(jz_no_tloc);
    asm.emit(&[0xC3]);
    let time_size = (asm.cur_off() as u64) - time_off;

    // === 4. __vdso_getcpu(unsigned *cpu [rdi], unsigned *node [rsi], void *tcache [rdx]) ===
    asm.align16();
    let getcpu_off = asm.cur_off() as u64;
    asm.lea_r8_vvar();
    asm.emit(&[0x48, 0x85, 0xFF]);
    let jz_no_cpu = asm.jz_rel32_placeholder();
    asm.emit(&[0x41, 0x8B, 0x40, VVAR_OFF_CPU_ID as u8]);
    asm.emit(&[0x89, 0x07]);
    asm.patch_rel32(jz_no_cpu);
    asm.emit(&[0x48, 0x85, 0xF6]);
    let jz_no_node = asm.jz_rel32_placeholder();
    asm.emit(&[0x41, 0x8B, 0x40, VVAR_OFF_NODE_ID as u8]);
    asm.emit(&[0x89, 0x06]);
    asm.patch_rel32(jz_no_node);
    asm.emit(&[0x31, 0xC0, 0xC3]);
    let getcpu_size = (asm.cur_off() as u64) - getcpu_off;

    // === 5. W^X-safe Ring-3 rt_sigreturn restorer stub (`mov eax, 15; syscall`) ===
    asm.align16();
    let rt_sigreturn_off = asm.cur_off() as u64;
    asm.emit(&[0xB8]);
    asm.emit(&(SYS_RT_SIGRETURN as u32).to_le_bytes());
    asm.emit(&[0x0F, 0x05]);

    assert!(
        CODE_BASE + asm.buf.len() <= VDSO_PAGE_SIZE,
        "vDSO code exceeded 4 KiB page"
    );

    // === Assemble ELF64 metadata in [0x000..0x800) ===
    let mut img = [0u8; VDSO_PAGE_SIZE];

    // Layout:
    // 0x000..0x040: Elf64_Ehdr (64 bytes)
    // 0x040..0x0B0: 2 x Elf64_Phdr (112 bytes: PT_LOAD, PT_DYNAMIC)
    // 0x100..0x1B0: .dynamic (11 entries * 16 = 176 bytes)
    // 0x200..0x2D8: .dynsym (9 * 24 = 216 bytes)
    // 0x300..0x350: .hash (nbucket=8, nchain=9 -> (2+8+9)*4 = 76 bytes)
    // 0x380..0x392: .gnu.version (9 * 2 = 18 bytes)
    // 0x3C0..0x420: .gnu.version_d (2 verdef + 2 verdaux = 2*(20+8) = 56 bytes)
    // 0x440..0x540: .dynstr
    // 0x800..     : .text (Ring-3 machine code)
    const DYN_OFF: usize = 0x100;
    const DYNSYM_OFF: usize = 0x200;
    const HASH_OFF: usize = 0x300;
    const VERSYM_OFF: usize = 0x380;
    const VERDEF_OFF: usize = 0x3C0;
    const DYNSTR_OFF: usize = 0x440;

    // Build .dynstr
    let mut dynstr = Vec::new();
    let mut add_str = |s: &str| -> u32 {
        let off = dynstr.len() as u32;
        dynstr.extend_from_slice(s.as_bytes());
        dynstr.push(0);
        off
    };
    let _empty_str = add_str("");
    let soname_str = add_str("linux-vdso.so.1");
    let ver_linux_str = add_str("LINUX_2.6");
    let s_vdso_clock_gettime = add_str("__vdso_clock_gettime");
    let s_clock_gettime = add_str("clock_gettime");
    let s_vdso_gettimeofday = add_str("__vdso_gettimeofday");
    let s_gettimeofday = add_str("gettimeofday");
    let s_vdso_time = add_str("__vdso_time");
    let s_time = add_str("time");
    let s_vdso_getcpu = add_str("__vdso_getcpu");
    let s_getcpu = add_str("getcpu");

    assert!(DYNSTR_OFF + dynstr.len() <= CODE_BASE);
    img[DYNSTR_OFF..DYNSTR_OFF + dynstr.len()].copy_from_slice(&dynstr);

    // Exported symbols table: (name_off, name_str, binding, value, size)
    let syms: [(u32, &str, u8, u64, u64); 8] = [
        (
            s_vdso_clock_gettime,
            "__vdso_clock_gettime",
            STB_GLOBAL,
            clock_gettime_off,
            clock_gettime_size,
        ),
        (
            s_clock_gettime,
            "clock_gettime",
            STB_WEAK,
            clock_gettime_off,
            clock_gettime_size,
        ),
        (
            s_vdso_gettimeofday,
            "__vdso_gettimeofday",
            STB_GLOBAL,
            gettimeofday_off,
            gettimeofday_size,
        ),
        (
            s_gettimeofday,
            "gettimeofday",
            STB_WEAK,
            gettimeofday_off,
            gettimeofday_size,
        ),
        (s_vdso_time, "__vdso_time", STB_GLOBAL, time_off, time_size),
        (s_time, "time", STB_WEAK, time_off, time_size),
        (
            s_vdso_getcpu,
            "__vdso_getcpu",
            STB_GLOBAL,
            getcpu_off,
            getcpu_size,
        ),
        (s_getcpu, "getcpu", STB_WEAK, getcpu_off, getcpu_size),
    ];

    // Write .dynsym (index 0 = STN_UNDEF, indices 1..=8 = exported functions)
    for (idx, &(name_off, _, bind, val, sz)) in syms.iter().enumerate() {
        let sym_idx = idx + 1;
        let off = DYNSYM_OFF + sym_idx * 24;
        img[off..off + 4].copy_from_slice(&name_off.to_le_bytes());
        img[off + 4] = (bind << 4) | STT_FUNC; // st_info
        img[off + 5] = 0; // st_other (STV_DEFAULT)
        img[off + 6..off + 8].copy_from_slice(&1u16.to_le_bytes()); // st_shndx (non-zero defined)
        img[off + 8..off + 16].copy_from_slice(&val.to_le_bytes());
        img[off + 16..off + 24].copy_from_slice(&sz.to_le_bytes());
    }

    // Write .hash (SysV hash table)
    const NBUCKET: usize = 8;
    const NCHAIN: usize = 9; // 1 + syms.len()
    let mut buckets = [0u32; NBUCKET];
    let mut chains = [0u32; NCHAIN];
    for (idx, &(_, name, _, _, _)) in syms.iter().enumerate() {
        let sym_idx = (idx + 1) as u32;
        let b = (elf_sysv_hash(name.as_bytes()) as usize) % NBUCKET;
        chains[sym_idx as usize] = buckets[b];
        buckets[b] = sym_idx;
    }
    img[HASH_OFF..HASH_OFF + 4].copy_from_slice(&(NBUCKET as u32).to_le_bytes());
    img[HASH_OFF + 4..HASH_OFF + 8].copy_from_slice(&(NCHAIN as u32).to_le_bytes());
    for (i, &b) in buckets.iter().enumerate() {
        let o = HASH_OFF + 8 + i * 4;
        img[o..o + 4].copy_from_slice(&b.to_le_bytes());
    }
    for (i, &c) in chains.iter().enumerate() {
        let o = HASH_OFF + 8 + NBUCKET * 4 + i * 4;
        img[o..o + 4].copy_from_slice(&c.to_le_bytes());
    }

    // Write .gnu.version (index 0 = VER_NDX_LOCAL(0), exported symbols = 2 ("LINUX_2.6"))
    img[VERSYM_OFF..VERSYM_OFF + 2].copy_from_slice(&0u16.to_le_bytes());
    for i in 1..=syms.len() {
        let o = VERSYM_OFF + i * 2;
        img[o..o + 2].copy_from_slice(&2u16.to_le_bytes());
    }

    // Write .gnu.version_d (2 Verdef entries: 1 = BASE "linux-vdso.so.1", 2 = "LINUX_2.6")
    // Entry 1 at VERDEF_OFF (size 20 + 8 = 28 bytes):
    let write_verdef = |buf: &mut [u8],
                        off: usize,
                        flags: u16,
                        ndx: u16,
                        hash: u32,
                        next: u32,
                        name_off: u32| {
        buf[off..off + 2].copy_from_slice(&1u16.to_le_bytes()); // vd_version = 1
        buf[off + 2..off + 4].copy_from_slice(&flags.to_le_bytes());
        buf[off + 4..off + 6].copy_from_slice(&ndx.to_le_bytes());
        buf[off + 6..off + 8].copy_from_slice(&1u16.to_le_bytes()); // vd_cnt = 1
        buf[off + 8..off + 12].copy_from_slice(&hash.to_le_bytes());
        buf[off + 12..off + 16].copy_from_slice(&20u32.to_le_bytes()); // vd_aux = 20
        buf[off + 16..off + 20].copy_from_slice(&next.to_le_bytes());
        // Elf64_Verdaux at off + 20 (8 bytes):
        buf[off + 20..off + 24].copy_from_slice(&name_off.to_le_bytes());
        buf[off + 24..off + 28].copy_from_slice(&0u32.to_le_bytes()); // vda_next = 0
    };
    write_verdef(
        &mut img,
        VERDEF_OFF,
        1, // VER_FLG_BASE
        1,
        elf_sysv_hash(b"linux-vdso.so.1"),
        28,
        soname_str,
    );
    write_verdef(
        &mut img,
        VERDEF_OFF + 28,
        0,
        2,
        elf_sysv_hash(b"LINUX_2.6"),
        0,
        ver_linux_str,
    );

    // Write .dynamic
    let dyn_entries: [(u64, u64); 11] = [
        (DT_SONAME, u64::from(soname_str)),
        (DT_HASH, HASH_OFF as u64),
        (DT_STRTAB, DYNSTR_OFF as u64),
        (DT_SYMTAB, DYNSYM_OFF as u64),
        (DT_STRSZ, dynstr.len() as u64),
        (DT_SYMENT, 24),
        (DT_VERSYM, VERSYM_OFF as u64),
        (DT_VERDEF, VERDEF_OFF as u64),
        (DT_VERDEFNUM, 2),
        (DT_NULL, 0),
        (DT_NULL, 0),
    ];
    for (i, &(tag, val)) in dyn_entries.iter().enumerate() {
        let o = DYN_OFF + i * 16;
        img[o..o + 8].copy_from_slice(&tag.to_le_bytes());
        img[o + 8..o + 16].copy_from_slice(&val.to_le_bytes());
    }

    // Write ELF64 header
    img[0..4].copy_from_slice(&ELF_MAGIC);
    img[4] = ELFCLASS64;
    img[5] = ELFDATA2LSB;
    img[6] = 1; // EV_CURRENT
    img[16..18].copy_from_slice(&ET_DYN.to_le_bytes());
    img[18..20].copy_from_slice(&EM_X86_64.to_le_bytes());
    img[20..24].copy_from_slice(&1u32.to_le_bytes());
    img[24..32].copy_from_slice(&clock_gettime_off.to_le_bytes()); // e_entry
    img[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    img[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    img[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    img[56..58].copy_from_slice(&2u16.to_le_bytes()); // e_phnum = 2

    // Program header 0: PT_LOAD (PF_R | PF_X, 4 KiB)
    let ph0 = 64;
    img[ph0..ph0 + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
    img[ph0 + 4..ph0 + 8].copy_from_slice(&(PF_R | PF_X).to_le_bytes());
    img[ph0 + 8..ph0 + 16].copy_from_slice(&0u64.to_le_bytes());
    img[ph0 + 16..ph0 + 24].copy_from_slice(&0u64.to_le_bytes());
    img[ph0 + 24..ph0 + 32].copy_from_slice(&0u64.to_le_bytes());
    img[ph0 + 32..ph0 + 40].copy_from_slice(&(VDSO_PAGE_SIZE as u64).to_le_bytes());
    img[ph0 + 40..ph0 + 48].copy_from_slice(&(VDSO_PAGE_SIZE as u64).to_le_bytes());
    img[ph0 + 48..ph0 + 56].copy_from_slice(&(VDSO_PAGE_SIZE as u64).to_le_bytes());

    // Program header 1: PT_DYNAMIC (PF_R)
    let ph1 = 64 + 56;
    let dyn_size = (dyn_entries.len() * 16) as u64;
    img[ph1..ph1 + 4].copy_from_slice(&PT_DYNAMIC.to_le_bytes());
    img[ph1 + 4..ph1 + 8].copy_from_slice(&PF_R.to_le_bytes());
    img[ph1 + 8..ph1 + 16].copy_from_slice(&(DYN_OFF as u64).to_le_bytes());
    img[ph1 + 16..ph1 + 24].copy_from_slice(&(DYN_OFF as u64).to_le_bytes());
    img[ph1 + 24..ph1 + 32].copy_from_slice(&(DYN_OFF as u64).to_le_bytes());
    img[ph1 + 32..ph1 + 40].copy_from_slice(&dyn_size.to_le_bytes());
    img[ph1 + 40..ph1 + 48].copy_from_slice(&dyn_size.to_le_bytes());
    img[ph1 + 48..ph1 + 56].copy_from_slice(&8u64.to_le_bytes());

    // Copy Ring-3 machine code
    img[CODE_BASE..CODE_BASE + asm.buf.len()].copy_from_slice(&asm.buf);

    VdsoImage {
        bytes: img,
        clock_gettime_off,
        gettimeofday_off,
        time_off,
        getcpu_off,
        rt_sigreturn_off,
    }
}

/// Pure-safe ELF64 SysV-hash symbol lookup on a synthesized vDSO image.
/// Returns the symbol's `st_value` offset relative to the vDSO base address.
pub fn lookup_vdso_symbol(vdso: &[u8], name: &str) -> Option<u64> {
    if vdso.len() < 64 || vdso[0..4] != ELF_MAGIC {
        return None;
    }
    let e_phoff = u64::from_le_bytes(vdso[32..40].try_into().ok()?) as usize;
    let e_phentsize = u16::from_le_bytes(vdso[54..56].try_into().ok()?) as usize;
    let e_phnum = u16::from_le_bytes(vdso[56..58].try_into().ok()?) as usize;

    let mut dyn_off = None;
    let mut dyn_sz = 0usize;
    for i in 0..e_phnum {
        let o = e_phoff + i * e_phentsize;
        let p_type = u32::from_le_bytes(vdso.get(o..o + 4)?.try_into().ok()?);
        if p_type == PT_DYNAMIC {
            dyn_off = Some(u64::from_le_bytes(vdso.get(o + 8..o + 16)?.try_into().ok()?) as usize);
            dyn_sz = u64::from_le_bytes(vdso.get(o + 32..o + 40)?.try_into().ok()?) as usize;
            break;
        }
    }
    let dyn_off = dyn_off?;

    let mut hash_off = None;
    let mut strtab_off = None;
    let mut symtab_off = None;
    let mut strsz = 0usize;
    for pos in (dyn_off..dyn_off + dyn_sz).step_by(16) {
        let tag = u64::from_le_bytes(vdso.get(pos..pos + 8)?.try_into().ok()?);
        let val = u64::from_le_bytes(vdso.get(pos + 8..pos + 16)?.try_into().ok()?) as usize;
        match tag {
            DT_NULL => break,
            DT_HASH => hash_off = Some(val),
            DT_STRTAB => strtab_off = Some(val),
            DT_SYMTAB => symtab_off = Some(val),
            DT_STRSZ => strsz = val,
            _ => {}
        }
    }
    let (hash_off, strtab_off, symtab_off) = (hash_off?, strtab_off?, symtab_off?);
    let nbucket = u32::from_le_bytes(vdso.get(hash_off..hash_off + 4)?.try_into().ok()?) as usize;
    let nchain =
        u32::from_le_bytes(vdso.get(hash_off + 4..hash_off + 8)?.try_into().ok()?) as usize;
    if nbucket == 0 {
        return None;
    }

    let bucket_idx = (elf_sysv_hash(name.as_bytes()) as usize) % nbucket;
    let b_off = hash_off + 8 + bucket_idx * 4;
    let mut sym_idx = u32::from_le_bytes(vdso.get(b_off..b_off + 4)?.try_into().ok()?) as usize;

    let mut steps = 0;
    while sym_idx != 0 && sym_idx < nchain && steps < nchain {
        steps += 1;
        let s_off = symtab_off + sym_idx * 24;
        let st_name = u32::from_le_bytes(vdso.get(s_off..s_off + 4)?.try_into().ok()?) as usize;
        let st_value = u64::from_le_bytes(vdso.get(s_off + 8..s_off + 16)?.try_into().ok()?);
        if st_name < strsz {
            let start = strtab_off + st_name;
            let end_limit = (strtab_off + strsz).min(vdso.len());
            if let Some(nul) = vdso[start..end_limit].iter().position(|&c| c == 0) {
                if &vdso[start..start + nul] == name.as_bytes() {
                    return Some(st_value);
                }
            }
        }
        let c_off = hash_off + 8 + nbucket * 4 + sym_idx * 4;
        sym_idx = u32::from_le_bytes(vdso.get(c_off..c_off + 4)?.try_into().ok()?) as usize;
    }
    None
}
