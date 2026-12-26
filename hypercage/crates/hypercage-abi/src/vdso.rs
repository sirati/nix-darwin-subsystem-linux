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

use std::sync::OnceLock;

use crate::elf::{
    ELFCLASS64, ELFDATA2LSB, ELF_MAGIC, EM_AARCH64, EM_X86_64, ET_DYN, PF_R, PF_X, PT_DYNAMIC,
    PT_LOAD,
};
use crate::syscall::{
    CLOCK_BOOTTIME, CLOCK_MONOTONIC, CLOCK_MONOTONIC_COARSE, CLOCK_MONOTONIC_RAW, CLOCK_REALTIME,
    CLOCK_REALTIME_COARSE, SYS_CLOCK_GETTIME, SYS_GETTID, SYS_GETTIMEOFDAY, SYS_RT_SIGRETURN,
    SYS_TIME,
};

pub const VDSO_PAGE_SIZE: usize = 4096;
pub const VVAR_PAGE_SIZE: usize = 4096;

/// Bit 0 in `VvarData::flags`: TSC calibration is valid and Ring-3 fast path is active.
pub const VVAR_FLAG_TSC_VALID: u32 = 1 << 0;
/// Bit 1 in `VvarData::flags`: process has multiple threads (`__vdso_gettid` falls back to `SYS_gettid`).
pub const VVAR_FLAG_MULTITHREADED: u32 = 1 << 1;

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
        let shift: u32 = 25;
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
    pub getpid_off: u64,
    pub gettid_off: u64,
    /// Offset of the W^X-safe Ring-3 `rt_sigreturn` restorer stub (`mov eax, 15; syscall`).
    pub rt_sigreturn_off: u64,
}

/// Return a cached process-global immutable `VdsoImage` synthesized once on first use.
pub fn vdso_image() -> &'static VdsoImage {
    static CACHED: OnceLock<VdsoImage> = OnceLock::new();
    CACHED.get_or_init(build_vdso_image)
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

    // cmp edi, CLOCK_MONOTONIC / CLOCK_MONOTONIC_RAW / CLOCK_MONOTONIC_COARSE / CLOCK_BOOTTIME
    asm.emit(&[0x83, 0xFF, CLOCK_MONOTONIC as u8]);
    let je_mono1 = asm.je_rel32_placeholder();
    asm.emit(&[0x83, 0xFF, CLOCK_MONOTONIC_RAW as u8]);
    let je_mono2 = asm.je_rel32_placeholder();
    asm.emit(&[0x83, 0xFF, CLOCK_MONOTONIC_COARSE as u8]);
    let je_mono3 = asm.je_rel32_placeholder();
    asm.emit(&[0x83, 0xFF, CLOCK_BOOTTIME as u8]);
    let je_mono4 = asm.je_rel32_placeholder();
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
    asm.patch_rel32(je_mono4);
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

    // === 5. __vdso_getpid(void) -> pid_t [eax] ===
    asm.align16();
    let getpid_off = asm.cur_off() as u64;
    asm.lea_r8_vvar();
    // mov eax, dword ptr [r8 + VVAR_OFF_PID]; ret
    asm.emit(&[0x41, 0x8B, 0x40, VVAR_OFF_PID as u8, 0xC3]);
    let getpid_size = (asm.cur_off() as u64) - getpid_off;

    // === 6. __vdso_gettid(void) -> pid_t [eax] ===
    // Single-threaded fast path loads [r8 + VVAR_OFF_TID] with 0 #VMEXITs;
    // multi-threaded processes set VVAR_FLAG_MULTITHREADED and fall back to SYS_gettid.
    asm.align16();
    let gettid_off = asm.cur_off() as u64;
    asm.lea_r8_vvar();
    asm.emit(&[
        0x41,
        0xF6,
        0x40,
        VVAR_OFF_FLAGS as u8,
        VVAR_FLAG_MULTITHREADED as u8,
    ]);
    let jnz_mt_gettid = asm.jnz_rel32_placeholder();
    asm.emit(&[0x41, 0x8B, 0x40, VVAR_OFF_TID as u8, 0xC3]);
    asm.patch_rel32(jnz_mt_gettid);
    asm.emit(&[0xB8]);
    asm.emit(&(SYS_GETTID as u32).to_le_bytes());
    asm.emit(&[0x0F, 0x05, 0xC3]);
    let gettid_size = (asm.cur_off() as u64) - gettid_off;

    // === 7. W^X-safe Ring-3 rt_sigreturn restorer stub (`mov eax, 15; syscall`) ===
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
    // 0x200..0x338: .dynsym (13 * 24 = 312 bytes)
    // 0x380..0x3FC: .hash (nbucket=16, nchain=13 -> (2+16+13)*4 = 124 bytes)
    // 0x400..0x41A: .gnu.version (13 * 2 = 26 bytes)
    // 0x440..0x478: .gnu.version_d (2 verdef + 2 verdaux = 56 bytes)
    // 0x480..0x5A0: .dynstr
    // 0x800..     : .text (Ring-3 machine code)
    const DYN_OFF: usize = 0x100;
    const DYNSYM_OFF: usize = 0x200;
    const HASH_OFF: usize = 0x380;
    const VERSYM_OFF: usize = 0x400;
    const VERDEF_OFF: usize = 0x440;
    const DYNSTR_OFF: usize = 0x480;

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
    let s_vdso_getpid = add_str("__vdso_getpid");
    let s_getpid = add_str("getpid");
    let s_vdso_gettid = add_str("__vdso_gettid");
    let s_gettid = add_str("gettid");

    assert!(DYNSTR_OFF + dynstr.len() <= CODE_BASE);
    img[DYNSTR_OFF..DYNSTR_OFF + dynstr.len()].copy_from_slice(&dynstr);

    // Exported symbols table: (name_off, name_str, binding, value, size)
    let syms: [(u32, &str, u8, u64, u64); 12] = [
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
        (
            s_vdso_getpid,
            "__vdso_getpid",
            STB_GLOBAL,
            getpid_off,
            getpid_size,
        ),
        (s_getpid, "getpid", STB_WEAK, getpid_off, getpid_size),
        (
            s_vdso_gettid,
            "__vdso_gettid",
            STB_GLOBAL,
            gettid_off,
            gettid_size,
        ),
        (s_gettid, "gettid", STB_WEAK, gettid_off, gettid_size),
    ];

    // Write .dynsym (index 0 = STN_UNDEF, indices 1..=12 = exported functions)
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
    const NBUCKET: usize = 16;
    const NCHAIN: usize = 13; // 1 + syms.len()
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
        getpid_off,
        gettid_off,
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

/// Synthesized AArch64 `linux-vdso.so.1` ELF64 shared object (valid for both 4 KiB
/// and Apple Silicon 16 KiB pages, with `vvar` mapped immediately below `vdso` at
/// `vdso_base - page_size`).
#[derive(Debug, Clone)]
pub struct Aarch64VdsoImage {
    pub bytes: [u8; VDSO_PAGE_SIZE],
    pub page_size: u64,
    pub clock_gettime_off: u64,
    pub gettimeofday_off: u64,
    pub clock_getres_off: u64,
    pub getpid_off: u64,
    pub gettid_off: u64,
    pub rt_sigreturn_off: u64,
}

/// Return a cached AArch64 `linux-vdso.so.1` image for 4 KiB pages.
pub fn aarch64_vdso_image_4k() -> &'static Aarch64VdsoImage {
    static CACHED: OnceLock<Aarch64VdsoImage> = OnceLock::new();
    CACHED.get_or_init(|| build_aarch64_vdso_image(4096))
}

/// Return a cached AArch64 `linux-vdso.so.1` image for Apple Silicon 16 KiB pages.
pub fn aarch64_vdso_image_16k() -> &'static Aarch64VdsoImage {
    static CACHED: OnceLock<Aarch64VdsoImage> = OnceLock::new();
    CACHED.get_or_init(|| build_aarch64_vdso_image(16384))
}

/// Pure-safe AArch64 instruction emitter for EL0 vDSO fast paths.
struct Aarch64VdsoAsm {
    base_off: usize,
    words: Vec<u32>,
}

impl Aarch64VdsoAsm {
    fn new(base_off: usize) -> Self {
        Self {
            base_off,
            words: Vec::with_capacity(128),
        }
    }

    fn cur_off(&self) -> usize {
        self.base_off + self.words.len() * 4
    }

    fn align16(&mut self) {
        while !self.cur_off().is_multiple_of(16) {
            self.emit(0xD503_201F); // nop
        }
    }

    fn emit(&mut self, insn: u32) {
        self.words.push(insn);
    }

    /// `adrp x9, -page_size` (since all vDSO code sits inside `[0x800..0x1000)`,
    /// `PC & !0xFFF == vdso_base`, so subtracting `page_size / 4096` 4 KiB pages yields `vvar_base`).
    fn emit_adrp_x9_vvar(&mut self, page_size: u64) {
        let delta_4k_pages = -((page_size / 4096) as i32);
        let imm21 = (delta_4k_pages as u32) & 0x1F_FFFF;
        let immlo = imm21 & 0x3;
        let immhi = (imm21 >> 2) & 0x7_FFFF;
        // ADRP X9, #delta: 1 | immlo[1:0] | 10000 | immhi[18:0] | Rd(9)
        let insn = (1u32 << 31) | (immlo << 29) | (0b10000 << 24) | (immhi << 5) | 9;
        self.emit(insn);
    }

    /// `ldr w<rt>, [x<rn>, #imm_bytes]` (imm_bytes must be 4-byte aligned).
    fn emit_ldr_w(&mut self, rt: u32, rn: u32, imm_bytes: usize) {
        let imm12 = ((imm_bytes / 4) as u32) & 0xFFF;
        self.emit(0xB940_0000 | (imm12 << 10) | (rn << 5) | rt);
    }

    /// `ldr x<rt>, [x<rn>, #imm_bytes]` (imm_bytes must be 8-byte aligned).
    fn emit_ldr_x(&mut self, rt: u32, rn: u32, imm_bytes: usize) {
        let imm12 = ((imm_bytes / 8) as u32) & 0xFFF;
        self.emit(0xF940_0000 | (imm12 << 10) | (rn << 5) | rt);
    }

    /// `str x<rt>, [x<rn>, #imm_bytes]` (imm_bytes must be 8-byte aligned).
    fn emit_str_x(&mut self, rt: u32, rn: u32, imm_bytes: usize) {
        let imm12 = ((imm_bytes / 8) as u32) & 0xFFF;
        self.emit(0xF900_0000 | (imm12 << 10) | (rn << 5) | rt);
    }

    /// `movz x<rd>, #imm16`
    fn emit_movz_x(&mut self, rd: u32, imm16: u16) {
        self.emit(0xD280_0000 | (u32::from(imm16) << 5) | rd);
    }

    /// `movk x<rd>, #imm16, lsl #16`
    fn emit_movk_x_lsl16(&mut self, rd: u32, imm16: u16) {
        self.emit(0xF2A0_0000 | (u32::from(imm16) << 5) | rd);
    }

    /// `svc #0`
    fn emit_svc0(&mut self) {
        self.emit(0xD400_0001);
    }

    /// `ret`
    fn emit_ret(&mut self) {
        self.emit(0xD65F_03C0);
    }

    /// `cbz x<rt>, <placeholder>` -> returns word index to patch.
    fn emit_cbz_x_placeholder(&mut self, rt: u32) -> usize {
        let pos = self.words.len();
        self.emit(0xB400_0000 | rt);
        pos
    }

    /// `tbnz w<rt>, #bit, <placeholder>` -> returns word index to patch.
    fn emit_tbnz_placeholder(&mut self, rt: u32, bit: u32) -> usize {
        let pos = self.words.len();
        self.emit(0x3700_0000 | ((bit & 0x1F) << 19) | rt);
        pos
    }

    /// `tbz w<rt>, #bit, <placeholder>` -> returns word index to patch.
    fn emit_tbz_placeholder(&mut self, rt: u32, bit: u32) -> usize {
        let pos = self.words.len();
        self.emit(0x3600_0000 | ((bit & 0x1F) << 19) | rt);
        pos
    }

    /// `b.eq <placeholder>`
    fn emit_beq_placeholder(&mut self) -> usize {
        let pos = self.words.len();
        self.emit(0x5400_0000); // cond=EQ (0)
        pos
    }

    /// `b.lo <placeholder>` (unsigned less-than, cond=CC/LO=3)
    fn emit_blo_placeholder(&mut self) -> usize {
        let pos = self.words.len();
        self.emit(0x5400_0003);
        pos
    }

    /// `b <placeholder>`
    fn emit_b_placeholder(&mut self) -> usize {
        let pos = self.words.len();
        self.emit(0x1400_0000);
        pos
    }

    fn patch_branch(&mut self, pos: usize) {
        let target = self.words.len();
        let delta = (target as isize - pos as isize) as i32;
        let orig = self.words[pos];
        let patched = if (orig & 0xFC00_0000) == 0x1400_0000 {
            // Unconditional B (imm26)
            (orig & 0xFC00_0000) | ((delta as u32) & 0x03FF_FFFF)
        } else if (orig & 0x7E00_0000) == 0x3600_0000 {
            // TBZ / TBNZ (imm14 at bits 5..19)
            (orig & !0x0007_FFE0) | (((delta as u32) & 0x3FFF) << 5)
        } else {
            // CBZ / CBNZ / B.cond (imm19 at bits 5..24)
            (orig & !0x00FF_FFE0) | (((delta as u32) & 0x7_FFFF) << 5)
        };
        self.words[pos] = patched;
    }

    /// Emit AArch64 `CNTVCT_EL0` delta -> `(x11 = sec, x12 = nsec)` from
    /// `x9 = vvar_base`, `x11 = base_sec`, `x12 = base_nsec`.
    fn emit_cntvct_to_sec_nsec(&mut self) {
        // isb; mrs x10, cntvct_el0 (0xD53B_E04A)
        self.emit(0xD503_3FDF); // isb
        self.emit(0xD53B_E04A); // mrs x10, cntvct_el0
        // ldr x13, [x9, #VVAR_OFF_BASE_TSC]
        self.emit_ldr_x(13, 9, VVAR_OFF_BASE_TSC);
        // subs x10, x10, x13; csel x10, x10, xzr, hs (clamp negative to 0)
        self.emit(0xEB0D_014A); // subs x10, x10, x13
        self.emit(0x9A9F_214A); // csel x10, x10, xzr, cs/hs
        // ldr w13, [x9, #VVAR_OFF_TSC_MULT]
        self.emit_ldr_w(13, 9, VVAR_OFF_TSC_MULT);
        // ldr w14, [x9, #VVAR_OFF_TSC_SHIFT]
        self.emit_ldr_w(14, 9, VVAR_OFF_TSC_SHIFT);
        // mul x15, x10, x13 (low 64 bits of delta * mult)
        self.emit(0x9B0D_7D4F);
        // umulh x16, x10, x13 (high 64 bits of delta * mult)
        self.emit(0x9BCD_7D50);
        // lsr x15, x15, x14 (low >> shift)
        self.emit(0x9ACE_25EF);
        // mov x17, #64; sub x17, x17, x14; lsl x16, x16, x17; orr x10, x15, x16
        self.emit_movz_x(17, 64);
        self.emit(0xCB0E_0231); // sub x17, x17, x14
        self.emit(0x9AD1_2210); // lsl x16, x16, x17
        self.emit(0xAA10_01EA); // orr x10, x15, x16
        // add x12, x12, x10 (base_nsec + delta_ns)
        self.emit(0x8B0A_018C);
        // x13 = 1_000_000_000 (0x3B9A_CA00)
        self.emit_movz_x(13, 0xCA00);
        self.emit_movk_x_lsl16(13, 0x3B9A);
        // cmp x12, x13; b.lo done
        self.emit(0xEB0D_019F);
        let blo_done = self.emit_blo_placeholder();
        // udiv x14, x12, x13; add x11, x11, x14; msub x12, x14, x13, x12
        self.emit(0x9ACD_098E); // udiv x14, x12, x13
        self.emit(0x8B0E_016B); // add x11, x11, x14
        self.emit(0x9B0D_B1CC); // msub x12, x14, x13, x12
        self.patch_branch(blo_done);
    }

    fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.words.len() * 4);
        for &w in &self.words {
            out.extend_from_slice(&w.to_le_bytes());
        }
        out
    }
}

/// Build a pure-safe AArch64 `linux-vdso.so.1` ELF64 image for the requested granule
/// (`4096` or `16384` bytes), exporting standard Linux AArch64 vDSO symbols.
pub fn build_aarch64_vdso_image(page_size: u64) -> Aarch64VdsoImage {
    assert!(page_size == 4096 || page_size == 16384);
    const CODE_BASE: usize = 0x800;
    let mut asm = Aarch64VdsoAsm::new(CODE_BASE);

    // === 1. __kernel_clock_gettime(int clk_id [w0], struct timespec *tp [x1]) ===
    asm.align16();
    let clock_gettime_off = asm.cur_off() as u64;
    let cbz_null = asm.emit_cbz_x_placeholder(1);
    asm.emit_adrp_x9_vvar(page_size);
    asm.emit_ldr_w(10, 9, VVAR_OFF_FLAGS);
    let tbz_fallback = asm.emit_tbz_placeholder(10, 0); // VVAR_FLAG_TSC_VALID

    // cmp w0, #clk_id
    let cmp_w0_imm = |a: &mut Aarch64VdsoAsm, imm: i32| {
        a.emit(0x7100_001F | (((imm as u32) & 0xFFF) << 10));
    };
    cmp_w0_imm(&mut asm, CLOCK_MONOTONIC);
    let beq_m1 = asm.emit_beq_placeholder();
    cmp_w0_imm(&mut asm, CLOCK_MONOTONIC_RAW);
    let beq_m2 = asm.emit_beq_placeholder();
    cmp_w0_imm(&mut asm, CLOCK_MONOTONIC_COARSE);
    let beq_m3 = asm.emit_beq_placeholder();
    cmp_w0_imm(&mut asm, CLOCK_BOOTTIME);
    let beq_m4 = asm.emit_beq_placeholder();
    cmp_w0_imm(&mut asm, CLOCK_REALTIME);
    let beq_r1 = asm.emit_beq_placeholder();
    cmp_w0_imm(&mut asm, CLOCK_REALTIME_COARSE);
    let beq_r2 = asm.emit_beq_placeholder();

    // Fallback to AArch64 SYS_clock_gettime (113)
    asm.patch_branch(tbz_fallback);
    asm.emit_movz_x(8, 113);
    asm.emit_svc0();
    asm.emit_ret();

    // NULL tp -> return -EFAULT (-14)
    asm.patch_branch(cbz_null);
    asm.emit(0x9280_01A0); // movn x0, #13 -> -14
    asm.emit_ret();

    // Monotonic base
    asm.patch_branch(beq_m1);
    asm.patch_branch(beq_m2);
    asm.patch_branch(beq_m3);
    asm.patch_branch(beq_m4);
    asm.emit_ldr_x(11, 9, VVAR_OFF_MONO_SEC);
    asm.emit_ldr_x(12, 9, VVAR_OFF_MONO_NSEC);
    let b_compute = asm.emit_b_placeholder();

    // Realtime base
    asm.patch_branch(beq_r1);
    asm.patch_branch(beq_r2);
    asm.emit_ldr_x(11, 9, VVAR_OFF_REAL_SEC);
    asm.emit_ldr_x(12, 9, VVAR_OFF_REAL_NSEC);

    asm.patch_branch(b_compute);
    asm.emit_cntvct_to_sec_nsec();
    asm.emit_str_x(11, 1, 0);
    asm.emit_str_x(12, 1, 8);
    asm.emit_movz_x(0, 0);
    asm.emit_ret();
    let clock_gettime_size = (asm.cur_off() as u64) - clock_gettime_off;

    // === 2. __kernel_gettimeofday(struct timeval *tv [x0], struct timezone *tz [x1]) ===
    asm.align16();
    let gettimeofday_off = asm.cur_off() as u64;
    let cbz_no_tz = asm.emit_cbz_x_placeholder(1);
    asm.emit_str_x(31, 1, 0); // str xzr, [x1]
    asm.patch_branch(cbz_no_tz);
    let cbz_no_tv = asm.emit_cbz_x_placeholder(0);
    asm.emit_adrp_x9_vvar(page_size);
    asm.emit_ldr_w(10, 9, VVAR_OFF_FLAGS);
    let tbz_gtod_fb = asm.emit_tbz_placeholder(10, 0);
    asm.emit_ldr_x(11, 9, VVAR_OFF_REAL_SEC);
    asm.emit_ldr_x(12, 9, VVAR_OFF_REAL_NSEC);
    asm.emit_cntvct_to_sec_nsec();
    asm.emit_movz_x(13, 1000);
    asm.emit(0x9ACD_098C); // udiv x12, x12, x13
    asm.emit_str_x(11, 0, 0);
    asm.emit_str_x(12, 0, 8);
    asm.patch_branch(cbz_no_tv);
    asm.emit_movz_x(0, 0);
    asm.emit_ret();
    asm.patch_branch(tbz_gtod_fb);
    asm.emit_movz_x(8, 169); // AArch64 SYS_gettimeofday
    asm.emit_svc0();
    asm.emit_ret();
    let gettimeofday_size = (asm.cur_off() as u64) - gettimeofday_off;

    // === 3. __kernel_clock_getres(int clk_id [w0], struct timespec *res [x1]) ===
    asm.align16();
    let clock_getres_off = asm.cur_off() as u64;
    asm.emit_movz_x(8, 114); // AArch64 SYS_clock_getres
    asm.emit_svc0();
    asm.emit_ret();
    let clock_getres_size = (asm.cur_off() as u64) - clock_getres_off;

    // === 4. __kernel_getpid(void) -> pid_t [w0] ===
    asm.align16();
    let getpid_off = asm.cur_off() as u64;
    asm.emit_adrp_x9_vvar(page_size);
    asm.emit_ldr_w(0, 9, VVAR_OFF_PID);
    asm.emit_ret();
    let getpid_size = (asm.cur_off() as u64) - getpid_off;

    // === 5. __kernel_gettid(void) -> pid_t [w0] ===
    asm.align16();
    let gettid_off = asm.cur_off() as u64;
    asm.emit_adrp_x9_vvar(page_size);
    asm.emit_ldr_w(10, 9, VVAR_OFF_FLAGS);
    let tbnz_mt = asm.emit_tbnz_placeholder(10, 1); // VVAR_FLAG_MULTITHREADED
    asm.emit_ldr_w(0, 9, VVAR_OFF_TID);
    asm.emit_ret();
    asm.patch_branch(tbnz_mt);
    asm.emit_movz_x(8, 178); // AArch64 SYS_gettid
    asm.emit_svc0();
    asm.emit_ret();
    let gettid_size = (asm.cur_off() as u64) - gettid_off;

    // === 6. __kernel_rt_sigreturn (`mov x8, #139; svc #0`) ===
    asm.align16();
    let rt_sigreturn_off = asm.cur_off() as u64;
    asm.emit_movz_x(8, 139); // AArch64 SYS_rt_sigreturn
    asm.emit_svc0();
    let rt_sigreturn_size = (asm.cur_off() as u64) - rt_sigreturn_off;

    let code_bytes = asm.to_bytes();
    assert!(
        CODE_BASE + code_bytes.len() <= VDSO_PAGE_SIZE,
        "AArch64 vDSO code exceeded 4 KiB page"
    );

    let mut img = [0u8; VDSO_PAGE_SIZE];
    const DYN_OFF: usize = 0x100;
    const DYNSYM_OFF: usize = 0x200;
    const HASH_OFF: usize = 0x380;
    const VERSYM_OFF: usize = 0x400;
    const VERDEF_OFF: usize = 0x440;
    const DYNSTR_OFF: usize = 0x480;

    let mut dynstr = Vec::new();
    let mut add_str = |s: &str| -> u32 {
        let off = dynstr.len() as u32;
        dynstr.extend_from_slice(s.as_bytes());
        dynstr.push(0);
        off
    };
    let _empty = add_str("");
    let soname_str = add_str("linux-vdso.so.1");
    let ver_linux_str = add_str("LINUX_2.6.39");
    let s_ck_gt = add_str("__kernel_clock_gettime");
    let s_gtod = add_str("__kernel_gettimeofday");
    let s_ck_gr = add_str("__kernel_clock_getres");
    let s_getpid = add_str("__kernel_getpid");
    let s_gettid = add_str("__kernel_gettid");
    let s_sigret = add_str("__kernel_rt_sigreturn");
    assert!(DYNSTR_OFF + dynstr.len() <= CODE_BASE);
    img[DYNSTR_OFF..DYNSTR_OFF + dynstr.len()].copy_from_slice(&dynstr);

    let syms: [(u32, &str, u8, u64, u64); 6] = [
        (s_ck_gt, "__kernel_clock_gettime", STB_GLOBAL, clock_gettime_off, clock_gettime_size),
        (s_gtod, "__kernel_gettimeofday", STB_GLOBAL, gettimeofday_off, gettimeofday_size),
        (s_ck_gr, "__kernel_clock_getres", STB_GLOBAL, clock_getres_off, clock_getres_size),
        (s_getpid, "__kernel_getpid", STB_GLOBAL, getpid_off, getpid_size),
        (s_gettid, "__kernel_gettid", STB_GLOBAL, gettid_off, gettid_size),
        (s_sigret, "__kernel_rt_sigreturn", STB_GLOBAL, rt_sigreturn_off, rt_sigreturn_size),
    ];

    for (idx, &(name_off, _, bind, val, sz)) in syms.iter().enumerate() {
        let sym_idx = idx + 1;
        let off = DYNSYM_OFF + sym_idx * 24;
        img[off..off + 4].copy_from_slice(&name_off.to_le_bytes());
        img[off + 4] = (bind << 4) | STT_FUNC;
        img[off + 5] = 0;
        img[off + 6..off + 8].copy_from_slice(&1u16.to_le_bytes());
        img[off + 8..off + 16].copy_from_slice(&val.to_le_bytes());
        img[off + 16..off + 24].copy_from_slice(&sz.to_le_bytes());
    }

    const NBUCKET: usize = 8;
    const NCHAIN: usize = 7; // 1 + syms.len()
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

    img[VERSYM_OFF..VERSYM_OFF + 2].copy_from_slice(&0u16.to_le_bytes());
    for i in 1..=syms.len() {
        let o = VERSYM_OFF + i * 2;
        img[o..o + 2].copy_from_slice(&2u16.to_le_bytes());
    }

    let write_verdef = |buf: &mut [u8],
                        off: usize,
                        flags: u16,
                        ndx: u16,
                        hash: u32,
                        next: u32,
                        name_off: u32| {
        buf[off..off + 2].copy_from_slice(&1u16.to_le_bytes());
        buf[off + 2..off + 4].copy_from_slice(&flags.to_le_bytes());
        buf[off + 4..off + 6].copy_from_slice(&ndx.to_le_bytes());
        buf[off + 6..off + 8].copy_from_slice(&1u16.to_le_bytes());
        buf[off + 8..off + 12].copy_from_slice(&hash.to_le_bytes());
        buf[off + 12..off + 16].copy_from_slice(&20u32.to_le_bytes());
        buf[off + 16..off + 20].copy_from_slice(&next.to_le_bytes());
        buf[off + 20..off + 24].copy_from_slice(&name_off.to_le_bytes());
        buf[off + 24..off + 28].copy_from_slice(&0u32.to_le_bytes());
    };
    write_verdef(
        &mut img,
        VERDEF_OFF,
        1,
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
        elf_sysv_hash(b"LINUX_2.6.39"),
        0,
        ver_linux_str,
    );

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

    img[0..4].copy_from_slice(&ELF_MAGIC);
    img[4] = ELFCLASS64;
    img[5] = ELFDATA2LSB;
    img[6] = 1;
    img[16..18].copy_from_slice(&ET_DYN.to_le_bytes());
    img[18..20].copy_from_slice(&EM_AARCH64.to_le_bytes());
    img[20..24].copy_from_slice(&1u32.to_le_bytes());
    img[24..32].copy_from_slice(&clock_gettime_off.to_le_bytes());
    img[32..40].copy_from_slice(&64u64.to_le_bytes());
    img[52..54].copy_from_slice(&64u16.to_le_bytes());
    img[54..56].copy_from_slice(&56u16.to_le_bytes());
    img[56..58].copy_from_slice(&2u16.to_le_bytes());

    let ph0 = 64;
    img[ph0..ph0 + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
    img[ph0 + 4..ph0 + 8].copy_from_slice(&(PF_R | PF_X).to_le_bytes());
    img[ph0 + 32..ph0 + 40].copy_from_slice(&(VDSO_PAGE_SIZE as u64).to_le_bytes());
    img[ph0 + 40..ph0 + 48].copy_from_slice(&(VDSO_PAGE_SIZE as u64).to_le_bytes());
    img[ph0 + 48..ph0 + 56].copy_from_slice(&page_size.to_le_bytes());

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

    img[CODE_BASE..CODE_BASE + code_bytes.len()].copy_from_slice(&code_bytes);

    Aarch64VdsoImage {
        bytes: img,
        page_size,
        clock_gettime_off,
        gettimeofday_off,
        clock_getres_off,
        getpid_off,
        gettid_off,
        rt_sigreturn_off,
    }
}
