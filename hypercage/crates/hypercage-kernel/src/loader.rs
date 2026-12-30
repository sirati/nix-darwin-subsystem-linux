//! Safe ELF64 loader (`ET_EXEC`, `ET_DYN` PIE, and `PT_INTERP` dynamic linkers),
//! Ring-3 vDSO + `vvar` mapping, and Linux x86_64 initial user stack builder.

use std::collections::BTreeMap;
use std::fmt;

use hypercage_abi::elf::{ElfError, ParsedElf, PF_R, PF_W, PF_X, PT_GNU_STACK, PT_PHDR};
use hypercage_abi::hypervisor::Arch;
use hypercage_abi::memory::{GuestMemory, MemoryError, PagePerms};
use hypercage_abi::syscall::{
    AT_BASE, AT_CLKTCK, AT_EGID, AT_ENTRY, AT_EUID, AT_EXECFN, AT_FLAGS, AT_GID, AT_HWCAP, AT_NULL,
    AT_PAGESZ, AT_PHDR, AT_PHENT, AT_PHNUM, AT_PLATFORM, AT_RANDOM, AT_SECURE, AT_SYSINFO_EHDR,
    AT_UID,
};
use hypercage_abi::vdso::{aarch64_vdso_image_4k, vdso_image};

const PAGE_SIZE: u64 = 4096;
const DEFAULT_PIE_BASE: u64 = 0x0040_0000;
const USER_MIN_ADDR: u64 = 0x0010_0000;
const STACK_GUARD_SIZE: u64 = PAGE_SIZE;

#[derive(Debug)]
pub enum LoadError {
    Elf(ElfError),
    Memory(MemoryError),
    InterpreterReadFailed { path: String, detail: String },
    AddressOverflow,
    StackCollision,
    SegmentWxViolation { vaddr: u64 },
}

impl fmt::Display for LoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Elf(e) => write!(f, "ELF error: {e}"),
            Self::Memory(e) => write!(f, "guest memory error: {e}"),
            Self::InterpreterReadFailed { path, detail } => {
                write!(f, "failed to load ELF interpreter '{path}': {detail}")
            }
            Self::AddressOverflow => write!(f, "ELF segment address overflow"),
            Self::StackCollision => write!(f, "ELF image overlaps user stack region"),
            Self::SegmentWxViolation { vaddr } => {
                write!(f, "ELF segment at {vaddr:#x} violates W^X (PF_W | PF_X)")
            }
        }
    }
}

impl std::error::Error for LoadError {}

impl From<ElfError> for LoadError {
    fn from(e: ElfError) -> Self {
        Self::Elf(e)
    }
}

impl From<MemoryError> for LoadError {
    fn from(e: MemoryError) -> Self {
        Self::Memory(e)
    }
}

/// A mapped initial memory region recorded for `/proc/self/maps`.
#[derive(Debug, Clone)]
pub struct InitialMapping {
    pub start: u64,
    pub len: u64,
    pub perms: PagePerms,
    pub label: String,
}

/// Entry state produced by `load_elf64` / `load_elf64_with_interp`.
#[derive(Debug, Clone)]
pub struct LoadedImage {
    pub arch: Arch,
    pub entry_rip: u64,
    pub initial_rsp: u64,
    pub brk_start: u64,
    pub mmap_top: u64,
    pub stack_bottom: u64,
    pub stack_top: u64,
    pub vvar_addr: u64,
    pub vdso_addr: u64,
    pub vdso_rt_sigreturn_addr: u64,
    pub interp_base: Option<u64>,
    pub initial_mappings: Vec<InitialMapping>,
}

fn page_down(x: u64) -> u64 {
    x & !(PAGE_SIZE - 1)
}

fn page_up(x: u64) -> u64 {
    (x + (PAGE_SIZE - 1)) & !(PAGE_SIZE - 1)
}

/// Compute the minimum low identity-mapped guest RAM window required to load
/// `image` (its `PT_LOAD` virtual span + interpreter + stack + headroom), rounded
/// up to 16 MiB. Returns `None` if `image` is not a valid ELF64 binary.
pub fn min_low_ram_for_elf(image: &[u8]) -> Option<u64> {
    let elf = ParsedElf::parse_any(image).ok()?;
    let load_bias = if elf.is_pie() { DEFAULT_PIE_BASE } else { 0 };
    let mut highest_end = load_bias;
    for seg in elf.load_segments() {
        let end = seg.p_vaddr.checked_add(load_bias)?.checked_add(seg.p_memsz)?;
        highest_end = highest_end.max(page_up(end));
    }
    let gnu_stack = elf
        .program_headers
        .iter()
        .find(|ph| ph.p_type == PT_GNU_STACK && ph.p_memsz > 0)
        .map(|ph| page_up(ph.p_memsz))
        .unwrap_or(0);
    // Reserve at least 64 MiB above highest PT_LOAD end for ld.so, initial stack,
    // vvar/vdso, and dynamic library mmaps.
    let headroom = (64 * 1024 * 1024u64).max(gnu_stack.saturating_add(16 * 1024 * 1024));
    let needed = highest_end.checked_add(headroom)?;
    let align = 16 * 1024 * 1024u64;
    Some((needed.saturating_add(align - 1)) & !(align - 1))
}

/// Pre-validate all `PT_LOAD` segment bounds of `elf` (and optional `interp`)
/// against `ram_size` and `va_base` BEFORE tearing down the caller's address space
/// in `execve(2)`, so malformed or oversized ELF images return `-ENOMEM`/`-ENOEXEC`
/// cleanly instead of killing the VMM after `vm.reset()`.
pub fn validate_elf_layout_for_ram(
    elf: &ParsedElf,
    interp: Option<&ParsedElf>,
    ram_size: u64,
    va_base: u64,
) -> Result<(), i32> {
    let ram_top = va_base
        .checked_add(ram_size)
        .ok_or(hypercage_abi::errno::ENOMEM)?;
    let stack_top = ram_top
        .checked_sub(4 * PAGE_SIZE)
        .ok_or(hypercage_abi::errno::ENOMEM)?;
    let base_stack_size: u64 = if ram_size >= 64 * 1024 * 1024 {
        8 * 1024 * 1024
    } else {
        128 * 1024
    };
    let gnu_stack_size = elf
        .program_headers
        .iter()
        .find(|ph| ph.p_type == PT_GNU_STACK && ph.p_memsz > 0)
        .and_then(|ph| ph.p_memsz.checked_add(PAGE_SIZE - 1).map(|x| x & !(PAGE_SIZE - 1)))
        .unwrap_or(0);
    let max_stack = ram_size / 2;
    let stack_size = base_stack_size.max(gnu_stack_size).min(max_stack);
    let stack_bottom = stack_top
        .checked_sub(stack_size)
        .ok_or(hypercage_abi::errno::ENOMEM)?;
    let max_addr = stack_bottom
        .checked_sub(STACK_GUARD_SIZE)
        .ok_or(hypercage_abi::errno::ENOMEM)?;
    let load_bias = if elf.is_pie() {
        va_base
            .checked_add(DEFAULT_PIE_BASE)
            .ok_or(hypercage_abi::errno::ENOMEM)?
    } else {
        0
    };
    let min_va = va_base.max(USER_MIN_ADDR);
    for seg in elf.load_segments() {
        if (seg.p_flags & PF_W) != 0 && (seg.p_flags & PF_X) != 0 {
            return Err(hypercage_abi::errno::ENOEXEC);
        }
        let vaddr = seg
            .p_vaddr
            .checked_add(load_bias)
            .ok_or(hypercage_abi::errno::ENOMEM)?;
        let vend = vaddr
            .checked_add(seg.p_memsz)
            .ok_or(hypercage_abi::errno::ENOMEM)?;
        let map_start = page_down(vaddr);
        let map_end = vend
            .checked_add(PAGE_SIZE - 1)
            .map(|x| x & !(PAGE_SIZE - 1))
            .ok_or(hypercage_abi::errno::ENOMEM)?;
        if map_start < min_va || map_end > max_addr {
            return Err(hypercage_abi::errno::ENOMEM);
        }
    }
    if let Some(ip) = interp {
        for seg in ip.load_segments() {
            if (seg.p_flags & PF_W) != 0 && (seg.p_flags & PF_X) != 0 {
                return Err(hypercage_abi::errno::ENOEXEC);
            }
            let vend = seg
                .p_vaddr
                .checked_add(seg.p_memsz)
                .ok_or(hypercage_abi::errno::ENOMEM)?;
            if vend > max_addr {
                return Err(hypercage_abi::errno::ENOMEM);
            }
        }
    }
    Ok(())
}

fn map_elf_segments<M: GuestMemory>(
    mem: &mut M,
    image: &[u8],
    elf: &ParsedElf,
    load_bias: u64,
    max_addr: u64,
    label: &str,
    mappings_out: &mut Vec<InitialMapping>,
) -> Result<(u64, u64), LoadError> {
    let mut highest_end = load_bias;
    let mut phdr_vaddr: u64 = 0;
    let mut page_perms: BTreeMap<u64, PagePerms> = BTreeMap::new();

    for ph in &elf.program_headers {
        if ph.p_type == PT_PHDR {
            phdr_vaddr = ph
                .p_vaddr
                .checked_add(load_bias)
                .ok_or(LoadError::AddressOverflow)?;
        }
    }

    for seg in elf.load_segments() {
        let write = (seg.p_flags & PF_W) != 0;
        let exec = (seg.p_flags & PF_X) != 0;
        let read = (seg.p_flags & PF_R) != 0;
        if write && exec {
            return Err(LoadError::SegmentWxViolation { vaddr: seg.p_vaddr });
        }

        let vaddr = seg
            .p_vaddr
            .checked_add(load_bias)
            .ok_or(LoadError::AddressOverflow)?;
        let vend = vaddr
            .checked_add(seg.p_memsz)
            .ok_or(LoadError::AddressOverflow)?;
        let map_start = page_down(vaddr);
        let Some(map_end) = vend
            .checked_add(PAGE_SIZE - 1)
            .map(|x| x & !(PAGE_SIZE - 1))
        else {
            return Err(LoadError::AddressOverflow);
        };
        if map_start < USER_MIN_ADDR || map_end > max_addr {
            return Err(LoadError::StackCollision);
        }

        let seg_perms = PagePerms {
            read,
            write,
            exec,
            user: true,
        };

        // Map contiguous non-overlapping pages in bulk; handle shared boundary pages individually.
        let mut cur = map_start;
        while cur < map_end {
            if let Some(&prev) = page_perms.get(&cur) {
                let merged = PagePerms {
                    read: prev.read || seg_perms.read,
                    write: prev.write || seg_perms.write,
                    exec: prev.exec || seg_perms.exec,
                    user: true,
                };
                if merged.write && merged.exec {
                    return Err(LoadError::SegmentWxViolation { vaddr: cur });
                }
                mem.map_pages(cur, PAGE_SIZE, PagePerms::USER_RW)?;
                page_perms.insert(cur, merged);
                cur += PAGE_SIZE;
            } else {
                let batch_start = cur;
                while cur < map_end && !page_perms.contains_key(&cur) {
                    page_perms.insert(cur, seg_perms);
                    cur += PAGE_SIZE;
                }
                let batch_len = cur - batch_start;
                mem.map_pages(batch_start, batch_len, PagePerms::USER_RW)?;
                mem.zero_bytes(batch_start, batch_len as usize)?;
            }
        }

        let file_start = seg.p_offset as usize;
        let file_end = file_start + seg.p_filesz as usize;
        mem.write_bytes(vaddr, &image[file_start..file_end])?;

        // Lock down contiguous runs of pages with identical final W^X permissions in bulk.
        let mut p = map_start;
        while p < map_end {
            if let Some(&final_p) = page_perms.get(&p) {
                let run_start = p;
                p += PAGE_SIZE;
                while p < map_end && page_perms.get(&p) == Some(&final_p) {
                    p += PAGE_SIZE;
                }
                if final_p != PagePerms::USER_RW {
                    mem.map_pages(run_start, p - run_start, final_p)?;
                }
            } else {
                p += PAGE_SIZE;
            }
        }

        if phdr_vaddr == 0
            && seg.p_offset <= elf.header.e_phoff
            && elf.header.e_phoff < seg.p_offset + seg.p_filesz
        {
            phdr_vaddr = vaddr + (elf.header.e_phoff - seg.p_offset);
        }
        if map_end > highest_end {
            highest_end = map_end;
        }
        mappings_out.push(InitialMapping {
            start: map_start,
            len: map_end - map_start,
            perms: seg_perms,
            label: label.to_string(),
        });
    }

    Ok((highest_end, phdr_vaddr))
}

/// Load a static or dynamically-linked ELF64 binary (`EM_X86_64` or `EM_AARCH64`,
/// auto-detected from the ELF header) into `mem` with strict W^X page permissions,
/// `vvar` + arch-specific `vdso` pages, optional `PT_INTERP` dynamic linker,
/// and the Linux initial stack (`argc`, `argv`, `envp`, `auxv`).
pub fn load_elf64_with_interp<M, F>(
    mem: &mut M,
    image: &[u8],
    argv: &[String],
    envp: &[String],
    uid: u32,
    gid: u32,
    read_interp: F,
) -> Result<LoadedImage, LoadError>
where
    M: GuestMemory,
    F: FnMut(&str) -> Result<Vec<u8>, LoadError>,
{
    let probed = ParsedElf::parse_any(image)?;
    let arch = Arch::from_elf_machine(probed.header.e_machine)
        .ok_or(ElfError::UnsupportedMachine(probed.header.e_machine))?;
    load_elf64_for_arch_with_interp(mem, arch, image, argv, envp, uid, gid, read_interp)
}

/// Load a static or dynamically-linked ELF64 binary strictly matching `arch`
/// (`Arch::X86_64` or `Arch::Aarch64`) into `mem` with strict W^X page permissions,
/// `vvar` + arch-specific `vdso` pages, optional `PT_INTERP` dynamic linker,
/// and the Linux initial stack (`argc`, `argv`, `envp`, `auxv`).
#[allow(clippy::too_many_arguments)]
pub fn load_elf64_for_arch_with_interp<M, F>(
    mem: &mut M,
    arch: Arch,
    image: &[u8],
    argv: &[String],
    envp: &[String],
    uid: u32,
    gid: u32,
    mut read_interp: F,
) -> Result<LoadedImage, LoadError>
where
    M: GuestMemory,
    F: FnMut(&str) -> Result<Vec<u8>, LoadError>,
{
    let elf = ParsedElf::parse_for_machine(image, Some(arch.elf_machine()))?;
    let va_base = mem.user_va_base();
    let load_bias = if elf.is_pie() {
        va_base
            .checked_add(DEFAULT_PIE_BASE)
            .ok_or(LoadError::AddressOverflow)?
    } else {
        0
    };

    let ram_size = mem.ram_size();
    let ram_top = va_base
        .checked_add(ram_size)
        .ok_or(LoadError::AddressOverflow)?;
    // Reserve top 4 pages:
    //   [ram_top - 1*PAGE .. ram_top)          : top guard page (unmapped)
    //   [ram_top - 2*PAGE .. ram_top - 1*PAGE) : vdso (USER_RX)
    //   [ram_top - 3*PAGE .. ram_top - 2*PAGE) : vvar (USER_RO)
    //   [ram_top - 4*PAGE .. ram_top - 3*PAGE) : guard page above stack (unmapped)
    let vdso_addr = ram_top
        .checked_sub(2 * PAGE_SIZE)
        .ok_or(LoadError::StackCollision)?;
    let vvar_addr = ram_top
        .checked_sub(3 * PAGE_SIZE)
        .ok_or(LoadError::StackCollision)?;
    let stack_top = ram_top
        .checked_sub(4 * PAGE_SIZE)
        .ok_or(LoadError::StackCollision)?;
    let base_stack_size: u64 = if ram_size >= 64 * 1024 * 1024 {
        1024 * 1024
    } else if ram_size >= 32 * 1024 * 1024 {
        512 * 1024
    } else {
        256 * 1024
    };
    let gnu_stack_size = elf
        .program_headers
        .iter()
        .find(|ph| ph.p_type == PT_GNU_STACK && ph.p_memsz > 0)
        .map(|ph| page_up(ph.p_memsz))
        .unwrap_or(0);
    let max_stack_size = (ram_size / 8).max(base_stack_size);
    let user_stack_size = base_stack_size.max(gnu_stack_size.min(max_stack_size));
    let stack_bottom = stack_top
        .checked_sub(user_stack_size)
        .ok_or(LoadError::StackCollision)?;

    let mut initial_mappings = Vec::new();
    let main_label = argv.first().cloned().unwrap_or_else(|| "/bin/guest".into());

    // Map optional PT_INTERP dynamic linker right below the stack guard page.
    let (entry_rip, at_base, interp_base, mmap_top, main_limit) =
        if let Some(ref interp_path) = elf.interp {
            let interp_bytes = read_interp(interp_path)?;
            let interp_elf =
                ParsedElf::parse_for_machine(&interp_bytes, Some(arch.elf_machine()))?;
            let mut min_va = u64::MAX;
            let mut max_va = 0u64;
            for seg in interp_elf.load_segments() {
                min_va = min_va.min(page_down(seg.p_vaddr));
                let end = seg
                    .p_vaddr
                    .checked_add(seg.p_memsz)
                    .ok_or(LoadError::AddressOverflow)?;
                max_va = max_va.max(page_up(end));
            }
            let interp_span = max_va.saturating_sub(min_va);
            let interp_top = stack_bottom
                .checked_sub(STACK_GUARD_SIZE + 64 * 1024)
                .ok_or(LoadError::StackCollision)?;
            let base = page_down(
                interp_top
                    .checked_sub(interp_span)
                    .ok_or(LoadError::StackCollision)?,
            );
            let interp_bias = base.saturating_sub(min_va);
            map_elf_segments(
                mem,
                &interp_bytes,
                &interp_elf,
                interp_bias,
                stack_bottom - STACK_GUARD_SIZE,
                interp_path,
                &mut initial_mappings,
            )?;
            let interp_entry = interp_elf
                .header
                .e_entry
                .checked_add(interp_bias)
                .ok_or(LoadError::AddressOverflow)?;
            let mmap_top = base.saturating_sub(PAGE_SIZE);
            (interp_entry, interp_bias, Some(interp_bias), mmap_top, mmap_top)
        } else {
            let main_entry = elf
                .header
                .e_entry
                .checked_add(load_bias)
                .ok_or(LoadError::AddressOverflow)?;
            let at_base = if elf.is_pie() { load_bias } else { 0 };
            (
                main_entry,
                at_base,
                None,
                stack_bottom,
                stack_bottom.saturating_sub(STACK_GUARD_SIZE),
            )
        };

    let (highest_end, phdr_vaddr) = map_elf_segments(
        mem,
        image,
        &elf,
        load_bias,
        main_limit,
        &main_label,
        &mut initial_mappings,
    )?;

    let main_entry = elf
        .header
        .e_entry
        .checked_add(load_bias)
        .ok_or(LoadError::AddressOverflow)?;

    // Map user stack (RW + NX).
    mem.map_pages(stack_bottom, user_stack_size, PagePerms::USER_RW)?;
    initial_mappings.push(InitialMapping {
        start: stack_bottom,
        len: user_stack_size,
        perms: PagePerms::USER_RW,
        label: "[stack]".to_string(),
    });

    // Map `vvar` (RO + NX) and architecture-matched `vdso` (RX) pages.
    mem.map_pages(vvar_addr, PAGE_SIZE, PagePerms::USER_RW)?;
    mem.zero_bytes(vvar_addr, PAGE_SIZE as usize)?;
    mem.map_pages(vvar_addr, PAGE_SIZE, PagePerms::USER_RO)?;
    initial_mappings.push(InitialMapping {
        start: vvar_addr,
        len: PAGE_SIZE,
        perms: PagePerms::USER_RO,
        label: "[vvar]".to_string(),
    });

    let (vdso_bytes, vdso_rt_sigreturn_off): (&[u8], u64) = match arch {
        Arch::X86_64 => {
            let v = vdso_image();
            (&v.bytes, v.rt_sigreturn_off)
        }
        Arch::Aarch64 => {
            let v = aarch64_vdso_image_4k();
            (&v.bytes, v.rt_sigreturn_off)
        }
    };
    let vdso_rt_sigreturn_addr = vdso_addr + vdso_rt_sigreturn_off;
    mem.map_pages(vdso_addr, PAGE_SIZE, PagePerms::USER_RW)?;
    mem.write_bytes(vdso_addr, vdso_bytes)?;
    mem.map_pages(vdso_addr, PAGE_SIZE, PagePerms::USER_RX)?;
    initial_mappings.push(InitialMapping {
        start: vdso_addr,
        len: PAGE_SIZE,
        perms: PagePerms::USER_RX,
        label: "[vdso]".to_string(),
    });

    // Build Linux initial stack layout from top downward.
    let mut sp = stack_top;

    // 16 random bytes for AT_RANDOM.
    sp -= 16;
    let at_random_addr = sp;
    let rand_seed: [u8; 16] = [
        0x48, 0x79, 0x70, 0x65, 0x72, 0x43, 0x61, 0x67, 0x65, 0x52, 0x61, 0x6E, 0x64, 0x30, 0x31,
        0x21,
    ];
    mem.write_bytes(at_random_addr, &rand_seed)?;

    // Platform string for AT_PLATFORM ("x86_64\0" or "aarch64\0").
    let plat_bytes = arch.uname_machine().as_bytes();
    sp -= (plat_bytes.len() + 1) as u64;
    let at_platform_addr = sp;
    mem.write_bytes(at_platform_addr, plat_bytes)?;
    mem.write_bytes(at_platform_addr + plat_bytes.len() as u64, &[0])?;

    // Push envp strings.
    let mut env_ptrs = Vec::with_capacity(envp.len());
    for env in envp {
        let bytes = env.as_bytes();
        sp -= (bytes.len() + 1) as u64;
        mem.write_bytes(sp, bytes)?;
        mem.write_bytes(sp + bytes.len() as u64, &[0])?;
        env_ptrs.push(sp);
    }

    // Push argv strings.
    let mut arg_ptrs = Vec::with_capacity(argv.len());
    for arg in argv {
        let bytes = arg.as_bytes();
        sp -= (bytes.len() + 1) as u64;
        mem.write_bytes(sp, bytes)?;
        mem.write_bytes(sp + bytes.len() as u64, &[0])?;
        arg_ptrs.push(sp);
    }
    let at_execfn_addr = arg_ptrs.first().copied().unwrap_or(at_random_addr);

    // Auxiliary vector (includes AT_PLATFORM, AT_HWCAP, and AT_SYSINFO_EHDR).
    let auxv: [(u64, u64); 18] = [
        (AT_PHDR, phdr_vaddr),
        (AT_PHENT, u64::from(elf.header.e_phentsize)),
        (AT_PHNUM, u64::from(elf.header.e_phnum)),
        (AT_PAGESZ, PAGE_SIZE),
        (AT_BASE, at_base),
        (AT_FLAGS, 0),
        (AT_ENTRY, main_entry),
        (AT_UID, u64::from(uid)),
        (AT_EUID, u64::from(uid)),
        (AT_GID, u64::from(gid)),
        (AT_EGID, u64::from(gid)),
        (AT_PLATFORM, at_platform_addr),
        (AT_HWCAP, arch.default_hwcap()),
        (AT_CLKTCK, 100),
        (AT_SECURE, 0),
        (AT_RANDOM, at_random_addr),
        (AT_EXECFN, at_execfn_addr),
        (AT_SYSINFO_EHDR, vdso_addr),
    ];

    let total_qwords = 1 /* argc */
        + arg_ptrs.len() + 1 /* argv + NULL */
        + env_ptrs.len() + 1 /* envp + NULL */
        + (auxv.len() + 1) * 2; /* auxv + AT_NULL */

    sp &= !0xF;
    if total_qwords % 2 == 1 {
        sp -= 8;
    }

    let push_u64 = |mem: &mut M, sp: &mut u64, val: u64| -> Result<(), MemoryError> {
        *sp -= 8;
        mem.write_u64(*sp, val)
    };

    // AT_NULL terminator + auxv entries in reverse.
    push_u64(mem, &mut sp, 0)?;
    push_u64(mem, &mut sp, AT_NULL)?;
    for &(k, v) in auxv.iter().rev() {
        push_u64(mem, &mut sp, v)?;
        push_u64(mem, &mut sp, k)?;
    }

    // envp NULL + pointers in reverse.
    push_u64(mem, &mut sp, 0)?;
    for &p in env_ptrs.iter().rev() {
        push_u64(mem, &mut sp, p)?;
    }

    // argv NULL + pointers in reverse.
    push_u64(mem, &mut sp, 0)?;
    for &p in arg_ptrs.iter().rev() {
        push_u64(mem, &mut sp, p)?;
    }

    // argc at top of stack.
    push_u64(mem, &mut sp, arg_ptrs.len() as u64)?;
    debug_assert_eq!(sp % 16, 0);

    Ok(LoadedImage {
        arch,
        entry_rip,
        initial_rsp: sp,
        brk_start: highest_end,
        mmap_top,
        stack_bottom,
        stack_top,
        vvar_addr,
        vdso_addr,
        vdso_rt_sigreturn_addr,
        interp_base,
        initial_mappings,
    })
}

/// Convenience loader for a specific target `Arch` reading any `PT_INTERP` from host path.
pub fn load_elf64_for_arch<M: GuestMemory>(
    mem: &mut M,
    arch: Arch,
    image: &[u8],
    argv: &[String],
    envp: &[String],
    uid: u32,
    gid: u32,
) -> Result<LoadedImage, LoadError> {
    load_elf64_for_arch_with_interp(mem, arch, image, argv, envp, uid, gid, |interp_path| {
        std::fs::read(interp_path).map_err(|e| LoadError::InterpreterReadFailed {
            path: interp_path.to_string(),
            detail: e.to_string(),
        })
    })
}

/// Convenience loader reading any `PT_INTERP` directly from the host path.
pub fn load_elf64<M: GuestMemory>(
    mem: &mut M,
    image: &[u8],
    argv: &[String],
    envp: &[String],
    uid: u32,
    gid: u32,
) -> Result<LoadedImage, LoadError> {
    load_elf64_with_interp(mem, image, argv, envp, uid, gid, |interp_path| {
        std::fs::read(interp_path).map_err(|e| LoadError::InterpreterReadFailed {
            path: interp_path.to_string(),
            detail: e.to_string(),
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use hypercage_abi::elf::{ELFCLASS64, ELFDATA2LSB, ELF_MAGIC, EM_X86_64, ET_EXEC, PT_LOAD};

    struct MockLowMem {
        ram: Vec<u8>,
        perms: BTreeMap<u64, PagePerms>,
        min_user_addr: u64,
    }

    impl MockLowMem {
        fn new(ram_size: usize) -> Self {
            Self {
                ram: vec![0u8; ram_size],
                perms: BTreeMap::new(),
                min_user_addr: 0x0010_0000,
            }
        }
    }

    impl GuestMemory for MockLowMem {
        fn ram_size(&self) -> u64 {
            self.ram.len() as u64
        }

        fn read_bytes(&self, addr: u64, buf: &mut [u8]) -> Result<(), MemoryError> {
            let end = addr.checked_add(buf.len() as u64).ok_or(MemoryError::OutOfBounds {
                addr,
                len: buf.len(),
            })?;
            if addr < self.min_user_addr || end > self.ram.len() as u64 {
                return Err(MemoryError::OutOfBounds {
                    addr,
                    len: buf.len(),
                });
            }
            buf.copy_from_slice(&self.ram[addr as usize..end as usize]);
            Ok(())
        }

        fn write_bytes(&mut self, addr: u64, data: &[u8]) -> Result<(), MemoryError> {
            let end = addr.checked_add(data.len() as u64).ok_or(MemoryError::OutOfBounds {
                addr,
                len: data.len(),
            })?;
            if addr < self.min_user_addr || end > self.ram.len() as u64 {
                return Err(MemoryError::OutOfBounds {
                    addr,
                    len: data.len(),
                });
            }
            self.ram[addr as usize..end as usize].copy_from_slice(data);
            Ok(())
        }

        fn map_pages(&mut self, addr: u64, len: u64, perms: PagePerms) -> Result<(), MemoryError> {
            if (addr & 0xFFF) != 0 || (len & 0xFFF) != 0 {
                return Err(MemoryError::Unaligned { addr });
            }
            let end = addr.checked_add(len).ok_or(MemoryError::OutOfBounds {
                addr,
                len: len as usize,
            })?;
            if addr < self.min_user_addr || end > self.ram.len() as u64 {
                return Err(MemoryError::OutOfBounds {
                    addr,
                    len: len as usize,
                });
            }
            let mut cur = addr;
            while cur < end {
                self.perms.insert(cur, perms);
                cur += PAGE_SIZE;
            }
            Ok(())
        }

        fn unmap_pages(&mut self, addr: u64, len: u64) -> Result<(), MemoryError> {
            let mut cur = addr;
            while cur < addr + len {
                self.perms.remove(&cur);
                cur += PAGE_SIZE;
            }
            Ok(())
        }

        fn set_fs_base(&mut self, _addr: u64) -> Result<(), MemoryError> {
            Ok(())
        }

        fn fs_base(&self) -> u64 {
            0
        }
    }

    #[test]
    fn load_et_exec_with_low_0x1ff000_segment_and_gnu_stack() {
        // Construct an ET_EXEC ELF matching Bun/Claude's low first PT_LOAD at 0x1ff000 (RW),
        // second PT_LOAD at 0x200000 (RX), and a 4 MiB PT_GNU_STACK.
        let mut elf = vec![0u8; 0x3000];
        elf[0..4].copy_from_slice(&ELF_MAGIC);
        elf[4] = ELFCLASS64;
        elf[5] = ELFDATA2LSB;
        elf[6] = 1;
        elf[16..18].copy_from_slice(&ET_EXEC.to_le_bytes());
        elf[18..20].copy_from_slice(&EM_X86_64.to_le_bytes());
        elf[20..24].copy_from_slice(&1u32.to_le_bytes());
        elf[24..32].copy_from_slice(&0x0020_0000u64.to_le_bytes()); // e_entry
        elf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        elf[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
        elf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        elf[56..58].copy_from_slice(&3u16.to_le_bytes()); // e_phnum

        let write_ph = |buf: &mut [u8], idx: usize, p_type: u32, flags: u32, off: u64, vaddr: u64, filesz: u64, memsz: u64| {
            let p = 64 + idx * 56;
            buf[p..p + 4].copy_from_slice(&p_type.to_le_bytes());
            buf[p + 4..p + 8].copy_from_slice(&flags.to_le_bytes());
            buf[p + 8..p + 16].copy_from_slice(&off.to_le_bytes());
            buf[p + 16..p + 24].copy_from_slice(&vaddr.to_le_bytes());
            buf[p + 24..p + 32].copy_from_slice(&vaddr.to_le_bytes());
            buf[p + 32..p + 40].copy_from_slice(&filesz.to_le_bytes());
            buf[p + 40..p + 48].copy_from_slice(&memsz.to_le_bytes());
            buf[p + 48..p + 56].copy_from_slice(&0x1000u64.to_le_bytes());
        };

        // PH0: PT_LOAD RW at 0x1ff000
        write_ph(&mut elf, 0, PT_LOAD, PF_R | PF_W, 0x1000, 0x001f_f000, 0x1000, 0x1000);
        // PH1: PT_LOAD RX at 0x200000
        write_ph(&mut elf, 1, PT_LOAD, PF_R | PF_X, 0x2000, 0x0020_0000, 0x1000, 0x1000);
        // PH2: PT_GNU_STACK 4 MiB
        write_ph(&mut elf, 2, PT_GNU_STACK, PF_R | PF_W, 0, 0, 0, 4 * 1024 * 1024);

        elf[0x1000..0x1004].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
        elf[0x2000] = 0xC3; // ret

        let mut mem = MockLowMem::new(64 * 1024 * 1024);
        let loaded = load_elf64(&mut mem, &elf, &["claude".into()], &[], 1000, 1000).unwrap();
        assert_eq!(loaded.entry_rip, 0x0020_0000);
        assert_eq!(mem.perms.get(&0x001f_f000), Some(&PagePerms::USER_RW));
        assert_eq!(mem.perms.get(&0x0020_0000), Some(&PagePerms::USER_RX));
        assert_eq!(
            loaded.stack_top - loaded.stack_bottom,
            4 * 1024 * 1024,
            "expected PT_GNU_STACK size to be honored"
        );
        let mut word = [0u8; 4];
        mem.read_bytes(0x001f_f000, &mut word).unwrap();
        assert_eq!(u32::from_le_bytes(word), 0xDEAD_BEEF);
    }

    #[test]
    fn min_low_ram_for_large_pie_elf_prevents_stack_collision() {
        // Synthesize a minimal AArch64 PIE ELF64 whose PT_LOAD spans ~360 MiB
        // (matching Chromium 155's large executable layout).
        const PT_LOAD: u32 = 1;
        let mut elf = vec![0u8; 0x2000];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2; // ELFCLASS64
        elf[5] = 1; // ELFDATA2LSB
        elf[6] = 1; // EV_CURRENT
        elf[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN (PIE)
        elf[18..20].copy_from_slice(&183u16.to_le_bytes()); // EM_AARCH64
        elf[20..24].copy_from_slice(&1u32.to_le_bytes());
        elf[24..32].copy_from_slice(&0x1000u64.to_le_bytes());
        elf[32..40].copy_from_slice(&64u64.to_le_bytes());
        elf[52..54].copy_from_slice(&64u16.to_le_bytes());
        elf[54..56].copy_from_slice(&56u16.to_le_bytes());
        elf[56..58].copy_from_slice(&1u16.to_le_bytes());

        let p = 64;
        elf[p..p + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
        elf[p + 4..p + 8].copy_from_slice(&(PF_R | PF_X).to_le_bytes());
        elf[p + 8..p + 16].copy_from_slice(&0x1000u64.to_le_bytes());
        elf[p + 16..p + 24].copy_from_slice(&0u64.to_le_bytes());
        elf[p + 24..p + 32].copy_from_slice(&0u64.to_le_bytes());
        elf[p + 32..p + 40].copy_from_slice(&0x1000u64.to_le_bytes());
        elf[p + 40..p + 48].copy_from_slice(&(360 * 1024 * 1024u64).to_le_bytes());
        elf[p + 48..p + 56].copy_from_slice(&0x1000u64.to_le_bytes());

        let min_low = min_low_ram_for_elf(&elf).expect("valid ELF64");
        assert!(
            min_low >= 420 * 1024 * 1024,
            "expected >= 420 MiB low RAM for 360 MiB PIE binary, got {min_low}"
        );
        assert_eq!(min_low & ((16 * 1024 * 1024) - 1), 0);
    }
}
