//! Pure-safe ELF64 parser for x86_64 Linux user-space executables.

use std::fmt;

pub const ELF_MAGIC: [u8; 4] = [0x7F, b'E', b'L', b'F'];
pub const ELFCLASS64: u8 = 2;
pub const ELFDATA2LSB: u8 = 1;
pub const ET_EXEC: u16 = 2;
pub const ET_DYN: u16 = 3;
pub const EM_X86_64: u16 = 62;

pub const PT_LOAD: u32 = 1;
pub const PT_DYNAMIC: u32 = 2;
pub const PT_INTERP: u32 = 3;
pub const PT_PHDR: u32 = 6;
pub const PT_TLS: u32 = 7;
pub const PT_GNU_STACK: u32 = 0x6474_E551;
pub const PT_GNU_RELRO: u32 = 0x6474_E552;

pub const PF_X: u32 = 1;
pub const PF_W: u32 = 2;
pub const PF_R: u32 = 4;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ElfError {
    TooShort,
    BadMagic,
    UnsupportedClass(u8),
    UnsupportedEndian(u8),
    UnsupportedMachine(u16),
    UnsupportedType(u16),
    DynamicInterpreterUnsupported(String),
    ProgramHeaderOutOfBounds,
    SegmentOutOfBounds,
    NoLoadSegments,
}

impl fmt::Display for ElfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort => write!(f, "ELF image too short"),
            Self::BadMagic => write!(f, "invalid ELF magic bytes"),
            Self::UnsupportedClass(c) => write!(f, "unsupported ELF class {c} (expected ELF64)"),
            Self::UnsupportedEndian(e) => write!(f, "unsupported ELF endianness {e}"),
            Self::UnsupportedMachine(m) => {
                write!(f, "unsupported ELF machine {m} (expected x86_64)")
            }
            Self::UnsupportedType(t) => write!(f, "unsupported ELF type {t} (expected EXEC/DYN)"),
            Self::DynamicInterpreterUnsupported(interp) => {
                write!(f, "dynamically linked ELF ({interp}) not yet supported")
            }
            Self::ProgramHeaderOutOfBounds => write!(f, "ELF program headers out of bounds"),
            Self::SegmentOutOfBounds => write!(f, "ELF segment file range out of bounds"),
            Self::NoLoadSegments => write!(f, "ELF contains no PT_LOAD segments"),
        }
    }
}

impl std::error::Error for ElfError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Elf64Header {
    pub e_type: u16,
    pub e_machine: u16,
    pub e_entry: u64,
    pub e_phoff: u64,
    pub e_phentsize: u16,
    pub e_phnum: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Elf64ProgramHeader {
    pub p_type: u32,
    pub p_flags: u32,
    pub p_offset: u64,
    pub p_vaddr: u64,
    pub p_paddr: u64,
    pub p_filesz: u64,
    pub p_memsz: u64,
    pub p_align: u64,
}

#[derive(Debug, Clone)]
pub struct ParsedElf {
    pub header: Elf64Header,
    pub program_headers: Vec<Elf64ProgramHeader>,
    /// Optional `PT_INTERP` dynamic linker path (e.g. `ld-linux-x86-64.so.2`).
    pub interp: Option<String>,
}

impl ParsedElf {
    pub fn parse(image: &[u8]) -> Result<Self, ElfError> {
        if image.len() < 64 {
            return Err(ElfError::TooShort);
        }
        if image[0..4] != ELF_MAGIC {
            return Err(ElfError::BadMagic);
        }
        if image[4] != ELFCLASS64 {
            return Err(ElfError::UnsupportedClass(image[4]));
        }
        if image[5] != ELFDATA2LSB {
            return Err(ElfError::UnsupportedEndian(image[5]));
        }

        let e_type = read_u16(image, 16);
        if e_type != ET_EXEC && e_type != ET_DYN {
            return Err(ElfError::UnsupportedType(e_type));
        }
        let e_machine = read_u16(image, 18);
        if e_machine != EM_X86_64 {
            return Err(ElfError::UnsupportedMachine(e_machine));
        }
        let e_entry = read_u64(image, 24);
        let e_phoff = read_u64(image, 32);
        let e_phentsize = read_u16(image, 54);
        let e_phnum = read_u16(image, 56);

        if e_phentsize < 56 {
            return Err(ElfError::ProgramHeaderOutOfBounds);
        }

        let mut program_headers = Vec::with_capacity(e_phnum as usize);
        let mut has_load = false;
        let mut interp: Option<String> = None;

        for i in 0..e_phnum as usize {
            let off = (e_phoff as usize)
                .checked_add(i * e_phentsize as usize)
                .ok_or(ElfError::ProgramHeaderOutOfBounds)?;
            let end = off
                .checked_add(56)
                .ok_or(ElfError::ProgramHeaderOutOfBounds)?;
            if end > image.len() {
                return Err(ElfError::ProgramHeaderOutOfBounds);
            }
            let ph = Elf64ProgramHeader {
                p_type: read_u32(image, off),
                p_flags: read_u32(image, off + 4),
                p_offset: read_u64(image, off + 8),
                p_vaddr: read_u64(image, off + 16),
                p_paddr: read_u64(image, off + 24),
                p_filesz: read_u64(image, off + 32),
                p_memsz: read_u64(image, off + 40),
                p_align: read_u64(image, off + 48),
            };
            if ph.p_type == PT_LOAD {
                has_load = true;
                let seg_end = (ph.p_offset as usize)
                    .checked_add(ph.p_filesz as usize)
                    .ok_or(ElfError::SegmentOutOfBounds)?;
                if seg_end > image.len() || ph.p_memsz < ph.p_filesz {
                    return Err(ElfError::SegmentOutOfBounds);
                }
            } else if ph.p_type == PT_INTERP {
                let start = ph.p_offset as usize;
                let end = start
                    .checked_add(ph.p_filesz as usize)
                    .ok_or(ElfError::SegmentOutOfBounds)?;
                if end > image.len() {
                    return Err(ElfError::SegmentOutOfBounds);
                }
                let s = String::from_utf8_lossy(&image[start..end])
                    .trim_end_matches('\0')
                    .to_string();
                if !s.is_empty() {
                    interp = Some(s);
                }
            }
            program_headers.push(ph);
        }

        if !has_load {
            return Err(ElfError::NoLoadSegments);
        }

        Ok(Self {
            header: Elf64Header {
                e_type,
                e_machine,
                e_entry,
                e_phoff,
                e_phentsize,
                e_phnum,
            },
            program_headers,
            interp,
        })
    }

    pub fn load_segments(&self) -> impl Iterator<Item = &Elf64ProgramHeader> {
        self.program_headers
            .iter()
            .filter(|ph| ph.p_type == PT_LOAD)
    }

    pub fn is_pie(&self) -> bool {
        self.header.e_type == ET_DYN
    }
}

fn read_u16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes(b[off..off + 2].try_into().unwrap())
}

fn read_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}

fn read_u64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(b[off..off + 8].try_into().unwrap())
}

/// Build a valid minimal x86_64 static ELF64 binary with one RX code segment
/// and an optional RW data segment. Useful for deterministic tests and benchmarks.
pub fn build_minimal_elf64(code: &[u8], load_vaddr: u64) -> Vec<u8> {
    let header_and_phdr_size: usize = 64 + 56;
    let code_offset: usize = 0x1000;
    let total_size = code_offset + code.len();
    let mut elf = vec![0u8; total_size];

    // ELF64 Header
    elf[0..4].copy_from_slice(&ELF_MAGIC);
    elf[4] = ELFCLASS64;
    elf[5] = ELFDATA2LSB;
    elf[6] = 1; // EV_CURRENT
    elf[16..18].copy_from_slice(&ET_EXEC.to_le_bytes());
    elf[18..20].copy_from_slice(&EM_X86_64.to_le_bytes());
    elf[20..24].copy_from_slice(&1u32.to_le_bytes()); // e_version
    let entry = load_vaddr;
    elf[24..32].copy_from_slice(&entry.to_le_bytes());
    elf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    elf[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    elf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    elf[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum

    // Single PT_LOAD segment (PF_R | PF_X)
    let ph = 64;
    let _ = header_and_phdr_size;
    elf[ph..ph + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
    elf[ph + 4..ph + 8].copy_from_slice(&(PF_R | PF_X).to_le_bytes());
    elf[ph + 8..ph + 16].copy_from_slice(&(code_offset as u64).to_le_bytes());
    elf[ph + 16..ph + 24].copy_from_slice(&load_vaddr.to_le_bytes());
    elf[ph + 24..ph + 32].copy_from_slice(&load_vaddr.to_le_bytes());
    elf[ph + 32..ph + 40].copy_from_slice(&(code.len() as u64).to_le_bytes());
    elf[ph + 40..ph + 48].copy_from_slice(&(code.len() as u64).to_le_bytes());
    elf[ph + 48..ph + 56].copy_from_slice(&0x1000u64.to_le_bytes());

    elf[code_offset..code_offset + code.len()].copy_from_slice(code);
    elf
}
