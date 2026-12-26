//! Pure-safe (`#![forbid(unsafe_code)]`) Mach-O binary magic detector and
//! `HostExecPolicy` evaluator for native macOS Seatbelt passthrough in `execve`.

use std::fs::File;
use std::io::Read;
use std::path::Path;

/// 64-bit Mach-O little-endian magic (`MH_MAGIC_64`, bytes `CF FA ED FE`).
pub const MH_MAGIC_64: u32 = 0xFEED_FACF;
/// 64-bit Mach-O big-endian / byte-swapped magic (`MH_CIGAM_64`, bytes `FE ED FA CF`).
pub const MH_CIGAM_64: u32 = 0xCFFA_EDFE;
/// 32-bit Universal / Fat Mach-O big-endian magic (`FAT_MAGIC`, bytes `CA FE BA BE`).
pub const FAT_MAGIC: u32 = 0xCAFE_BABE;
/// 32-bit Universal / Fat Mach-O swapped magic (`FAT_CIGAM`, bytes `BE BA FE CA`).
pub const FAT_CIGAM: u32 = 0xBEBA_FECA;
/// 64-bit Universal / Fat Mach-O big-endian magic (`FAT_MAGIC_64`, bytes `CA FE BA BF`).
pub const FAT_MAGIC_64: u32 = 0xCAFE_BABF;
/// 64-bit Universal / Fat Mach-O swapped magic (`FAT_CIGAM_64`, bytes `BF BA FE CA`).
pub const FAT_CIGAM_64: u32 = 0xBFBA_FECA;

/// Recognized Mach-O executable format on macOS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MachOKind {
    Thin64Le,
    Thin64Be,
    FatBe,
    FatLe,
    Fat64Be,
    Fat64Le,
}

/// Detect whether the leading bytes of a file represent a Mach-O executable.
///
/// For `0xCAFEBABE` (`FAT_MAGIC`), distinguishes Universal Mach-O binaries from
/// Java `.class` files (which share the same 4-byte magic) by verifying the
/// big-endian `nfat_arch` count in bytes `[4..8]` is in `1..=64` (Java class
/// major version at bytes `[6..8]` is `>= 45` with minor at `[4..6]`, or for
/// Java 1.1+ major `>= 45`, while real Fat Mach-O binaries hold `1..=16` slices).
pub fn detect_macho(bytes: &[u8]) -> Option<MachOKind> {
    if bytes.len() < 8 {
        return None;
    }
    let magic_be = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let magic_le = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);

    if magic_le == MH_MAGIC_64 {
        return Some(MachOKind::Thin64Le);
    }
    if magic_be == MH_MAGIC_64 {
        return Some(MachOKind::Thin64Be);
    }
    if magic_be == FAT_MAGIC {
        // Fat Mach-O header stores `nfat_arch` as big-endian u32 at offset 4.
        // Java `.class` files have major version >= 45 in bytes 6..8, so checking
        // `1..=32` cleanly separates Universal Mach-O from Java bytecode.
        let nfat_arch = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        if (1..=32).contains(&nfat_arch) {
            return Some(MachOKind::FatBe);
        }
        return None;
    }
    if magic_le == FAT_MAGIC {
        let nfat_arch = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        if (1..=32).contains(&nfat_arch) {
            return Some(MachOKind::FatLe);
        }
        return None;
    }
    if magic_be == FAT_MAGIC_64 {
        let nfat_arch = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        if (1..=32).contains(&nfat_arch) {
            return Some(MachOKind::Fat64Be);
        }
        return None;
    }
    if magic_le == FAT_MAGIC_64 {
        let nfat_arch = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        if (1..=32).contains(&nfat_arch) {
            return Some(MachOKind::Fat64Le);
        }
        return None;
    }
    None
}

/// Inspect the first 8 bytes of a host file and classify whether it is Mach-O.
pub fn is_macho_file(path: &Path) -> Option<MachOKind> {
    let mut f = File::open(path).ok()?;
    let mut header = [0u8; 8];
    let n = f.read(&mut header).ok()?;
    detect_macho(&header[..n])
}

/// Sandbox policy governing host Mach-O binary execution from guest `execve`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostExecPolicy {
    /// Never execute host Mach-O binaries (`--no-host-exec` or strict sandbox).
    Denied,
    /// Execute host Mach-O binaries wrapped in a macOS Seatbelt SBPL v1 profile
    /// that mirrors the container's dropped permissions and allowed paths.
    Sandboxed,
    /// Execute host Mach-O binaries without an additional Seatbelt wrapper.
    Unrestricted,
}

/// Decision returned by [`HostExecPolicy::evaluate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostExecDecision {
    Allow { sandboxed: bool },
    Deny(&'static str),
}

impl HostExecPolicy {
    /// Evaluate whether a Mach-O `execve` is permitted given the guest's current
    /// privilege-drop state. Once seccomp is active with `no_new_privs`,
    /// unrestricted host exec is monotonically clamped to `Denied` or `Sandboxed`.
    pub const fn evaluate(
        self,
        guest_no_new_privs: bool,
        guest_seccomp_active: bool,
    ) -> HostExecDecision {
        match self {
            Self::Denied => HostExecDecision::Deny("host Mach-O execution disabled by policy"),
            Self::Sandboxed => {
                if guest_no_new_privs && guest_seccomp_active {
                    HostExecDecision::Deny(
                        "host Mach-O execution blocked after guest seccomp + no_new_privs lock",
                    )
                } else {
                    HostExecDecision::Allow { sandboxed: true }
                }
            }
            Self::Unrestricted => {
                if guest_no_new_privs && guest_seccomp_active {
                    HostExecDecision::Deny(
                        "host Mach-O execution blocked after guest seccomp + no_new_privs lock",
                    )
                } else if guest_no_new_privs {
                    HostExecDecision::Allow { sandboxed: true }
                } else {
                    HostExecDecision::Allow { sandboxed: false }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn macho_magic_detection_and_java_class_exclusion() {
        // MH_MAGIC_64 little-endian (Apple Silicon & Intel macOS native binary)
        let thin_le = [0xCF, 0xFA, 0xED, 0xFE, 0x0C, 0x00, 0x00, 0x01];
        assert_eq!(detect_macho(&thin_le), Some(MachOKind::Thin64Le));

        // MH_MAGIC_64 big-endian
        let thin_be = [0xFE, 0xED, 0xFA, 0xCF, 0x01, 0x00, 0x00, 0x0C];
        assert_eq!(detect_macho(&thin_be), Some(MachOKind::Thin64Be));

        // FAT_MAGIC universal binary with 2 arches
        let fat_be = [0xCA, 0xFE, 0xBA, 0xBE, 0x00, 0x00, 0x00, 0x02];
        assert_eq!(detect_macho(&fat_be), Some(MachOKind::FatBe));

        // FAT_CIGAM universal binary with 2 arches
        let fat_le = [0xBE, 0xBA, 0xFE, 0xCA, 0x02, 0x00, 0x00, 0x00];
        assert_eq!(detect_macho(&fat_le), Some(MachOKind::FatLe));

        // FAT_MAGIC_64 universal binary with 2 arches
        let fat64_be = [0xCA, 0xFE, 0xBA, 0xBF, 0x00, 0x00, 0x00, 0x02];
        assert_eq!(detect_macho(&fat64_be), Some(MachOKind::Fat64Be));

        // FAT_CIGAM_64 universal binary with 2 arches
        let fat64_le = [0xBF, 0xBA, 0xFE, 0xCA, 0x02, 0x00, 0x00, 0x00];
        assert_eq!(detect_macho(&fat64_le), Some(MachOKind::Fat64Le));

        // Java `.class` file (Java 17 = major 61 = 0x003D) must NOT be misclassified as Fat Mach-O!
        let java_class = [0xCA, 0xFE, 0xBA, 0xBE, 0x00, 0x00, 0x00, 0x3D];
        assert_eq!(detect_macho(&java_class), None);

        // ELF64 binary must NOT match Mach-O
        let elf = [0x7F, b'E', b'L', b'F', 0x02, 0x01, 0x01, 0x00];
        assert_eq!(detect_macho(&elf), None);
    }

    #[test]
    fn host_exec_policy_enforces_monotonic_sandbox_clamping() {
        assert!(matches!(
            HostExecPolicy::Denied.evaluate(false, false),
            HostExecDecision::Deny(_)
        ));
        assert_eq!(
            HostExecPolicy::Sandboxed.evaluate(false, false),
            HostExecDecision::Allow { sandboxed: true }
        );
        assert!(matches!(
            HostExecPolicy::Sandboxed.evaluate(true, true),
            HostExecDecision::Deny(_)
        ));
        assert_eq!(
            HostExecPolicy::Unrestricted.evaluate(true, false),
            HostExecDecision::Allow { sandboxed: true }
        );
    }
}
