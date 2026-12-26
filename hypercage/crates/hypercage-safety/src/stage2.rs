#![forbid(unsafe_code)]

//! Pure-logic SPTM / HVF Stage-2 admission policy (`hl_hvmap_classify` model).
//!
//! Enforces Apple Silicon SPTM and HVF Stage-2 mapping invariants before any
//! Tier 1 `hv_vm_map` or `hv_vm_protect` call executes:
//! - Rejects unaligned IPAs/lengths, zero lengths, and arithmetic overflows.
//! - Rejects `MAP_PRIVATE` COW file pages (`is_private_file_cow`).
//! - Rejects Mach `external_pager` regions that are `SM_COW`, shadowed
//!   (`shadow_depth > 0`), or submaps (`is_submap`).
//! - Rejects regions whose `max_protection` lacks `VM_PROT_READ | VM_PROT_WRITE`
//!   when writable Stage-2 access is requested (or lacks `VM_PROT_READ` for RO).
//! - Rejects caching/aliasing `FileIdentity::AnonymousShm` as an RO cache entry.

use crate::identity::FileIdentity;
use crate::perms::PagePerms;

/// Mach `VM_PROT_READ` bit.
pub const VM_PROT_READ: u32 = 1 << 0;
/// Mach `VM_PROT_WRITE` bit.
pub const VM_PROT_WRITE: u32 = 1 << 1;
/// Mach `VM_PROT_EXECUTE` bit.
pub const VM_PROT_EXECUTE: u32 = 1 << 2;

/// Mach `vm_region_submap_info_64.share_mode` classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShareMode {
    Cow,
    Private,
    Empty,
    Shared,
    TrueShared,
    PrivateAliased,
    SharedAliased,
    LargePage,
    Unknown(u8),
}

impl ShareMode {
    /// Decode a raw Darwin `SM_*` share mode integer.
    pub const fn from_darwin(raw: u8) -> Self {
        match raw {
            1 => Self::Cow,
            2 => Self::Private,
            3 => Self::Empty,
            4 => Self::Shared,
            5 => Self::TrueShared,
            6 => Self::PrivateAliased,
            7 => Self::SharedAliased,
            8 => Self::LargePage,
            other => Self::Unknown(other),
        }
    }
}

/// Pure-Rust snapshot of a host VM region (from `mach_vm_region_recurse` on macOS).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VmRegionInfo {
    pub base: u64,
    pub size: u64,
    pub external_pager: bool,
    pub share_mode: ShareMode,
    pub shadow_depth: u32,
    pub is_submap: bool,
    pub protection: u32,
    pub max_protection: u32,
}

/// Candidate Stage-2 mapping request to validate before calling `hv_vm_map`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stage2MapRequest {
    pub ipa: u64,
    pub len: u64,
    pub granule: u64,
    pub perms: PagePerms,
    pub is_private_file_cow: bool,
}

/// Typed reason why a Stage-2 mapping was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage2Refusal {
    InvalidGranule,
    ZeroLen,
    UnalignedIpa,
    UnalignedLen,
    Overflow,
    PrivateFileCow,
    SubmapRegion,
    ExternalPagerCow,
    ExternalPagerShadowed,
    RegionDoesNotCoverRequest,
    InsufficientMaxProtection,
    AnonymousShmCacheAlias,
}

/// Decision returned by [`Stage2AdmissionPolicy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage2Verdict {
    Allow,
    Deny(Stage2Refusal),
}

impl Stage2Verdict {
    #[inline]
    pub const fn is_allowed(self) -> bool {
        matches!(self, Self::Allow)
    }
}

/// SPTM/HVF Stage-2 admission ruleset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stage2AdmissionPolicy {
    pub require_rw_max_prot: bool,
    pub reject_external_pager_cow: bool,
    pub reject_submaps: bool,
}

impl Stage2AdmissionPolicy {
    /// Strict Apple Silicon SPTM policy (prevents macOS 26/27 `sptm_map_page` panics).
    pub const fn strict_sptm() -> Self {
        Self {
            require_rw_max_prot: true,
            reject_external_pager_cow: true,
            reject_submaps: true,
        }
    }

    /// Validate a Stage-2 mapping request against the inspected host VM region.
    pub fn validate_mapping(
        &self,
        req: &Stage2MapRequest,
        region: &VmRegionInfo,
    ) -> Stage2Verdict {
        if !req.granule.is_power_of_two() || req.granule < 4096 {
            return Stage2Verdict::Deny(Stage2Refusal::InvalidGranule);
        }
        if req.len == 0 {
            return Stage2Verdict::Deny(Stage2Refusal::ZeroLen);
        }
        let mask = req.granule - 1;
        if (req.ipa & mask) != 0 {
            return Stage2Verdict::Deny(Stage2Refusal::UnalignedIpa);
        }
        if (req.len & mask) != 0 {
            return Stage2Verdict::Deny(Stage2Refusal::UnalignedLen);
        }
        if req.ipa.checked_add(req.len).is_none() {
            return Stage2Verdict::Deny(Stage2Refusal::Overflow);
        }
        if req.is_private_file_cow {
            return Stage2Verdict::Deny(Stage2Refusal::PrivateFileCow);
        }
        if self.reject_submaps && region.is_submap {
            return Stage2Verdict::Deny(Stage2Refusal::SubmapRegion);
        }
        if self.reject_external_pager_cow && region.external_pager {
            if region.share_mode == ShareMode::Cow {
                return Stage2Verdict::Deny(Stage2Refusal::ExternalPagerCow);
            }
            if region.shadow_depth > 0 {
                return Stage2Verdict::Deny(Stage2Refusal::ExternalPagerShadowed);
            }
        }
        let Some(region_end) = region.base.checked_add(region.size) else {
            return Stage2Verdict::Deny(Stage2Refusal::Overflow);
        };
        if region.size < req.len || region_end < region.base {
            return Stage2Verdict::Deny(Stage2Refusal::RegionDoesNotCoverRequest);
        }
        let needed_max = if self.require_rw_max_prot || req.perms.can_write() {
            VM_PROT_READ | VM_PROT_WRITE
        } else {
            VM_PROT_READ
        };
        if (region.max_protection & needed_max) != needed_max {
            return Stage2Verdict::Deny(Stage2Refusal::InsufficientMaxProtection);
        }
        Stage2Verdict::Allow
    }

    /// Validate a file backing before inserting into a shared RO cache or Stage-2 slot.
    pub fn validate_file_backing(
        &self,
        identity: FileIdentity,
        for_ro_cache: bool,
        is_private_cow: bool,
    ) -> Stage2Verdict {
        if is_private_cow {
            return Stage2Verdict::Deny(Stage2Refusal::PrivateFileCow);
        }
        if for_ro_cache && !identity.is_cacheable() {
            return Stage2Verdict::Deny(Stage2Refusal::AnonymousShmCacheAlias);
        }
        Stage2Verdict::Allow
    }
}
