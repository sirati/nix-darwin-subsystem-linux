#![forbid(unsafe_code)]
#![allow(unexpected_cfgs)]

//! Tier 2 `#![forbid(unsafe_code)]` untrusted-input and safety primitives for
//! HyperCage and HyperLinux.
//!
//! Zero external crate dependencies (`std` only). Every guest register value,
//! address, range, C string, `iovec` list, virtual path, page permission, file
//! identity, and Stage-2 mapping admission check flows through these types so
//! overflow, TOCTOU double-fetch, W^X violations, path escapes, Darwin
//! `DTYPE_PSXSHM` cache aliasing, and SPTM Stage-2 COW panics are rejected
//! before touching any Tier 1 `unsafe` boundary.

pub mod addr;
pub mod identity;
pub mod path;
pub mod perms;
pub mod stage2;
pub mod transfer;
pub mod untrusted;

pub use addr::{GuestAddr, GuestRange, SafetyError, IOV_MAX, MAX_SINGLE_COPY, PAGE_SIZE_4K};
pub use identity::{FdGeneration, FdRef, FileIdentity};
pub use path::{SymlinkDepthGuard, ValidatedPath, XattrName, MAX_SYMLINKS, PATH_MAX};
pub use perms::{JitWxFlipToken, PagePerms};
pub use stage2::{
    ShareMode, Stage2AdmissionPolicy, Stage2MapRequest, Stage2Refusal, Stage2Verdict,
    VmRegionInfo, VM_PROT_EXECUTE, VM_PROT_READ, VM_PROT_WRITE,
};
pub use transfer::{
    read_guest_cstr, read_guest_cstr_bytes, read_guest_struct, write_guest_struct, GuestIovIter,
    GuestMemoryReader, GuestMemoryWriter, RawIoVec,
};
pub use untrusted::Untrusted;

#[cfg(kani)]
mod proofs {
    use super::*;

    #[kani::proof]
    fn verify_guest_range_never_overflows() {
        let raw_addr: u64 = kani::any();
        let len: u64 = kani::any();
        let min_addr: u64 = 0x0020_0000;
        let limit: u64 = 64 * 1024 * 1024;
        if let Ok(addr) = GuestAddr::new(raw_addr, min_addr, limit) {
            if let Ok(range) = addr.checked_add(len, limit) {
                assert!(range.start() >= min_addr);
                assert!(range.end() <= limit);
                assert!(range.start() <= range.end());
                assert_eq!(range.end() - range.start(), range.len());
            }
        }
    }

    #[kani::proof]
    fn verify_page_perms_wx_unrepresentable() {
        let prot: u32 = kani::any();
        if let Ok(perms) = PagePerms::from_linux_prot(prot) {
            assert!(!(perms.can_write() && perms.can_exec()));
        }
        let r: bool = kani::any();
        let w: bool = kani::any();
        let x: bool = kani::any();
        let u: bool = kani::any();
        if let Ok(perms) = PagePerms::new(r, w, x, u) {
            assert!(!(perms.can_write() && perms.can_exec()));
        }
    }

    #[kani::proof]
    fn verify_file_identity_zero_dev_ino_is_never_regular() {
        let nlink: u64 = kani::any();
        let uid: u64 = kani::any();
        let id = FileIdentity::from_stat(0, 0, nlink, || uid);
        assert!(!id.is_cacheable());
        assert!(matches!(id, FileIdentity::AnonymousShm { .. }));
    }

    #[kani::proof]
    fn verify_stage2_rejects_external_pager_cow_and_shadow() {
        let ipa: u64 = kani::any();
        let len: u64 = kani::any();
        let shadow_depth: u32 = kani::any();
        let is_submap: bool = kani::any();
        let is_cow: bool = kani::any();
        let policy = Stage2AdmissionPolicy::strict_sptm();
        let req = Stage2MapRequest {
            ipa,
            len,
            granule: 16384,
            perms: PagePerms::USER_RW,
            is_private_file_cow: false,
        };
        let region = VmRegionInfo {
            base: ipa,
            size: len,
            external_pager: true,
            share_mode: if is_cow {
                ShareMode::Cow
            } else {
                ShareMode::Shared
            },
            shadow_depth,
            is_submap,
            protection: VM_PROT_READ | VM_PROT_WRITE,
            max_protection: VM_PROT_READ | VM_PROT_WRITE,
        };
        let verdict = policy.validate_mapping(&req, &region);
        if is_cow || shadow_depth > 0 || is_submap {
            assert!(!verdict.is_allowed());
        }
    }

    #[kani::proof]
    fn verify_validated_path_never_contains_dotdot() {
        let b0: u8 = kani::any();
        let b1: u8 = kani::any();
        let b2: u8 = kani::any();
        let raw = [b0, b1, b2];
        if let Ok(s) = core::str::from_utf8(&raw) {
            if let Ok(vp) = ValidatedPath::canonicalize(s) {
                assert!(vp.as_str().starts_with('/'));
                assert!(!vp.as_str().contains('\0'));
                for comp in vp.as_str().split('/') {
                    assert!(comp != "..");
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct SliceMem {
        buf: Vec<u8>,
    }

    impl GuestMemoryReader for SliceMem {
        fn ram_size(&self) -> u64 {
            self.buf.len() as u64
        }

        fn read_guest_bytes(&self, range: GuestRange, dst: &mut [u8]) -> Result<(), SafetyError> {
            let start = usize::try_from(range.start()).map_err(|_| SafetyError::OutOfBounds {
                addr: range.start(),
                len: dst.len(),
            })?;
            let end = start
                .checked_add(dst.len())
                .ok_or(SafetyError::Overflow)?;
            if end > self.buf.len() || dst.len() as u64 != range.len() {
                return Err(SafetyError::OutOfBounds {
                    addr: range.start(),
                    len: dst.len(),
                });
            }
            dst.copy_from_slice(&self.buf[start..end]);
            Ok(())
        }
    }

    impl GuestMemoryWriter for SliceMem {
        fn ram_size(&self) -> u64 {
            self.buf.len() as u64
        }

        fn write_guest_bytes(&mut self, range: GuestRange, src: &[u8]) -> Result<(), SafetyError> {
            let start = usize::try_from(range.start()).map_err(|_| SafetyError::OutOfBounds {
                addr: range.start(),
                len: src.len(),
            })?;
            let end = start
                .checked_add(src.len())
                .ok_or(SafetyError::Overflow)?;
            if end > self.buf.len() || src.len() as u64 != range.len() {
                return Err(SafetyError::OutOfBounds {
                    addr: range.start(),
                    len: src.len(),
                });
            }
            self.buf[start..end].copy_from_slice(src);
            Ok(())
        }
    }

    #[test]
    fn untrusted_requires_explicit_validation() {
        let u = Untrusted::new(0x0040_0000u64);
        let addr = u
            .validate(|v| GuestAddr::new(v, 0x0020_0000, 0x0100_0000))
            .expect("valid user addr");
        assert_eq!(addr.raw(), 0x0040_0000);

        let bad = Untrusted::new(0x1000u64);
        assert_eq!(
            bad.validate(|v| GuestAddr::new(v, 0x0020_0000, 0x0100_0000)),
            Err(SafetyError::OutOfBounds {
                addr: 0x1000,
                len: 0
            })
        );
    }

    #[test]
    fn guest_addr_and_range_overflow_and_alignment() {
        let min = 0x0020_0000u64;
        let limit = 0x0100_0000u64;
        let a = GuestAddr::new(0x0020_1234, min, limit).unwrap();
        assert_eq!(a.align_down(4096).raw(), 0x0020_1000);
        assert_eq!(a.align_up(4096, limit).unwrap().raw(), 0x0020_2000);
        assert!(!a.is_aligned(4096));
        assert!(a.align_down(4096).is_aligned(4096));

        // Overflow rejection
        assert_eq!(a.checked_add(u64::MAX, limit), Err(SafetyError::Overflow));
        // Exceeding RAM limit
        assert!(a.checked_add(limit, limit).is_err());
        // Valid range
        let r = a.checked_add(128, limit).unwrap();
        assert_eq!(r.start(), 0x0020_1234);
        assert_eq!(r.end(), 0x0020_12B4);
        assert_eq!(r.len(), 128);
        assert!(r.contains(0x0020_1234));
        assert!(!r.contains(0x0020_12B4));
    }

    #[test]
    fn page_perms_forbids_wx_and_supports_jit_token() {
        // Exhaustive over all 16 bool combinations
        for r in [false, true] {
            for w in [false, true] {
                for x in [false, true] {
                    for u in [false, true] {
                        let res = PagePerms::new(r, w, x, u);
                        if w && x {
                            assert_eq!(res, Err(SafetyError::WxViolation));
                        } else {
                            let p = res.unwrap();
                            assert_eq!(p.can_read(), r);
                            assert_eq!(p.can_write(), w);
                            assert_eq!(p.can_exec(), x);
                            assert_eq!(p.is_user(), u);
                            assert!(!(p.can_write() && p.can_exec()));
                        }
                    }
                }
            }
        }
        assert_eq!(PagePerms::from_linux_prot(7), Err(SafetyError::WxViolation));
        assert_eq!(PagePerms::from_linux_prot(6), Err(SafetyError::WxViolation));
        assert_eq!(PagePerms::from_linux_prot(5), Ok(PagePerms::USER_RX));
        assert_eq!(PagePerms::from_linux_prot(3), Ok(PagePerms::USER_RW));
        assert_eq!(PagePerms::from_linux_prot(1), Ok(PagePerms::USER_RO));
        assert_eq!(PagePerms::from_linux_prot(0), Ok(PagePerms::USER_NONE));

        let tok = JitWxFlipToken::mint();
        assert_eq!(tok.flip_for_write(), PagePerms::USER_RW);
        assert_eq!(tok.flip_for_exec(), PagePerms::USER_RX);
    }

    #[test]
    fn validated_path_confinement_and_xattr_guard() {
        assert_eq!(
            ValidatedPath::canonicalize("/a/b/../c/./d//").unwrap().as_str(),
            "/a/c/d"
        );
        assert_eq!(
            ValidatedPath::canonicalize("/../../../etc/passwd").unwrap().as_str(),
            "/etc/passwd"
        );
        assert_eq!(
            ValidatedPath::canonicalize("/bad\0path"),
            Err(SafetyError::NulByteInPath)
        );

        let base = ValidatedPath::canonicalize("/sandbox/work").unwrap();
        assert_eq!(
            base.resolve_beneath("sub/file.txt").unwrap().as_str(),
            "/sandbox/work/sub/file.txt"
        );
        assert_eq!(
            base.resolve_beneath("../../etc/shadow"),
            Err(SafetyError::PathEscape)
        );
        assert_eq!(
            base.resolve_beneath("/etc/shadow"),
            Err(SafetyError::PathEscape)
        );
        // RESOLVE_IN_ROOT clamps `..` and leading `/` inside `base`
        assert_eq!(
            base.resolve_in_root("/../../etc/passwd").unwrap().as_str(),
            "/sandbox/work/etc/passwd"
        );

        let mut guard = SymlinkDepthGuard::new();
        for _ in 0..MAX_SYMLINKS {
            guard.step().unwrap();
        }
        assert_eq!(guard.step(), Err(SafetyError::SymlinkLoop));

        assert!(XattrName::validate_guest("user.test").is_ok());
        assert_eq!(
            XattrName::validate_guest("com.waycompose.hl.owner"),
            Err(SafetyError::ReservedXattr)
        );
    }

    #[test]
    fn file_identity_prevents_darwin_psxshm_cache_collisions() {
        let mut next = 1u64;
        let mut alloc = || {
            let id = next;
            next += 1;
            id
        };
        let shm1 = FileIdentity::from_stat(0, 0, 1, &mut alloc);
        let shm2 = FileIdentity::from_stat(0, 0, 1, &mut alloc);
        assert_ne!(shm1, shm2);
        assert!(!shm1.is_cacheable());
        assert!(!shm2.is_cacheable());

        // Unlinked file (nlink == 0) is also non-cacheable
        let unlinked = FileIdentity::from_stat(42, 99, 0, &mut alloc);
        assert!(!unlinked.is_cacheable());

        // Normal inode is cacheable and deduplicates cleanly
        let f1 = FileIdentity::from_stat(7, 12345, 1, &mut alloc);
        let f2 = FileIdentity::from_stat(7, 12345, 2, &mut alloc);
        assert_eq!(f1, f2);
        assert!(f1.is_cacheable());
    }

    #[test]
    fn stage2_admission_enforces_sptm_rules() {
        let policy = Stage2AdmissionPolicy::strict_sptm();
        let good_req = Stage2MapRequest {
            ipa: 0x0040_0000,
            len: 0x4000,
            granule: 0x4000,
            perms: PagePerms::USER_RW,
            is_private_file_cow: false,
        };
        let good_reg = VmRegionInfo {
            base: 0x0040_0000,
            size: 0x4000,
            external_pager: false,
            share_mode: ShareMode::Private,
            shadow_depth: 0,
            is_submap: false,
            protection: VM_PROT_READ | VM_PROT_WRITE,
            max_protection: VM_PROT_READ | VM_PROT_WRITE,
        };
        assert_eq!(policy.validate_mapping(&good_req, &good_reg), Stage2Verdict::Allow);

        // External pager + SM_COW -> refused!
        let cow_reg = VmRegionInfo {
            external_pager: true,
            share_mode: ShareMode::Cow,
            ..good_reg
        };
        assert_eq!(
            policy.validate_mapping(&good_req, &cow_reg),
            Stage2Verdict::Deny(Stage2Refusal::ExternalPagerCow)
        );

        // External pager + shadow_depth > 0 -> refused!
        let shadow_reg = VmRegionInfo {
            external_pager: true,
            share_mode: ShareMode::Shared,
            shadow_depth: 1,
            ..good_reg
        };
        assert_eq!(
            policy.validate_mapping(&good_req, &shadow_reg),
            Stage2Verdict::Deny(Stage2Refusal::ExternalPagerShadowed)
        );

        // Submap -> refused!
        let submap_reg = VmRegionInfo {
            is_submap: true,
            ..good_reg
        };
        assert_eq!(
            policy.validate_mapping(&good_req, &submap_reg),
            Stage2Verdict::Deny(Stage2Refusal::SubmapRegion)
        );

        // Missing RW max_protection -> refused!
        let ro_max_reg = VmRegionInfo {
            max_protection: VM_PROT_READ,
            ..good_reg
        };
        assert_eq!(
            policy.validate_mapping(&good_req, &ro_max_reg),
            Stage2Verdict::Deny(Stage2Refusal::InsufficientMaxProtection)
        );

        // MAP_PRIVATE file COW request -> refused!
        let priv_cow_req = Stage2MapRequest {
            is_private_file_cow: true,
            ..good_req
        };
        assert_eq!(
            policy.validate_mapping(&priv_cow_req, &good_reg),
            Stage2Verdict::Deny(Stage2Refusal::PrivateFileCow)
        );

        // Unaligned IPA -> refused!
        let unaligned_req = Stage2MapRequest {
            ipa: 0x0040_1000,
            ..good_req
        };
        assert_eq!(
            policy.validate_mapping(&unaligned_req, &good_reg),
            Stage2Verdict::Deny(Stage2Refusal::UnalignedIpa)
        );
    }

    #[test]
    fn copy_once_cstr_struct_and_iov_iter() {
        let mut mem = SliceMem {
            buf: vec![0u8; 64 * 1024],
        };
        let min = 4096u64;
        // Write a C string right near a 4 KiB page boundary
        let s_addr = 8192 - 6;
        mem.buf[s_addr..s_addr + 6].copy_from_slice(b"hello\0");
        let got = read_guest_cstr(&mem, Untrusted::new(s_addr as u64), 64, min).unwrap();
        assert_eq!(got, "hello");

        // Write & read a fixed-size struct copy-once
        let payload = [0x11u8, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        write_guest_struct(&mut mem, Untrusted::new(12288), min, &payload).unwrap();
        let val = read_guest_struct(&mem, Untrusted::new(12288), min, |b: &[u8; 8]| {
            u64::from_le_bytes(*b)
        })
        .unwrap();
        assert_eq!(val, u64::from_le_bytes(payload));

        // IOV iteration with bounds and IOV_MAX enforcement
        let iov_base = 16384u64;
        let iovs = [
            RawIoVec {
                base: 20480,
                len: 100,
            },
            RawIoVec {
                base: 24576,
                len: 200,
            },
        ];
        for (i, iv) in iovs.iter().enumerate() {
            let off = iov_base as usize + i * 16;
            mem.buf[off..off + 8].copy_from_slice(&iv.base.to_le_bytes());
            mem.buf[off + 8..off + 16].copy_from_slice(&iv.len.to_le_bytes());
        }
        let parsed = GuestIovIter::parse(&mem, Untrusted::new(iov_base), Untrusted::new(2), min, 1024)
            .unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed.total_bytes(), 300);

        // Reject iovcnt > IOV_MAX
        assert_eq!(
            GuestIovIter::parse(
                &mem,
                Untrusted::new(iov_base),
                Untrusted::new((IOV_MAX + 1) as u64),
                min,
                1024
            ),
            Err(SafetyError::IovCountExceeded)
        );
    }

    #[test]
    fn fd_ref_generation_lifecycle() {
        let r1 = FdRef::new(1, "open-file-a");
        let r2 = r1.clone_ref();
        assert_eq!(r1.generation(), FdGeneration(1));
        assert_eq!(r2.generation(), FdGeneration(1));
        assert_eq!(*r2.get(), "open-file-a");
        let r3 = FdRef::new(2, "open-file-b");
        assert_ne!(r1.generation(), r3.generation());
    }
}
