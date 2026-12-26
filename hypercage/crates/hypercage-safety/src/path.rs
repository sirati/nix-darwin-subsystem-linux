#![forbid(unsafe_code)]

//! Component-level virtual path canonicalizer, confinement helpers
//! (`RESOLVE_BENEATH`, `RESOLVE_IN_ROOT`), symlink-depth guard, and reserved
//! host xattr name validator.

use std::path::Path;

use crate::addr::SafetyError;

/// POSIX `PATH_MAX` cap in bytes.
pub const PATH_MAX: usize = 4096;

/// Linux `MAXSYMLINKS` recursion cap.
pub const MAX_SYMLINKS: usize = 40;

/// Reserved host xattr prefix used internally by HyperLinux/HyperCage virtual
/// credentials and FUSE metadata; hidden from untrusted guests.
pub const RESERVED_HL_XATTR_PREFIX: &str = "com.waycompose.hl.";

/// Canonical, NUL-free virtual POSIX path starting with `/` with all `.`, `..`,
/// and redundant slashes eliminated lexically.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ValidatedPath {
    canonical: String,
}

impl ValidatedPath {
    /// Lexically canonicalize `raw` inside `/` (clamping `..` at root).
    pub fn canonicalize(raw: &str) -> Result<Self, SafetyError> {
        if raw.len() > PATH_MAX {
            return Err(SafetyError::PathTooLong);
        }
        if raw.as_bytes().contains(&0) {
            return Err(SafetyError::NulByteInPath);
        }
        let mut stack: Vec<&str> = Vec::new();
        for comp in raw.split('/') {
            match comp {
                "" | "." => {}
                ".." => {
                    stack.pop();
                }
                normal => stack.push(normal),
            }
        }
        let canonical = if stack.is_empty() {
            "/".to_string()
        } else {
            let mut out = String::with_capacity(raw.len().min(PATH_MAX) + 1);
            for comp in stack {
                out.push('/');
                out.push_str(comp);
            }
            out
        };
        if canonical.len() > PATH_MAX {
            return Err(SafetyError::PathTooLong);
        }
        Ok(Self { canonical })
    }

    /// Resolve `rel` strictly beneath `self` (`RESOLVE_BENEATH` semantics):
    /// rejects absolute paths and any `..` traversal that climbs above `self`.
    pub fn resolve_beneath(&self, rel: &str) -> Result<Self, SafetyError> {
        if rel.len() > PATH_MAX {
            return Err(SafetyError::PathTooLong);
        }
        if rel.as_bytes().contains(&0) {
            return Err(SafetyError::NulByteInPath);
        }
        if rel.starts_with('/') {
            return Err(SafetyError::PathEscape);
        }
        let base_comps: Vec<&str> = self
            .canonical
            .split('/')
            .filter(|c| !c.is_empty())
            .collect();
        let base_depth = base_comps.len();
        let mut stack = base_comps;
        for comp in rel.split('/') {
            match comp {
                "" | "." => {}
                ".." => {
                    if stack.len() <= base_depth {
                        return Err(SafetyError::PathEscape);
                    }
                    stack.pop();
                }
                normal => stack.push(normal),
            }
        }
        Self::from_components(&stack)
    }

    /// Resolve `path` treating `self` as a chroot root (`RESOLVE_IN_ROOT`
    /// semantics): leading `/` and `..` clamp at `self` without escaping.
    pub fn resolve_in_root(&self, path: &str) -> Result<Self, SafetyError> {
        let clamped = Self::canonicalize(path)?;
        if self.canonical == "/" {
            return Ok(clamped);
        }
        if clamped.canonical == "/" {
            return Ok(self.clone());
        }
        let joined = format!("{}{}", self.canonical, clamped.canonical);
        if joined.len() > PATH_MAX {
            return Err(SafetyError::PathTooLong);
        }
        Ok(Self { canonical: joined })
    }

    fn from_components(comps: &[&str]) -> Result<Self, SafetyError> {
        let canonical = if comps.is_empty() {
            "/".to_string()
        } else {
            let mut out = String::new();
            for comp in comps {
                out.push('/');
                out.push_str(comp);
            }
            out
        };
        if canonical.len() > PATH_MAX {
            return Err(SafetyError::PathTooLong);
        }
        Ok(Self { canonical })
    }

    #[inline]
    pub fn as_str(&self) -> &str {
        &self.canonical
    }

    #[inline]
    pub fn as_path(&self) -> &Path {
        Path::new(&self.canonical)
    }
}

/// Bounded symlink resolution counter enforcing Linux's `MAXSYMLINKS = 40` limit.
#[derive(Debug, Clone, Copy, Default)]
pub struct SymlinkDepthGuard {
    depth: usize,
}

impl SymlinkDepthGuard {
    #[inline]
    pub const fn new() -> Self {
        Self { depth: 0 }
    }

    #[inline]
    pub fn step(&mut self) -> Result<(), SafetyError> {
        if self.depth >= MAX_SYMLINKS {
            return Err(SafetyError::SymlinkLoop);
        }
        self.depth += 1;
        Ok(())
    }

    #[inline]
    pub const fn depth(self) -> usize {
        self.depth
    }
}

/// Validated guest extended attribute name rejecting reserved `com.waycompose.hl.*` keys.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct XattrName {
    name: String,
}

impl XattrName {
    pub const MAX_LEN: usize = 255;

    pub fn validate_guest(raw: &str) -> Result<Self, SafetyError> {
        if raw.is_empty() || raw.len() > Self::MAX_LEN || raw.as_bytes().contains(&0) {
            return Err(SafetyError::InvalidXattrName);
        }
        if raw.starts_with(RESERVED_HL_XATTR_PREFIX) {
            return Err(SafetyError::ReservedXattr);
        }
        Ok(Self {
            name: raw.to_string(),
        })
    }

    #[inline]
    pub fn is_reserved_host_xattr(name: &str) -> bool {
        name.starts_with(RESERVED_HL_XATTR_PREFIX)
    }

    #[inline]
    pub fn as_str(&self) -> &str {
        &self.name
    }
}
