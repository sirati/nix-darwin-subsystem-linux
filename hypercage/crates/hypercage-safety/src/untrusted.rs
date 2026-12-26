#![forbid(unsafe_code)]

//! Opaque `Untrusted<T>` wrapper for guest-supplied register values, pointers,
//! flags, and lengths.

/// Wraps a guest-supplied value so Tier 3 logic cannot consume it without an
/// explicit validation step. Intentionally omits `Deref` and keeps the inner
/// value private.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Untrusted<T> {
    raw: T,
}

impl<T> Untrusted<T> {
    /// Wrap a raw guest-supplied value.
    #[inline]
    pub const fn new(raw: T) -> Self {
        Self { raw }
    }

    /// Validate the inner value using a fallible validator closure.
    #[inline]
    pub fn validate<U, E>(self, validator: impl FnOnce(T) -> Result<U, E>) -> Result<U, E> {
        validator(self.raw)
    }

    /// Validate the inner value against an explicit policy object.
    #[inline]
    pub fn try_into_checked<P, U, E>(
        self,
        policy: &P,
        check: impl FnOnce(&P, T) -> Result<U, E>,
    ) -> Result<U, E> {
        check(policy, self.raw)
    }

    /// Transform an untrusted value while keeping the result marked `Untrusted`.
    #[inline]
    pub fn map_untrusted<U>(self, f: impl FnOnce(T) -> U) -> Untrusted<U> {
        Untrusted { raw: f(self.raw) }
    }
}
