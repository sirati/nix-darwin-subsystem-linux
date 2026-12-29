//! Owned Core Foundation references. Handles stay on the creating thread.
#![cfg(any(target_os = "macos", test))]
use std::{ffi::c_void, marker::PhantomData, ptr::NonNull};
type Ptr = *mut c_void;
pub struct CfRef<T>(NonNull<c_void>, PhantomData<T>);
impl<T> CfRef<T> {
    /// # Safety
    /// A non-null pointer must transfer one live +1 reference of type T.
    pub unsafe fn from_owned(p: Ptr) -> Option<Self> {
        Some(Self(NonNull::new(p)?, PhantomData))
    }
    /// # Safety
    /// A non-null pointer must be a live CF object of type T through this call.
    pub unsafe fn from_borrowed(p: Ptr) -> Option<Self> {
        let p = NonNull::new(p)?;
        // SAFETY: caller guarantees the object remains live through the retain.
        Some(unsafe { Self::retain(p) })
    }

    unsafe fn retain(p: NonNull<c_void>) -> Self {
        // SAFETY: p is a live object of the correct type.
        unsafe {
            #[cfg(target_os = "macos")]
            {
                CFRetain(p.as_ptr());
            }
            #[cfg(not(target_os = "macos"))]
            crate::mock::change(p.as_ptr(), 1);
        }
        Self(p, PhantomData)
    }
    pub fn as_ptr(&self) -> Ptr {
        self.0.as_ptr()
    }
}
impl<T> Clone for CfRef<T> {
    fn clone(&self) -> Self {
        // SAFETY: self owns a live, non-null reference of type T.
        unsafe { Self::retain(self.0) }
    }
}
impl<T> Drop for CfRef<T> {
    fn drop(&mut self) {
        // SAFETY: each handle owns exactly one retain.
        unsafe {
            #[cfg(target_os = "macos")]
            CFRelease(self.as_ptr());
            #[cfg(not(target_os = "macos"))]
            crate::mock::change(self.as_ptr(), -1);
        }
    }
}

#[cfg(target_os = "macos")]
pub use native::*;
#[cfg(target_os = "macos")]
mod native {
    use super::*;
    pub enum StringTag {}
    pub enum DictTag {}
    pub(crate) enum ArrayTag {}
    pub(crate) enum BooleanTag {}
    enum NumberTag {}
    pub type CfString = CfRef<StringTag>;
    /// A dictionary with CF object keys and values.
    pub type CfDict = CfRef<DictTag>;
    pub(crate) type Array = CfRef<ArrayTag>;
    const UTF8: u32 = 0x08000100;
    #[repr(C)]
    struct Range {
        location: isize,
        length: isize,
    }
    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        pub(super) fn CFRetain(x: Ptr) -> Ptr;
        pub(super) fn CFRelease(x: Ptr);
        fn CFGetTypeID(x: Ptr) -> usize;
        fn CFStringGetTypeID() -> usize;
        fn CFBooleanGetTypeID() -> usize;
        fn CFDictionaryGetTypeID() -> usize;
        fn CFNumberGetTypeID() -> usize;
        fn CFStringCreateWithBytes(a: Ptr, b: *const u8, n: isize, e: u32, external: u8) -> Ptr;
        fn CFStringGetLength(x: Ptr) -> isize;
        fn CFStringGetBytes(
            x: Ptr,
            r: Range,
            e: u32,
            loss: u8,
            external: u8,
            b: *mut u8,
            n: isize,
            used: *mut isize,
        ) -> isize;
        fn CFDictionaryGetValue(d: Ptr, k: Ptr) -> Ptr;
        fn CFNumberGetValue(x: Ptr, t: isize, out: *mut i64) -> u8;
        fn CFBooleanGetValue(x: Ptr) -> u8;
        fn CFArrayGetCount(x: Ptr) -> isize;
        fn CFArrayGetValueAtIndex(x: Ptr, i: isize) -> Ptr;
    }
    impl CfString {
        pub fn new(s: &str) -> Option<Self> {
            let len = isize::try_from(s.len()).ok()?;
            // SAFETY: CF copies the entire UTF-8 slice and returns a +1 string.
            unsafe {
                Self::from_owned(CFStringCreateWithBytes(
                    std::ptr::null_mut(),
                    s.as_ptr(),
                    len,
                    UTF8,
                    0,
                ))
            }
        }
        pub fn to_utf8(&self) -> Option<String> {
            // SAFETY: live CFString, full UTF-16 range and explicit writable byte capacity.
            unsafe {
                let length = CFStringGetLength(self.as_ptr());
                if length < 0 {
                    return None;
                }
                if length == 0 {
                    return Some(String::new());
                }
                let n = length.checked_mul(3)?;
                let cap = usize::try_from(n).ok()?;
                let mut bytes = vec![0; cap];
                let mut used = 0;
                if CFStringGetBytes(
                    self.as_ptr(),
                    Range {
                        location: 0,
                        length,
                    },
                    UTF8,
                    0,
                    0,
                    bytes.as_mut_ptr(),
                    n,
                    &mut used,
                ) != length
                {
                    return None;
                }
                let used = usize::try_from(used).ok()?;
                if used > cap {
                    return None;
                }
                bytes.truncate(used);
                String::from_utf8(bytes).ok()
            }
        }
    }
    impl CfDict {
        /// # Safety
        /// A non-null pointer must be a live CF object through this call.
        pub(crate) unsafe fn from_borrowed_checked(p: Ptr) -> Option<Self> {
            // SAFETY: caller guarantees `p` is null or a live CF object.
            unsafe {
                if p.is_null() || CFGetTypeID(p) != CFDictionaryGetTypeID() {
                    return None;
                }
                Self::from_borrowed(p)
            }
        }
        fn get<T>(&self, key: &str, id: unsafe extern "C" fn() -> usize) -> Option<CfRef<T>> {
            let key = CfString::new(key)?;
            // SAFETY: dictionary holds CF values. Private callers pair T with its type ID.
            unsafe {
                let v = CFDictionaryGetValue(self.as_ptr(), key.as_ptr());
                if v.is_null() || CFGetTypeID(v) != id() {
                    return None;
                }
                CfRef::from_borrowed(v)
            }
        }
        pub fn string(&self, key: &str) -> Option<String> {
            self.get::<StringTag>(key, CFStringGetTypeID)?.to_utf8()
        }
        pub fn integer(&self, key: &str) -> Option<i64> {
            let v = self.get::<NumberTag>(key, CFNumberGetTypeID)?;
            let mut out = 0;
            // SAFETY: checked number and kCFNumberSInt64Type (4) matches output.
            unsafe { (CFNumberGetValue(v.as_ptr(), 4, &mut out) != 0).then_some(out) }
        }
        pub fn boolean(&self, key: &str) -> Option<bool> {
            self.get::<BooleanTag>(key, CFBooleanGetTypeID)?.value()
        }
    }
    impl CfRef<BooleanTag> {
        pub(crate) fn value(&self) -> Option<bool> {
            // SAFETY: IORegistry may return an arbitrary CF property. Check before decoding.
            unsafe {
                (CFGetTypeID(self.as_ptr()) == CFBooleanGetTypeID())
                    .then(|| CFBooleanGetValue(self.as_ptr()) != 0)
            }
        }
    }
    impl Array {
        pub(crate) fn values(&self) -> impl Iterator<Item = Ptr> + '_ {
            // SAFETY: immutable CF array stays alive for the iterator.
            let len = unsafe { CFArrayGetCount(self.as_ptr()) };
            // SAFETY: indices are in bounds.
            (0..len).map(|i| unsafe { CFArrayGetValueAtIndex(self.as_ptr(), i) })
        }
        pub(crate) fn dictionaries(&self) -> impl Iterator<Item = CfDict> + '_ {
            // SAFETY: these arrays contain live CF objects. Check type before retaining.
            self.values().filter_map(|v| unsafe {
                if v.is_null() || CFGetTypeID(v) != CFDictionaryGetTypeID() {
                    return None;
                }
                CfDict::from_borrowed(v)
            })
        }
    }
    #[test]
    fn roundtrip() {
        for s in ["", "a\0b", "🌍ä"] {
            assert_eq!(CfString::new(s).unwrap().to_utf8().unwrap(), s)
        }
    }
}
