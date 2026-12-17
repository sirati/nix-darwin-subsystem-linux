//! Thread-bound Objective-C references. Pools are scoped to prevent safe code
//! from popping an outer pool while an inner pool is still active.
#![cfg(any(target_os = "macos", test))]
use std::{ffi::c_void, ptr::NonNull};
type Ptr = *mut c_void;
#[cfg(target_os = "macos")]
#[link(name = "Foundation", kind = "framework")]
unsafe extern "C" {}
#[cfg(target_os = "macos")]
#[link(name = "objc")]
unsafe extern "C" {
    fn objc_retain(p: Ptr) -> Ptr;
    fn objc_release(p: Ptr);
    fn objc_autoreleasePoolPush() -> Ptr;
    fn objc_autoreleasePoolPop(p: Ptr);
    fn objc_getClass(name: *const std::ffi::c_char) -> Ptr;
    // The Objective-C runtime always returns an interned selector for a non-null name.
    fn sel_registerName(name: *const std::ffi::c_char) -> NonNull<c_void>;
    pub(crate) fn objc_msgSend();
}
pub struct ObjcObject(NonNull<c_void>);
impl ObjcObject {
    /// # Safety
    /// Non-null p transfers one +1 Objective-C reference releasable on this thread.
    pub unsafe fn from_retained(p: Ptr) -> Option<Self> {
        Some(Self(NonNull::new(p)?))
    }
    /// # Safety
    /// Non-null p must be a live retainable object throughout this call.
    pub unsafe fn from_autoreleased(p: Ptr) -> Option<Self> {
        let p = NonNull::new(p)?;
        // SAFETY: caller guarantees the object remains live through the retain.
        Some(unsafe { Self::retain(p) })
    }

    unsafe fn retain(p: NonNull<c_void>) -> Self {
        // SAFETY: p is a live object of the correct type.
        unsafe {
            #[cfg(target_os = "macos")]
            {
                objc_retain(p.as_ptr());
            }
            #[cfg(not(target_os = "macos"))]
            crate::mock::change(p.as_ptr(), 1);
        }
        Self(p)
    }
    pub fn as_ptr(&self) -> Ptr {
        self.0.as_ptr()
    }
}
impl Clone for ObjcObject {
    fn clone(&self) -> Self {
        // SAFETY: self keeps the object alive.
        unsafe { Self::retain(self.0) }
    }
}
impl Drop for ObjcObject {
    fn drop(&mut self) {
        // SAFETY: balance this handle's single retain.
        unsafe {
            #[cfg(target_os = "macos")]
            objc_release(self.as_ptr());
            #[cfg(not(target_os = "macos"))]
            crate::mock::change(self.as_ptr(), -1);
        }
    }
}

#[cfg(not(target_os = "macos"))]
thread_local! {static DEPTH:std::cell::Cell<usize>=const{std::cell::Cell::new(0)};}
pub struct AutoreleasePool {
    #[cfg(target_os = "macos")]
    token: Ptr,
    #[cfg(not(target_os = "macos"))]
    depth: usize,
}
impl AutoreleasePool {
    pub fn scoped<R>(body: impl FnOnce() -> R) -> R {
        let _pool = Self{
            #[cfg(target_os="macos")]
            // SAFETY: token remains private and is popped in LIFO order on this thread.
            token:unsafe{objc_autoreleasePoolPush()},
            #[cfg(not(target_os="macos"))]
            depth:DEPTH.with(|d|{d.set(d.get()+1);d.get()}),
        };
        body()
    }
}
impl Drop for AutoreleasePool {
    fn drop(&mut self) {
        #[cfg(target_os = "macos")]
        // SAFETY: only scoped constructs this guard, on the push thread.
        unsafe {
            objc_autoreleasePoolPop(self.token)
        }
        #[cfg(not(target_os = "macos"))]
        DEPTH.with(|d| {
            assert_eq!(self.depth, d.get());
            d.set(self.depth - 1)
        });
    }
}
#[cfg(not(target_os = "macos"))]
#[test]
fn nested_pools() {
    AutoreleasePool::scoped(|| {
        AutoreleasePool::scoped(|| assert_eq!(DEPTH.get(), 2));
        assert_eq!(DEPTH.get(), 1);
    });
    assert_eq!(DEPTH.get(), 0);
}

#[cfg(target_os = "macos")]
pub struct ObjcClass(NonNull<c_void>);
#[cfg(target_os = "macos")]
impl ObjcClass {
    pub fn lookup(name: &std::ffi::CStr) -> Option<Self> {
        // SAFETY: runtime receives a terminated name and returns a permanent class or nil.
        NonNull::new(unsafe { objc_getClass(name.as_ptr()) }).map(Self)
    }
    pub fn as_ptr(&self) -> Ptr {
        self.0.as_ptr()
    }
}
#[cfg(target_os = "macos")]
pub struct Sel(NonNull<c_void>);
#[cfg(target_os = "macos")]
impl Sel {
    pub fn register(name: &std::ffi::CStr) -> Self {
        // SAFETY: runtime interns a terminated selector name.
        Self(unsafe { sel_registerName(name.as_ptr()) })
    }
    pub fn as_ptr(&self) -> Ptr {
        self.0.as_ptr()
    }
}

// Keep the selector, concrete ABI and receiver together at each audited call.
// No public safe operation permits arbitrary receiver/selector combinations.
#[cfg(target_os = "macos")]
macro_rules! msg_send {
    ($receiver:expr,$name:expr $(,$arg:expr => $ty:ty)* ; $result:ty)=>{
        {
            let sel=$crate::objc::Sel::register($name);
            let send:unsafe extern "C" fn($crate::Raw,$crate::Raw $(,$ty)*)->$result=
                std::mem::transmute($crate::objc::objc_msgSend as *const ());
            send($receiver,sel.as_ptr() $(,$arg)*)
        }
    }
}
#[cfg(target_os = "macos")]
pub(crate) use msg_send;

#[cfg(target_os = "macos")]
impl crate::cf::CfString {
    pub fn integer_value(&self) -> i64 {
        // SAFETY: CFString is toll-free bridged to NSString, NSInteger is 64-bit.
        unsafe { msg_send!(self.as_ptr(),c"integerValue";i64) }
    }
    pub fn double_value(&self) -> f64 {
        // SAFETY: NSString doubleValue returns a C double.
        unsafe { msg_send!(self.as_ptr(),c"doubleValue";f64) }
    }
    pub fn appending(&self, suffix: &Self) -> Option<ObjcObject> {
        AutoreleasePool::scoped(|| {
            // SAFETY: NSString takes one NSString and returns an autoreleased NSString.
            unsafe {
                ObjcObject::from_autoreleased(
                    msg_send!(self.as_ptr(),c"stringByAppendingString:",suffix.as_ptr()=>Ptr;Ptr),
                )
            }
        })
    }
    pub fn replacing(&self, needle: &Self, replacement: &Self) -> Option<ObjcObject> {
        AutoreleasePool::scoped(|| {
            // SAFETY: NSString takes two NSStrings and returns a +0 NSString.
            unsafe {
                ObjcObject::from_autoreleased(
                    msg_send!(self.as_ptr(),c"stringByReplacingOccurrencesOfString:withString:",needle.as_ptr()=>Ptr,replacement.as_ptr()=>Ptr;Ptr),
                )
            }
        })
    }
}

#[cfg(all(test, target_os = "macos"))]
mod native_tests {
    use super::*;
    use crate::cf::CfString;
    #[test]
    fn numeric_messages() {
        let value = CfString::new("42.5").unwrap();
        assert_eq!(value.integer_value(), 42);
        assert_eq!(value.double_value(), 42.5);
    }
    #[test]
    fn nested_pools() {
        let retained = AutoreleasePool::scoped(|| {
            let value = CfString::new("abc").unwrap();
            value.appending(&value).unwrap()
        });
        let copy = retained.clone();
        drop(retained);
        drop(copy);
    }
    #[test]
    fn retained_cf_string() {
        let value = CfString::new("test").unwrap();
        let other = value.clone();
        drop(value);
        assert_eq!(other.to_utf8().as_deref(), Some("test"));
    }
}
