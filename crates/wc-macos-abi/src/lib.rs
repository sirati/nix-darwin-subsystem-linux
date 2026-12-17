#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]
//! Audited macOS bindings. Framework-specific operations are available on macOS.
//! Raw ownership transfers and arbitrary symbol signatures require unsafe callers.
#![deny(unsafe_op_in_unsafe_fn)]
#![deny(clippy::undocumented_unsafe_blocks)]

#[cfg(any(test, target_os = "macos"))]
pub mod auth;
pub mod ax;
pub mod cf;
pub mod display;
#[cfg(unix)]
pub mod dylib;
pub mod objc;
pub mod power;

#[cfg(any(test, target_os = "macos"))]
type Raw = *mut std::ffi::c_void;

#[cfg(all(test, not(target_os = "macos")))]
mod mock {
    use std::{cell::Cell, ffi::c_void};
    pub unsafe fn change(ptr: *mut c_void, delta: i32) {
        // SAFETY: portable tests lend a live Cell for the entire handle lifetime.
        let count = unsafe { &*ptr.cast::<Cell<i32>>() };
        count.set(count.get() + delta);
    }
}

#[cfg(all(test, not(target_os = "macos")))]
mod tests {
    use super::{cf::CfRef, objc::ObjcObject};
    use std::{cell::Cell, ptr::null_mut};
    type Ref = CfRef<()>;
    macro_rules! ownership {
        ($name:ident,$ty:ty,$owned:ident,$borrowed:ident) => {
            mod $name {
                use super::*;
                #[test]
                fn null() {
                    // SAFETY: both constructors explicitly accept null.
                    unsafe {
                        assert!(<$ty>::$owned(null_mut()).is_none());
                        assert!(<$ty>::$borrowed(null_mut()).is_none());
                    }
                }
                #[test]
                fn clone_and_drop() {
                    let count = Cell::new(1i32);
                    // SAFETY: mock count starts with one transferred reference.
                    let obj = unsafe {
                        <$ty>::$owned(std::ptr::from_ref(&count).cast_mut().cast()).unwrap()
                    };
                    let copy = obj.clone();
                    assert_eq!(count.get(), 2);
                    drop(obj);
                    assert_eq!(count.get(), 1);
                    drop(copy);
                    assert_eq!(count.get(), 0);
                }
                #[test]
                fn borrow() {
                    let count = Cell::new(1i32);
                    // SAFETY: mock count outlives the borrowed handle.
                    let obj = unsafe {
                        <$ty>::$borrowed(std::ptr::from_ref(&count).cast_mut().cast()).unwrap()
                    };
                    assert_eq!(count.get(), 2);
                    drop(obj);
                    assert_eq!(count.get(), 1);
                }
            }
        };
    }
    ownership!(cf, Ref, from_owned, from_borrowed);
    ownership!(objc, ObjcObject, from_retained, from_autoreleased);
}
