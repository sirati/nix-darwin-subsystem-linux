//! DisplayServices brightness uses normalized values. Geometry is in points.
#[cfg(any(test, target_os = "macos"))]
fn valid(value: f32) -> bool {
    (0.0..=1.0).contains(&value)
}
#[test]
fn brightness_range() {
    assert!(valid(0.) && valid(1.) && !valid(f32::NAN) && !valid(1.1));
}

#[cfg(target_os = "macos")]
pub use native::*;
#[cfg(target_os = "macos")]
mod native {
    use super::valid;
    use crate::{Raw, cf::CfRef, dylib::DynamicLibrary};
    use std::{io, sync::OnceLock};
    #[link(name = "CoreGraphics", kind = "framework")]
    unsafe extern "C" {
        fn CGMainDisplayID() -> u32;
        fn CGDisplayCopyDisplayMode(id: u32) -> Raw;
        fn CGDisplayModeGetWidth(mode: Raw) -> usize;
        fn CGDisplayModeGetHeight(mode: Raw) -> usize;
        fn CGDisplayModeGetPixelWidth(mode: Raw) -> usize;
    }
    pub fn main_display_id() -> u32 {
        // SAFETY: no preconditions.
        unsafe { CGMainDisplayID() }
    }
    #[derive(Debug, Clone, Copy)]
    pub struct Geometry {
        pub width: usize,
        pub height: usize,
        pub backing_scale_factor: f64,
    }
    pub fn geometry(id: u32) -> Option<Geometry> {
        // SAFETY: Copy returns a +1 CF display mode or null. Getters borrow it.
        unsafe {
            let mode = CfRef::<()>::from_owned(CGDisplayCopyDisplayMode(id))?;
            let width = CGDisplayModeGetWidth(mode.as_ptr());
            let height = CGDisplayModeGetHeight(mode.as_ptr());
            let pixels = CGDisplayModeGetPixelWidth(mode.as_ptr());
            if width == 0 || height == 0 || pixels == 0 {
                return None;
            }
            Some(Geometry {
                width,
                height,
                backing_scale_factor: pixels as f64 / width as f64,
            })
        }
    }
    fn library() -> io::Result<&'static DynamicLibrary> {
        static LIB: OnceLock<io::Result<DynamicLibrary>> = OnceLock::new();
        // SAFETY: trusted system framework, held for the life of the process.
        LIB.get_or_init(|| unsafe {
            DynamicLibrary::open(
                "/System/Library/PrivateFrameworks/DisplayServices.framework/DisplayServices",
            )
        })
        .as_ref()
        .map_err(|e| io::Error::other(e.to_string()))
    }
    fn check(rc: i32) -> io::Result<()> {
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::other(format!("DisplayServices status {rc}")))
        }
    }
    pub fn brightness(id: u32) -> io::Result<f32> {
        type Get = unsafe extern "C" fn(u32, *mut f32) -> i32;
        let mut value = 0.;
        // SAFETY: DisplayServices takes CGDirectDisplayID and a writable float.
        unsafe {
            check(library()?.symbol::<Get>("DisplayServicesGetBrightness")?(
                id, &mut value,
            ))?
        }
        if !valid(value) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(value)
    }
    pub fn set_brightness(id: u32, value: f32) -> io::Result<()> {
        if !valid(value) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        type Set = unsafe extern "C" fn(u32, f32) -> i32;
        // SAFETY: ABI takes display ID and a normalized float by value.
        unsafe {
            check(library()?.symbol::<Set>("DisplayServicesSetBrightness")?(
                id, value,
            ))
        }
    }
}
