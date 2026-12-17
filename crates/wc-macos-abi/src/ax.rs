//! Accessibility handles and an owned snapshot of on-screen windows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MacWindowMeta {
    pub id: u32,
    pub pid: i32,
    pub owner: Option<String>,
    /// May be absent without screen recording permission.
    pub title: Option<String>,
    pub layer: i32,
}
impl MacWindowMeta {
    pub fn new(
        id: u32,
        pid: i32,
        owner: Option<String>,
        title: Option<String>,
        layer: i32,
    ) -> Option<Self> {
        (id != 0 && pid > 0).then_some(Self {
            id,
            pid,
            owner,
            title,
            layer,
        })
    }
}
#[test]
fn valid_windows() {
    assert!(MacWindowMeta::new(0, 1, None, None, 0).is_none());
    assert!(MacWindowMeta::new(1, -1, None, None, 0).is_none());
    assert!(MacWindowMeta::new(1, 1, None, None, -1).is_some());
}

#[cfg(target_os = "macos")]
pub use native::*;
#[cfg(target_os = "macos")]
mod native {
    use super::MacWindowMeta;
    use crate::{
        Raw,
        cf::{Array, CfRef},
    };
    pub enum AxTag {}
    pub type AxElement = CfRef<AxTag>;
    #[link(name = "ApplicationServices", kind = "framework")]
    unsafe extern "C" {
        fn AXIsProcessTrusted() -> u8;
        fn AXUIElementCreateApplication(pid: i32) -> Raw;
        fn AXUIElementCreateSystemWide() -> Raw;
    }
    #[link(name = "CoreGraphics", kind = "framework")]
    unsafe extern "C" {
        fn CGWindowListCopyWindowInfo(options: u32, relative: u32) -> Raw;
    }
    pub fn is_process_trusted() -> bool {
        // SAFETY: non-prompting query has no arguments.
        unsafe { AXIsProcessTrusted() != 0 }
    }
    impl AxElement {
        pub fn application(pid: i32) -> Option<Self> {
            if pid <= 0 {
                return None;
            }
            // SAFETY: Create returns a +1 CF-compatible AX element or null.
            unsafe { Self::from_owned(AXUIElementCreateApplication(pid)) }
        }
        pub fn system_wide() -> Option<Self> {
            // SAFETY: Create returns a +1 system-wide AX element or null.
            unsafe { Self::from_owned(AXUIElementCreateSystemWide()) }
        }
    }
    pub fn on_screen_windows() -> Option<Vec<MacWindowMeta>> {
        // SAFETY: on-screen-only (1) with null relative ID returns a +1 CFArray.
        let list = unsafe { Array::from_owned(CGWindowListCopyWindowInfo(1, 0)) }?;
        Some(
            list.dictionaries()
                .filter_map(|d| {
                    MacWindowMeta::new(
                        d.integer("kCGWindowNumber")?.try_into().ok()?,
                        d.integer("kCGWindowOwnerPID")?.try_into().ok()?,
                        d.string("kCGWindowOwnerName"),
                        d.string("kCGWindowName"),
                        d.integer("kCGWindowLayer")?.try_into().ok()?,
                    )
                })
                .collect(),
        )
    }
}
