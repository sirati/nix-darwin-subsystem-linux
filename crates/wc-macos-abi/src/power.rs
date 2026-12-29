//! Absent or malformed readings are distinct from an empty battery or open lid.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BatterySnapshot {
    pub percent: Option<u8>,
    pub charging: Option<bool>,
    pub on_ac: Option<bool>,
}
impl BatterySnapshot {
    pub fn from_capacity(
        current: i64,
        max: i64,
        charging: Option<bool>,
        on_ac: Option<bool>,
    ) -> Self {
        let percent = if max > 0 && (0..=max).contains(&current) {
            Some((i128::from(current) * 100 / i128::from(max)) as u8)
        } else {
            None
        };
        Self {
            percent,
            charging,
            on_ac,
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LidState {
    Open,
    Closed,
    Unknown,
}
impl From<Option<bool>> for LidState {
    fn from(value: Option<bool>) -> Self {
        match value {
            Some(true) => Self::Closed,
            Some(false) => Self::Open,
            None => Self::Unknown,
        }
    }
}
#[test]
fn capacities() {
    let percent = |n, d| BatterySnapshot::from_capacity(n, d, None, None).percent;
    assert_eq!(percent(1, 2), Some(50));
    assert_eq!(percent(i64::MAX, i64::MAX), Some(100));
    assert_eq!(percent(0, 0), None);
    assert_eq!(percent(-1, 100), None);
    assert_eq!(percent(101, 100), None);
}
#[test]
fn lid_values() {
    assert_eq!(LidState::from(None), LidState::Unknown);
    assert_eq!(LidState::from(Some(true)), LidState::Closed);
    assert_eq!(LidState::from(Some(false)), LidState::Open);
}

#[cfg(target_os = "macos")]
pub use native::*;
#[cfg(target_os = "macos")]
mod native {
    use super::*;
    use crate::{
        Raw,
        cf::{Array, BooleanTag, CfDict, CfRef, CfString},
    };
    use std::ptr::null_mut;
    #[link(name = "IOKit", kind = "framework")]
    unsafe extern "C" {
        fn IOPSCopyPowerSourcesInfo() -> Raw;
        fn IOPSCopyPowerSourcesList(info: Raw) -> Raw;
        fn IOPSGetPowerSourceDescription(info: Raw, source: Raw) -> Raw;
        fn IOServiceMatching(name: *const std::ffi::c_char) -> Raw;
        fn IOServiceGetMatchingService(port: u32, matching: Raw) -> u32;
        fn IORegistryEntryCreateCFProperty(
            entry: u32,
            key: Raw,
            allocator: Raw,
            options: u32,
        ) -> Raw;
        fn IOObjectRelease(entry: u32) -> i32;
    }
    pub fn battery() -> Option<BatterySnapshot> {
        // SAFETY: both Copy calls return owned CF objects and the list borrows live info.
        let (info, list) = unsafe {
            let info = CfRef::<()>::from_owned(IOPSCopyPowerSourcesInfo())?;
            let list = Array::from_owned(IOPSCopyPowerSourcesList(info.as_ptr()))?;
            (info, list)
        };
        for source in list.values() {
            if source.is_null() {
                continue;
            }
            // SAFETY: source came from the same info snapshot. Verify CFDictionary type before retaining.
            let Some(d) = (unsafe {
                CfDict::from_borrowed_checked(IOPSGetPowerSourceDescription(info.as_ptr(), source))
            }) else {
                continue;
            };
            if d.string("Type").as_deref() != Some("InternalBattery") {
                continue;
            }
            let ac = match d.string("Power Source State").as_deref() {
                Some("AC Power") => Some(true),
                Some("Battery Power") => Some(false),
                _ => None,
            };
            return Some(BatterySnapshot::from_capacity(
                d.integer("Current Capacity").unwrap_or(-1),
                d.integer("Max Capacity").unwrap_or(100),
                d.boolean("Is Charging"),
                ac,
            ));
        }
        None
    }
    struct Service(u32);
    impl Drop for Service {
        fn drop(&mut self) {
            // SAFETY: only constructed for a nonzero owned service.
            unsafe {
                IOObjectRelease(self.0);
            }
        }
    }
    fn closed() -> Option<bool> {
        let key = CfString::new("AppleClamshellState")?;
        // SAFETY: matching service consumes the dictionary even on failure. The
        // created property is +1 and checked for CFBoolean before use.
        unsafe {
            let matching = IOServiceMatching(c"IOPMrootDomain".as_ptr());
            if matching.is_null() {
                return None;
            }
            let id = IOServiceGetMatchingService(0, matching);
            if id == 0 {
                return None;
            }
            let service = Service(id);
            CfRef::<BooleanTag>::from_owned(IORegistryEntryCreateCFProperty(
                service.0,
                key.as_ptr(),
                null_mut(),
                0,
            ))?
            .value()
        }
    }
    pub fn lid_state() -> LidState {
        closed().into()
    }
}
