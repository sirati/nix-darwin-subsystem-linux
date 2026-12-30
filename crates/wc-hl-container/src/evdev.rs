//! Virtual Linux `evdev` broker (`EvdevBroker`) for `/dev/input/event0`
//! (virtual keyboard), `/dev/input/event1` (virtual absolute pointer +
//! scroll wheel), `/dev/input/event2` (virtual MT-B clickpad touchpad), and
//! `/dev/input/event3` (virtual lid switch).
//!
//! Designed to satisfy upstream `libevdev`, `libinput`, `systemd-logind`
//! (`TakeDevice` + `EVIOCREVOKE`), Mutter (`gnome-shell`), and `kwin_wayland`
//! across separate Hyper Linux (`hl`) boxes via `SCM_RIGHTS`
//! [`DevTransferHeader`] tokens.

use std::collections::{BTreeMap, VecDeque};
use std::os::fd::{AsRawFd, OwnedFd};
use std::time::{Duration, Instant};

use crate::drm::{
    DevTransferKind, create_nonblock_pipe, create_transfer_fd_with_nonce, drain_wake_pipe,
    random_transfer_nonce, signal_wake_pipe, stat_transfer_fd, verify_transfer_fd,
};

// Linux character device major/minor numbers for /dev/input/event0..3.
pub const EVDEV_MAJOR: u32 = 13;
pub const EVDEV_KBD_MINOR: u32 = 64;
pub const EVDEV_PTR_MINOR: u32 = 65;
pub const EVDEV_TOUCHPAD_MINOR: u32 = 66;
pub const EVDEV_LID_MINOR: u32 = 67;

// Linux evdev protocol constants (`include/uapi/linux/input.h` & `input-event-codes.h`).
pub const EV_VERSION: u32 = 0x0001_0001;
pub const BUS_VIRTUAL: u16 = 0x06;
pub const VENDOR_WAYCOMPOSE: u16 = 0x1af4;
pub const PRODUCT_KEYBOARD: u16 = 0x0001;
pub const PRODUCT_POINTER: u16 = 0x0002;
pub const PRODUCT_TOUCHPAD: u16 = 0x0003;
pub const PRODUCT_LID: u16 = 0x0004;
pub const DEVICE_VERSION: u16 = 0x0001;

pub const EV_SYN: u16 = 0x00;
pub const EV_KEY: u16 = 0x01;
pub const EV_REL: u16 = 0x02;
pub const EV_ABS: u16 = 0x03;
pub const EV_MSC: u16 = 0x04;
pub const EV_SW: u16 = 0x05;
pub const EV_LED: u16 = 0x11;
pub const EV_SND: u16 = 0x12;
pub const EV_REP: u16 = 0x14;
pub const EV_MAX: u16 = 0x1f;

pub const SYN_REPORT: u16 = 0;
pub const SYN_DROPPED: u16 = 3;

pub const ABS_X: u16 = 0x00;
pub const ABS_Y: u16 = 0x01;
pub const ABS_MT_SLOT: u16 = 0x2f;
pub const ABS_MT_POSITION_X: u16 = 0x35;
pub const ABS_MT_POSITION_Y: u16 = 0x36;
pub const ABS_MT_TRACKING_ID: u16 = 0x39;
pub const ABS_AXIS_MAX: i32 = 65535;

pub const TOUCHPAD_ABS_X_MAX: i32 = 10000;
pub const TOUCHPAD_ABS_Y_MAX: i32 = 6200;
pub const TOUCHPAD_ABS_RESOLUTION: i32 = 77;
pub const TOUCHPAD_MAX_SLOTS: usize = 5;
pub const TOUCHPAD_SLOT_MAX: i32 = (TOUCHPAD_MAX_SLOTS as i32) - 1;
pub const TOUCHPAD_TRACKING_ID_MAX: i32 = 65535;

pub const INPUT_PROP_POINTER: usize = 0x00;
pub const INPUT_PROP_DIRECT: usize = 0x01;
pub const INPUT_PROP_BUTTONPAD: usize = 0x02;

pub const SW_LID: u16 = 0x00;

pub const REL_HWHEEL: u16 = 0x06;
pub const REL_WHEEL: u16 = 0x08;
pub const REL_WHEEL_HI_RES: u16 = 0x0b;
pub const REL_HWHEEL_HI_RES: u16 = 0x0c;

pub const BTN_LEFT: u16 = 0x110;
pub const BTN_RIGHT: u16 = 0x111;
pub const BTN_MIDDLE: u16 = 0x112;
pub const BTN_SIDE: u16 = 0x113;
pub const BTN_EXTRA: u16 = 0x114;

pub const BTN_TOOL_FINGER: u16 = 0x145;
pub const BTN_TOOL_QUINTTAP: u16 = 0x148;
pub const BTN_TOUCH: u16 = 0x14a;
pub const BTN_TOOL_DOUBLETAP: u16 = 0x14d;
pub const BTN_TOOL_TRIPLETAP: u16 = 0x14e;
pub const BTN_TOOL_QUADTAP: u16 = 0x14f;

pub const LINUX_CLOCK_REALTIME: i32 = 0;
pub const LINUX_CLOCK_MONOTONIC: i32 = 1;

pub const EVDEV_IOCTL_TYPE: u32 = b'E' as u32;
pub const IOC_WRITE: u32 = 1;
pub const IOC_READ: u32 = 2;

pub const EVIOCGVERSION: u32 = ev_ioc(IOC_READ, 0x01, 4);
pub const EVIOCGID: u32 = ev_ioc(IOC_READ, 0x02, 8);
pub const EVIOCGREP: u32 = ev_ioc(IOC_READ, 0x03, 8);
pub const EVIOCGRAB: u32 = ev_ioc(IOC_WRITE, 0x90, 4);

/// Returns `true` if `cmd` encodes an `EVIOCGRAB` ioctl (matching the `(IOC_WRITE, 0x90)`
/// dispatch arm in [`EvdevBroker::ioctl`]).
pub fn is_eviocgrab_cmd(cmd: u32) -> bool {
    let dir = (cmd >> 30) & 0x3;
    let nr = cmd & 0xff;
    dir == IOC_WRITE && nr == 0x90
}
pub const EVIOCREVOKE: u32 = ev_ioc(IOC_WRITE, 0x91, 4);
pub const EVIOCSCLOCKID: u32 = ev_ioc(IOC_WRITE, 0xa0, 4);

/// Construct a Linux asm-generic `_IOC(dir, 'E', nr, size)` ioctl command.
pub const fn ev_ioc(dir: u32, nr: u32, size: u32) -> u32 {
    (dir << 30) | (size << 16) | (EVDEV_IOCTL_TYPE << 8) | nr
}

pub const fn eviocgname(len: u32) -> u32 {
    ev_ioc(IOC_READ, 0x06, len)
}

pub const fn eviocgphys(len: u32) -> u32 {
    ev_ioc(IOC_READ, 0x07, len)
}

pub const fn eviocguniq(len: u32) -> u32 {
    ev_ioc(IOC_READ, 0x08, len)
}

pub const fn eviocgprop(len: u32) -> u32 {
    ev_ioc(IOC_READ, 0x09, len)
}

pub const fn eviocgkey(len: u32) -> u32 {
    ev_ioc(IOC_READ, 0x18, len)
}

pub const fn eviocgled(len: u32) -> u32 {
    ev_ioc(IOC_READ, 0x19, len)
}

pub const fn eviocgsnd(len: u32) -> u32 {
    ev_ioc(IOC_READ, 0x1a, len)
}

pub const fn eviocgsw(len: u32) -> u32 {
    ev_ioc(IOC_READ, 0x1b, len)
}

pub const fn eviocgbit(ev: u32, len: u32) -> u32 {
    ev_ioc(IOC_READ, 0x20 + ev, len)
}

pub const fn eviocgabs(abs: u32) -> u32 {
    ev_ioc(IOC_READ, 0x40 + abs, 24)
}

const KEY_STATE_BYTES: usize = 96; // KEY_MAX = 0x2ff (768 bits)
const SW_STATE_BYTES: usize = 2; // SW_MAX = 0x0f (16 bits)
const MAX_EVENT_QUEUE: usize = 4096;

/// 24-byte `struct input_event` matching the 64-bit Linux (aarch64/x86_64) ABI.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LinuxInputEvent {
    pub tv_sec: i64,
    pub tv_usec: i64,
    pub type_: u16,
    pub code: u16,
    pub value: i32,
}

const _: () = assert!(std::mem::size_of::<LinuxInputEvent>() == 24);

impl LinuxInputEvent {
    pub fn to_bytes(&self) -> [u8; 24] {
        let mut out = [0u8; 24];
        out[0..8].copy_from_slice(&self.tv_sec.to_le_bytes());
        out[8..16].copy_from_slice(&self.tv_usec.to_le_bytes());
        out[16..18].copy_from_slice(&self.type_.to_le_bytes());
        out[18..20].copy_from_slice(&self.code.to_le_bytes());
        out[20..24].copy_from_slice(&self.value.to_le_bytes());
        out
    }

    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        if b.len() < 24 {
            return None;
        }
        Some(Self {
            tv_sec: i64::from_le_bytes(b[0..8].try_into().ok()?),
            tv_usec: i64::from_le_bytes(b[8..16].try_into().ok()?),
            type_: u16::from_le_bytes(b[16..18].try_into().ok()?),
            code: u16::from_le_bytes(b[18..20].try_into().ok()?),
            value: i32::from_le_bytes(b[20..24].try_into().ok()?),
        })
    }
}

/// 8-byte `struct input_id` returned by `EVIOCGID`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LinuxInputId {
    pub bustype: u16,
    pub vendor: u16,
    pub product: u16,
    pub version: u16,
}

const _: () = assert!(std::mem::size_of::<LinuxInputId>() == 8);

impl LinuxInputId {
    pub fn to_bytes(&self) -> [u8; 8] {
        let mut out = [0u8; 8];
        out[0..2].copy_from_slice(&self.bustype.to_le_bytes());
        out[2..4].copy_from_slice(&self.vendor.to_le_bytes());
        out[4..6].copy_from_slice(&self.product.to_le_bytes());
        out[6..8].copy_from_slice(&self.version.to_le_bytes());
        out
    }

    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        if b.len() < 8 {
            return None;
        }
        Some(Self {
            bustype: u16::from_le_bytes(b[0..2].try_into().ok()?),
            vendor: u16::from_le_bytes(b[2..4].try_into().ok()?),
            product: u16::from_le_bytes(b[4..6].try_into().ok()?),
            version: u16::from_le_bytes(b[6..8].try_into().ok()?),
        })
    }
}

/// 24-byte `struct input_absinfo` returned by `EVIOCGABS(abs)`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LinuxInputAbsInfo {
    pub value: i32,
    pub minimum: i32,
    pub maximum: i32,
    pub fuzz: i32,
    pub flat: i32,
    pub resolution: i32,
}

const _: () = assert!(std::mem::size_of::<LinuxInputAbsInfo>() == 24);

impl LinuxInputAbsInfo {
    pub fn to_bytes(&self) -> [u8; 24] {
        let mut out = [0u8; 24];
        out[0..4].copy_from_slice(&self.value.to_le_bytes());
        out[4..8].copy_from_slice(&self.minimum.to_le_bytes());
        out[8..12].copy_from_slice(&self.maximum.to_le_bytes());
        out[12..16].copy_from_slice(&self.fuzz.to_le_bytes());
        out[16..20].copy_from_slice(&self.flat.to_le_bytes());
        out[20..24].copy_from_slice(&self.resolution.to_le_bytes());
        out
    }

    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        if b.len() < 24 {
            return None;
        }
        Some(Self {
            value: i32::from_le_bytes(b[0..4].try_into().ok()?),
            minimum: i32::from_le_bytes(b[4..8].try_into().ok()?),
            maximum: i32::from_le_bytes(b[8..12].try_into().ok()?),
            fuzz: i32::from_le_bytes(b[12..16].try_into().ok()?),
            flat: i32::from_le_bytes(b[16..20].try_into().ok()?),
            resolution: i32::from_le_bytes(b[20..24].try_into().ok()?),
        })
    }
}

/// One active multitouch finger contact for [`EvdevBroker::inject_multitouch_frame`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MtContact {
    /// Stable per-contact tracking ID (`0..=65535`) for Linux MT-B protocol.
    pub id: u16,
    /// Touchpad X coordinate (`0..=10000`, clamped on injection).
    pub x: i32,
    /// Touchpad Y coordinate (`0..=6200`, clamped on injection).
    pub y: i32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct MtSlotState {
    id: u16,
    x: i32,
    y: i32,
}

/// Virtual evdev device kind (`/dev/input/event0`..`/dev/input/event3`).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EvdevKind {
    Keyboard = 0,
    Pointer = 1,
    Touchpad = 2,
    LidSwitch = 3,
}

impl EvdevKind {
    pub fn from_u8(v: u8) -> Result<Self, i32> {
        match v {
            0 => Ok(Self::Keyboard),
            1 => Ok(Self::Pointer),
            2 => Ok(Self::Touchpad),
            3 => Ok(Self::LidSwitch),
            _ => Err(-libc::EINVAL),
        }
    }

    fn index(self) -> usize {
        self as usize
    }

    fn name(self) -> &'static str {
        match self {
            Self::Keyboard => "Waycompose Virtual Keyboard",
            Self::Pointer => "Waycompose Virtual Pointer",
            Self::Touchpad => "Waycompose Virtual Touchpad",
            Self::LidSwitch => "Waycompose Virtual Lid Switch",
        }
    }

    fn phys(self) -> &'static str {
        match self {
            Self::Keyboard => "waycompose/input0",
            Self::Pointer => "waycompose/input1",
            Self::Touchpad => "waycompose/input2",
            Self::LidSwitch => "waycompose/input3",
        }
    }

    fn uniq(self) -> &'static str {
        match self {
            Self::Keyboard => "wc-kbd-0",
            Self::Pointer => "wc-ptr-1",
            Self::Touchpad => "wc-tp-2",
            Self::LidSwitch => "wc-lid-3",
        }
    }

    fn input_id(self) -> LinuxInputId {
        LinuxInputId {
            bustype: BUS_VIRTUAL,
            vendor: VENDOR_WAYCOMPOSE,
            product: match self {
                Self::Keyboard => PRODUCT_KEYBOARD,
                Self::Pointer => PRODUCT_POINTER,
                Self::Touchpad => PRODUCT_TOUCHPAD,
                Self::LidSwitch => PRODUCT_LID,
            },
            version: DEVICE_VERSION,
        }
    }

    fn transfer_meta(self) -> (DevTransferKind, u32) {
        match self {
            Self::Keyboard => (DevTransferKind::EvdevKeyboard, EVDEV_KBD_MINOR),
            Self::Pointer => (DevTransferKind::EvdevPointer, EVDEV_PTR_MINOR),
            Self::Touchpad => (DevTransferKind::EvdevPointer, EVDEV_TOUCHPAD_MINOR),
            Self::LidSwitch => (DevTransferKind::EvdevKeyboard, EVDEV_LID_MINOR),
        }
    }
}

/// Maximum duration an unattached in-flight `SCM_RIGHTS` transfer keeps a
/// closed evdev handle alive before reaping.
const INFLIGHT_TTL: Duration = Duration::from_secs(5);

/// Upper bound on concurrent in-flight transfer refs per evdev handle.
const MAX_INFLIGHT_PER_HANDLE: usize = 64;

/// Upper bound on globally pinned (`refs == 0 && !in_flight.is_empty()`) handles.
pub const MAX_PINNED_HANDLES: usize = 32;

/// Upper bound on concurrent open evdev file descriptions per broker.
const MAX_EVDEV_OPENS: usize = 1024;

/// Per-open virtual evdev file description tracked across boxes by [`EvdevBroker`].
/// Stores only `(transfer_dev, transfer_ino, transfer_nonce)` metadata rather
/// than retaining a long-lived `transfer_fd` in `wc-hl-manager`.
pub struct EvdevOpen {
    pub id: u64,
    pub kind: EvdevKind,
    pub refs: usize,
    in_flight: Vec<Instant>,
    pub revoked: bool,
    pub clock_id: i32,
    queue: VecDeque<LinuxInputEvent>,
    wake_rfd: OwnedFd,
    wake_wfd: Option<OwnedFd>,
    transfer_dev: u64,
    transfer_ino: u64,
    transfer_nonce: [u8; 16],
}

/// Container-wide virtual `/dev/input/event0` (keyboard),
/// `/dev/input/event1` (absolute pointer + scroll wheel),
/// `/dev/input/event2` (MT-B clickpad touchpad), and
/// `/dev/input/event3` (lid switch) broker.
pub struct EvdevBroker {
    opens: BTreeMap<u64, EvdevOpen>,
    next_id: u64,
    key_state: [u8; KEY_STATE_BYTES],
    btn_state: [u8; KEY_STATE_BYTES],
    tp_btn_state: [u8; KEY_STATE_BYTES],
    sw_state: [u8; SW_STATE_BYTES],
    abs_x: i32,
    abs_y: i32,
    tp_abs_x: i32,
    tp_abs_y: i32,
    mt_slots: [Option<MtSlotState>; TOUCHPAD_MAX_SLOTS],
    mt_current_slot: i32,
    mt_finger_count: usize,
    grabber: [Option<u64>; 4],
}

impl Default for EvdevBroker {
    fn default() -> Self {
        Self::new()
    }
}

fn set_bit(bits: &mut [u8], bit: usize) {
    let byte = bit / 8;
    if byte < bits.len() {
        bits[byte] |= 1u8 << (bit % 8);
    }
}

fn clear_bit(bits: &mut [u8], bit: usize) {
    let byte = bit / 8;
    if byte < bits.len() {
        bits[byte] &= !(1u8 << (bit % 8));
    }
}

fn test_bit(bits: &[u8], bit: usize) -> bool {
    let byte = bit / 8;
    byte < bits.len() && (bits[byte] & (1u8 << (bit % 8))) != 0
}

fn current_timestamp(clock_id: i32) -> (i64, i64) {
    let host_clock = if clock_id == LINUX_CLOCK_MONOTONIC {
        #[cfg(target_os = "macos")]
        {
            libc::CLOCK_MONOTONIC_RAW
        }
        #[cfg(not(target_os = "macos"))]
        {
            libc::CLOCK_MONOTONIC
        }
    } else {
        libc::CLOCK_REALTIME
    };
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: valid timespec pointer and standard POSIX clock id (Linux & Darwin).
    if unsafe { libc::clock_gettime(host_clock, &mut ts) } == 0 {
        #[allow(clippy::unnecessary_cast)]
        (ts.tv_sec as i64, (ts.tv_nsec / 1000) as i64)
    } else {
        (0, 0)
    }
}

fn encode_nul_string(s: &str, max_len: usize) -> Vec<u8> {
    if max_len == 0 {
        return Vec::new();
    }
    let bytes = s.as_bytes();
    let copy_len = bytes.len().min(max_len - 1);
    let mut out = Vec::with_capacity(copy_len + 1);
    out.extend_from_slice(&bytes[..copy_len]);
    out.push(0);
    out
}

fn ev_bits_for(kind: EvdevKind, ev: u32, max_len: usize) -> Vec<u8> {
    match ev {
        0 => {
            let mut bits = [0u8; 8];
            match kind {
                EvdevKind::Keyboard => {
                    set_bit(&mut bits, EV_SYN as usize);
                    set_bit(&mut bits, EV_KEY as usize);
                    set_bit(&mut bits, EV_REP as usize);
                }
                EvdevKind::Pointer => {
                    set_bit(&mut bits, EV_SYN as usize);
                    set_bit(&mut bits, EV_KEY as usize);
                    set_bit(&mut bits, EV_REL as usize);
                    set_bit(&mut bits, EV_ABS as usize);
                }
                EvdevKind::Touchpad => {
                    set_bit(&mut bits, EV_SYN as usize);
                    set_bit(&mut bits, EV_KEY as usize);
                    set_bit(&mut bits, EV_ABS as usize);
                }
                EvdevKind::LidSwitch => {
                    set_bit(&mut bits, EV_SYN as usize);
                    set_bit(&mut bits, EV_SW as usize);
                }
            }
            let n = max_len.min(bits.len());
            bits[..n].to_vec()
        }
        1 => {
            // EV_KEY
            let mut bits = [0u8; KEY_STATE_BYTES];
            match kind {
                EvdevKind::Keyboard => {
                    for code in 1..=248usize {
                        set_bit(&mut bits, code);
                    }
                }
                EvdevKind::Pointer => {
                    for code in (BTN_LEFT as usize)..=(BTN_EXTRA as usize) {
                        set_bit(&mut bits, code);
                    }
                }
                EvdevKind::Touchpad => {
                    for &code in &[
                        BTN_LEFT,
                        BTN_TOUCH,
                        BTN_TOOL_FINGER,
                        BTN_TOOL_DOUBLETAP,
                        BTN_TOOL_TRIPLETAP,
                        BTN_TOOL_QUADTAP,
                        BTN_TOOL_QUINTTAP,
                    ] {
                        set_bit(&mut bits, code as usize);
                    }
                }
                EvdevKind::LidSwitch => {}
            }
            let n = max_len.min(bits.len());
            bits[..n].to_vec()
        }
        2 => {
            // EV_REL
            let mut bits = [0u8; 8];
            if kind == EvdevKind::Pointer {
                set_bit(&mut bits, REL_HWHEEL as usize);
                set_bit(&mut bits, REL_WHEEL as usize);
                set_bit(&mut bits, REL_WHEEL_HI_RES as usize);
                set_bit(&mut bits, REL_HWHEEL_HI_RES as usize);
            }
            let n = max_len.min(bits.len());
            bits[..n].to_vec()
        }
        3 => {
            // EV_ABS
            let mut bits = [0u8; 8];
            match kind {
                EvdevKind::Pointer => {
                    set_bit(&mut bits, ABS_X as usize);
                    set_bit(&mut bits, ABS_Y as usize);
                }
                EvdevKind::Touchpad => {
                    set_bit(&mut bits, ABS_X as usize);
                    set_bit(&mut bits, ABS_Y as usize);
                    set_bit(&mut bits, ABS_MT_SLOT as usize);
                    set_bit(&mut bits, ABS_MT_POSITION_X as usize);
                    set_bit(&mut bits, ABS_MT_POSITION_Y as usize);
                    set_bit(&mut bits, ABS_MT_TRACKING_ID as usize);
                }
                EvdevKind::Keyboard | EvdevKind::LidSwitch => {}
            }
            let n = max_len.min(bits.len());
            bits[..n].to_vec()
        }
        5 => {
            // EV_SW
            let mut bits = [0u8; SW_STATE_BYTES];
            if kind == EvdevKind::LidSwitch {
                set_bit(&mut bits, SW_LID as usize);
            }
            let n = max_len.min(bits.len());
            bits[..n].to_vec()
        }
        _ => vec![0u8; max_len.min(8)],
    }
}

fn mt_tool_key_for_count(count: usize) -> Option<u16> {
    match count {
        0 => None,
        1 => Some(BTN_TOOL_FINGER),
        2 => Some(BTN_TOOL_DOUBLETAP),
        3 => Some(BTN_TOOL_TRIPLETAP),
        4 => Some(BTN_TOOL_QUADTAP),
        _ => Some(BTN_TOOL_QUINTTAP),
    }
}

impl EvdevBroker {
    pub fn new() -> Self {
        Self {
            opens: BTreeMap::new(),
            next_id: 1,
            key_state: [0u8; KEY_STATE_BYTES],
            btn_state: [0u8; KEY_STATE_BYTES],
            tp_btn_state: [0u8; KEY_STATE_BYTES],
            sw_state: [0u8; SW_STATE_BYTES],
            abs_x: 0,
            abs_y: 0,
            tp_abs_x: 0,
            tp_abs_y: 0,
            mt_slots: [None; TOUCHPAD_MAX_SLOTS],
            mt_current_slot: 0,
            mt_finger_count: 0,
            grabber: [None; 4],
        }
    }

    pub fn open_count(&self) -> usize {
        self.opens.len()
    }

    pub fn refs_for(&self, id: u64) -> Option<usize> {
        self.opens.get(&id).map(|o| o.refs)
    }

    pub fn kind_of(&self, id: u64) -> Option<EvdevKind> {
        self.opens.get(&id).map(|o| o.kind)
    }

    pub fn pinned_count(&self) -> usize {
        self.opens
            .values()
            .filter(|o| o.refs == 0 && !o.in_flight.is_empty())
            .count()
    }

    fn evict_excess_pinned(&mut self, limit: usize) {
        let mut pinned: Vec<(u64, Instant)> = self
            .opens
            .iter()
            .filter(|(_, o)| o.refs == 0 && !o.in_flight.is_empty())
            .map(|(&id, o)| {
                let earliest = o.in_flight.iter().copied().min().unwrap_or_else(Instant::now);
                (id, earliest)
            })
            .collect();
        if pinned.len() <= limit {
            return;
        }
        pinned.sort_by_key(|&(_, t)| t);
        let to_evict = pinned.len() - limit;
        for (id, _) in pinned.into_iter().take(to_evict) {
            self.release_entry(id);
        }
    }

    pub fn is_revoked(&self, id: u64) -> Option<bool> {
        self.opens.get(&id).map(|o| o.revoked)
    }

    fn release_entry(&mut self, id: u64) {
        if let Some(open) = self.opens.remove(&id) {
            let kind_idx = open.kind.index();
            if self.grabber[kind_idx] == Some(id) {
                self.grabber[kind_idx] = None;
            }
        }
    }

    fn reap_expired_inflight_at(&mut self, now: Instant) {
        let mut dead = Vec::new();
        for (&id, open) in &mut self.opens {
            if !open.in_flight.is_empty() {
                open.in_flight.retain(|&deadline| deadline > now);
                if open.refs == 0 && open.in_flight.is_empty() {
                    dead.push(id);
                }
            }
        }
        for id in dead {
            self.release_entry(id);
        }
    }

    /// Reap any expired in-flight `SCM_RIGHTS` transfer references, releasing
    /// handles whose `refs` have already reached 0.
    pub fn reap_expired_inflight(&mut self) {
        self.reap_expired_inflight_at(Instant::now());
    }

    /// Record one in-flight `SCM_RIGHTS` transfer for `id` so a sender that
    /// immediately closes its descriptor after `sendmsg` does not destroy `id`
    /// before the receiver calls [`Self::attach`].
    pub fn begin_transfer(&mut self, id: u64) -> Result<(), i32> {
        let now = Instant::now();
        self.reap_expired_inflight_at(now);
        self.evict_excess_pinned(MAX_PINNED_HANDLES);
        let open = self.opens.get_mut(&id).ok_or(-libc::EBADF)?;
        if open.in_flight.len() >= MAX_INFLIGHT_PER_HANDLE {
            return Err(-libc::ENOMEM);
        }
        open.in_flight.push(now + INFLIGHT_TTL);
        Ok(())
    }

    /// Cancel one uncommitted in-flight `SCM_RIGHTS` transfer for `id` (e.g.
    /// when `sendmsg` fails). Returns `-EINVAL` if no transfer is in flight.
    /// Releases `id` if both `refs` and `in_flight` reach 0.
    pub fn cancel_transfer(&mut self, id: u64) -> Result<(), i32> {
        self.reap_expired_inflight();
        let should_release = {
            let Some(open) = self.opens.get_mut(&id) else {
                return Err(-libc::EBADF);
            };
            if open.in_flight.pop().is_none() {
                return Err(-libc::EINVAL);
            }
            open.refs == 0 && open.in_flight.is_empty()
        };
        if should_release {
            self.release_entry(id);
        }
        Ok(())
    }

    /// Open a new virtual keyboard (`event0`) or pointer (`event1`) handle.
    /// Returns `(id, wake_rfd, transfer_fd)`.
    pub fn open(&mut self, kind: EvdevKind) -> Result<(u64, OwnedFd, OwnedFd), i32> {
        self.reap_expired_inflight();
        self.evict_excess_pinned(MAX_PINNED_HANDLES);
        if self.opens.len() >= MAX_EVDEV_OPENS {
            let pinned = self.pinned_count();
            if pinned > 0 {
                self.evict_excess_pinned(pinned - 1);
            }
        }
        if self.opens.len() >= MAX_EVDEV_OPENS {
            return Err(-libc::EMFILE);
        }
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(1);

        let (wake_rfd, wake_wfd) =
            create_nonblock_pipe().map_err(|e| -e.raw_os_error().unwrap_or(libc::EMFILE))?;
        let (transfer_kind, minor) = kind.transfer_meta();
        let transfer_nonce = random_transfer_nonce();
        let out_transfer =
            create_transfer_fd_with_nonce(transfer_kind, EVDEV_MAJOR, minor, id, &transfer_nonce)
                .map_err(|e| -e.raw_os_error().unwrap_or(libc::EMFILE))?;
        let (transfer_dev, transfer_ino) = stat_transfer_fd(out_transfer.as_raw_fd())
            .map_err(|e| -e.raw_os_error().unwrap_or(libc::EIO))?;

        let out_wake = wake_rfd
            .try_clone()
            .map_err(|e| -e.raw_os_error().unwrap_or(libc::EMFILE))?;

        self.opens.insert(
            id,
            EvdevOpen {
                id,
                kind,
                refs: 1,
                in_flight: Vec::new(),
                revoked: false,
                clock_id: LINUX_CLOCK_REALTIME,
                queue: VecDeque::new(),
                wake_rfd,
                wake_wfd: Some(wake_wfd),
                transfer_dev,
                transfer_ino,
                transfer_nonce,
            },
        );
        Ok((id, out_wake, out_transfer))
    }

    /// Attach a caller to an existing evdev open `id` after verifying
    /// authorization:
    /// - If `transfer_fd` is supplied, it MUST match `id`'s unlinked transfer
    ///   token metadata `(transfer_dev, transfer_ino)` and 128-bit capability nonce.
    /// - Otherwise, `already_owned` (same connection) MUST be true.
    ///
    /// Rejects unauthorized cross-client attaches with `-EPERM` even when
    /// `in_flight` transfer lifetime pins are active, and returns only `[wake_fd]`
    /// (the caller retains its own `transfer_fd`).
    pub fn attach_authorized(
        &mut self,
        id: u64,
        already_owned: bool,
        transfer_fd: Option<&OwnedFd>,
    ) -> Result<(EvdevKind, OwnedFd), i32> {
        self.reap_expired_inflight();
        let open = self.opens.get_mut(&id).ok_or(-libc::ENOENT)?;
        if let Some(tfd) = transfer_fd {
            if !verify_transfer_fd(
                tfd.as_raw_fd(),
                open.transfer_dev,
                open.transfer_ino,
                &open.transfer_nonce,
            ) {
                return Err(-libc::EPERM);
            }
        } else if !already_owned {
            return Err(-libc::EPERM);
        }
        let out_wake = open
            .wake_rfd
            .try_clone()
            .map_err(|e| -e.raw_os_error().unwrap_or(libc::EMFILE))?;
        if !open.in_flight.is_empty() {
            open.in_flight.remove(0);
        }
        open.refs = open.refs.saturating_add(1);
        Ok((open.kind, out_wake))
    }

    /// Attach a second box to an existing evdev open `id` (incrementing `refs`,
    /// consuming one in-flight transfer ref if present, and returning cloned
    /// `wake_rfd`).
    pub fn attach(&mut self, id: u64) -> Result<(EvdevKind, OwnedFd), i32> {
        self.attach_authorized(id, true, None)
    }

    /// Decrement `refs` for `id`; removes the open and releases any grab when
    /// both `refs` and `in_flight` reach 0.
    pub fn close(&mut self, id: u64) -> Result<(), i32> {
        self.reap_expired_inflight();
        let should_release = {
            let Some(open) = self.opens.get_mut(&id) else {
                return Err(-libc::EBADF);
            };
            if open.refs == 0 {
                return Err(-libc::EBADF);
            }
            open.refs -= 1;
            open.refs == 0 && open.in_flight.is_empty()
        };
        if should_release {
            self.release_entry(id);
        } else {
            self.evict_excess_pinned(MAX_PINNED_HANDLES);
        }
        Ok(())
    }

    /// Handle one `EVIOC*` ioctl on open `id`.
    /// Returns `(ioctl_return_value, out_data)` or negative errno.
    pub fn ioctl(
        &mut self,
        id: u64,
        cmd: u32,
        in_data: &[u8],
        out_cap: u32,
    ) -> Result<(i32, Vec<u8>), i32> {
        let Some(open) = self.opens.get(&id) else {
            return Err(-libc::EBADF);
        };
        if open.revoked {
            return Err(-libc::ENODEV);
        }
        let ioc_type = (cmd >> 8) & 0xff;
        if ioc_type != EVDEV_IOCTL_TYPE {
            return Err(-libc::ENOTTY);
        }
        let dir = (cmd >> 30) & 0x3;
        let size = ((cmd >> 16) & 0x3fff) as usize;
        let nr = cmd & 0xff;
        let kind = open.kind;
        let max_out = size.min(out_cap as usize);

        match (dir, nr) {
            // EVIOCGVERSION
            (IOC_READ, 0x01) => {
                if size != 4 || out_cap < 4 {
                    return Err(-libc::EINVAL);
                }
                Ok((0, EV_VERSION.to_le_bytes().to_vec()))
            }
            // EVIOCGID
            (IOC_READ, 0x02) => {
                if size != 8 || out_cap < 8 {
                    return Err(-libc::EINVAL);
                }
                Ok((0, kind.input_id().to_bytes().to_vec()))
            }
            // EVIOCGREP
            (IOC_READ, 0x03) => {
                if size != 8 || out_cap < 8 {
                    return Err(-libc::EINVAL);
                }
                match kind {
                    EvdevKind::Keyboard => {
                        let mut out = Vec::with_capacity(8);
                        out.extend_from_slice(&250u32.to_le_bytes()); // REP_DELAY
                        out.extend_from_slice(&33u32.to_le_bytes()); // REP_PERIOD
                        Ok((0, out))
                    }
                    EvdevKind::Pointer | EvdevKind::Touchpad | EvdevKind::LidSwitch => {
                        Err(-libc::EINVAL)
                    }
                }
            }
            // EVIOCGNAME(len)
            (IOC_READ, 0x06) => {
                let out = encode_nul_string(kind.name(), max_out);
                Ok((out.len() as i32, out))
            }
            // EVIOCGPHYS(len)
            (IOC_READ, 0x07) => {
                let out = encode_nul_string(kind.phys(), max_out);
                Ok((out.len() as i32, out))
            }
            // EVIOCGUNIQ(len)
            (IOC_READ, 0x08) => {
                let out = encode_nul_string(kind.uniq(), max_out);
                Ok((out.len() as i32, out))
            }
            // EVIOCGPROP(len): never set INPUT_PROP_DIRECT on Pointer or Touchpad;
            // Touchpad advertises INPUT_PROP_POINTER | INPUT_PROP_BUTTONPAD.
            (IOC_READ, 0x09) => {
                let mut bits = [0u8; 4];
                if kind == EvdevKind::Touchpad {
                    set_bit(&mut bits, INPUT_PROP_POINTER);
                    set_bit(&mut bits, INPUT_PROP_BUTTONPAD);
                }
                let n = max_out.min(bits.len());
                Ok((n as i32, bits[..n].to_vec()))
            }
            // EVIOCGKEY(len)
            (IOC_READ, 0x18) => {
                let n = max_out.min(KEY_STATE_BYTES);
                let out = match kind {
                    EvdevKind::Keyboard => self.key_state[..n].to_vec(),
                    EvdevKind::Pointer => self.btn_state[..n].to_vec(),
                    EvdevKind::Touchpad => self.tp_btn_state[..n].to_vec(),
                    EvdevKind::LidSwitch => vec![0u8; n],
                };
                Ok((n as i32, out))
            }
            // EVIOCGLED(len)
            (IOC_READ, 0x19) => {
                let n = max_out.min(2);
                Ok((n as i32, vec![0u8; n]))
            }
            // EVIOCGSND(len)
            (IOC_READ, 0x1a) => {
                let n = max_out.min(1);
                Ok((n as i32, vec![0u8; n]))
            }
            // EVIOCGSW(len)
            (IOC_READ, 0x1b) => {
                let n = max_out.min(SW_STATE_BYTES);
                let out = match kind {
                    EvdevKind::LidSwitch => self.sw_state[..n].to_vec(),
                    _ => vec![0u8; n],
                };
                Ok((n as i32, out))
            }
            // EVIOCGBIT(ev, len): nr = 0x20..=0x3f
            (IOC_READ, 0x20..=0x3f) => {
                let ev = nr - 0x20;
                let out = ev_bits_for(kind, ev, max_out);
                Ok((out.len() as i32, out))
            }
            // EVIOCGABS(abs): nr = 0x40..=0x7f
            (IOC_READ, 0x40..=0x7f) => {
                if size != 24 || out_cap < 24 {
                    return Err(-libc::EINVAL);
                }
                let abs = (nr - 0x40) as u16;
                let info = match kind {
                    EvdevKind::Pointer => {
                        let value = match abs {
                            ABS_X => self.abs_x,
                            ABS_Y => self.abs_y,
                            _ => return Err(-libc::EINVAL),
                        };
                        LinuxInputAbsInfo {
                            value,
                            minimum: 0,
                            maximum: ABS_AXIS_MAX,
                            fuzz: 0,
                            flat: 0,
                            resolution: 0,
                        }
                    }
                    EvdevKind::Touchpad => {
                        let cur_slot = self.mt_current_slot.clamp(0, TOUCHPAD_SLOT_MAX) as usize;
                        let cur_state = self.mt_slots[cur_slot];
                        match abs {
                            ABS_X => LinuxInputAbsInfo {
                                value: self.tp_abs_x,
                                minimum: 0,
                                maximum: TOUCHPAD_ABS_X_MAX,
                                fuzz: 0,
                                flat: 0,
                                resolution: TOUCHPAD_ABS_RESOLUTION,
                            },
                            ABS_Y => LinuxInputAbsInfo {
                                value: self.tp_abs_y,
                                minimum: 0,
                                maximum: TOUCHPAD_ABS_Y_MAX,
                                fuzz: 0,
                                flat: 0,
                                resolution: TOUCHPAD_ABS_RESOLUTION,
                            },
                            ABS_MT_POSITION_X => LinuxInputAbsInfo {
                                value: cur_state.map_or(self.tp_abs_x, |s| s.x),
                                minimum: 0,
                                maximum: TOUCHPAD_ABS_X_MAX,
                                fuzz: 0,
                                flat: 0,
                                resolution: TOUCHPAD_ABS_RESOLUTION,
                            },
                            ABS_MT_POSITION_Y => LinuxInputAbsInfo {
                                value: cur_state.map_or(self.tp_abs_y, |s| s.y),
                                minimum: 0,
                                maximum: TOUCHPAD_ABS_Y_MAX,
                                fuzz: 0,
                                flat: 0,
                                resolution: TOUCHPAD_ABS_RESOLUTION,
                            },
                            ABS_MT_SLOT => LinuxInputAbsInfo {
                                value: self.mt_current_slot,
                                minimum: 0,
                                maximum: TOUCHPAD_SLOT_MAX,
                                fuzz: 0,
                                flat: 0,
                                resolution: 0,
                            },
                            ABS_MT_TRACKING_ID => LinuxInputAbsInfo {
                                value: cur_state.map_or(-1, |s| i32::from(s.id)),
                                minimum: 0,
                                maximum: TOUCHPAD_TRACKING_ID_MAX,
                                fuzz: 0,
                                flat: 0,
                                resolution: 0,
                            },
                            _ => return Err(-libc::EINVAL),
                        }
                    }
                    EvdevKind::Keyboard | EvdevKind::LidSwitch => return Err(-libc::EINVAL),
                };
                Ok((0, info.to_bytes().to_vec()))
            }
            // EVIOCGRAB
            (IOC_WRITE, 0x90) => {
                if size != 4 || in_data.len() < 4 {
                    return Err(-libc::EINVAL);
                }
                let arg = i32::from_le_bytes(in_data[0..4].try_into().map_err(|_| -libc::EINVAL)?);
                let idx = kind.index();
                if arg != 0 {
                    if let Some(owner) = self.grabber[idx]
                        && owner != id
                    {
                        return Err(-libc::EBUSY);
                    }
                    self.grabber[idx] = Some(id);
                } else if let Some(owner) = self.grabber[idx] {
                    if owner != id {
                        return Err(-libc::EBUSY);
                    }
                    self.grabber[idx] = None;
                }
                Ok((0, Vec::new()))
            }
            // EVIOCREVOKE
            (IOC_WRITE, 0x91) => {
                if size != 4 {
                    return Err(-libc::EINVAL);
                }
                let open = self.opens.get_mut(&id).ok_or(-libc::EBADF)?;
                let idx = open.kind.index();
                open.revoked = true;
                open.queue.clear();
                drain_wake_pipe(open.wake_rfd.as_raw_fd());
                // Drop write end so any poll/epoll on wake_rfd immediately sees POLLHUP.
                open.wake_wfd = None;
                if self.grabber[idx] == Some(id) {
                    self.grabber[idx] = None;
                }
                Ok((0, Vec::new()))
            }
            // EVIOCSCLOCKID
            (IOC_WRITE, 0xa0) => {
                if size != 4 || in_data.len() < 4 {
                    return Err(-libc::EINVAL);
                }
                let clock_id =
                    i32::from_le_bytes(in_data[0..4].try_into().map_err(|_| -libc::EINVAL)?);
                if clock_id != LINUX_CLOCK_REALTIME && clock_id != LINUX_CLOCK_MONOTONIC {
                    return Err(-libc::EINVAL);
                }
                let open = self.opens.get_mut(&id).ok_or(-libc::EBADF)?;
                open.clock_id = clock_id;
                Ok((0, Vec::new()))
            }
            _ => Err(-libc::ENOTTY),
        }
    }

    /// Read whole 24-byte [`LinuxInputEvent`] records from open `id`.
    /// Returns `-ENODEV` if revoked, `-EINVAL` if `max_bytes < 24`, or
    /// `-EAGAIN` when the queue is empty.
    pub fn read(&mut self, id: u64, max_bytes: u32) -> Result<Vec<u8>, i32> {
        let open = self.opens.get_mut(&id).ok_or(-libc::EBADF)?;
        if open.revoked {
            return Err(-libc::ENODEV);
        }
        let clamped_bytes = (max_bytes as usize).min(crate::protocol::MAX_FRAME_LEN - 64);
        let max_events = clamped_bytes / 24;
        if max_events == 0 {
            return Err(-libc::EINVAL);
        }
        if open.queue.is_empty() {
            drain_wake_pipe(open.wake_rfd.as_raw_fd());
            return Err(-libc::EAGAIN);
        }

        let count = max_events.min(open.queue.len());
        let mut out = Vec::with_capacity(count * 24);
        for _ in 0..count {
            if let Some(ev) = open.queue.pop_front() {
                out.extend_from_slice(&ev.to_bytes());
            }
        }
        drain_wake_pipe(open.wake_rfd.as_raw_fd());
        if !open.queue.is_empty()
            && let Some(ref wfd) = open.wake_wfd
        {
            signal_wake_pipe(wfd.as_raw_fd());
        }
        Ok(out)
    }

    /// Poll readiness mask for open `id`: `POLLHUP | POLLERR` if revoked,
    /// `POLLIN | POLLRDNORM` if events are queued, or `0`.
    pub fn poll(&self, id: u64) -> Result<u32, i32> {
        let open = self.opens.get(&id).ok_or(-libc::EBADF)?;
        if open.revoked {
            return Ok((libc::POLLHUP | libc::POLLERR) as u32);
        }
        if !open.queue.is_empty() {
            if let Some(ref wfd) = open.wake_wfd {
                signal_wake_pipe(wfd.as_raw_fd());
            }
            Ok((libc::POLLIN | libc::POLLRDNORM) as u32)
        } else {
            drain_wake_pipe(open.wake_rfd.as_raw_fd());
            Ok(0)
        }
    }

    fn push_batch(&mut self, kind: EvdevKind, events: &[(u16, u16, i32)]) {
        if events.is_empty() {
            return;
        }
        let grab = self.grabber[kind.index()];
        for open in self.opens.values_mut() {
            if open.kind != kind || open.revoked {
                continue;
            }
            if let Some(grab_id) = grab
                && open.id != grab_id
            {
                continue;
            }
            let (tv_sec, tv_usec) = current_timestamp(open.clock_id);
            if open.queue.len() + events.len() > MAX_EVENT_QUEUE {
                open.queue.clear();
                open.queue.push_back(LinuxInputEvent {
                    tv_sec,
                    tv_usec,
                    type_: EV_SYN,
                    code: SYN_DROPPED,
                    value: 0,
                });
            }
            for &(type_, code, value) in events {
                if open.queue.len() < MAX_EVENT_QUEUE {
                    open.queue.push_back(LinuxInputEvent {
                        tv_sec,
                        tv_usec,
                        type_,
                        code,
                        value,
                    });
                }
            }
            if let Some(ref wfd) = open.wake_wfd {
                signal_wake_pipe(wfd.as_raw_fd());
            }
        }
    }

    /// Inject a keyboard key press/release on `/dev/input/event0` (updates live
    /// `key_state` and pushes `EV_KEY` + `SYN_REPORT`).
    pub fn inject_key(&mut self, code: u16, pressed: bool) {
        if (code as usize) < KEY_STATE_BYTES * 8 {
            if pressed {
                set_bit(&mut self.key_state, code as usize);
            } else {
                clear_bit(&mut self.key_state, code as usize);
            }
        }
        self.push_batch(
            EvdevKind::Keyboard,
            &[(EV_KEY, code, i32::from(pressed)), (EV_SYN, SYN_REPORT, 0)],
        );
    }

    /// Release every currently pressed key on `/dev/input/event0` (called on
    /// `wl_keyboard.leave` so no key sticks).
    pub fn release_all_keys(&mut self) {
        let mut batch = Vec::new();
        for code in 0..(KEY_STATE_BYTES * 8) {
            if test_bit(&self.key_state, code) {
                clear_bit(&mut self.key_state, code);
                batch.push((EV_KEY, code as u16, 0));
            }
        }
        if !batch.is_empty() {
            batch.push((EV_SYN, SYN_REPORT, 0));
            self.push_batch(EvdevKind::Keyboard, &batch);
        }
    }

    /// Inject absolute pointer motion on `/dev/input/event1` (`abs_x`, `abs_y`
    /// clamped to `0..=65535`; pushes `ABS_X`, `ABS_Y`, `SYN_REPORT`).
    pub fn inject_abs_motion(&mut self, abs_x: i32, abs_y: i32) {
        let x = abs_x.clamp(0, ABS_AXIS_MAX);
        let y = abs_y.clamp(0, ABS_AXIS_MAX);
        self.abs_x = x;
        self.abs_y = y;
        self.push_batch(
            EvdevKind::Pointer,
            &[
                (EV_ABS, ABS_X, x),
                (EV_ABS, ABS_Y, y),
                (EV_SYN, SYN_REPORT, 0),
            ],
        );
    }

    /// Inject a pointer button press/release on `/dev/input/event1` (updates
    /// live `btn_state` and pushes `EV_KEY` + `SYN_REPORT`).
    pub fn inject_button(&mut self, btn_code: u16, pressed: bool) {
        if (btn_code as usize) < KEY_STATE_BYTES * 8 {
            if pressed {
                set_bit(&mut self.btn_state, btn_code as usize);
            } else {
                clear_bit(&mut self.btn_state, btn_code as usize);
            }
        }
        self.push_batch(
            EvdevKind::Pointer,
            &[
                (EV_KEY, btn_code, i32::from(pressed)),
                (EV_SYN, SYN_REPORT, 0),
            ],
        );
    }

    /// Inject vertical/horizontal scroll wheel events on `/dev/input/event1`
    /// (pushes non-zero `REL_WHEEL_HI_RES`, `REL_WHEEL`, `REL_HWHEEL_HI_RES`,
    /// `REL_HWHEEL`, followed by `SYN_REPORT`).
    pub fn inject_wheel(&mut self, rel_v120: i32, rel_h120: i32, rel_v: i32, rel_h: i32) {
        let mut batch = Vec::with_capacity(5);
        if rel_v120 != 0 {
            batch.push((EV_REL, REL_WHEEL_HI_RES, rel_v120));
        }
        if rel_v != 0 {
            batch.push((EV_REL, REL_WHEEL, rel_v));
        }
        if rel_h120 != 0 {
            batch.push((EV_REL, REL_HWHEEL_HI_RES, rel_h120));
        }
        if rel_h != 0 {
            batch.push((EV_REL, REL_HWHEEL, rel_h));
        }
        if !batch.is_empty() {
            batch.push((EV_SYN, SYN_REPORT, 0));
            self.push_batch(EvdevKind::Pointer, &batch);
        }
    }

    /// Inject one Linux Multitouch Type-B (MT-B) frame on `/dev/input/event2`.
    ///
    /// Tracks up to [`TOUCHPAD_MAX_SLOTS`] (`0..=4`) simultaneous finger
    /// contacts by stable `id`, emitting `ABS_MT_SLOT`, `ABS_MT_TRACKING_ID`
    /// (`>= 0` on contact down, `-1` on contact lift), `ABS_MT_POSITION_X/Y`,
    /// legacy `ABS_X/Y` pointer emulation, `BTN_TOUCH`, `BTN_TOOL_*TAP`, and a
    /// terminating `SYN_REPORT`.
    pub fn inject_multitouch_frame(&mut self, contacts: &[MtContact]) {
        // Deduplicate by contact id and clamp coordinates to touchpad bounds.
        let mut active: Vec<MtContact> = Vec::with_capacity(contacts.len().min(TOUCHPAD_MAX_SLOTS));
        for &c in contacts {
            if active.len() >= TOUCHPAD_MAX_SLOTS {
                break;
            }
            if active.iter().any(|a| a.id == c.id) {
                continue;
            }
            active.push(MtContact {
                id: c.id,
                x: c.x.clamp(0, TOUCHPAD_ABS_X_MAX),
                y: c.y.clamp(0, TOUCHPAD_ABS_Y_MAX),
            });
        }

        let mut batch: Vec<(u16, u16, i32)> = Vec::with_capacity(32);

        // 1. Lift contacts no longer present in this frame.
        for slot in 0..TOUCHPAD_MAX_SLOTS {
            if let Some(prev) = self.mt_slots[slot]
                && !active.iter().any(|c| c.id == prev.id)
            {
                if self.mt_current_slot != slot as i32 {
                    batch.push((EV_ABS, ABS_MT_SLOT, slot as i32));
                    self.mt_current_slot = slot as i32;
                }
                batch.push((EV_ABS, ABS_MT_TRACKING_ID, -1));
                self.mt_slots[slot] = None;
            }
        }

        // 2. Update existing contacts and assign slots for new contacts.
        for contact in &active {
            if let Some((slot, prev)) =
                self.mt_slots.iter().enumerate().find_map(|(slot, entry)| {
                    entry
                        .as_ref()
                        .filter(|st| st.id == contact.id)
                        .map(|st| (slot, st))
                })
            {
                if prev.x != contact.x || prev.y != contact.y {
                    if self.mt_current_slot != slot as i32 {
                        batch.push((EV_ABS, ABS_MT_SLOT, slot as i32));
                        self.mt_current_slot = slot as i32;
                    }
                    if prev.x != contact.x {
                        batch.push((EV_ABS, ABS_MT_POSITION_X, contact.x));
                    }
                    if prev.y != contact.y {
                        batch.push((EV_ABS, ABS_MT_POSITION_Y, contact.y));
                    }
                    self.mt_slots[slot] = Some(MtSlotState {
                        id: contact.id,
                        x: contact.x,
                        y: contact.y,
                    });
                }
            } else if let Some(slot) = self.mt_slots.iter().position(|s| s.is_none()) {
                if self.mt_current_slot != slot as i32 {
                    batch.push((EV_ABS, ABS_MT_SLOT, slot as i32));
                    self.mt_current_slot = slot as i32;
                }
                batch.push((EV_ABS, ABS_MT_TRACKING_ID, i32::from(contact.id)));
                batch.push((EV_ABS, ABS_MT_POSITION_X, contact.x));
                batch.push((EV_ABS, ABS_MT_POSITION_Y, contact.y));
                self.mt_slots[slot] = Some(MtSlotState {
                    id: contact.id,
                    x: contact.x,
                    y: contact.y,
                });
            }
        }

        // 3. Emit BTN_TOUCH and BTN_TOOL_*TAP transitions.
        let old_count = self.mt_finger_count;
        let new_count = self.mt_slots.iter().filter(|s| s.is_some()).count();
        if (old_count == 0) != (new_count == 0) {
            let pressed = new_count > 0;
            if pressed {
                set_bit(&mut self.tp_btn_state, BTN_TOUCH as usize);
            } else {
                clear_bit(&mut self.tp_btn_state, BTN_TOUCH as usize);
            }
            batch.push((EV_KEY, BTN_TOUCH, i32::from(pressed)));
        }
        let old_tool = mt_tool_key_for_count(old_count);
        let new_tool = mt_tool_key_for_count(new_count);
        if old_tool != new_tool {
            if let Some(k) = old_tool {
                clear_bit(&mut self.tp_btn_state, k as usize);
                batch.push((EV_KEY, k, 0));
            }
            if let Some(k) = new_tool {
                set_bit(&mut self.tp_btn_state, k as usize);
                batch.push((EV_KEY, k, 1));
            }
        }
        self.mt_finger_count = new_count;

        // 4. Mirror the primary (lowest-index) active slot to ABS_X/ABS_Y.
        if let Some(primary) = self.mt_slots.iter().flatten().next().copied() {
            if old_count == 0 || primary.x != self.tp_abs_x {
                self.tp_abs_x = primary.x;
                batch.push((EV_ABS, ABS_X, primary.x));
            }
            if old_count == 0 || primary.y != self.tp_abs_y {
                self.tp_abs_y = primary.y;
                batch.push((EV_ABS, ABS_Y, primary.y));
            }
        }

        if !batch.is_empty() {
            batch.push((EV_SYN, SYN_REPORT, 0));
            self.push_batch(EvdevKind::Touchpad, &batch);
        }
    }

    /// Inject a clickpad `BTN_LEFT` press/release on `/dev/input/event2`.
    pub fn inject_touchpad_button(&mut self, pressed: bool) {
        if pressed {
            set_bit(&mut self.tp_btn_state, BTN_LEFT as usize);
        } else {
            clear_bit(&mut self.tp_btn_state, BTN_LEFT as usize);
        }
        self.push_batch(
            EvdevKind::Touchpad,
            &[
                (EV_KEY, BTN_LEFT, i32::from(pressed)),
                (EV_SYN, SYN_REPORT, 0),
            ],
        );
    }

    /// Inject a lid open/close switch transition on `/dev/input/event3`
    /// (`EV_SW`/`SW_LID` + `SYN_REPORT`) and update `EVIOCGSW` live state.
    pub fn inject_lid(&mut self, closed: bool) {
        if closed {
            set_bit(&mut self.sw_state, SW_LID as usize);
        } else {
            clear_bit(&mut self.sw_state, SW_LID as usize);
        }
        self.push_batch(
            EvdevKind::LidSwitch,
            &[
                (EV_SW, SW_LID, i32::from(closed)),
                (EV_SYN, SYN_REPORT, 0),
            ],
        );
    }

    /// Current virtual lid switch state (`true` = closed).
    pub fn lid_closed(&self) -> bool {
        test_bit(&self.sw_state, SW_LID as usize)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::drm::{DEV_TRANSFER_MAGIC, probe_transfer_fd};
    use std::os::fd::AsFd;

    fn decode_events(raw: &[u8]) -> Vec<LinuxInputEvent> {
        assert_eq!(raw.len() % 24, 0);
        raw.chunks_exact(24)
            .map(|c| LinuxInputEvent::from_bytes(c).unwrap())
            .collect()
    }

    #[test]
    fn evdev_keyboard_and_pointer_evioc_uapi_layouts() {
        let mut broker = EvdevBroker::new();
        let (kbd_id, _kwake, kxfer) = broker.open(EvdevKind::Keyboard).unwrap();
        let (ptr_id, _pwake, pxfer) = broker.open(EvdevKind::Pointer).unwrap();

        // Transfer tokens have exact major:minor and kind.
        let khdr = probe_transfer_fd(kxfer.as_raw_fd()).unwrap();
        assert_eq!(khdr.magic, DEV_TRANSFER_MAGIC);
        assert_eq!(khdr.transfer_kind(), Some(DevTransferKind::EvdevKeyboard));
        assert_eq!((khdr.dev_major, khdr.dev_minor), (13, 64));
        assert_eq!(khdr.handle_id, kbd_id);

        let phdr = probe_transfer_fd(pxfer.as_raw_fd()).unwrap();
        assert_eq!(phdr.transfer_kind(), Some(DevTransferKind::EvdevPointer));
        assert_eq!((phdr.dev_major, phdr.dev_minor), (13, 65));
        assert_eq!(phdr.handle_id, ptr_id);

        // EVIOCGVERSION
        let (rc, data) = broker.ioctl(kbd_id, EVIOCGVERSION, &[], 4).unwrap();
        assert_eq!(rc, 0);
        assert_eq!(u32::from_le_bytes(data.try_into().unwrap()), EV_VERSION);

        // EVIOCGID
        let (rc, data) = broker.ioctl(kbd_id, EVIOCGID, &[], 8).unwrap();
        assert_eq!(rc, 0);
        assert_eq!(
            LinuxInputId::from_bytes(&data).unwrap(),
            LinuxInputId {
                bustype: BUS_VIRTUAL,
                vendor: 0x1af4,
                product: 0x0001,
                version: 1,
            }
        );
        let (rc, data) = broker.ioctl(ptr_id, EVIOCGID, &[], 8).unwrap();
        assert_eq!(rc, 0);
        assert_eq!(
            LinuxInputId::from_bytes(&data).unwrap(),
            LinuxInputId {
                bustype: BUS_VIRTUAL,
                vendor: 0x1af4,
                product: 0x0002,
                version: 1,
            }
        );

        // EVIOCGREP
        let (rc, data) = broker.ioctl(kbd_id, EVIOCGREP, &[], 8).unwrap();
        assert_eq!(rc, 0);
        assert_eq!(u32::from_le_bytes(data[0..4].try_into().unwrap()), 250);
        assert_eq!(u32::from_le_bytes(data[4..8].try_into().unwrap()), 33);
        assert_eq!(
            broker.ioctl(ptr_id, EVIOCGREP, &[], 8),
            Err(-libc::EINVAL)
        );

        // EVIOCGNAME / EVIOCGPHYS / EVIOCGUNIQ
        let (rc, data) = broker.ioctl(kbd_id, eviocgname(64), &[], 64).unwrap();
        assert_eq!(rc as usize, data.len());
        assert_eq!(data, b"Waycompose Virtual Keyboard\0");

        let (rc, data) = broker.ioctl(ptr_id, eviocgname(10), &[], 10).unwrap();
        assert_eq!(rc, 10);
        assert_eq!(data, b"Waycompos\0");

        let (rc, data) = broker.ioctl(kbd_id, eviocgphys(64), &[], 64).unwrap();
        assert_eq!(rc as usize, data.len());
        assert_eq!(data, b"waycompose/input0\0");

        let (rc, data) = broker.ioctl(ptr_id, eviocgphys(64), &[], 64).unwrap();
        assert_eq!(rc as usize, data.len());
        assert_eq!(data, b"waycompose/input1\0");

        let (rc, data) = broker.ioctl(kbd_id, eviocguniq(32), &[], 32).unwrap();
        assert_eq!(rc as usize, data.len());
        assert_eq!(data, b"wc-kbd-0\0");

        let (rc, data) = broker.ioctl(ptr_id, eviocguniq(32), &[], 32).unwrap();
        assert_eq!(rc as usize, data.len());
        assert_eq!(data, b"wc-ptr-1\0");

        // EVIOCGPROP: never sets INPUT_PROP_DIRECT (bit 1).
        let (rc, data) = broker.ioctl(ptr_id, eviocgprop(4), &[], 4).unwrap();
        assert_eq!(rc, 4);
        assert_eq!(data[0] & 0x02, 0);

        // EVIOCGLED / EVIOCGSND / EVIOCGSW
        let (rc, data) = broker.ioctl(kbd_id, eviocgled(8), &[], 8).unwrap();
        assert_eq!((rc, data), (2, vec![0, 0]));
        let (rc, data) = broker.ioctl(kbd_id, eviocgsnd(8), &[], 8).unwrap();
        assert_eq!((rc, data), (1, vec![0]));
        let (rc, data) = broker.ioctl(kbd_id, eviocgsw(8), &[], 8).unwrap();
        assert_eq!((rc, data), (2, vec![0, 0]));

        // EVIOCGBIT(0, 8): event types
        let (rc, data) = broker.ioctl(kbd_id, eviocgbit(0, 8), &[], 8).unwrap();
        assert_eq!(rc, 8);
        assert_eq!(
            u32::from_le_bytes(data[0..4].try_into().unwrap()),
            0x0010_0003
        );
        let (rc, data) = broker.ioctl(ptr_id, eviocgbit(0, 8), &[], 8).unwrap();
        assert_eq!(rc, 8);
        assert_eq!(u32::from_le_bytes(data[0..4].try_into().unwrap()), 0x0000_000f);

        // EVIOCGBIT(EV_KEY, 96)
        let (rc, data) = broker.ioctl(kbd_id, eviocgbit(EV_KEY as u32, 96), &[], 96).unwrap();
        assert_eq!(rc, 96);
        assert!(!test_bit(&data, 0));
        assert!(test_bit(&data, 1));
        assert!(test_bit(&data, 30)); // KEY_A
        assert!(test_bit(&data, 248));
        assert!(!test_bit(&data, BTN_LEFT as usize));

        let (rc, data) = broker.ioctl(ptr_id, eviocgbit(EV_KEY as u32, 96), &[], 96).unwrap();
        assert_eq!(rc, 96);
        assert!(!test_bit(&data, 30));
        for btn in BTN_LEFT..=BTN_EXTRA {
            assert!(test_bit(&data, btn as usize));
        }

        // EVIOCGBIT(EV_REL, 8) and EVIOCGBIT(EV_ABS, 8)
        let (rc, data) = broker.ioctl(ptr_id, eviocgbit(EV_REL as u32, 8), &[], 8).unwrap();
        assert_eq!(rc, 8);
        assert_eq!(u16::from_le_bytes(data[0..2].try_into().unwrap()), 0x1940);

        let (rc, data) = broker.ioctl(ptr_id, eviocgbit(EV_ABS as u32, 8), &[], 8).unwrap();
        assert_eq!(rc, 8);
        assert_eq!(data[0], 0x03);

        // EVIOCGBIT(EV_MSC, 8) -> zeros
        let (rc, data) = broker.ioctl(ptr_id, eviocgbit(EV_MSC as u32, 8), &[], 8).unwrap();
        assert_eq!(rc, 8);
        assert!(data.iter().all(|&b| b == 0));

        // EVIOCGABS(ABS_X / ABS_Y)
        broker.inject_abs_motion(12345, 54321);
        let (rc, data) = broker.ioctl(ptr_id, eviocgabs(ABS_X as u32), &[], 24).unwrap();
        assert_eq!(rc, 0);
        assert_eq!(
            LinuxInputAbsInfo::from_bytes(&data).unwrap(),
            LinuxInputAbsInfo {
                value: 12345,
                minimum: 0,
                maximum: 65535,
                fuzz: 0,
                flat: 0,
                resolution: 0,
            }
        );
        let (rc, data) = broker.ioctl(ptr_id, eviocgabs(ABS_Y as u32), &[], 24).unwrap();
        assert_eq!(rc, 0);
        assert_eq!(LinuxInputAbsInfo::from_bytes(&data).unwrap().value, 54321);
        assert_eq!(
            broker.ioctl(ptr_id, eviocgabs(2), &[], 24),
            Err(-libc::EINVAL)
        );
        assert_eq!(
            broker.ioctl(kbd_id, eviocgabs(0), &[], 24),
            Err(-libc::EINVAL)
        );

        // EVIOCSCLOCKID
        assert_eq!(
            broker
                .ioctl(kbd_id, EVIOCSCLOCKID, &LINUX_CLOCK_MONOTONIC.to_le_bytes(), 0)
                .unwrap(),
            (0, vec![])
        );
        assert_eq!(
            broker.ioctl(kbd_id, EVIOCSCLOCKID, &99i32.to_le_bytes(), 0),
            Err(-libc::EINVAL)
        );

        // EVIOCGKEY tracks live key_state / btn_state
        broker.inject_key(30, true);
        let (rc, data) = broker.ioctl(kbd_id, eviocgkey(96), &[], 96).unwrap();
        assert_eq!(rc, 96);
        assert!(test_bit(&data, 30));
        broker.release_all_keys();
        let (_rc, data) = broker.ioctl(kbd_id, eviocgkey(96), &[], 96).unwrap();
        assert!(!test_bit(&data, 30));
    }

    #[test]
    fn evdev_grab_and_revoke_trigger_pollhup_and_enodev() {
        let mut broker = EvdevBroker::new();
        let (id1, wake1, _xfer1) = broker.open(EvdevKind::Keyboard).unwrap();
        let (id2, wake2, _xfer2) = broker.open(EvdevKind::Keyboard).unwrap();

        // Grab on id1 blocks id2 from grabbing and routes events only to id1.
        broker
            .ioctl(id1, EVIOCGRAB, &1i32.to_le_bytes(), 0)
            .unwrap();
        assert_eq!(
            broker.ioctl(id2, EVIOCGRAB, &1i32.to_le_bytes(), 0),
            Err(-libc::EBUSY)
        );
        broker.inject_key(30, true);
        assert_eq!(broker.read(id2, 240), Err(-libc::EAGAIN));
        let evs = decode_events(&broker.read(id1, 240).unwrap());
        assert_eq!(evs.len(), 2);
        assert_eq!((evs[0].type_, evs[0].code, evs[0].value), (EV_KEY, 30, 1));
        assert_eq!((evs[1].type_, evs[1].code, evs[1].value), (EV_SYN, SYN_REPORT, 0));

        // Release grab and revoke id1 -> wake1 immediately observes POLLHUP.
        broker
            .ioctl(id1, EVIOCGRAB, &0i32.to_le_bytes(), 0)
            .unwrap();
        broker
            .ioctl(id1, EVIOCREVOKE, &0i32.to_le_bytes(), 0)
            .unwrap();

        let mut pfd = [wc_unix_ipc::PollEntry::new(wake1.as_fd(), libc::POLLIN)];
        assert_eq!(wc_unix_ipc::poll_fds(&mut pfd, 100).unwrap(), 1);
        assert_ne!(pfd[0].revents & libc::POLLHUP, 0);

        assert_eq!(
            broker.poll(id1).unwrap(),
            (libc::POLLHUP | libc::POLLERR) as u32
        );
        assert_eq!(broker.read(id1, 240), Err(-libc::ENODEV));
        assert_eq!(broker.ioctl(id1, EVIOCGVERSION, &[], 4), Err(-libc::ENODEV));

        // id2 still receives events normally.
        broker.inject_key(30, false);
        let mut pfd2 = [wc_unix_ipc::PollEntry::new(wake2.as_fd(), libc::POLLIN)];
        assert_eq!(wc_unix_ipc::poll_fds(&mut pfd2, 100).unwrap(), 1);
        assert_ne!(pfd2[0].revents & libc::POLLIN, 0);
        let evs2 = decode_events(&broker.read(id2, 240).unwrap());
        assert_eq!(evs2.len(), 2);
        assert_eq!((evs2[0].type_, evs2[0].code, evs2[0].value), (EV_KEY, 30, 0));
    }

    #[test]
    fn evdev_queue_overflow_emits_syn_dropped() {
        let mut broker = EvdevBroker::new();
        let (id, _wake, _xfer) = broker.open(EvdevKind::Keyboard).unwrap();
        for _ in 0..2100 {
            broker.inject_key(30, true);
        }
        let raw = broker.read(id, 48).unwrap();
        let evs = decode_events(&raw);
        assert_eq!(evs[0].type_, EV_SYN);
        assert_eq!(evs[0].code, SYN_DROPPED);
        assert_eq!(evs[0].value, 0);
    }

    #[test]
    fn evdev_broker_inflight_transfer_survives_sender_close_before_attach() {
        let mut broker = EvdevBroker::new();
        let (id, _wake1, _xfer1) = broker.open(EvdevKind::Keyboard).unwrap();
        broker
            .ioctl(id, EVIOCGRAB, &1i32.to_le_bytes(), 0)
            .unwrap();

        // Sender queues SCM_RIGHTS transfer and closes its own fd immediately.
        broker.begin_transfer(id).unwrap();
        broker.close(id).unwrap();
        assert_eq!(broker.open_count(), 1);
        assert_eq!(broker.refs_for(id), Some(0));
        assert_eq!(broker.close(id), Err(-libc::EBADF));

        // Receiver later attaches and inherits the handle (and grab state).
        let (kind, _wake2) = broker.attach(id).unwrap();
        assert_eq!(kind, EvdevKind::Keyboard);
        assert_eq!(broker.refs_for(id), Some(1));
        assert_eq!(broker.opens.get(&id).unwrap().in_flight.len(), 0);
        assert_eq!(broker.grabber[EvdevKind::Keyboard.index()], Some(id));

        // Closing receiver releases id and clears grabber.
        broker.close(id).unwrap();
        assert_eq!(broker.open_count(), 0);
        assert_eq!(broker.grabber[EvdevKind::Keyboard.index()], None);
    }

    #[test]
    fn evdev_broker_inflight_cancel_releases_after_close() {
        let mut broker = EvdevBroker::new();
        let (id, _wake, _xfer) = broker.open(EvdevKind::Pointer).unwrap();

        broker.begin_transfer(id).unwrap();
        broker.cancel_transfer(id).unwrap();
        assert_eq!(broker.open_count(), 1);
        broker.close(id).unwrap();
        assert_eq!(broker.open_count(), 0);

        let (id2, _wake2, _xfer2) = broker.open(EvdevKind::Pointer).unwrap();
        broker.begin_transfer(id2).unwrap();
        broker.close(id2).unwrap();
        assert_eq!(broker.open_count(), 1);
        broker.cancel_transfer(id2).unwrap();
        assert_eq!(broker.open_count(), 0);
    }

    #[test]
    fn evdev_broker_inflight_ttl_expiry_reaps_unattached_handle() {
        let mut broker = EvdevBroker::new();
        let (id, _wake, _xfer) = broker.open(EvdevKind::Keyboard).unwrap();
        broker
            .ioctl(id, EVIOCGRAB, &1i32.to_le_bytes(), 0)
            .unwrap();

        broker.begin_transfer(id).unwrap();
        broker.close(id).unwrap();
        assert_eq!(broker.open_count(), 1);

        let before = Instant::now() + INFLIGHT_TTL / 2;
        broker.reap_expired_inflight_at(before);
        assert_eq!(broker.open_count(), 1);

        let after = Instant::now() + INFLIGHT_TTL + Duration::from_secs(1);
        broker.reap_expired_inflight_at(after);
        assert_eq!(broker.open_count(), 0);
        assert_eq!(broker.grabber[EvdevKind::Keyboard.index()], None);
        assert_eq!(broker.attach(id).err(), Some(-libc::ENOENT));
    }

    #[test]
    fn evdev_touchpad_capabilities_and_mt_b_protocol_stream() {
        let mut broker = EvdevBroker::new();
        let (tp_id, _wake, xfer) = broker.open(EvdevKind::Touchpad).unwrap();

        let hdr = probe_transfer_fd(xfer.as_raw_fd()).unwrap();
        assert_eq!(hdr.magic, DEV_TRANSFER_MAGIC);
        assert_eq!((hdr.dev_major, hdr.dev_minor), (EVDEV_MAJOR, EVDEV_TOUCHPAD_MINOR));
        assert_eq!(hdr.handle_id, tp_id);

        // EVIOCGID / NAME / PHYS / UNIQ
        let (rc, data) = broker.ioctl(tp_id, EVIOCGID, &[], 8).unwrap();
        assert_eq!(rc, 0);
        assert_eq!(
            LinuxInputId::from_bytes(&data).unwrap(),
            LinuxInputId {
                bustype: BUS_VIRTUAL,
                vendor: VENDOR_WAYCOMPOSE,
                product: PRODUCT_TOUCHPAD,
                version: DEVICE_VERSION,
            }
        );
        let (_rc, name) = broker.ioctl(tp_id, eviocgname(64), &[], 64).unwrap();
        assert_eq!(name, b"Waycompose Virtual Touchpad\0");
        let (_rc, phys) = broker.ioctl(tp_id, eviocgphys(64), &[], 64).unwrap();
        assert_eq!(phys, b"waycompose/input2\0");
        let (_rc, uniq) = broker.ioctl(tp_id, eviocguniq(32), &[], 32).unwrap();
        assert_eq!(uniq, b"wc-tp-2\0");

        // EVIOCGPROP: INPUT_PROP_POINTER | INPUT_PROP_BUTTONPAD (never INPUT_PROP_DIRECT)
        let (rc, prop) = broker.ioctl(tp_id, eviocgprop(4), &[], 4).unwrap();
        assert_eq!(rc, 4);
        assert!(test_bit(&prop, INPUT_PROP_POINTER));
        assert!(!test_bit(&prop, INPUT_PROP_DIRECT));
        assert!(test_bit(&prop, INPUT_PROP_BUTTONPAD));

        // EVIOCGBIT(0): EV_SYN | EV_KEY | EV_ABS
        let (_rc, evbits) = broker.ioctl(tp_id, eviocgbit(0, 8), &[], 8).unwrap();
        assert!(test_bit(&evbits, EV_SYN as usize));
        assert!(test_bit(&evbits, EV_KEY as usize));
        assert!(!test_bit(&evbits, EV_REL as usize));
        assert!(test_bit(&evbits, EV_ABS as usize));
        assert!(!test_bit(&evbits, EV_SW as usize));

        // EVIOCGBIT(EV_KEY): BTN_LEFT + BTN_TOUCH + BTN_TOOL_*TAP
        let (_rc, keybits) = broker.ioctl(tp_id, eviocgbit(EV_KEY as u32, 96), &[], 96).unwrap();
        for &code in &[
            BTN_LEFT,
            BTN_TOUCH,
            BTN_TOOL_FINGER,
            BTN_TOOL_DOUBLETAP,
            BTN_TOOL_TRIPLETAP,
            BTN_TOOL_QUADTAP,
            BTN_TOOL_QUINTTAP,
        ] {
            assert!(test_bit(&keybits, code as usize), "missing key bit 0x{code:x}");
        }
        assert!(!test_bit(&keybits, BTN_RIGHT as usize));

        // EVIOCGBIT(EV_ABS): ABS_X, ABS_Y, ABS_MT_SLOT, ABS_MT_POSITION_X/Y, ABS_MT_TRACKING_ID
        let (_rc, absbits) = broker.ioctl(tp_id, eviocgbit(EV_ABS as u32, 8), &[], 8).unwrap();
        for &code in &[
            ABS_X,
            ABS_Y,
            ABS_MT_SLOT,
            ABS_MT_POSITION_X,
            ABS_MT_POSITION_Y,
            ABS_MT_TRACKING_ID,
        ] {
            assert!(test_bit(&absbits, code as usize), "missing abs bit 0x{code:x}");
        }

        // EVIOCGABS axis metadata
        let (_rc, abs_x) = broker.ioctl(tp_id, eviocgabs(ABS_X as u32), &[], 24).unwrap();
        let abs_x = LinuxInputAbsInfo::from_bytes(&abs_x).unwrap();
        assert_eq!((abs_x.minimum, abs_x.maximum, abs_x.resolution), (0, 10000, 77));
        let (_rc, abs_y) = broker.ioctl(tp_id, eviocgabs(ABS_Y as u32), &[], 24).unwrap();
        let abs_y = LinuxInputAbsInfo::from_bytes(&abs_y).unwrap();
        assert_eq!((abs_y.minimum, abs_y.maximum, abs_y.resolution), (0, 6200, 77));
        let (_rc, mt_x) = broker.ioctl(tp_id, eviocgabs(ABS_MT_POSITION_X as u32), &[], 24).unwrap();
        let mt_x = LinuxInputAbsInfo::from_bytes(&mt_x).unwrap();
        assert_eq!((mt_x.minimum, mt_x.maximum, mt_x.resolution), (0, 10000, 77));
        let (_rc, mt_y) = broker.ioctl(tp_id, eviocgabs(ABS_MT_POSITION_Y as u32), &[], 24).unwrap();
        let mt_y = LinuxInputAbsInfo::from_bytes(&mt_y).unwrap();
        assert_eq!((mt_y.minimum, mt_y.maximum, mt_y.resolution), (0, 6200, 77));
        let (_rc, slot) = broker.ioctl(tp_id, eviocgabs(ABS_MT_SLOT as u32), &[], 24).unwrap();
        let slot = LinuxInputAbsInfo::from_bytes(&slot).unwrap();
        assert_eq!((slot.minimum, slot.maximum), (0, 4));
        let (_rc, tid) = broker.ioctl(tp_id, eviocgabs(ABS_MT_TRACKING_ID as u32), &[], 24).unwrap();
        let tid = LinuxInputAbsInfo::from_bytes(&tid).unwrap();
        assert_eq!((tid.minimum, tid.maximum), (0, 65535));

        // Frame 1: single finger down (id=10 at 1000, 2000)
        broker.inject_multitouch_frame(&[MtContact { id: 10, x: 1000, y: 2000 }]);
        let f1 = decode_events(&broker.read(tp_id, 4096).unwrap());
        let tuples1: Vec<(u16, u16, i32)> = f1.iter().map(|e| (e.type_, e.code, e.value)).collect();
        assert_eq!(
            tuples1,
            vec![
                (EV_ABS, ABS_MT_TRACKING_ID, 10),
                (EV_ABS, ABS_MT_POSITION_X, 1000),
                (EV_ABS, ABS_MT_POSITION_Y, 2000),
                (EV_KEY, BTN_TOUCH, 1),
                (EV_KEY, BTN_TOOL_FINGER, 1),
                (EV_ABS, ABS_X, 1000),
                (EV_ABS, ABS_Y, 2000),
                (EV_SYN, SYN_REPORT, 0),
            ]
        );

        // Frame 2: second finger added (id=10 moves + id=11 down -> DOUBLETAP)
        broker.inject_multitouch_frame(&[
            MtContact { id: 10, x: 1200, y: 2000 },
            MtContact { id: 11, x: 4000, y: 3000 },
        ]);
        let f2 = decode_events(&broker.read(tp_id, 4096).unwrap());
        let tuples2: Vec<(u16, u16, i32)> = f2.iter().map(|e| (e.type_, e.code, e.value)).collect();
        assert_eq!(
            tuples2,
            vec![
                (EV_ABS, ABS_MT_POSITION_X, 1200),
                (EV_ABS, ABS_MT_SLOT, 1),
                (EV_ABS, ABS_MT_TRACKING_ID, 11),
                (EV_ABS, ABS_MT_POSITION_X, 4000),
                (EV_ABS, ABS_MT_POSITION_Y, 3000),
                (EV_KEY, BTN_TOOL_FINGER, 0),
                (EV_KEY, BTN_TOOL_DOUBLETAP, 1),
                (EV_ABS, ABS_X, 1200),
                (EV_SYN, SYN_REPORT, 0),
            ]
        );
        // EVIOCGKEY reflects live BTN_TOUCH + BTN_TOOL_DOUBLETAP
        let (_rc, keystate) = broker.ioctl(tp_id, eviocgkey(96), &[], 96).unwrap();
        assert!(test_bit(&keystate, BTN_TOUCH as usize));
        assert!(test_bit(&keystate, BTN_TOOL_DOUBLETAP as usize));
        assert!(!test_bit(&keystate, BTN_TOOL_FINGER as usize));

        // Frame 3: all fingers lifted -> tracking_id -1 on both slots + BTN_TOUCH=0
        broker.inject_multitouch_frame(&[]);
        let f3 = decode_events(&broker.read(tp_id, 4096).unwrap());
        let tuples3: Vec<(u16, u16, i32)> = f3.iter().map(|e| (e.type_, e.code, e.value)).collect();
        assert_eq!(
            tuples3,
            vec![
                (EV_ABS, ABS_MT_SLOT, 0),
                (EV_ABS, ABS_MT_TRACKING_ID, -1),
                (EV_ABS, ABS_MT_SLOT, 1),
                (EV_ABS, ABS_MT_TRACKING_ID, -1),
                (EV_KEY, BTN_TOUCH, 0),
                (EV_KEY, BTN_TOOL_DOUBLETAP, 0),
                (EV_SYN, SYN_REPORT, 0),
            ]
        );

        // Clickpad BTN_LEFT press & release
        broker.inject_touchpad_button(true);
        let btn_evs = decode_events(&broker.read(tp_id, 4096).unwrap());
        assert_eq!(
            btn_evs.iter().map(|e| (e.type_, e.code, e.value)).collect::<Vec<_>>(),
            vec![(EV_KEY, BTN_LEFT, 1), (EV_SYN, SYN_REPORT, 0)]
        );
        let (_rc, keystate) = broker.ioctl(tp_id, eviocgkey(96), &[], 96).unwrap();
        assert!(test_bit(&keystate, BTN_LEFT as usize));
    }

    #[test]
    fn evdev_lid_switch_capabilities_and_sw_lid_events() {
        let mut broker = EvdevBroker::new();
        let (lid_id, _wake, xfer) = broker.open(EvdevKind::LidSwitch).unwrap();

        let hdr = probe_transfer_fd(xfer.as_raw_fd()).unwrap();
        assert_eq!((hdr.dev_major, hdr.dev_minor), (EVDEV_MAJOR, EVDEV_LID_MINOR));
        assert_eq!(hdr.handle_id, lid_id);

        // EVIOCGID / NAME / PHYS / UNIQ
        let (_rc, gid) = broker.ioctl(lid_id, EVIOCGID, &[], 8).unwrap();
        assert_eq!(LinuxInputId::from_bytes(&gid).unwrap().product, PRODUCT_LID);
        let (_rc, name) = broker.ioctl(lid_id, eviocgname(64), &[], 64).unwrap();
        assert_eq!(name, b"Waycompose Virtual Lid Switch\0");

        // EVIOCGBIT(0): EV_SYN | EV_SW only
        let (_rc, evbits) = broker.ioctl(lid_id, eviocgbit(0, 8), &[], 8).unwrap();
        assert!(test_bit(&evbits, EV_SYN as usize));
        assert!(test_bit(&evbits, EV_SW as usize));
        assert!(!test_bit(&evbits, EV_KEY as usize));
        assert!(!test_bit(&evbits, EV_ABS as usize));

        // EVIOCGBIT(EV_SW): SW_LID bit 0
        let (_rc, swbits) = broker.ioctl(lid_id, eviocgbit(EV_SW as u32, 8), &[], 8).unwrap();
        assert!(test_bit(&swbits, SW_LID as usize));

        // Initially open (bit 0 = 0)
        assert!(!broker.lid_closed());
        let (rc, sw) = broker.ioctl(lid_id, eviocgsw(8), &[], 8).unwrap();
        assert_eq!(rc, 2);
        assert!(!test_bit(&sw, SW_LID as usize));

        // Close lid -> EVIOCGSW bit 0 = 1 + EV_SW/SW_LID/1 + SYN_REPORT
        broker.inject_lid(true);
        assert!(broker.lid_closed());
        let (_rc, sw) = broker.ioctl(lid_id, eviocgsw(8), &[], 8).unwrap();
        assert!(test_bit(&sw, SW_LID as usize));
        let evs = decode_events(&broker.read(lid_id, 256).unwrap());
        assert_eq!(
            evs.iter().map(|e| (e.type_, e.code, e.value)).collect::<Vec<_>>(),
            vec![(EV_SW, SW_LID, 1), (EV_SYN, SYN_REPORT, 0)]
        );

        // Open lid -> EVIOCGSW bit 0 = 0 + EV_SW/SW_LID/0 + SYN_REPORT
        broker.inject_lid(false);
        assert!(!broker.lid_closed());
        let (_rc, sw) = broker.ioctl(lid_id, eviocgsw(8), &[], 8).unwrap();
        assert!(!test_bit(&sw, SW_LID as usize));
        let evs = decode_events(&broker.read(lid_id, 256).unwrap());
        assert_eq!(
            evs.iter().map(|e| (e.type_, e.code, e.value)).collect::<Vec<_>>(),
            vec![(EV_SW, SW_LID, 0), (EV_SYN, SYN_REPORT, 0)]
        );
    }

    #[test]
    fn p1_1_p1_2_evdev_transfer_proof_required_even_during_inflight_and_zero_broker_transfer_fd() {
        let mut broker = EvdevBroker::new();
        let (id, _wake1, xfer1) = broker.open(EvdevKind::Keyboard).unwrap();

        // Active in_flight pin alone must NEVER authorize unauthenticated cross-client attach.
        broker.begin_transfer(id).unwrap();
        assert_eq!(
            broker.attach_authorized(id, false, None).err(),
            Some(-libc::EPERM)
        );

        // Forged transfer token (different inode/nonce) is rejected.
        let fake = crate::drm::create_transfer_fd(
            DevTransferKind::EvdevKeyboard,
            EVDEV_MAJOR,
            EVDEV_KBD_MINOR,
            id,
        )
        .unwrap();
        assert_eq!(
            broker.attach_authorized(id, false, Some(&fake)).err(),
            Some(-libc::EPERM)
        );

        // Genuine transfer_fd verifies against (transfer_dev, transfer_ino, transfer_nonce)
        // metadata (zero broker-retained transfer_fd) and returns only [wake_fd].
        let (kind, _wake2) = broker.attach_authorized(id, false, Some(&xfer1)).unwrap();
        assert_eq!(kind, EvdevKind::Keyboard);
        assert_eq!(broker.refs_for(id), Some(2));
        broker.close(id).unwrap();
        broker.close(id).unwrap();
        assert_eq!(broker.open_count(), 0);
    }
}
