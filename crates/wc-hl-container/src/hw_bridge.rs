//! Event-driven host hardware services bridge (`$session/hw-bridge.sock`).
//!
//! Multiplexes power supply (`AC`/`BAT0`), display backlight (`apple-panel-bl`),
//! lid switch (`AppleClamshellState`), system sleep/wake (`IORegisterForSystemPower`),
//! power profiles (`NSProcessInfo` Low Power Mode + thermal state + `pmset`), and
//! Touch ID (`LocalAuthentication.framework` `LAContext`) over a single `0600`
//! `AF_UNIX` stream socket authenticated by OS peer UID (`peer_uid == geteuid()`).
//!
//! Strictly event-driven (0 Hz idle polling):
//! - Host server blocks in `poll(..., -1)` on the listener socket, connected
//!   clients, and an internal event wake pipe fed by macOS `CFRunLoop` / `IOKit`
//!   / `DisplayServices` / `LAContext` callbacks.
//! - Linux guest clients (such as `wc-linux-hw-bridge`) multiplex the client
//!   socket fd alongside D-Bus in `poll(..., -1)`.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

use crate::drm::{create_nonblock_pipe, drain_wake_pipe, set_nonblock_cloexec, signal_wake_pipe};
use crate::protocol::{Decoder, Encoder, peer_uid, recv_frame, send_frame};

/// Default Unix socket filename inside the Waycompose session directory.
pub const HW_BRIDGE_SOCK_NAME: &str = "hw-bridge.sock";

/// Maximum backlight value exposed to Linux (`0..=1000`).
pub const BACKLIGHT_MAX_DEFAULT: u32 = 1000;

// Frame tags
const FRAME_REQUEST: u8 = 1;
const FRAME_RESPONSE: u8 = 2;
const FRAME_EVENT: u8 = 3;

// Request opcodes
const REQ_GET_SNAPSHOT: u16 = 1;
const REQ_SET_BACKLIGHT: u16 = 2;
const REQ_SET_POWER_PROFILE: u16 = 3;
const REQ_TOUCH_ID_CHECK: u16 = 4;
const REQ_TOUCH_ID_VERIFY: u16 = 5;
const REQ_TOUCH_ID_CANCEL: u16 = 6;
const REQ_SUBSCRIBE_EVENTS: u16 = 7;
const REQ_PING: u16 = 99;

// Response opcodes
const RESP_ERROR: u16 = 0;
const RESP_SNAPSHOT: u16 = 1;
const RESP_BACKLIGHT: u16 = 2;
const RESP_POWER_PROFILE: u16 = 3;
const RESP_TOUCH_ID_AVAIL: u16 = 4;
const RESP_ACK: u16 = 5;
const RESP_PONG: u16 = 99;

// Event opcodes
const EVT_POWER_SUPPLY: u16 = 1;
const EVT_BACKLIGHT: u16 = 2;
const EVT_LID: u16 = 3;
const EVT_SYSTEM_SLEEP: u16 = 4;
const EVT_POWER_PROFILE: u16 = 5;
const EVT_TOUCH_ID_RESULT: u16 = 6;

// ------------------------------------------------------------ Data types ---

/// Linux `/sys/class/power_supply/BAT0/status` enumeration.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum BatteryStatus {
    #[default]
    Unknown = 0,
    Charging = 1,
    Discharging = 2,
    NotCharging = 3,
    Full = 4,
}

impl BatteryStatus {
    pub fn from_u8(v: u8) -> Result<Self, i32> {
        match v {
            0 => Ok(Self::Unknown),
            1 => Ok(Self::Charging),
            2 => Ok(Self::Discharging),
            3 => Ok(Self::NotCharging),
            4 => Ok(Self::Full),
            _ => Err(-libc::EINVAL),
        }
    }

    pub const fn as_sysfs_str(self) -> &'static str {
        match self {
            Self::Unknown => "Unknown",
            Self::Charging => "Charging",
            Self::Discharging => "Discharging",
            Self::NotCharging => "Not charging",
            Self::Full => "Full",
        }
    }
}

/// Snapshot of host AC adapter and primary battery (`BAT0`) telemetry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PowerSupplySnapshot {
    pub ac_online: bool,
    pub bat_present: bool,
    pub status: BatteryStatus,
    pub capacity: u8,
    pub voltage_uv: u32,
    pub current_ua: i32,
    pub power_uw: u32,
    pub charge_now_uah: u32,
    pub charge_full_uah: u32,
    pub charge_full_design_uah: u32,
    pub cycle_count: u32,
    pub temp_deci_c: i32,
    pub manufacturer: String,
    pub model: String,
}

impl Default for PowerSupplySnapshot {
    fn default() -> Self {
        Self {
            ac_online: true,
            bat_present: false,
            status: BatteryStatus::Unknown,
            capacity: 100,
            voltage_uv: 0,
            current_ua: 0,
            power_uw: 0,
            charge_now_uah: 0,
            charge_full_uah: 0,
            charge_full_design_uah: 0,
            cycle_count: 0,
            temp_deci_c: 250,
            manufacturer: String::new(),
            model: String::new(),
        }
    }
}

impl PowerSupplySnapshot {
    pub fn encode(&self, enc: &mut Encoder) {
        enc.u8(u8::from(self.ac_online));
        enc.u8(u8::from(self.bat_present));
        enc.u8(self.status as u8);
        enc.u8(self.capacity);
        enc.u32(self.voltage_uv);
        enc.i32(self.current_ua);
        enc.u32(self.power_uw);
        enc.u32(self.charge_now_uah);
        enc.u32(self.charge_full_uah);
        enc.u32(self.charge_full_design_uah);
        enc.u32(self.cycle_count);
        enc.i32(self.temp_deci_c);
        enc.str(&self.manufacturer);
        enc.str(&self.model);
    }

    pub fn decode(dec: &mut Decoder<'_>) -> Result<Self, i32> {
        Ok(Self {
            ac_online: dec.u8()? != 0,
            bat_present: dec.u8()? != 0,
            status: BatteryStatus::from_u8(dec.u8()?)?,
            capacity: dec.u8()?,
            voltage_uv: dec.u32()?,
            current_ua: dec.i32()?,
            power_uw: dec.u32()?,
            charge_now_uah: dec.u32()?,
            charge_full_uah: dec.u32()?,
            charge_full_design_uah: dec.u32()?,
            cycle_count: dec.u32()?,
            temp_deci_c: dec.i32()?,
            manufacturer: dec.str()?,
            model: dec.str()?,
        })
    }
}

/// Host built-in panel backlight state (`0..=1000`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BacklightState {
    pub brightness: u32,
    pub max_brightness: u32,
    pub can_change: bool,
}

impl Default for BacklightState {
    fn default() -> Self {
        Self {
            brightness: BACKLIGHT_MAX_DEFAULT,
            max_brightness: BACKLIGHT_MAX_DEFAULT,
            can_change: false,
        }
    }
}

impl BacklightState {
    pub fn encode(&self, enc: &mut Encoder) {
        enc.u32(self.brightness);
        enc.u32(self.max_brightness);
        enc.u8(u8::from(self.can_change));
    }

    pub fn decode(dec: &mut Decoder<'_>) -> Result<Self, i32> {
        Ok(Self {
            brightness: dec.u32()?,
            max_brightness: dec.u32()?,
            can_change: dec.u8()? != 0,
        })
    }
}

/// Host clamshell lid state (`AppleClamshellState`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LidState {
    pub closed: bool,
}

impl LidState {
    pub fn encode(&self, enc: &mut Encoder) {
        enc.u8(u8::from(self.closed));
    }

    pub fn decode(dec: &mut Decoder<'_>) -> Result<Self, i32> {
        Ok(Self {
            closed: dec.u8()? != 0,
        })
    }
}

/// Host sleep/wake notification (`PrepareForSleep(true)` / `PrepareForSleep(false)`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SystemSleepEvent {
    pub preparing: bool,
}

impl SystemSleepEvent {
    pub fn encode(&self, enc: &mut Encoder) {
        enc.u8(u8::from(self.preparing));
    }

    pub fn decode(dec: &mut Decoder<'_>) -> Result<Self, i32> {
        Ok(Self {
            preparing: dec.u8()? != 0,
        })
    }
}

/// Freedesktop `power-profiles-daemon` profile selector.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PowerProfile {
    PowerSaver = 0,
    #[default]
    Balanced = 1,
    Performance = 2,
}

impl PowerProfile {
    pub fn from_u8(v: u8) -> Result<Self, i32> {
        match v {
            0 => Ok(Self::PowerSaver),
            1 => Ok(Self::Balanced),
            2 => Ok(Self::Performance),
            _ => Err(-libc::EINVAL),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PowerSaver => "power-saver",
            Self::Balanced => "balanced",
            Self::Performance => "performance",
        }
    }

    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "power-saver" => Some(Self::PowerSaver),
            "balanced" => Some(Self::Balanced),
            "performance" => Some(Self::Performance),
            _ => None,
        }
    }
}

/// `PerformanceDegraded` string reason per `org.freedesktop.UPower.PowerProfiles`.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ThermalDegradedReason {
    #[default]
    None = 0,
    LapDetected = 1,
    HighOperatingTemperature = 2,
}

impl ThermalDegradedReason {
    pub fn from_u8(v: u8) -> Result<Self, i32> {
        match v {
            0 => Ok(Self::None),
            1 => Ok(Self::LapDetected),
            2 => Ok(Self::HighOperatingTemperature),
            _ => Err(-libc::EINVAL),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "",
            Self::LapDetected => "lap-detected",
            Self::HighOperatingTemperature => "high-operating-temperature",
        }
    }
}

/// Host power profile and thermal state (`NSProcessInfo` Low Power Mode + thermalState).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PowerProfileState {
    pub active_profile: PowerProfile,
    pub performance_degraded: ThermalDegradedReason,
    pub low_power_mode: bool,
    /// `NSProcessInfoThermalState`: 0 = Nominal, 1 = Fair, 2 = Serious, 3 = Critical.
    pub thermal_state: u8,
}

impl Default for PowerProfileState {
    fn default() -> Self {
        Self {
            active_profile: PowerProfile::Balanced,
            performance_degraded: ThermalDegradedReason::None,
            low_power_mode: false,
            thermal_state: 0,
        }
    }
}

impl PowerProfileState {
    pub fn from_macos_state(low_power_mode: bool, thermal_state: u8) -> Self {
        let active_profile = if low_power_mode {
            PowerProfile::PowerSaver
        } else {
            PowerProfile::Balanced
        };
        let performance_degraded = if thermal_state >= 2 {
            ThermalDegradedReason::HighOperatingTemperature
        } else {
            ThermalDegradedReason::None
        };
        Self {
            active_profile,
            performance_degraded,
            low_power_mode,
            thermal_state,
        }
    }

    pub fn encode(&self, enc: &mut Encoder) {
        enc.u8(self.active_profile as u8);
        enc.u8(self.performance_degraded as u8);
        enc.u8(u8::from(self.low_power_mode));
        enc.u8(self.thermal_state);
    }

    pub fn decode(dec: &mut Decoder<'_>) -> Result<Self, i32> {
        Ok(Self {
            active_profile: PowerProfile::from_u8(dec.u8()?)?,
            performance_degraded: ThermalDegradedReason::from_u8(dec.u8()?)?,
            low_power_mode: dec.u8()? != 0,
            thermal_state: dec.u8()?,
        })
    }
}

/// Host Touch ID biometric capability.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TouchIdAvailability {
    pub available: bool,
    pub biometry_name: String,
}

impl Default for TouchIdAvailability {
    fn default() -> Self {
        Self {
            available: false,
            biometry_name: "Apple Touch ID".to_string(),
        }
    }
}

impl TouchIdAvailability {
    pub fn encode(&self, enc: &mut Encoder) {
        enc.u8(u8::from(self.available));
        enc.str(&self.biometry_name);
    }

    pub fn decode(dec: &mut Decoder<'_>) -> Result<Self, i32> {
        Ok(Self {
            available: dec.u8()? != 0,
            biometry_name: dec.str()?,
        })
    }
}

/// Request to evaluate host Touch ID via `LAContext.evaluatePolicy`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TouchIdRequest {
    pub request_id: u64,
    pub reason: String,
}

impl TouchIdRequest {
    pub fn encode(&self, enc: &mut Encoder) {
        enc.u64(self.request_id);
        enc.str(&self.reason);
    }

    pub fn decode(dec: &mut Decoder<'_>) -> Result<Self, i32> {
        Ok(Self {
            request_id: dec.u64()?,
            reason: dec.str()?,
        })
    }
}

/// Outcome of a Touch ID verification request.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TouchIdStatus {
    Match = 0,
    NoMatch = 1,
    Cancelled = 2,
    Unavailable = 3,
    Error = 4,
}

impl TouchIdStatus {
    pub fn from_u8(v: u8) -> Result<Self, i32> {
        match v {
            0 => Ok(Self::Match),
            1 => Ok(Self::NoMatch),
            2 => Ok(Self::Cancelled),
            3 => Ok(Self::Unavailable),
            4 => Ok(Self::Error),
            _ => Err(-libc::EINVAL),
        }
    }

    /// Map to `net.reactivated.Fprint.Device::VerifyStatus` result string.
    pub const fn as_fprint_status(self) -> &'static str {
        match self {
            Self::Match => "verify-match",
            Self::NoMatch => "verify-no-match",
            Self::Cancelled | Self::Unavailable | Self::Error => "verify-disconnected",
        }
    }
}

/// Asynchronous Touch ID verification result pushed back to the caller.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TouchIdResult {
    pub request_id: u64,
    pub status: TouchIdStatus,
    pub detail: String,
}

impl TouchIdResult {
    pub fn encode(&self, enc: &mut Encoder) {
        enc.u64(self.request_id);
        enc.u8(self.status as u8);
        enc.str(&self.detail);
    }

    pub fn decode(dec: &mut Decoder<'_>) -> Result<Self, i32> {
        Ok(Self {
            request_id: dec.u64()?,
            status: TouchIdStatus::from_u8(dec.u8()?)?,
            detail: dec.str()?,
        })
    }
}

/// Combined initial hardware snapshot returned by `HwBridgeRequest::GetSnapshot`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HwSnapshot {
    pub power_supply: PowerSupplySnapshot,
    pub backlight: BacklightState,
    pub lid: LidState,
    pub power_profile: PowerProfileState,
    pub touch_id: TouchIdAvailability,
}

impl HwSnapshot {
    pub fn encode(&self, enc: &mut Encoder) {
        self.power_supply.encode(enc);
        self.backlight.encode(enc);
        self.lid.encode(enc);
        self.power_profile.encode(enc);
        self.touch_id.encode(enc);
    }

    pub fn decode(dec: &mut Decoder<'_>) -> Result<Self, i32> {
        Ok(Self {
            power_supply: PowerSupplySnapshot::decode(dec)?,
            backlight: BacklightState::decode(dec)?,
            lid: LidState::decode(dec)?,
            power_profile: PowerProfileState::decode(dec)?,
            touch_id: TouchIdAvailability::decode(dec)?,
        })
    }
}

// ------------------------------------------------------ Protocol messages ---

/// Client -> host hardware bridge request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HwBridgeRequest {
    GetSnapshot,
    SetBacklight { brightness: u32 },
    SetPowerProfile { profile: PowerProfile },
    TouchIdCheck,
    TouchIdVerify(TouchIdRequest),
    TouchIdCancel { request_id: u64 },
    SubscribeEvents,
    Ping,
}

/// Host -> client synchronous response to a [`HwBridgeRequest`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HwBridgeResponse {
    Error(i32),
    Snapshot(HwSnapshot),
    Backlight(BacklightState),
    PowerProfile(PowerProfileState),
    TouchIdAvailability(TouchIdAvailability),
    Ack,
    Pong,
}

/// Host -> client asynchronous event push.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HwBridgeEvent {
    PowerSupplyChanged(PowerSupplySnapshot),
    BacklightChanged(BacklightState),
    LidChanged(LidState),
    SystemSleep(SystemSleepEvent),
    PowerProfileChanged(PowerProfileState),
    TouchIdResult(TouchIdResult),
}

/// Decoded wire frame on `hw-bridge.sock`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HwBridgeFrame {
    Request { seq: u64, req: HwBridgeRequest },
    Response { seq: u64, resp: HwBridgeResponse },
    Event(HwBridgeEvent),
}

impl HwBridgeFrame {
    pub fn encode(&self) -> Vec<u8> {
        let mut enc = Encoder::new();
        match self {
            Self::Request { seq, req } => {
                enc.u8(FRAME_REQUEST);
                enc.u64(*seq);
                match req {
                    HwBridgeRequest::GetSnapshot => enc.u16(REQ_GET_SNAPSHOT),
                    HwBridgeRequest::SetBacklight { brightness } => {
                        enc.u16(REQ_SET_BACKLIGHT);
                        enc.u32(*brightness);
                    }
                    HwBridgeRequest::SetPowerProfile { profile } => {
                        enc.u16(REQ_SET_POWER_PROFILE);
                        enc.u8(*profile as u8);
                    }
                    HwBridgeRequest::TouchIdCheck => enc.u16(REQ_TOUCH_ID_CHECK),
                    HwBridgeRequest::TouchIdVerify(r) => {
                        enc.u16(REQ_TOUCH_ID_VERIFY);
                        r.encode(&mut enc);
                    }
                    HwBridgeRequest::TouchIdCancel { request_id } => {
                        enc.u16(REQ_TOUCH_ID_CANCEL);
                        enc.u64(*request_id);
                    }
                    HwBridgeRequest::SubscribeEvents => enc.u16(REQ_SUBSCRIBE_EVENTS),
                    HwBridgeRequest::Ping => enc.u16(REQ_PING),
                }
            }
            Self::Response { seq, resp } => {
                enc.u8(FRAME_RESPONSE);
                enc.u64(*seq);
                match resp {
                    HwBridgeResponse::Error(errno) => {
                        enc.u16(RESP_ERROR);
                        enc.i32(*errno);
                    }
                    HwBridgeResponse::Snapshot(s) => {
                        enc.u16(RESP_SNAPSHOT);
                        s.encode(&mut enc);
                    }
                    HwBridgeResponse::Backlight(b) => {
                        enc.u16(RESP_BACKLIGHT);
                        b.encode(&mut enc);
                    }
                    HwBridgeResponse::PowerProfile(p) => {
                        enc.u16(RESP_POWER_PROFILE);
                        p.encode(&mut enc);
                    }
                    HwBridgeResponse::TouchIdAvailability(a) => {
                        enc.u16(RESP_TOUCH_ID_AVAIL);
                        a.encode(&mut enc);
                    }
                    HwBridgeResponse::Ack => enc.u16(RESP_ACK),
                    HwBridgeResponse::Pong => enc.u16(RESP_PONG),
                }
            }
            Self::Event(evt) => {
                enc.u8(FRAME_EVENT);
                enc.u64(0);
                match evt {
                    HwBridgeEvent::PowerSupplyChanged(p) => {
                        enc.u16(EVT_POWER_SUPPLY);
                        p.encode(&mut enc);
                    }
                    HwBridgeEvent::BacklightChanged(b) => {
                        enc.u16(EVT_BACKLIGHT);
                        b.encode(&mut enc);
                    }
                    HwBridgeEvent::LidChanged(l) => {
                        enc.u16(EVT_LID);
                        l.encode(&mut enc);
                    }
                    HwBridgeEvent::SystemSleep(s) => {
                        enc.u16(EVT_SYSTEM_SLEEP);
                        s.encode(&mut enc);
                    }
                    HwBridgeEvent::PowerProfileChanged(p) => {
                        enc.u16(EVT_POWER_PROFILE);
                        p.encode(&mut enc);
                    }
                    HwBridgeEvent::TouchIdResult(r) => {
                        enc.u16(EVT_TOUCH_ID_RESULT);
                        r.encode(&mut enc);
                    }
                }
            }
        }
        enc.finish()
    }

    pub fn decode(buf: &[u8]) -> Result<Self, i32> {
        let mut dec = Decoder::new(buf);
        let tag = dec.u8()?;
        let seq = dec.u64()?;
        let op = dec.u16()?;
        match tag {
            FRAME_REQUEST => {
                let req = match op {
                    REQ_GET_SNAPSHOT => HwBridgeRequest::GetSnapshot,
                    REQ_SET_BACKLIGHT => HwBridgeRequest::SetBacklight {
                        brightness: dec.u32()?,
                    },
                    REQ_SET_POWER_PROFILE => HwBridgeRequest::SetPowerProfile {
                        profile: PowerProfile::from_u8(dec.u8()?)?,
                    },
                    REQ_TOUCH_ID_CHECK => HwBridgeRequest::TouchIdCheck,
                    REQ_TOUCH_ID_VERIFY => {
                        HwBridgeRequest::TouchIdVerify(TouchIdRequest::decode(&mut dec)?)
                    }
                    REQ_TOUCH_ID_CANCEL => HwBridgeRequest::TouchIdCancel {
                        request_id: dec.u64()?,
                    },
                    REQ_SUBSCRIBE_EVENTS => HwBridgeRequest::SubscribeEvents,
                    REQ_PING => HwBridgeRequest::Ping,
                    _ => return Err(-libc::ENOSYS),
                };
                Ok(Self::Request { seq, req })
            }
            FRAME_RESPONSE => {
                let resp = match op {
                    RESP_ERROR => HwBridgeResponse::Error(dec.i32()?),
                    RESP_SNAPSHOT => HwBridgeResponse::Snapshot(HwSnapshot::decode(&mut dec)?),
                    RESP_BACKLIGHT => {
                        HwBridgeResponse::Backlight(BacklightState::decode(&mut dec)?)
                    }
                    RESP_POWER_PROFILE => {
                        HwBridgeResponse::PowerProfile(PowerProfileState::decode(&mut dec)?)
                    }
                    RESP_TOUCH_ID_AVAIL => HwBridgeResponse::TouchIdAvailability(
                        TouchIdAvailability::decode(&mut dec)?,
                    ),
                    RESP_ACK => HwBridgeResponse::Ack,
                    RESP_PONG => HwBridgeResponse::Pong,
                    _ => return Err(-libc::EINVAL),
                };
                Ok(Self::Response { seq, resp })
            }
            FRAME_EVENT => {
                let evt = match op {
                    EVT_POWER_SUPPLY => {
                        HwBridgeEvent::PowerSupplyChanged(PowerSupplySnapshot::decode(&mut dec)?)
                    }
                    EVT_BACKLIGHT => {
                        HwBridgeEvent::BacklightChanged(BacklightState::decode(&mut dec)?)
                    }
                    EVT_LID => HwBridgeEvent::LidChanged(LidState::decode(&mut dec)?),
                    EVT_SYSTEM_SLEEP => {
                        HwBridgeEvent::SystemSleep(SystemSleepEvent::decode(&mut dec)?)
                    }
                    EVT_POWER_PROFILE => {
                        HwBridgeEvent::PowerProfileChanged(PowerProfileState::decode(&mut dec)?)
                    }
                    EVT_TOUCH_ID_RESULT => {
                        HwBridgeEvent::TouchIdResult(TouchIdResult::decode(&mut dec)?)
                    }
                    _ => return Err(-libc::EINVAL),
                };
                Ok(Self::Event(evt))
            }
            _ => Err(-libc::EINVAL),
        }
    }
}

// ------------------------------------------------------- Backend trait ---

/// Platform backend supplying hardware telemetry, mutations, and event pushes.
pub trait HwBridgeBackend: Send + Sync + 'static {
    fn snapshot(&self) -> HwSnapshot;

    fn set_backlight(&self, brightness: u32) -> Result<BacklightState, i32>;

    fn set_power_profile(&self, profile: PowerProfile) -> Result<PowerProfileState, i32>;

    fn touch_id_availability(&self) -> TouchIdAvailability {
        self.snapshot().touch_id
    }

    fn touch_id_verify(
        &self,
        req: TouchIdRequest,
        on_result: Box<dyn FnOnce(TouchIdResult) + Send>,
    ) -> Result<(), i32>;

    fn touch_id_cancel(&self, request_id: u64) -> Result<(), i32>;

    /// Start event-driven platform observers pushing changes into `sink`.
    fn start_observers(
        &self,
        _sink: Arc<dyn Fn(HwBridgeEvent) + Send + Sync>,
    ) -> Result<(), i32> {
        Ok(())
    }
}

/// Deterministic in-memory hardware backend for unit tests and non-macOS hosts.
pub struct MockHwBackend {
    state: Mutex<HwSnapshot>,
    pending_touch_id: Mutex<HashMap<u64, Box<dyn FnOnce(TouchIdResult) + Send>>>,
    sink: Mutex<Option<Arc<dyn Fn(HwBridgeEvent) + Send + Sync>>>,
    auto_complete_touch_id: Mutex<Option<TouchIdStatus>>,
}

impl Default for MockHwBackend {
    fn default() -> Self {
        Self::new(HwSnapshot::default())
    }
}

impl MockHwBackend {
    pub fn new(initial: HwSnapshot) -> Self {
        Self {
            state: Mutex::new(initial),
            pending_touch_id: Mutex::new(HashMap::new()),
            sink: Mutex::new(None),
            auto_complete_touch_id: Mutex::new(None),
        }
    }

    /// Configure Touch ID requests to resolve immediately with `status` (or
    /// `None` to hold them pending until [`Self::complete_touch_id`] or cancel).
    pub fn set_auto_complete_touch_id(&self, status: Option<TouchIdStatus>) {
        *self.auto_complete_touch_id.lock().unwrap() = status;
    }

    /// Push a simulated host hardware event to all connected subscribers.
    pub fn emit_event(&self, event: HwBridgeEvent) {
        {
            let mut st = self.state.lock().unwrap();
            match &event {
                HwBridgeEvent::PowerSupplyChanged(p) => st.power_supply = p.clone(),
                HwBridgeEvent::BacklightChanged(b) => st.backlight = *b,
                HwBridgeEvent::LidChanged(l) => st.lid = *l,
                HwBridgeEvent::PowerProfileChanged(p) => st.power_profile = *p,
                HwBridgeEvent::SystemSleep(_) | HwBridgeEvent::TouchIdResult(_) => {}
            }
        }
        if let Some(sink) = self.sink.lock().unwrap().clone() {
            sink(event);
        }
    }

    /// Manually resolve a pending Touch ID request (simulating finger scan).
    pub fn complete_touch_id(
        &self,
        request_id: u64,
        status: TouchIdStatus,
        detail: impl Into<String>,
    ) -> bool {
        let cb = self.pending_touch_id.lock().unwrap().remove(&request_id);
        if let Some(cb) = cb {
            cb(TouchIdResult {
                request_id,
                status,
                detail: detail.into(),
            });
            true
        } else {
            false
        }
    }

    pub fn pending_touch_id_count(&self) -> usize {
        self.pending_touch_id.lock().unwrap().len()
    }
}

impl HwBridgeBackend for MockHwBackend {
    fn snapshot(&self) -> HwSnapshot {
        self.state.lock().unwrap().clone()
    }

    fn set_backlight(&self, brightness: u32) -> Result<BacklightState, i32> {
        let updated = {
            let mut st = self.state.lock().unwrap();
            if !st.backlight.can_change {
                return Err(-libc::EOPNOTSUPP);
            }
            st.backlight.brightness = brightness.min(st.backlight.max_brightness);
            st.backlight
        };
        if let Some(sink) = self.sink.lock().unwrap().clone() {
            sink(HwBridgeEvent::BacklightChanged(updated));
        }
        Ok(updated)
    }

    fn set_power_profile(&self, profile: PowerProfile) -> Result<PowerProfileState, i32> {
        let updated = {
            let mut st = self.state.lock().unwrap();
            st.power_profile.active_profile = profile;
            st.power_profile.low_power_mode = profile == PowerProfile::PowerSaver;
            st.power_profile
        };
        if let Some(sink) = self.sink.lock().unwrap().clone() {
            sink(HwBridgeEvent::PowerProfileChanged(updated));
        }
        Ok(updated)
    }

    fn touch_id_verify(
        &self,
        req: TouchIdRequest,
        on_result: Box<dyn FnOnce(TouchIdResult) + Send>,
    ) -> Result<(), i32> {
        let avail = self.state.lock().unwrap().touch_id.available;
        if !avail {
            on_result(TouchIdResult {
                request_id: req.request_id,
                status: TouchIdStatus::Unavailable,
                detail: "biometry unavailable".to_string(),
            });
            return Ok(());
        }
        if let Some(status) = *self.auto_complete_touch_id.lock().unwrap() {
            on_result(TouchIdResult {
                request_id: req.request_id,
                status,
                detail: String::new(),
            });
            return Ok(());
        }
        self.pending_touch_id
            .lock()
            .unwrap()
            .insert(req.request_id, on_result);
        Ok(())
    }

    fn touch_id_cancel(&self, request_id: u64) -> Result<(), i32> {
        if let Some(cb) = self.pending_touch_id.lock().unwrap().remove(&request_id) {
            cb(TouchIdResult {
                request_id,
                status: TouchIdStatus::Cancelled,
                detail: "cancelled".to_string(),
            });
        }
        Ok(())
    }

    fn start_observers(
        &self,
        sink: Arc<dyn Fn(HwBridgeEvent) + Send + Sync>,
    ) -> Result<(), i32> {
        *self.sink.lock().unwrap() = Some(sink);
        Ok(())
    }
}

/// Construct the default platform hardware backend (`macos::MacOsHwBackend` on
/// macOS, stub `MockHwBackend` on Linux).
pub fn default_platform_backend() -> Arc<dyn HwBridgeBackend> {
    #[cfg(target_os = "macos")]
    {
        Arc::new(macos::MacOsHwBackend::new())
    }
    #[cfg(not(target_os = "macos"))]
    {
        Arc::new(MockHwBackend::default())
    }
}

// -------------------------------------------------- Event-driven server ---

struct ConnectedClient {
    stream: UnixStream,
    subscribed: bool,
}

enum OutboundEvent {
    Broadcast(HwBridgeEvent),
    SingleClient { client_id: u64, event: HwBridgeEvent },
}

/// Event-driven `0600` `AF_UNIX` server for `$session/hw-bridge.sock`.
///
/// Uses a single blocking `poll(..., -1)` loop over the listening socket,
/// connected clients, and an internal non-blocking wake pipe (0 Hz idle CPU).
pub struct HwBridgeServer {
    socket_path: PathBuf,
    stop: Arc<AtomicBool>,
    wake_wfd: OwnedFd,
    thread: Option<JoinHandle<()>>,
}

impl HwBridgeServer {
    /// Bind `socket_path` with `0600` permissions, start platform observers,
    /// and spawn the `poll(..., -1)` server thread.
    pub fn start(
        socket_path: impl AsRef<Path>,
        backend: Arc<dyn HwBridgeBackend>,
    ) -> io::Result<Self> {
        let socket_path = socket_path.as_ref().to_path_buf();
        if let Some(parent) = socket_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        if socket_path.exists() {
            let _ = std::fs::remove_file(&socket_path);
        }

        let listener = UnixListener::bind(&socket_path)?;
        std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600))?;
        set_nonblock_cloexec(listener.as_raw_fd())?;

        let (wake_rfd, wake_wfd) = create_nonblock_pipe()?;
        let wake_wfd_for_sink = wake_wfd.try_clone()?;

        let stop = Arc::new(AtomicBool::new(false));
        let stop_thread = Arc::clone(&stop);

        let outbound: Arc<Mutex<VecDeque<OutboundEvent>>> = Arc::new(Mutex::new(VecDeque::new()));
        let outbound_sink = Arc::clone(&outbound);
        let wake_wfd_sink = Arc::new(wake_wfd_for_sink);

        let broadcast_sink: Arc<dyn Fn(HwBridgeEvent) + Send + Sync> = {
            let outbound_sink = Arc::clone(&outbound_sink);
            let wake_wfd_sink = Arc::clone(&wake_wfd_sink);
            Arc::new(move |evt: HwBridgeEvent| {
                outbound_sink
                    .lock()
                    .unwrap()
                    .push_back(OutboundEvent::Broadcast(evt));
                signal_wake_pipe(wake_wfd_sink.as_raw_fd());
            })
        };

        let _ = backend.start_observers(broadcast_sink);

        let expected_uid = unsafe { libc::geteuid() as u32 };
        let thread = thread::Builder::new()
            .name("wc-hw-bridge-srv".to_string())
            .spawn(move || {
                run_server_loop(
                    listener,
                    wake_rfd,
                    wake_wfd_sink,
                    stop_thread,
                    backend,
                    outbound,
                    expected_uid,
                );
            })?;

        Ok(Self {
            socket_path,
            stop,
            wake_wfd,
            thread: Some(thread),
        })
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub fn shutdown(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        signal_wake_pipe(self.wake_wfd.as_raw_fd());
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

impl Drop for HwBridgeServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn run_server_loop(
    listener: UnixListener,
    wake_rfd: OwnedFd,
    wake_wfd: Arc<OwnedFd>,
    stop: Arc<AtomicBool>,
    backend: Arc<dyn HwBridgeBackend>,
    outbound: Arc<Mutex<VecDeque<OutboundEvent>>>,
    expected_uid: u32,
) {
    let mut clients: HashMap<u64, ConnectedClient> = HashMap::new();
    let mut next_client_id: u64 = 1;

    while !stop.load(Ordering::SeqCst) {
        let mut pollfds = Vec::with_capacity(2 + clients.len());
        let mut client_ids = Vec::with_capacity(clients.len());

        pollfds.push(libc::pollfd {
            fd: listener.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        });
        pollfds.push(libc::pollfd {
            fd: wake_rfd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        });
        for (&cid, client) in &clients {
            pollfds.push(libc::pollfd {
                fd: client.stream.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            });
            client_ids.push(cid);
        }

        // Event-driven wait: blocks indefinitely until socket/event activity.
        let rc = unsafe { libc::poll(pollfds.as_mut_ptr(), pollfds.len() as libc::nfds_t, -1) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
        if stop.load(Ordering::SeqCst) {
            break;
        }

        // 1. Accept any pending clients, authenticating peer UID.
        if (pollfds[0].revents & libc::POLLIN) != 0 {
            loop {
                match listener.accept() {
                    Ok((stream, _addr)) => {
                        let ok = peer_uid(stream.as_raw_fd())
                            .map(|uid| uid == expected_uid)
                            .unwrap_or(false);
                        if !ok {
                            drop(stream);
                            continue;
                        }
                        #[cfg(target_os = "macos")]
                        unsafe {
                            let one: libc::c_int = 1;
                            libc::setsockopt(
                                stream.as_raw_fd(),
                                libc::SOL_SOCKET,
                                libc::SO_NOSIGPIPE,
                                (&one as *const libc::c_int).cast(),
                                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                            );
                        }
                        let cid = next_client_id;
                        next_client_id = next_client_id.wrapping_add(1).max(1);
                        clients.insert(
                            cid,
                            ConnectedClient {
                                stream,
                                subscribed: false,
                            },
                        );
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
        }

        // 2. Drain wake pipe and deliver queued outbound hardware events.
        if (pollfds[1].revents & libc::POLLIN) != 0 {
            drain_wake_pipe(wake_rfd.as_raw_fd());
        }
        let mut dead_clients = Vec::new();
        loop {
            let next_evt = outbound.lock().unwrap().pop_front();
            let Some(item) = next_evt else {
                break;
            };
            match item {
                OutboundEvent::Broadcast(evt) => {
                    let wire = HwBridgeFrame::Event(evt).encode();
                    for (&cid, client) in &clients {
                        if client.subscribed
                            && send_frame(client.stream.as_raw_fd(), &wire, &[]).is_err()
                        {
                            dead_clients.push(cid);
                        }
                    }
                }
                OutboundEvent::SingleClient { client_id, event } => {
                    let wire = HwBridgeFrame::Event(event).encode();
                    if let Some(client) = clients.get(&client_id)
                        && send_frame(client.stream.as_raw_fd(), &wire, &[]).is_err()
                    {
                        dead_clients.push(client_id);
                    }
                }
            }
        }

        // 3. Dispatch incoming requests from ready clients.
        for (idx, &cid) in client_ids.iter().enumerate() {
            let revents = pollfds[2 + idx].revents;
            if revents == 0 {
                continue;
            }
            if (revents & (libc::POLLERR | libc::POLLNVAL)) != 0 {
                dead_clients.push(cid);
                continue;
            }
            let Some(client) = clients.get_mut(&cid) else {
                continue;
            };
            let fd = client.stream.as_raw_fd();
            match recv_frame(fd) {
                Ok((payload, _fds)) => {
                    let frame = match HwBridgeFrame::decode(&payload) {
                        Ok(f) => f,
                        Err(errno) => {
                            let err_wire = HwBridgeFrame::Response {
                                seq: 0,
                                resp: HwBridgeResponse::Error(errno),
                            }
                            .encode();
                            let _ = send_frame(fd, &err_wire, &[]);
                            continue;
                        }
                    };
                    if let HwBridgeFrame::Request { seq, req } = frame {
                        let resp = match req {
                            HwBridgeRequest::GetSnapshot => {
                                HwBridgeResponse::Snapshot(backend.snapshot())
                            }
                            HwBridgeRequest::SetBacklight { brightness } => {
                                match backend.set_backlight(brightness) {
                                    Ok(state) => HwBridgeResponse::Backlight(state),
                                    Err(e) => HwBridgeResponse::Error(e),
                                }
                            }
                            HwBridgeRequest::SetPowerProfile { profile } => {
                                match backend.set_power_profile(profile) {
                                    Ok(state) => HwBridgeResponse::PowerProfile(state),
                                    Err(e) => HwBridgeResponse::Error(e),
                                }
                            }
                            HwBridgeRequest::TouchIdCheck => {
                                HwBridgeResponse::TouchIdAvailability(
                                    backend.touch_id_availability(),
                                )
                            }
                            HwBridgeRequest::TouchIdVerify(req) => {
                                let outbound_cb = Arc::clone(&outbound);
                                let wake_cb = Arc::clone(&wake_wfd);
                                let on_result = Box::new(move |res: TouchIdResult| {
                                    outbound_cb.lock().unwrap().push_back(
                                        OutboundEvent::SingleClient {
                                            client_id: cid,
                                            event: HwBridgeEvent::TouchIdResult(res),
                                        },
                                    );
                                    signal_wake_pipe(wake_cb.as_raw_fd());
                                });
                                match backend.touch_id_verify(req, on_result) {
                                    Ok(()) => HwBridgeResponse::Ack,
                                    Err(e) => HwBridgeResponse::Error(e),
                                }
                            }
                            HwBridgeRequest::TouchIdCancel { request_id } => {
                                match backend.touch_id_cancel(request_id) {
                                    Ok(()) => HwBridgeResponse::Ack,
                                    Err(e) => HwBridgeResponse::Error(e),
                                }
                            }
                            HwBridgeRequest::SubscribeEvents => {
                                client.subscribed = true;
                                HwBridgeResponse::Ack
                            }
                            HwBridgeRequest::Ping => HwBridgeResponse::Pong,
                        };
                        let resp_wire = HwBridgeFrame::Response { seq, resp }.encode();
                        if send_frame(fd, &resp_wire, &[]).is_err() {
                            dead_clients.push(cid);
                        }
                    }
                }
                Err(_) => {
                    dead_clients.push(cid);
                }
            }
        }

        for cid in dead_clients {
            clients.remove(&cid);
        }
    }
}

// --------------------------------------------------- Event-driven client ---

/// Client handle for `$session/hw-bridge.sock` usable inside a blocking
/// `poll(..., -1)` loop alongside D-Bus or `wc-hl-manager`.
pub struct HwBridgeClient {
    stream: UnixStream,
    next_seq: u64,
    queued_events: VecDeque<HwBridgeEvent>,
}

impl HwBridgeClient {
    pub fn connect(path: impl AsRef<Path>) -> io::Result<Self> {
        let stream = UnixStream::connect(path)?;
        Ok(Self {
            stream,
            next_seq: 1,
            queued_events: VecDeque::new(),
        })
    }

    pub fn from_stream(stream: UnixStream) -> Self {
        Self {
            stream,
            next_seq: 1,
            queued_events: VecDeque::new(),
        }
    }

    pub fn as_raw_fd(&self) -> i32 {
        self.stream.as_raw_fd()
    }

    /// Pop the next buffered asynchronous hardware event, if any.
    pub fn pop_event(&mut self) -> Option<HwBridgeEvent> {
        self.queued_events.pop_front()
    }

    /// Send one request and wait for its matching response, buffering any
    /// interleaved asynchronous events in [`Self::pop_event`].
    pub fn request(&mut self, req: &HwBridgeRequest) -> io::Result<HwBridgeResponse> {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1).max(1);
        let wire = HwBridgeFrame::Request {
            seq,
            req: req.clone(),
        }
        .encode();
        send_frame(self.stream.as_raw_fd(), &wire, &[])?;

        loop {
            let (payload, _fds) = recv_frame(self.stream.as_raw_fd())?;
            let frame = HwBridgeFrame::decode(&payload)
                .map_err(|e| io::Error::from_raw_os_error(-e))?;
            match frame {
                HwBridgeFrame::Response {
                    seq: resp_seq,
                    resp,
                } if resp_seq == seq => return Ok(resp),
                HwBridgeFrame::Event(evt) => self.queued_events.push_back(evt),
                _ => {}
            }
        }
    }

    /// Send a request without waiting synchronously for its reply.
    pub fn send_async(&mut self, req: &HwBridgeRequest) -> io::Result<u64> {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1).max(1);
        let wire = HwBridgeFrame::Request {
            seq,
            req: req.clone(),
        }
        .encode();
        send_frame(self.stream.as_raw_fd(), &wire, &[])?;
        Ok(seq)
    }

    /// Read one frame from the socket (typically called when `poll` reports
    /// `POLLIN` on [`Self::as_raw_fd`]).
    pub fn recv_frame(&mut self) -> io::Result<HwBridgeFrame> {
        let (payload, _fds) = recv_frame(self.stream.as_raw_fd())?;
        HwBridgeFrame::decode(&payload).map_err(|e| io::Error::from_raw_os_error(-e))
    }

    pub fn subscribe_events(&mut self) -> io::Result<()> {
        match self.request(&HwBridgeRequest::SubscribeEvents)? {
            HwBridgeResponse::Ack => Ok(()),
            HwBridgeResponse::Error(e) => Err(io::Error::from_raw_os_error(-e)),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected subscribe response",
            )),
        }
    }

    pub fn get_snapshot(&mut self) -> io::Result<HwSnapshot> {
        match self.request(&HwBridgeRequest::GetSnapshot)? {
            HwBridgeResponse::Snapshot(s) => Ok(s),
            HwBridgeResponse::Error(e) => Err(io::Error::from_raw_os_error(-e)),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected snapshot response",
            )),
        }
    }

    pub fn set_backlight(&mut self, brightness: u32) -> io::Result<BacklightState> {
        match self.request(&HwBridgeRequest::SetBacklight { brightness })? {
            HwBridgeResponse::Backlight(b) => Ok(b),
            HwBridgeResponse::Error(e) => Err(io::Error::from_raw_os_error(-e)),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected backlight response",
            )),
        }
    }

    pub fn set_power_profile(&mut self, profile: PowerProfile) -> io::Result<PowerProfileState> {
        match self.request(&HwBridgeRequest::SetPowerProfile { profile })? {
            HwBridgeResponse::PowerProfile(p) => Ok(p),
            HwBridgeResponse::Error(e) => Err(io::Error::from_raw_os_error(-e)),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unexpected power profile response",
            )),
        }
    }
}

/// Create a connected in-memory `AF_UNIX` `SOCK_STREAM` socketpair for tests.
pub fn hw_bridge_socketpair() -> io::Result<(UnixStream, UnixStream)> {
    let mut fds = [-1i32; 2];
    if unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, fds.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let a = unsafe { UnixStream::from_raw_fd(fds[0]) };
    let b = unsafe { UnixStream::from_raw_fd(fds[1]) };
    Ok((a, b))
}

// ----------------------------------------- macOS event-driven backend ---

#[cfg(target_os = "macos")]
pub mod macos {
    //! Event-driven macOS hardware observers & actuators (0 Hz polling).
    //!
    //! Resolves `CoreFoundation`, `IOKit`, `CoreGraphics`, `DisplayServices`,
    //! `Foundation`, `LocalAuthentication`, and `libobjc` dynamically via
    //! `dlopen`/`dlsym` so no extra linker flags or external ObjC crates are
    //! required.

    use super::*;
    use std::ffi::{CStr, CString, c_char, c_void};
    use std::process::Command;
    use std::ptr;
    use std::sync::OnceLock;

    type CFTypeRef = *const c_void;
    type CFDictionaryRef = *const c_void;
    type CFArrayRef = *const c_void;
    type CFStringRef = *const c_void;
    type CFNumberRef = *const c_void;
    type CFBooleanRef = *const c_void;
    type CFRunLoopRef = *mut c_void;
    type CFRunLoopSourceRef = *mut c_void;
    type CFNotificationCenterRef = *mut c_void;
    type IONotificationPortRef = *mut c_void;
    type IoObjectT = u32;
    type IoServiceT = u32;
    type IoConnectT = u32;
    type KernReturnT = i32;
    type CfStringEncoding = u32;
    type CfIndex = isize;

    const K_CF_STRING_ENCODING_UTF8: CfStringEncoding = 0x0800_0100;
    const K_CF_NUMBER_SINT64_TYPE: i32 = 4;
    const K_IO_MASTER_PORT_DEFAULT: u32 = 0;

    // IOKit system power message constants (`IOMessage.h`).
    const K_IO_MESSAGE_CAN_SYSTEM_SLEEP: u32 = 0xe000_0270;
    const K_IO_MESSAGE_SYSTEM_WILL_SLEEP: u32 = 0xe000_0280;
    const K_IO_MESSAGE_SYSTEM_HAS_POWERED_ON: u32 = 0xe000_0300;

    // LocalAuthentication LAPolicyDeviceOwnerAuthenticationWithBiometrics = 1.
    const LA_POLICY_BIOMETRICS: isize = 1;

    // Objective-C block ABI flag indicating copy/dispose helpers are present.
    const BLOCK_HAS_COPY_DISPOSE: i32 = 1 << 25;

    unsafe fn open_lib(path: &CStr) -> *mut c_void {
        unsafe { libc::dlopen(path.as_ptr(), libc::RTLD_LAZY | libc::RTLD_LOCAL) }
    }

    unsafe fn sym<T>(handle: *mut c_void, name: &CStr) -> Option<T> {
        let p = unsafe { libc::dlsym(handle, name.as_ptr()) };
        if p.is_null() {
            None
        } else {
            Some(unsafe { std::mem::transmute_copy::<*mut c_void, T>(&p) })
        }
    }

    struct CfApi {
        _lib: *mut c_void,
        cf_release: unsafe extern "C" fn(CFTypeRef),
        cf_string_create:
            unsafe extern "C" fn(*const c_void, *const c_char, CfStringEncoding) -> CFStringRef,
        cf_string_get_cstring:
            unsafe extern "C" fn(CFStringRef, *mut c_char, CfIndex, CfStringEncoding) -> u8,
        cf_dictionary_get_value:
            unsafe extern "C" fn(CFDictionaryRef, *const c_void) -> *const c_void,
        cf_array_get_count: unsafe extern "C" fn(CFArrayRef) -> CfIndex,
        cf_array_get_value_at_index: unsafe extern "C" fn(CFArrayRef, CfIndex) -> *const c_void,
        cf_number_get_value: unsafe extern "C" fn(CFNumberRef, i32, *mut c_void) -> u8,
        cf_boolean_get_value: unsafe extern "C" fn(CFBooleanRef) -> u8,
        cf_get_type_id: unsafe extern "C" fn(CFTypeRef) -> usize,
        cf_string_get_type_id: unsafe extern "C" fn() -> usize,
        cf_number_get_type_id: unsafe extern "C" fn() -> usize,
        cf_boolean_get_type_id: unsafe extern "C" fn() -> usize,
        cf_run_loop_get_current: unsafe extern "C" fn() -> CFRunLoopRef,
        cf_run_loop_add_source:
            unsafe extern "C" fn(CFRunLoopRef, CFRunLoopSourceRef, CFStringRef),
        cf_run_loop_run: unsafe extern "C" fn(),
        cf_notification_center_get_local: unsafe extern "C" fn() -> CFNotificationCenterRef,
        cf_notification_center_add_observer: unsafe extern "C" fn(
            CFNotificationCenterRef,
            *const c_void,
            extern "C" fn(
                CFNotificationCenterRef,
                *mut c_void,
                CFStringRef,
                *const c_void,
                CFDictionaryRef,
            ),
            CFStringRef,
            *const c_void,
            isize,
        ),
        k_cf_run_loop_default_mode: CFStringRef,
    }

    // SAFETY: `CfApi` stores process-lifetime `dlopen`/`dlsym` pointers and the
    // immutable `kCFRunLoopDefaultMode` constant, initialized once in `CF_API`.
    unsafe impl Send for CfApi {}
    unsafe impl Sync for CfApi {}

    static CF_API: OnceLock<Option<CfApi>> = OnceLock::new();

    impl CfApi {
        fn load() -> Option<&'static Self> {
            CF_API.get_or_init(Self::load_uncached).as_ref()
        }

        fn load_uncached() -> Option<Self> {
            unsafe {
                let lib = open_lib(c"/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation");
                if lib.is_null() {
                    return None;
                }
                let mode_sym: *const CFStringRef =
                    libc::dlsym(lib, c"kCFRunLoopDefaultMode".as_ptr()).cast();
                if mode_sym.is_null() {
                    libc::dlclose(lib);
                    return None;
                }
                let loaded = (|| {
                    Some(Self {
                        _lib: lib,
                        cf_release: sym(lib, c"CFRelease")?,
                        cf_string_create: sym(lib, c"CFStringCreateWithCString")?,
                        cf_string_get_cstring: sym(lib, c"CFStringGetCString")?,
                        cf_dictionary_get_value: sym(lib, c"CFDictionaryGetValue")?,
                        cf_array_get_count: sym(lib, c"CFArrayGetCount")?,
                        cf_array_get_value_at_index: sym(lib, c"CFArrayGetValueAtIndex")?,
                        cf_number_get_value: sym(lib, c"CFNumberGetValue")?,
                        cf_boolean_get_value: sym(lib, c"CFBooleanGetValue")?,
                        cf_get_type_id: sym(lib, c"CFGetTypeID")?,
                        cf_string_get_type_id: sym(lib, c"CFStringGetTypeID")?,
                        cf_number_get_type_id: sym(lib, c"CFNumberGetTypeID")?,
                        cf_boolean_get_type_id: sym(lib, c"CFBooleanGetTypeID")?,
                        cf_run_loop_get_current: sym(lib, c"CFRunLoopGetCurrent")?,
                        cf_run_loop_add_source: sym(lib, c"CFRunLoopAddSource")?,
                        cf_run_loop_run: sym(lib, c"CFRunLoopRun")?,
                        cf_notification_center_get_local: sym(
                            lib,
                            c"CFNotificationCenterGetLocalCenter",
                        )?,
                        cf_notification_center_add_observer: sym(
                            lib,
                            c"CFNotificationCenterAddObserver",
                        )?,
                        k_cf_run_loop_default_mode: *mode_sym,
                    })
                })();
                if loaded.is_none() {
                    libc::dlclose(lib);
                }
                loaded
            }
        }

        unsafe fn make_str(&self, s: &CStr) -> CFStringRef {
            unsafe { (self.cf_string_create)(ptr::null(), s.as_ptr(), K_CF_STRING_ENCODING_UTF8) }
        }

        unsafe fn dict_get_i64(&self, dict: CFDictionaryRef, key: &CStr) -> Option<i64> {
            unsafe {
                let k = self.make_str(key);
                if k.is_null() {
                    return None;
                }
                let val = (self.cf_dictionary_get_value)(dict, k);
                (self.cf_release)(k);
                if val.is_null() || (self.cf_get_type_id)(val) != (self.cf_number_get_type_id)() {
                    return None;
                }
                let mut out: i64 = 0;
                if (self.cf_number_get_value)(
                    val,
                    K_CF_NUMBER_SINT64_TYPE,
                    (&mut out as *mut i64).cast(),
                ) != 0
                {
                    Some(out)
                } else {
                    None
                }
            }
        }

        unsafe fn dict_get_bool(&self, dict: CFDictionaryRef, key: &CStr) -> Option<bool> {
            unsafe {
                let k = self.make_str(key);
                if k.is_null() {
                    return None;
                }
                let val = (self.cf_dictionary_get_value)(dict, k);
                (self.cf_release)(k);
                if val.is_null() || (self.cf_get_type_id)(val) != (self.cf_boolean_get_type_id)() {
                    return None;
                }
                Some((self.cf_boolean_get_value)(val) != 0)
            }
        }

        unsafe fn dict_get_string(&self, dict: CFDictionaryRef, key: &CStr) -> Option<String> {
            unsafe {
                let k = self.make_str(key);
                if k.is_null() {
                    return None;
                }
                let val = (self.cf_dictionary_get_value)(dict, k);
                (self.cf_release)(k);
                if val.is_null() || (self.cf_get_type_id)(val) != (self.cf_string_get_type_id)() {
                    return None;
                }
                let mut buf = [0u8; 256];
                if (self.cf_string_get_cstring)(
                    val,
                    buf.as_mut_ptr().cast(),
                    buf.len() as CfIndex,
                    K_CF_STRING_ENCODING_UTF8,
                ) != 0
                {
                    let cstr = CStr::from_ptr(buf.as_ptr().cast());
                    Some(cstr.to_string_lossy().into_owned())
                } else {
                    None
                }
            }
        }
    }

    struct IoKitApi {
        _lib: *mut c_void,
        iops_copy_power_sources_info: unsafe extern "C" fn() -> CFTypeRef,
        iops_copy_power_sources_list: unsafe extern "C" fn(CFTypeRef) -> CFArrayRef,
        iops_get_power_source_description:
            unsafe extern "C" fn(CFTypeRef, CFTypeRef) -> CFDictionaryRef,
        iops_notification_create_run_loop_source: unsafe extern "C" fn(
            extern "C" fn(*mut c_void),
            *mut c_void,
        ) -> CFRunLoopSourceRef,
        io_service_matching: unsafe extern "C" fn(*const c_char) -> *mut c_void,
        io_service_get_matching_service: unsafe extern "C" fn(u32, *mut c_void) -> IoServiceT,
        io_registry_entry_create_cf_properties:
            unsafe extern "C" fn(IoObjectT, *mut CFDictionaryRef, *const c_void, u32) -> KernReturnT,
        io_registry_entry_create_cf_property:
            unsafe extern "C" fn(IoObjectT, CFStringRef, *const c_void, u32) -> CFTypeRef,
        io_object_release: unsafe extern "C" fn(IoObjectT) -> KernReturnT,
        io_notification_port_create: unsafe extern "C" fn(u32) -> IONotificationPortRef,
        io_notification_port_get_run_loop_source:
            unsafe extern "C" fn(IONotificationPortRef) -> CFRunLoopSourceRef,
        io_service_add_interest_notification: unsafe extern "C" fn(
            IONotificationPortRef,
            IoServiceT,
            *const c_char,
            extern "C" fn(*mut c_void, IoServiceT, u32, *mut c_void),
            *mut c_void,
            *mut IoObjectT,
        ) -> KernReturnT,
        io_register_for_system_power: unsafe extern "C" fn(
            *mut c_void,
            *mut IONotificationPortRef,
            extern "C" fn(*mut c_void, IoServiceT, u32, *mut c_void),
            *mut IoObjectT,
        ) -> IoConnectT,
        io_allow_power_change: unsafe extern "C" fn(IoConnectT, isize) -> KernReturnT,
    }

    // SAFETY: `IoKitApi` stores immutable process-lifetime `dlopen`/`dlsym` pointers.
    unsafe impl Send for IoKitApi {}
    unsafe impl Sync for IoKitApi {}

    static IOKIT_API: OnceLock<Option<IoKitApi>> = OnceLock::new();

    impl IoKitApi {
        fn load() -> Option<&'static Self> {
            IOKIT_API.get_or_init(Self::load_uncached).as_ref()
        }

        fn load_uncached() -> Option<Self> {
            unsafe {
                let lib = open_lib(c"/System/Library/Frameworks/IOKit.framework/IOKit");
                if lib.is_null() {
                    return None;
                }
                let loaded = (|| {
                    Some(Self {
                        _lib: lib,
                        iops_copy_power_sources_info: sym(lib, c"IOPSCopyPowerSourcesInfo")?,
                        iops_copy_power_sources_list: sym(lib, c"IOPSCopyPowerSourcesList")?,
                        iops_get_power_source_description: sym(
                            lib,
                            c"IOPSGetPowerSourceDescription",
                        )?,
                        iops_notification_create_run_loop_source: sym(
                            lib,
                            c"IOPSNotificationCreateRunLoopSource",
                        )?,
                        io_service_matching: sym(lib, c"IOServiceMatching")?,
                        io_service_get_matching_service: sym(lib, c"IOServiceGetMatchingService")?,
                        io_registry_entry_create_cf_properties: sym(
                            lib,
                            c"IORegistryEntryCreateCFProperties",
                        )?,
                        io_registry_entry_create_cf_property: sym(
                            lib,
                            c"IORegistryEntryCreateCFProperty",
                        )?,
                        io_object_release: sym(lib, c"IOObjectRelease")?,
                        io_notification_port_create: sym(lib, c"IONotificationPortCreate")?,
                        io_notification_port_get_run_loop_source: sym(
                            lib,
                            c"IONotificationPortGetRunLoopSource",
                        )?,
                        io_service_add_interest_notification: sym(
                            lib,
                            c"IOServiceAddInterestNotification",
                        )?,
                        io_register_for_system_power: sym(lib, c"IORegisterForSystemPower")?,
                        io_allow_power_change: sym(lib, c"IOAllowPowerChange")?,
                    })
                })();
                if loaded.is_none() {
                    libc::dlclose(lib);
                }
                loaded
            }
        }
    }

    struct DisplayServicesApi {
        _ds_lib: *mut c_void,
        _cg_lib: *mut c_void,
        cg_main_display_id: unsafe extern "C" fn() -> u32,
        get_brightness: unsafe extern "C" fn(u32, *mut f32) -> i32,
        set_brightness: unsafe extern "C" fn(u32, f32) -> i32,
        can_change_brightness: unsafe extern "C" fn(u32) -> bool,
        register_notifications: Option<
            unsafe extern "C" fn(
                u32,
                u32,
                extern "C" fn(*mut c_void, *mut c_void),
                *mut c_void,
            ) -> i32,
        >,
    }

    // SAFETY: `DisplayServicesApi` stores immutable process-lifetime `dlopen`/`dlsym` pointers.
    unsafe impl Send for DisplayServicesApi {}
    unsafe impl Sync for DisplayServicesApi {}

    static DISPLAY_SERVICES_API: OnceLock<Option<DisplayServicesApi>> = OnceLock::new();

    impl DisplayServicesApi {
        fn load() -> Option<&'static Self> {
            DISPLAY_SERVICES_API
                .get_or_init(Self::load_uncached)
                .as_ref()
        }

        fn load_uncached() -> Option<Self> {
            unsafe {
                let ds_lib = open_lib(
                    c"/System/Library/PrivateFrameworks/DisplayServices.framework/DisplayServices",
                );
                let cg_lib =
                    open_lib(c"/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics");
                if ds_lib.is_null() || cg_lib.is_null() {
                    if !ds_lib.is_null() {
                        libc::dlclose(ds_lib);
                    }
                    if !cg_lib.is_null() {
                        libc::dlclose(cg_lib);
                    }
                    return None;
                }
                let loaded = (|| {
                    Some(Self {
                        _ds_lib: ds_lib,
                        _cg_lib: cg_lib,
                        cg_main_display_id: sym(cg_lib, c"CGMainDisplayID")?,
                        get_brightness: sym(ds_lib, c"DisplayServicesGetBrightness")?,
                        set_brightness: sym(ds_lib, c"DisplayServicesSetBrightness")?,
                        can_change_brightness: sym(ds_lib, c"DisplayServicesCanChangeBrightness")?,
                        register_notifications: sym(
                            ds_lib,
                            c"DisplayServicesRegisterForBrightnessChangeNotifications",
                        ),
                    })
                })();
                if loaded.is_none() {
                    libc::dlclose(ds_lib);
                    libc::dlclose(cg_lib);
                }
                loaded
            }
        }

        fn read_state(&self) -> BacklightState {
            unsafe {
                let disp = (self.cg_main_display_id)();
                let can_change = (self.can_change_brightness)(disp);
                let mut level: f32 = 1.0;
                let rc = (self.get_brightness)(disp, &mut level);
                let brightness = if rc == 0 {
                    (level.clamp(0.0, 1.0) * BACKLIGHT_MAX_DEFAULT as f32).round() as u32
                } else {
                    BACKLIGHT_MAX_DEFAULT
                };
                BacklightState {
                    brightness,
                    max_brightness: BACKLIGHT_MAX_DEFAULT,
                    can_change,
                }
            }
        }

        fn write_brightness(&self, brightness: u32) -> Result<BacklightState, i32> {
            unsafe {
                let disp = (self.cg_main_display_id)();
                if !(self.can_change_brightness)(disp) {
                    return Err(-libc::EOPNOTSUPP);
                }
                let clamped = brightness.min(BACKLIGHT_MAX_DEFAULT);
                let level = clamped as f32 / BACKLIGHT_MAX_DEFAULT as f32;
                let rc = (self.set_brightness)(disp, level);
                if rc != 0 {
                    return Err(-libc::EIO);
                }
                Ok(BacklightState {
                    brightness: clamped,
                    max_brightness: BACKLIGHT_MAX_DEFAULT,
                    can_change: true,
                })
            }
        }
    }

    struct ObjCApi {
        _objc_lib: *mut c_void,
        _foundation_lib: *mut c_void,
        _la_lib: *mut c_void,
        objc_get_class: unsafe extern "C" fn(*const c_char) -> *mut c_void,
        sel_register_name: unsafe extern "C" fn(*const c_char) -> *mut c_void,
        objc_msg_send: *mut c_void,
        ns_concrete_stack_block: *const c_void,
    }

    // SAFETY: `ObjCApi` stores immutable process-lifetime `dlopen`/`dlsym` pointers.
    unsafe impl Send for ObjCApi {}
    unsafe impl Sync for ObjCApi {}

    static OBJC_API: OnceLock<Option<ObjCApi>> = OnceLock::new();

    impl ObjCApi {
        fn load() -> Option<&'static Self> {
            OBJC_API.get_or_init(Self::load_uncached).as_ref()
        }

        fn load_uncached() -> Option<Self> {
            unsafe {
                let objc_lib = open_lib(c"/usr/lib/libobjc.A.dylib");
                if objc_lib.is_null() {
                    return None;
                }
                let foundation_lib =
                    open_lib(c"/System/Library/Frameworks/Foundation.framework/Foundation");
                let la_lib = open_lib(
                    c"/System/Library/Frameworks/LocalAuthentication.framework/LocalAuthentication",
                );
                let objc_msg_send = libc::dlsym(objc_lib, c"objc_msgSend".as_ptr());
                if objc_msg_send.is_null() {
                    if !la_lib.is_null() {
                        libc::dlclose(la_lib);
                    }
                    if !foundation_lib.is_null() {
                        libc::dlclose(foundation_lib);
                    }
                    libc::dlclose(objc_lib);
                    return None;
                }
                let ns_concrete_stack_block =
                    libc::dlsym(libc::RTLD_DEFAULT, c"_NSConcreteStackBlock".as_ptr());
                let loaded = (|| {
                    Some(Self {
                        _objc_lib: objc_lib,
                        _foundation_lib: foundation_lib,
                        _la_lib: la_lib,
                        objc_get_class: sym(objc_lib, c"objc_getClass")?,
                        sel_register_name: sym(objc_lib, c"sel_registerName")?,
                        objc_msg_send,
                        ns_concrete_stack_block,
                    })
                })();
                if loaded.is_none() {
                    if !la_lib.is_null() {
                        libc::dlclose(la_lib);
                    }
                    if !foundation_lib.is_null() {
                        libc::dlclose(foundation_lib);
                    }
                    libc::dlclose(objc_lib);
                }
                loaded
            }
        }

        unsafe fn msg0_ptr(&self, obj: *mut c_void, sel: &CStr) -> *mut c_void {
            unsafe {
                let f: unsafe extern "C" fn(*mut c_void, *mut c_void) -> *mut c_void =
                    std::mem::transmute(self.objc_msg_send);
                f(obj, (self.sel_register_name)(sel.as_ptr()))
            }
        }

        unsafe fn msg0_void(&self, obj: *mut c_void, sel: &CStr) {
            unsafe {
                let f: unsafe extern "C" fn(*mut c_void, *mut c_void) =
                    std::mem::transmute(self.objc_msg_send);
                f(obj, (self.sel_register_name)(sel.as_ptr()));
            }
        }

        unsafe fn msg0_bool(&self, obj: *mut c_void, sel: &CStr) -> bool {
            unsafe {
                let f: unsafe extern "C" fn(*mut c_void, *mut c_void) -> i8 =
                    std::mem::transmute(self.objc_msg_send);
                f(obj, (self.sel_register_name)(sel.as_ptr())) != 0
            }
        }

        unsafe fn msg0_isize(&self, obj: *mut c_void, sel: &CStr) -> isize {
            unsafe {
                let f: unsafe extern "C" fn(*mut c_void, *mut c_void) -> isize =
                    std::mem::transmute(self.objc_msg_send);
                f(obj, (self.sel_register_name)(sel.as_ptr()))
            }
        }

        unsafe fn read_power_profile(&self) -> PowerProfileState {
            unsafe {
                let cls = (self.objc_get_class)(c"NSProcessInfo".as_ptr());
                if cls.is_null() {
                    return PowerProfileState::default();
                }
                let info = self.msg0_ptr(cls, c"processInfo");
                if info.is_null() {
                    return PowerProfileState::default();
                }
                let low_power = self.msg0_bool(info, c"isLowPowerModeEnabled");
                let thermal = self.msg0_isize(info, c"thermalState").clamp(0, 3) as u8;
                PowerProfileState::from_macos_state(low_power, thermal)
            }
        }

        unsafe fn touch_id_available(&self) -> bool {
            unsafe {
                let cls = (self.objc_get_class)(c"LAContext".as_ptr());
                if cls.is_null() {
                    return false;
                }
                let alloc = self.msg0_ptr(cls, c"alloc");
                let ctx = self.msg0_ptr(alloc, c"init");
                if ctx.is_null() {
                    return false;
                }
                let can_eval: unsafe extern "C" fn(
                    *mut c_void,
                    *mut c_void,
                    isize,
                    *mut *mut c_void,
                ) -> i8 = std::mem::transmute(self.objc_msg_send);
                let mut err: *mut c_void = ptr::null_mut();
                let ok = can_eval(
                    ctx,
                    (self.sel_register_name)(c"canEvaluatePolicy:error:".as_ptr()),
                    LA_POLICY_BIOMETRICS,
                    &mut err,
                ) != 0;
                self.msg0_void(ctx, c"release");
                ok
            }
        }
    }

    // Objective-C block ABI for `LAContext evaluatePolicy:localizedReason:reply:`.
    #[repr(C)]
    struct BlockDescriptor {
        reserved: libc::c_ulong,
        size: libc::c_ulong,
        copy_helper: extern "C" fn(*mut c_void, *const c_void),
        dispose_helper: extern "C" fn(*mut c_void),
    }

    #[repr(C)]
    struct TouchIdReplyBlock {
        isa: *const c_void,
        flags: i32,
        reserved: i32,
        invoke: extern "C" fn(*mut TouchIdReplyBlock, i8, *mut c_void),
        descriptor: *const BlockDescriptor,
        state: *const TouchIdReplyState,
    }

    /// Single-owner synchronized slot for an active `LAContext`.
    ///
    /// Both `touch_id_cancel` and `touch_id_block_invoke` take the raw pointer
    /// out of `active_la_context` via `Option::take()` under the mutex,
    /// guaranteeing at most one release (and never `invalidate` after `release`).
    struct LaContextHandle {
        active_la_context: Mutex<Option<*mut c_void>>,
    }

    // SAFETY: `LAContext` supports cross-thread `invalidate`/`release`, and all
    // accesses to the stored pointer are serialized via `active_la_context`.
    unsafe impl Send for LaContextHandle {}
    unsafe impl Sync for LaContextHandle {}

    impl LaContextHandle {
        fn new(ctx: *mut c_void) -> Self {
            Self {
                active_la_context: Mutex::new(Some(ctx)),
            }
        }

        fn release_once(&self) {
            let ctx = self.active_la_context.lock().unwrap().take();
            if let Some(ctx) = ctx
                && let Some(objc) = ObjCApi::load()
            {
                unsafe {
                    objc.msg0_void(ctx, c"release");
                }
            }
        }

        fn cancel_and_release_once(&self) {
            let ctx = self.active_la_context.lock().unwrap().take();
            if let Some(ctx) = ctx
                && let Some(objc) = ObjCApi::load()
            {
                unsafe {
                    objc.msg0_void(ctx, c"invalidate");
                    objc.msg0_void(ctx, c"release");
                }
            }
        }
    }

    impl Drop for LaContextHandle {
        fn drop(&mut self) {
            self.release_once();
        }
    }

    struct TouchIdReplyState {
        request_id: u64,
        la_context: Arc<LaContextHandle>,
        active_contexts: Arc<Mutex<HashMap<u64, Arc<LaContextHandle>>>>,
        callback: Mutex<Option<Box<dyn FnOnce(TouchIdResult) + Send>>>,
    }

    extern "C" fn touch_id_block_copy(dst: *mut c_void, src: *const c_void) {
        unsafe {
            let s = &*(src as *const TouchIdReplyBlock);
            let d = &mut *(dst as *mut TouchIdReplyBlock);
            if !s.state.is_null() {
                Arc::increment_strong_count(s.state);
            }
            d.state = s.state;
        }
    }

    extern "C" fn touch_id_block_dispose(blk: *mut c_void) {
        unsafe {
            let b = &*(blk as *const TouchIdReplyBlock);
            if !b.state.is_null() {
                Arc::decrement_strong_count(b.state);
            }
        }
    }

    extern "C" fn touch_id_block_invoke(
        blk: *mut TouchIdReplyBlock,
        success: i8,
        error_obj: *mut c_void,
    ) {
        unsafe {
            let state = &*(*blk).state;
            {
                let mut active = state.active_contexts.lock().unwrap();
                if active
                    .get(&state.request_id)
                    .is_some_and(|cur| Arc::ptr_eq(cur, &state.la_context))
                {
                    active.remove(&state.request_id);
                }
            }
            state.la_context.release_once();
            if let Some(cb) = state.callback.lock().unwrap().take() {
                let status = if success != 0 {
                    TouchIdStatus::Match
                } else if !error_obj.is_null() {
                    // LAError codes: -1 AuthFailed, -2 UserCancel, -4 SystemCancel, -9 AppCancel
                    let code = ObjCApi::load()
                        .map(|o| o.msg0_isize(error_obj, c"code"))
                        .unwrap_or(-1);
                    match code {
                        -2 | -4 | -9 => TouchIdStatus::Cancelled,
                        -1 => TouchIdStatus::NoMatch,
                        _ => TouchIdStatus::Error,
                    }
                } else {
                    TouchIdStatus::NoMatch
                };
                cb(TouchIdResult {
                    request_id: state.request_id,
                    status,
                    detail: String::new(),
                });
            }
        }
    }

    static TOUCH_ID_BLOCK_DESC: BlockDescriptor = BlockDescriptor {
        reserved: 0,
        size: std::mem::size_of::<TouchIdReplyBlock>() as libc::c_ulong,
        copy_helper: touch_id_block_copy,
        dispose_helper: touch_id_block_dispose,
    };

    fn read_power_supply_snapshot(cf: &CfApi, iokit: &IoKitApi) -> PowerSupplySnapshot {
        let mut snap = PowerSupplySnapshot::default();
        unsafe {
            // 1. IOPS summary (AC online, basic charging state, capacity).
            let blob = (iokit.iops_copy_power_sources_info)();
            if !blob.is_null() {
                let list = (iokit.iops_copy_power_sources_list)(blob);
                if !list.is_null() {
                    let count = (cf.cf_array_get_count)(list);
                    for i in 0..count {
                        let ps = (cf.cf_array_get_value_at_index)(list, i);
                        let desc = (iokit.iops_get_power_source_description)(blob, ps);
                        if desc.is_null() {
                            continue;
                        }
                        if let Some(src) = cf.dict_get_string(desc, c"Power Source State") {
                            snap.ac_online = src == "AC Power";
                        }
                        if let Some(present) = cf.dict_get_bool(desc, c"Is Present") {
                            snap.bat_present = present;
                        }
                        if let Some(cap) = cf.dict_get_i64(desc, c"Current Capacity") {
                            snap.capacity = cap.clamp(0, 100) as u8;
                        }
                        if let Some(charged) = cf.dict_get_bool(desc, c"Is Charged")
                            && charged
                        {
                            snap.status = BatteryStatus::Full;
                        } else if let Some(charging) = cf.dict_get_bool(desc, c"Is Charging") {
                            snap.status = if charging {
                                BatteryStatus::Charging
                            } else if snap.ac_online {
                                BatteryStatus::NotCharging
                            } else {
                                BatteryStatus::Discharging
                            };
                        }
                    }
                    (cf.cf_release)(list);
                }
                (cf.cf_release)(blob);
            }

            // 2. Detailed AppleSmartBattery IORegistry properties.
            let matching = (iokit.io_service_matching)(c"AppleSmartBattery".as_ptr());
            if !matching.is_null() {
                let svc = (iokit.io_service_get_matching_service)(K_IO_MASTER_PORT_DEFAULT, matching);
                if svc != 0 {
                    let mut props: CFDictionaryRef = ptr::null();
                    if (iokit.io_registry_entry_create_cf_properties)(
                        svc,
                        &mut props,
                        ptr::null(),
                        0,
                    ) == 0
                        && !props.is_null()
                    {
                        if let Some(v) = cf.dict_get_bool(props, c"ExternalConnected") {
                            snap.ac_online = v;
                        }
                        if let Some(v) = cf.dict_get_bool(props, c"BatteryInstalled") {
                            snap.bat_present = v;
                        }
                        if let Some(mv) = cf.dict_get_i64(props, c"Voltage") {
                            snap.voltage_uv = (mv.max(0) as u32).saturating_mul(1000);
                        }
                        if let Some(ma) = cf.dict_get_i64(props, c"InstantAmperage")
                            .or_else(|| cf.dict_get_i64(props, c"Amperage"))
                        {
                            snap.current_ua = (ma as i32).saturating_mul(1000);
                        }
                        let v_mv = (snap.voltage_uv / 1000) as u64;
                        let i_ma = (snap.current_ua / 1000).unsigned_abs() as u64;
                        snap.power_uw = (v_mv.saturating_mul(i_ma)).min(u32::MAX as u64) as u32;
                        if let Some(mah) = cf.dict_get_i64(props, c"AppleRawCurrentCapacity")
                            .or_else(|| cf.dict_get_i64(props, c"CurrentCapacity"))
                        {
                            snap.charge_now_uah = (mah.max(0) as u32).saturating_mul(1000);
                        }
                        if let Some(mah) = cf.dict_get_i64(props, c"AppleRawMaxCapacity")
                            .or_else(|| cf.dict_get_i64(props, c"MaxCapacity"))
                        {
                            snap.charge_full_uah = (mah.max(0) as u32).saturating_mul(1000);
                        }
                        if let Some(mah) = cf.dict_get_i64(props, c"DesignCapacity") {
                            snap.charge_full_design_uah = (mah.max(0) as u32).saturating_mul(1000);
                        }
                        if let Some(cycles) = cf.dict_get_i64(props, c"CycleCount") {
                            snap.cycle_count = cycles.max(0) as u32;
                        }
                        if let Some(temp_dk) = cf.dict_get_i64(props, c"Temperature") {
                            // AppleSmartBattery reports Temperature in 0.01 K (e.g. 29815 = 25.0 C).
                            snap.temp_deci_c = ((temp_dk - 27315) / 10) as i32;
                        }
                        if let Some(m) = cf.dict_get_string(props, c"Manufacturer") {
                            snap.manufacturer = m;
                        }
                        if let Some(m) = cf.dict_get_string(props, c"DeviceName") {
                            snap.model = m;
                        }
                        (cf.cf_release)(props);
                    }
                    (iokit.io_object_release)(svc);
                }
            }
        }
        snap
    }

    fn read_lid_state(cf: &CfApi, iokit: &IoKitApi) -> LidState {
        unsafe {
            let matching = (iokit.io_service_matching)(c"IOPMrootDomain".as_ptr());
            if matching.is_null() {
                return LidState::default();
            }
            let svc = (iokit.io_service_get_matching_service)(K_IO_MASTER_PORT_DEFAULT, matching);
            if svc == 0 {
                return LidState::default();
            }
            let key = cf.make_str(c"AppleClamshellState");
            let mut closed = false;
            if !key.is_null() {
                let prop = (iokit.io_registry_entry_create_cf_property)(svc, key, ptr::null(), 0);
                (cf.cf_release)(key);
                if !prop.is_null() {
                    if (cf.cf_get_type_id)(prop) == (cf.cf_boolean_get_type_id)() {
                        closed = (cf.cf_boolean_get_value)(prop) != 0;
                    }
                    (cf.cf_release)(prop);
                }
            }
            (iokit.io_object_release)(svc);
            LidState { closed }
        }
    }

    struct ObserverCtx {
        sink: Arc<dyn Fn(HwBridgeEvent) + Send + Sync>,
        last_lid: Mutex<Option<bool>>,
        root_power_conn: Mutex<IoConnectT>,
    }

    extern "C" fn on_power_source_change(ctx: *mut c_void) {
        unsafe {
            let obs = &*(ctx as *const ObserverCtx);
            if let (Some(cf), Some(iokit)) = (CfApi::load(), IoKitApi::load()) {
                let snap = read_power_supply_snapshot(cf, iokit);
                (obs.sink)(HwBridgeEvent::PowerSupplyChanged(snap));
            }
        }
    }

    extern "C" fn on_brightness_change(_display_id: *mut c_void, ctx: *mut c_void) {
        unsafe {
            let obs = &*(ctx as *const ObserverCtx);
            if let Some(ds) = DisplayServicesApi::load() {
                (obs.sink)(HwBridgeEvent::BacklightChanged(ds.read_state()));
            }
        }
    }

    extern "C" fn on_root_domain_interest(
        ctx: *mut c_void,
        _service: IoServiceT,
        _message_type: u32,
        _message_arg: *mut c_void,
    ) {
        unsafe {
            let obs = &*(ctx as *const ObserverCtx);
            if let (Some(cf), Some(iokit)) = (CfApi::load(), IoKitApi::load()) {
                let lid = read_lid_state(cf, iokit);
                let mut prev = obs.last_lid.lock().unwrap();
                if *prev != Some(lid.closed) {
                    *prev = Some(lid.closed);
                    (obs.sink)(HwBridgeEvent::LidChanged(lid));
                }
            }
        }
    }

    extern "C" fn on_system_power(
        ctx: *mut c_void,
        _service: IoServiceT,
        message_type: u32,
        message_arg: *mut c_void,
    ) {
        unsafe {
            let obs = &*(ctx as *const ObserverCtx);
            match message_type {
                K_IO_MESSAGE_CAN_SYSTEM_SLEEP => {
                    let conn = *obs.root_power_conn.lock().unwrap();
                    if let Some(iokit) = IoKitApi::load() {
                        (iokit.io_allow_power_change)(conn, message_arg as isize);
                    }
                }
                K_IO_MESSAGE_SYSTEM_WILL_SLEEP => {
                    (obs.sink)(HwBridgeEvent::SystemSleep(SystemSleepEvent {
                        preparing: true,
                    }));
                    let conn = *obs.root_power_conn.lock().unwrap();
                    if let Some(iokit) = IoKitApi::load() {
                        (iokit.io_allow_power_change)(conn, message_arg as isize);
                    }
                }
                K_IO_MESSAGE_SYSTEM_HAS_POWERED_ON => {
                    (obs.sink)(HwBridgeEvent::SystemSleep(SystemSleepEvent {
                        preparing: false,
                    }));
                }
                _ => {}
            }
        }
    }

    extern "C" fn on_process_info_notification(
        _center: CFNotificationCenterRef,
        ctx: *mut c_void,
        _name: CFStringRef,
        _object: *const c_void,
        _user_info: CFDictionaryRef,
    ) {
        unsafe {
            let obs = &*(ctx as *const ObserverCtx);
            if let Some(objc) = ObjCApi::load() {
                let state = objc.read_power_profile();
                (obs.sink)(HwBridgeEvent::PowerProfileChanged(state));
            }
        }
    }

    /// Production macOS event-driven hardware services backend.
    pub struct MacOsHwBackend {
        active_touch_id: Arc<Mutex<HashMap<u64, Arc<LaContextHandle>>>>,
        observers_started: AtomicBool,
    }

    impl Default for MacOsHwBackend {
        fn default() -> Self {
            Self::new()
        }
    }

    impl MacOsHwBackend {
        pub fn new() -> Self {
            Self {
                active_touch_id: Arc::new(Mutex::new(HashMap::new())),
                observers_started: AtomicBool::new(false),
            }
        }
    }

    impl HwBridgeBackend for MacOsHwBackend {
        fn snapshot(&self) -> HwSnapshot {
            let (power_supply, lid) = match (CfApi::load(), IoKitApi::load()) {
                (Some(cf), Some(iokit)) => (
                    read_power_supply_snapshot(cf, iokit),
                    read_lid_state(cf, iokit),
                ),
                _ => (PowerSupplySnapshot::default(), LidState::default()),
            };
            let backlight = DisplayServicesApi::load()
                .map(|ds| ds.read_state())
                .unwrap_or_default();
            let (power_profile, touch_id) = match ObjCApi::load() {
                Some(objc) => unsafe {
                    (
                        objc.read_power_profile(),
                        TouchIdAvailability {
                            available: objc.touch_id_available(),
                            biometry_name: "Apple Touch ID".to_string(),
                        },
                    )
                },
                None => (PowerProfileState::default(), TouchIdAvailability::default()),
            };
            HwSnapshot {
                power_supply,
                backlight,
                lid,
                power_profile,
                touch_id,
            }
        }

        fn set_backlight(&self, brightness: u32) -> Result<BacklightState, i32> {
            let ds = DisplayServicesApi::load().ok_or(-libc::ENOSYS)?;
            ds.write_brightness(brightness)
        }

        fn set_power_profile(&self, profile: PowerProfile) -> Result<PowerProfileState, i32> {
            let flag = match profile {
                PowerProfile::PowerSaver => "1",
                PowerProfile::Balanced | PowerProfile::Performance => "0",
            };
            let status = Command::new("/usr/bin/pmset")
                .args(["-a", "lowpowermode", flag])
                .status()
                .map_err(|_| -libc::EIO)?;
            if !status.success() {
                return Err(-libc::EACCES);
            }
            Ok(ObjCApi::load()
                .map(|o| unsafe { o.read_power_profile() })
                .unwrap_or_else(|| {
                    PowerProfileState::from_macos_state(profile == PowerProfile::PowerSaver, 0)
                }))
        }

        fn touch_id_verify(
            &self,
            req: TouchIdRequest,
            on_result: Box<dyn FnOnce(TouchIdResult) + Send>,
        ) -> Result<(), i32> {
            let Some(objc) = ObjCApi::load() else {
                on_result(TouchIdResult {
                    request_id: req.request_id,
                    status: TouchIdStatus::Unavailable,
                    detail: "LocalAuthentication unavailable".to_string(),
                });
                return Ok(());
            };
            let Some(cf) = CfApi::load() else {
                return Err(-libc::ENOSYS);
            };
            if objc.ns_concrete_stack_block.is_null() {
                return Err(-libc::ENOSYS);
            }
            unsafe {
                let cls = (objc.objc_get_class)(c"LAContext".as_ptr());
                if cls.is_null() {
                    on_result(TouchIdResult {
                        request_id: req.request_id,
                        status: TouchIdStatus::Unavailable,
                        detail: "LAContext class missing".to_string(),
                    });
                    return Ok(());
                }
                let alloc = objc.msg0_ptr(cls, c"alloc");
                let ctx = objc.msg0_ptr(alloc, c"init");
                if ctx.is_null() {
                    return Err(-libc::ENOMEM);
                }

                let reason_c = CString::new(req.reason.as_str())
                    .unwrap_or_else(|_| CString::new("Authenticate with Touch ID").unwrap());
                let cf_reason = cf.make_str(&reason_c);
                if cf_reason.is_null() {
                    objc.msg0_void(ctx, c"release");
                    return Err(-libc::ENOMEM);
                }

                // Retain a dedicated reference for `LaContextHandle` before
                // starting evaluation so `ctx` stays alive across `eval` even
                // if `touch_id_cancel` or `touch_id_block_invoke` runs
                // concurrently and releases the handle's reference.
                let retained_ctx = objc.msg0_ptr(ctx, c"retain");
                let la_handle = Arc::new(LaContextHandle::new(retained_ctx));
                let prev = self
                    .active_touch_id
                    .lock()
                    .unwrap()
                    .insert(req.request_id, Arc::clone(&la_handle));
                if let Some(prev) = prev {
                    prev.cancel_and_release_once();
                }

                let state = Arc::new(TouchIdReplyState {
                    request_id: req.request_id,
                    la_context: la_handle,
                    active_contexts: Arc::clone(&self.active_touch_id),
                    callback: Mutex::new(Some(on_result)),
                });
                let state_ptr = Arc::into_raw(state);
                let mut block = TouchIdReplyBlock {
                    isa: objc.ns_concrete_stack_block,
                    flags: BLOCK_HAS_COPY_DISPOSE,
                    reserved: 0,
                    invoke: touch_id_block_invoke,
                    descriptor: &TOUCH_ID_BLOCK_DESC,
                    state: state_ptr,
                };

                let eval: unsafe extern "C" fn(
                    *mut c_void,
                    *mut c_void,
                    isize,
                    CFStringRef,
                    *mut TouchIdReplyBlock,
                ) = std::mem::transmute(objc.objc_msg_send);
                eval(
                    ctx,
                    (objc.sel_register_name)(c"evaluatePolicy:localizedReason:reply:".as_ptr()),
                    LA_POLICY_BIOMETRICS,
                    cf_reason,
                    &mut block,
                );
                // Drop stack reference; any heap copy made by LAContext holds its own Arc ref.
                Arc::decrement_strong_count(state_ptr);
                (cf.cf_release)(cf_reason);
                // Release this scope's local +1 reference from `alloc`/`init`.
                objc.msg0_void(ctx, c"release");
            }
            Ok(())
        }

        fn touch_id_cancel(&self, request_id: u64) -> Result<(), i32> {
            let handle = self.active_touch_id.lock().unwrap().remove(&request_id);
            if let Some(handle) = handle {
                handle.cancel_and_release_once();
            }
            Ok(())
        }

        fn start_observers(
            &self,
            sink: Arc<dyn Fn(HwBridgeEvent) + Send + Sync>,
        ) -> Result<(), i32> {
            if self.observers_started.swap(true, Ordering::SeqCst) {
                return Ok(());
            }
            let _ = thread::Builder::new()
                .name("wc-macos-hw-obs".to_string())
                .spawn(move || {
                    let (Some(cf), Some(iokit)) = (CfApi::load(), IoKitApi::load()) else {
                        return;
                    };
                    let ctx = Box::leak(Box::new(ObserverCtx {
                        sink,
                        last_lid: Mutex::new(None),
                        root_power_conn: Mutex::new(0),
                    }));
                    let ctx_ptr: *mut c_void = (ctx as *mut ObserverCtx).cast();

                    unsafe {
                        let rl = (cf.cf_run_loop_get_current)();

                        // 1. IOPS power supply observer (0 Hz).
                        let ps_src = (iokit.iops_notification_create_run_loop_source)(
                            on_power_source_change,
                            ctx_ptr,
                        );
                        if !ps_src.is_null() {
                            (cf.cf_run_loop_add_source)(rl, ps_src, cf.k_cf_run_loop_default_mode);
                        }

                        // 2. DisplayServices brightness change observer (0 Hz).
                        if let Some(ds) = DisplayServicesApi::load()
                            && let Some(reg) = ds.register_notifications
                        {
                            let disp = (ds.cg_main_display_id)();
                            let _ = reg(disp, disp, on_brightness_change, ctx_ptr);
                        }

                        // 3. IOPMrootDomain clamshell lid interest notification (0 Hz).
                        let notify_port =
                            (iokit.io_notification_port_create)(K_IO_MASTER_PORT_DEFAULT);
                        if !notify_port.is_null() {
                            let port_src =
                                (iokit.io_notification_port_get_run_loop_source)(notify_port);
                            if !port_src.is_null() {
                                (cf.cf_run_loop_add_source)(
                                    rl,
                                    port_src,
                                    cf.k_cf_run_loop_default_mode,
                                );
                            }
                            let matching =
                                (iokit.io_service_matching)(c"IOPMrootDomain".as_ptr());
                            if !matching.is_null() {
                                let svc = (iokit.io_service_get_matching_service)(
                                    K_IO_MASTER_PORT_DEFAULT,
                                    matching,
                                );
                                if svc != 0 {
                                    let mut notif: IoObjectT = 0;
                                    let _ = (iokit.io_service_add_interest_notification)(
                                        notify_port,
                                        svc,
                                        c"IOGeneralInterest".as_ptr(),
                                        on_root_domain_interest,
                                        ctx_ptr,
                                        &mut notif,
                                    );
                                    (iokit.io_object_release)(svc);
                                }
                            }
                        }

                        // 4. IORegisterForSystemPower sleep/wake observer (0 Hz).
                        let mut sleep_port: IONotificationPortRef = ptr::null_mut();
                        let mut sleep_notifier: IoObjectT = 0;
                        let root_conn = (iokit.io_register_for_system_power)(
                            ctx_ptr,
                            &mut sleep_port,
                            on_system_power,
                            &mut sleep_notifier,
                        );
                        if root_conn != 0 && !sleep_port.is_null() {
                            *ctx.root_power_conn.lock().unwrap() = root_conn;
                            let sleep_src =
                                (iokit.io_notification_port_get_run_loop_source)(sleep_port);
                            if !sleep_src.is_null() {
                                (cf.cf_run_loop_add_source)(
                                    rl,
                                    sleep_src,
                                    cf.k_cf_run_loop_default_mode,
                                );
                            }
                        }

                        // 5. NSProcessInfo Low Power Mode & Thermal State notifications (0 Hz).
                        let center = (cf.cf_notification_center_get_local)();
                        if !center.is_null() {
                            for name in [
                                c"NSProcessInfoPowerStateDidChangeNotification",
                                c"NSProcessInfoThermalStateDidChangeNotification",
                            ] {
                                let cf_name = cf.make_str(name);
                                if !cf_name.is_null() {
                                    (cf.cf_notification_center_add_observer)(
                                        center,
                                        ctx_ptr,
                                        on_process_info_notification,
                                        cf_name,
                                        ptr::null(),
                                        2, // CFNotificationSuspensionBehaviorCoalesce
                                    );
                                    (cf.cf_release)(cf_name);
                                }
                            }
                        }

                        // Block indefinitely in CFRunLoop (0% idle CPU).
                        (cf.cf_run_loop_run)();
                    }
                });
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_sock_path(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("wc-hw-bridge-{tag}-{}-{nanos}.sock", std::process::id()))
    }

    #[test]
    fn hw_bridge_wire_codec_roundtrips_all_frames() {
        let snap = HwSnapshot {
            power_supply: PowerSupplySnapshot {
                ac_online: false,
                bat_present: true,
                status: BatteryStatus::Discharging,
                capacity: 74,
                voltage_uv: 11_850_000,
                current_ua: -1_250_000,
                power_uw: 14_812_500,
                charge_now_uah: 4_120_000,
                charge_full_uah: 5_560_000,
                charge_full_design_uah: 5_800_000,
                cycle_count: 142,
                temp_deci_c: 312,
                manufacturer: "Apple".to_string(),
                model: "bq20z451".to_string(),
            },
            backlight: BacklightState {
                brightness: 640,
                max_brightness: 1000,
                can_change: true,
            },
            lid: LidState { closed: true },
            power_profile: PowerProfileState::from_macos_state(true, 2),
            touch_id: TouchIdAvailability {
                available: true,
                biometry_name: "Apple Touch ID".to_string(),
            },
        };

        let frames = vec![
            HwBridgeFrame::Request {
                seq: 1,
                req: HwBridgeRequest::GetSnapshot,
            },
            HwBridgeFrame::Request {
                seq: 2,
                req: HwBridgeRequest::SetBacklight { brightness: 500 },
            },
            HwBridgeFrame::Request {
                seq: 3,
                req: HwBridgeRequest::SetPowerProfile {
                    profile: PowerProfile::PowerSaver,
                },
            },
            HwBridgeFrame::Request {
                seq: 4,
                req: HwBridgeRequest::TouchIdVerify(TouchIdRequest {
                    request_id: 99,
                    reason: "Unlock screen".to_string(),
                }),
            },
            HwBridgeFrame::Request {
                seq: 5,
                req: HwBridgeRequest::TouchIdCancel { request_id: 99 },
            },
            HwBridgeFrame::Response {
                seq: 1,
                resp: HwBridgeResponse::Snapshot(snap.clone()),
            },
            HwBridgeFrame::Response {
                seq: 2,
                resp: HwBridgeResponse::Error(-libc::EOPNOTSUPP),
            },
            HwBridgeFrame::Event(HwBridgeEvent::PowerSupplyChanged(snap.power_supply.clone())),
            HwBridgeFrame::Event(HwBridgeEvent::BacklightChanged(snap.backlight)),
            HwBridgeFrame::Event(HwBridgeEvent::LidChanged(snap.lid)),
            HwBridgeFrame::Event(HwBridgeEvent::SystemSleep(SystemSleepEvent {
                preparing: true,
            })),
            HwBridgeFrame::Event(HwBridgeEvent::PowerProfileChanged(snap.power_profile)),
            HwBridgeFrame::Event(HwBridgeEvent::TouchIdResult(TouchIdResult {
                request_id: 99,
                status: TouchIdStatus::Match,
                detail: "ok".to_string(),
            })),
        ];

        for frame in frames {
            let wire = frame.encode();
            let decoded = HwBridgeFrame::decode(&wire).unwrap();
            assert_eq!(decoded, frame);
        }
    }

    #[test]
    fn hw_bridge_server_socket_0600_and_event_driven_roundtrip() {
        let initial = HwSnapshot {
            power_supply: PowerSupplySnapshot {
                ac_online: true,
                bat_present: true,
                status: BatteryStatus::Charging,
                capacity: 85,
                ..PowerSupplySnapshot::default()
            },
            backlight: BacklightState {
                brightness: 500,
                max_brightness: 1000,
                can_change: true,
            },
            lid: LidState { closed: false },
            power_profile: PowerProfileState::default(),
            touch_id: TouchIdAvailability {
                available: true,
                biometry_name: "Apple Touch ID".to_string(),
            },
        };
        let backend = Arc::new(MockHwBackend::new(initial.clone()));
        let sock = temp_sock_path("roundtrip");
        let mut server = HwBridgeServer::start(&sock, backend.clone()).unwrap();

        // Socket permissions must be 0600.
        let mode = std::fs::metadata(&sock).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        let mut client = HwBridgeClient::connect(&sock).unwrap();
        client.subscribe_events().unwrap();

        // Initial snapshot matches.
        assert_eq!(client.get_snapshot().unwrap(), initial);

        // Set backlight & receive push event.
        let bl = client.set_backlight(750).unwrap();
        assert_eq!(bl.brightness, 750);

        // Set power profile -> PowerSaver.
        let prof = client.set_power_profile(PowerProfile::PowerSaver).unwrap();
        assert_eq!(prof.active_profile, PowerProfile::PowerSaver);
        assert!(prof.low_power_mode);

        // Emit unsolicited lid & sleep events from backend.
        backend.emit_event(HwBridgeEvent::LidChanged(LidState { closed: true }));
        backend.emit_event(HwBridgeEvent::SystemSleep(SystemSleepEvent {
            preparing: true,
        }));

        // Async Touch ID verify + manual completion.
        let ack = client
            .request(&HwBridgeRequest::TouchIdVerify(TouchIdRequest {
                request_id: 42,
                reason: "sudo authentication".to_string(),
            }))
            .unwrap();
        assert_eq!(ack, HwBridgeResponse::Ack);
        assert!(backend.complete_touch_id(42, TouchIdStatus::Match, "matched"));

        // Drain all buffered + incoming events until we see the TouchIdResult.
        let mut seen_lid = false;
        let mut seen_sleep = false;
        let mut seen_touch_id = false;
        for _ in 0..16 {
            let evt = if let Some(e) = client.pop_event() {
                e
            } else {
                match client.recv_frame().unwrap() {
                    HwBridgeFrame::Event(e) => e,
                    _ => continue,
                }
            };
            match evt {
                HwBridgeEvent::LidChanged(LidState { closed: true }) => seen_lid = true,
                HwBridgeEvent::SystemSleep(SystemSleepEvent { preparing: true }) => {
                    seen_sleep = true
                }
                HwBridgeEvent::TouchIdResult(TouchIdResult {
                    request_id: 42,
                    status: TouchIdStatus::Match,
                    ..
                }) => {
                    seen_touch_id = true;
                    break;
                }
                _ => {}
            }
        }
        assert!(seen_lid, "expected LidChanged event");
        assert!(seen_sleep, "expected SystemSleep event");
        assert!(seen_touch_id, "expected TouchIdResult event");

        // Touch ID cancel invalidates pending request.
        let ack = client
            .request(&HwBridgeRequest::TouchIdVerify(TouchIdRequest {
                request_id: 43,
                reason: "cancel test".to_string(),
            }))
            .unwrap();
        assert_eq!(ack, HwBridgeResponse::Ack);
        assert_eq!(backend.pending_touch_id_count(), 1);
        let ack = client
            .request(&HwBridgeRequest::TouchIdCancel { request_id: 43 })
            .unwrap();
        assert_eq!(ack, HwBridgeResponse::Ack);
        assert_eq!(backend.pending_touch_id_count(), 0);

        let evt = if let Some(e) = client.pop_event() {
            e
        } else {
            match client.recv_frame().unwrap() {
                HwBridgeFrame::Event(e) => e,
                other => panic!("expected event, got {other:?}"),
            }
        };
        assert_eq!(
            evt,
            HwBridgeEvent::TouchIdResult(TouchIdResult {
                request_id: 43,
                status: TouchIdStatus::Cancelled,
                detail: "cancelled".to_string(),
            })
        );

        server.shutdown();
    }
}
