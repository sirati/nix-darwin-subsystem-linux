#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]
//! Native Rust container engine for Hyper Linux (`hl`).
//!
//! Moves Linux kernel simulation (seccomp-BPF, cgroupfs v2, namespaces,
//! container process table / subreaper / `/proc`, cross-box `eventfd` for
//! PipeWire and D-Bus, and Android Binder for Lepton) out of C into Rust.
//!
//! Security model: OS user identity (`getpeereid` / `SO_PEERCRED`) and `0600`
//! Unix domain sockets only; no cryptography.
#![cfg(unix)]

pub mod android_lmkd;
pub mod android_logdw;
pub mod binder;
pub mod binfmt;
pub mod cgroup;
pub mod client;
pub mod daemon;
pub mod drm;
pub mod evdev;
pub mod eventfd;
pub mod fuse;
pub mod fuse_manager;
pub mod host_exec;

// Internal crate-root re-exports so `hypercage-fuse` (included via `#[path]`
// inside `fuse::engine` with zero duplication) resolves its `crate::*` paths.
#[doc(hidden)]
pub use fuse::engine::{
    FuseError, FuseResult, PassthroughTable, UnixAncillaryTransport, abi, cache, errno,
    passthrough, transport,
};
pub mod hw_bluetooth;
pub mod hw_bridge;
pub mod hw_brightness;
pub mod hw_camera;
pub mod hw_dictation;
pub mod hw_display;
pub mod hw_fingerprint;
pub mod hw_keyring;
pub mod hw_locale_timedate;
pub mod hw_location;
pub mod hw_print;
pub mod hw_sidecar;
pub mod hw_udisks;
pub mod hw_wifi;
pub mod kms_presenter;
pub mod linux_to_mac_apps;
pub mod macos_apps;
pub mod net;
pub mod ns;
pub mod protocol;
pub mod route;
pub mod seccomp;
pub mod uevent;
