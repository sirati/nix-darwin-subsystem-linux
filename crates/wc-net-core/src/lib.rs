#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]
#![forbid(unsafe_code)]
pub mod icmp;
pub mod model;
pub mod netlink;
pub mod protocol;
pub mod sandbox_policy;
pub mod vswitch;
pub use model::*;
/// Linux errno, independent of the broker's OS.
pub type Result<T> = std::result::Result<T, i32>;
