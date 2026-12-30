#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]
#![deny(unsafe_op_in_unsafe_fn)]
#![deny(clippy::undocumented_unsafe_blocks)]
#![cfg(unix)]
pub mod coordinator;
pub mod darwin_exec;
pub mod host_darwin;
pub mod ipc;
pub use coordinator::spawner;
pub mod worker;
