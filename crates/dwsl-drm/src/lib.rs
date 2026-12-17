#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used, clippy::panic))]
//! HyperLinux virtual DRM, KMS and buffer exchange.
#![cfg(unix)]
pub mod cuse;
pub mod drm;
pub mod kms;
pub mod native_prime;
pub mod relay_api;
pub mod token_wire;
#[cfg(target_os = "linux")]
pub mod token;
#[cfg(all(test, target_os = "linux"))]
mod relay;

// Callers validate the enclosing record length before reading fixed-width fields.
fn field<const N: usize>(record: &[u8], offset: usize) -> [u8; N] {
    let mut bytes = [0; N];
    bytes.copy_from_slice(&record[offset..offset + N]);
    bytes
}
