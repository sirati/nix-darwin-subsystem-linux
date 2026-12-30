#![forbid(unsafe_code)]

//! Pure-safe (`#![forbid(unsafe_code)]`) Android Binder, `/dev/ashmem`, and
//! DRM/KMS/PRIME device state machines for HyperCage and HyperLinux.
//!
//! All raw OS/Mach calls (anonymous shm/memfd allocation, wake pipes, macOS
//! `IOSurface` lookups) stay confined inside Tier 1 `hypercage-sys`.

pub mod ashmem;
pub mod binder;
pub mod drm;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

pub use ashmem::{
    AshmemPin, AshmemRegion, ASHMEM_GET_NAME, ASHMEM_GET_PIN_STATUS, ASHMEM_GET_PROT_MASK,
    ASHMEM_GET_SIZE, ASHMEM_IS_PINNED, ASHMEM_IS_UNPINNED, ASHMEM_NAME_LEN, ASHMEM_NOT_PURGED,
    ASHMEM_PIN, ASHMEM_PURGE_ALL_CACHES, ASHMEM_SET_NAME, ASHMEM_SET_PROT_MASK, ASHMEM_SET_SIZE,
    ASHMEM_UNPIN, ASHMEM_WAS_PURGED,
};
pub use binder::{
    BinderBroker, BinderClient, BinderNodeId, BinderRefCount, BinderReturnItem,
    BinderTransactionData, BinderVersion, BinderWriteRead, BC_ACQUIRE, BC_CLEAR_DEATH_NOTIFICATION,
    BC_DEAD_BINDER_DONE, BC_DECREFS, BC_ENTER_LOOPER, BC_EXIT_LOOPER, BC_FREE_BUFFER, BC_INCREFS,
    BC_REGISTER_LOOPER, BC_RELEASE, BC_REPLY, BC_REQUEST_DEATH_NOTIFICATION, BC_TRANSACTION,
    BINDER_CURRENT_PROTOCOL_VERSION, BINDER_SET_CONTEXT_MGR, BINDER_SET_CONTEXT_MGR_EXT,
    BINDER_SET_MAX_THREADS, BINDER_THREAD_EXIT, BINDER_VERSION, BINDER_WRITE_READ, BR_ACQUIRE,
    BR_DEAD_BINDER, BR_DEAD_REPLY, BR_DECREFS, BR_FAILED_REPLY, BR_INCREFS, BR_NOOP, BR_RELEASE,
    BR_REPLY, BR_SPAWN_LOOPER, BR_TRANSACTION, BR_TRANSACTION_COMPLETE, MAX_BINDER_CLIENTS,
    TF_ONE_WAY,
};
pub use drm::{
    prime_token_name_ok, prime_token_record_ok, register_prime_payload_with_wc_hl_prime,
    register_prime_with_wc_hl_prime, validate_sealed_memfd_token, DrmAtomicRequest, DrmCap, DrmConnectorInfo, DrmCrtcInfo,
    DrmDumbBuffer, DrmEncoderInfo, DrmFramebuffer, DrmModeInfo, DrmNodeKind, DrmNodeSession,
    DrmPlaneInfo, DrmPlaneType, DrmResources, DrmVersion, GemBacking, GemObject, KmsScanoutCommit,
    PrimeToken, SharedDrmState, DRM_CAP_ADDFB2_MODIFIERS, DRM_CAP_DUMB_BUFFER, DRM_CAP_PRIME,
    DRM_CAP_TIMESTAMP_MONOTONIC, DRM_CLIENT_CAP_ATOMIC, DRM_CLIENT_CAP_UNIVERSAL_PLANES,
    DRM_IOCTL_DROP_MASTER, DRM_IOCTL_GEM_CLOSE, DRM_IOCTL_GET_CAP, DRM_IOCTL_MODE_ADDFB2,
    DRM_IOCTL_MODE_ATOMIC, DRM_IOCTL_MODE_CREATE_DUMB, DRM_IOCTL_MODE_DESTROY_DUMB,
    DRM_IOCTL_MODE_GETCONNECTOR, DRM_IOCTL_MODE_GETCRTC, DRM_IOCTL_MODE_GETENCODER,
    DRM_IOCTL_MODE_GETPLANE, DRM_IOCTL_MODE_GETPLANERESOURCES, DRM_IOCTL_MODE_GETRESOURCES,
    DRM_IOCTL_MODE_MAP_DUMB, DRM_IOCTL_MODE_RMFB, DRM_IOCTL_PRIME_FD_TO_HANDLE,
    DRM_IOCTL_PRIME_HANDLE_TO_FD, DRM_IOCTL_SET_CLIENT_CAP, DRM_IOCTL_SET_MASTER,
    DRM_IOCTL_VERSION, DRM_PRIME_CAP_EXPORT, DRM_PRIME_CAP_IMPORT, MAX_DRM_FBS, MAX_DRM_GEMS,
    MAX_PRIME_TOKEN_LEN,
    PRIME_TOKEN_FIXED_LEN, PRIME_TOKEN_MAGIC, PRIME_TOKEN_MAX_NAME, PRIME_TOKEN_SYNC_MAGIC,
    PRIME_TOKEN_SYNC_OFFSET, PRIME_TOKEN_VERSION_1, PRIME_TOKEN_VERSION_2,
    REQUIRED_MEMFD_TOKEN_SEALS,
};

/// Well-known Android/DRM device node paths supported by [`AndroidDeviceRegistry`].
pub const DEV_BINDER: &str = "/dev/binder";
pub const DEV_HWBINDER: &str = "/dev/hwbinder";
pub const DEV_VNDBINDER: &str = "/dev/vndbinder";
pub const DEV_ASHMEM: &str = "/dev/ashmem";
pub const DEV_DRI_CARD0: &str = "/dev/dri/card0";
pub const DEV_DRI_RENDERD128: &str = "/dev/dri/renderD128";

/// Process-group registry holding shared Binder domains, active Ashmem regions,
/// and the unified [`SharedDrmState`] shared by `/dev/dri/card0` and
/// `/dev/dri/renderD128`.
#[derive(Debug)]
pub struct AndroidDeviceRegistry {
    binders: BTreeMap<String, Arc<BinderBroker>>,
    drm: Arc<Mutex<SharedDrmState>>,
}

impl Default for AndroidDeviceRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl AndroidDeviceRegistry {
    pub fn new() -> Self {
        let mut binders = BTreeMap::new();
        binders.insert(DEV_BINDER.to_string(), Arc::new(BinderBroker::new("binder")));
        binders.insert(
            DEV_HWBINDER.to_string(),
            Arc::new(BinderBroker::new("hwbinder")),
        );
        binders.insert(
            DEV_VNDBINDER.to_string(),
            Arc::new(BinderBroker::new("vndbinder")),
        );
        Self {
            binders,
            drm: Arc::new(Mutex::new(SharedDrmState::new_default_1080p())),
        }
    }

    /// Return `true` when `path` is one of the managed Android/DRM device nodes.
    pub fn is_android_device_path(path: &str) -> bool {
        matches!(
            path,
            DEV_BINDER
                | DEV_HWBINDER
                | DEV_VNDBINDER
                | DEV_ASHMEM
                | DEV_DRI_CARD0
                | DEV_DRI_RENDERD128
        )
    }

    /// Look up the [`BinderBroker`] for `/dev/binder`, `/dev/hwbinder`, or `/dev/vndbinder`.
    pub fn binder_broker(&self, path: &str) -> Option<Arc<BinderBroker>> {
        self.binders.get(path).cloned()
    }

    /// Open a new [`BinderClient`] attached to the named Binder domain.
    pub fn open_binder(&self, path: &str, pid: u32, euid: u32) -> Result<BinderClient, i32> {
        let broker = self
            .binders
            .get(path)
            .ok_or(hypercage_abi::errno::ENOENT)?
            .clone();
        BinderClient::try_attach(broker, pid, euid)
    }

    /// Open a fresh `/dev/ashmem` region backed by an anonymous host memfd/shm descriptor.
    pub fn open_ashmem(&self) -> Result<AshmemRegion, i32> {
        AshmemRegion::new()
    }

    /// Access the unified [`SharedDrmState`] backing both `card0` and `renderD128`.
    pub fn shared_drm(&self) -> Arc<Mutex<SharedDrmState>> {
        Arc::clone(&self.drm)
    }

    /// Open a DRM node session (`/dev/dri/card0` primary or `/dev/dri/renderD128` render).
    pub fn open_drm(&self, path: &str, client_id: u64) -> Result<DrmNodeSession, i32> {
        let kind = match path {
            DEV_DRI_CARD0 => DrmNodeKind::Primary,
            DEV_DRI_RENDERD128 => DrmNodeKind::Render,
            _ => return Err(hypercage_abi::errno::ENOENT),
        };
        Ok(DrmNodeSession::open(Arc::clone(&self.drm), kind, client_id))
    }
}
