//! Pure-safe (`#![forbid(unsafe_code)]`) DRM/KMS/PRIME device state machine
//! matching `crates/wc-hyperlinux/src/{drm.rs,prime.rs}`.
//!
//! One [`SharedDrmState`] backs both `/dev/dri/card0` (primary KMS node) and
//! `/dev/dri/renderD128` (render node) so they share one GEM/PRIME object space,
//! DRM master lock, virtual KMS topology, and scanout commit queue. Any macOS
//! `IOSurface` mach calls remain strictly confined inside Tier 1 `hypercage-sys`.

use std::collections::{BTreeMap, VecDeque};
use std::fs::File;
use std::os::fd::AsRawFd;
use std::sync::{Arc, Mutex};

use hypercage_abi::errno::{EACCES, EBUSY, EINVAL, ENOENT, ENOMEM, ENOTTY};

/// Maximum canonical PRIME capability token length (matches `wc-hyperlinux/src/prime.rs`).
pub const MAX_PRIME_TOKEN_LEN: usize = 448;
const PRIME_TOKEN_MAGIC: [u8; 4] = *b"SVPR";

// Standard Linux DRM ioctl command codes (`'d'` = 0x64).
pub const DRM_IOCTL_VERSION: u64 = 0xc040_6400;
pub const DRM_IOCTL_GET_CAP: u64 = 0xc010_640c;
pub const DRM_IOCTL_SET_CLIENT_CAP: u64 = 0x4010_640d;
pub const DRM_IOCTL_GEM_CLOSE: u64 = 0x4008_6409;
pub const DRM_IOCTL_SET_MASTER: u64 = 0x0000_641e;
pub const DRM_IOCTL_DROP_MASTER: u64 = 0x0000_641f;
pub const DRM_IOCTL_PRIME_HANDLE_TO_FD: u64 = 0xc00c_642d;
pub const DRM_IOCTL_PRIME_FD_TO_HANDLE: u64 = 0xc00c_642e;
pub const DRM_IOCTL_MODE_GETRESOURCES: u64 = 0xc040_64a0;
pub const DRM_IOCTL_MODE_GETCRTC: u64 = 0xc068_64a1;
pub const DRM_IOCTL_MODE_GETENCODER: u64 = 0xc014_64a6;
pub const DRM_IOCTL_MODE_GETCONNECTOR: u64 = 0xc050_64a7;
pub const DRM_IOCTL_MODE_RMFB: u64 = 0xc004_64af;
pub const DRM_IOCTL_MODE_CREATE_DUMB: u64 = 0xc020_64b2;
pub const DRM_IOCTL_MODE_MAP_DUMB: u64 = 0xc010_64b3;
pub const DRM_IOCTL_MODE_DESTROY_DUMB: u64 = 0xc004_64b4;
pub const DRM_IOCTL_MODE_GETPLANERESOURCES: u64 = 0xc010_64b5;
pub const DRM_IOCTL_MODE_GETPLANE: u64 = 0xc020_64b6;
pub const DRM_IOCTL_MODE_ADDFB2: u64 = 0xc068_64b8;
pub const DRM_IOCTL_MODE_ATOMIC: u64 = 0xc038_64bc;

// Standard DRM capability IDs & flags.
pub const DRM_CAP_DUMB_BUFFER: u64 = 0x01;
pub const DRM_CAP_TIMESTAMP_MONOTONIC: u64 = 0x06;
pub const DRM_CAP_PRIME: u64 = 0x05;
pub const DRM_CAP_ADDFB2_MODIFIERS: u64 = 0x10;
pub const DRM_PRIME_CAP_IMPORT: u64 = 0x01;
pub const DRM_PRIME_CAP_EXPORT: u64 = 0x02;
pub const DRM_CLIENT_CAP_UNIVERSAL_PLANES: u64 = 2;
pub const DRM_CLIENT_CAP_ATOMIC: u64 = 3;

const MAX_SCANOUT_QUEUE: usize = 64;

/// DRM node role (`/dev/dri/card0` primary vs `/dev/dri/renderD128` render).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DrmNodeKind {
    Primary,
    Render,
}

/// `DRM_IOCTL_VERSION` response metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DrmVersion {
    pub major: i32,
    pub minor: i32,
    pub patchlevel: i32,
    pub name: String,
    pub date: String,
    pub desc: String,
}

/// `DRM_IOCTL_GET_CAP` result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DrmCap {
    pub capability: u64,
    pub value: u64,
}

/// Display mode descriptor (`drm_mode_modeinfo` essentials).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DrmModeInfo {
    pub name: String,
    pub hdisplay: u16,
    pub vdisplay: u16,
    pub vrefresh: u32,
    pub clock_khz: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DrmResources {
    pub fb_ids: Vec<u32>,
    pub crtc_ids: Vec<u32>,
    pub connector_ids: Vec<u32>,
    pub encoder_ids: Vec<u32>,
    pub min_width: u32,
    pub max_width: u32,
    pub min_height: u32,
    pub max_height: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DrmCrtcInfo {
    pub crtc_id: u32,
    pub fb_id: u32,
    pub x: u32,
    pub y: u32,
    pub active: bool,
    pub mode: DrmModeInfo,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DrmEncoderInfo {
    pub encoder_id: u32,
    pub encoder_type: u32,
    pub crtc_id: u32,
    pub possible_crtcs: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DrmConnectorInfo {
    pub connector_id: u32,
    pub encoder_id: u32,
    pub connector_type: u32,
    pub connected: bool,
    pub modes: Vec<DrmModeInfo>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DrmPlaneType {
    Overlay = 0,
    Primary = 1,
    Cursor = 2,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DrmPlaneInfo {
    pub plane_id: u32,
    pub crtc_id: u32,
    pub fb_id: u32,
    pub possible_crtcs: u32,
    pub plane_type: DrmPlaneType,
    pub formats: Vec<u32>,
}

/// Immutable PRIME capability token (canonical wire encoding `<= 448` bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrimeToken {
    pub size: u64,
    pub nonce: [u8; 16],
    pub name: String,
    pub iosurface_id: u32,
}

impl PrimeToken {
    pub fn encode(&self) -> Result<Vec<u8>, i32> {
        let name_bytes = self.name.as_bytes();
        let total = 4 + 8 + 16 + 4 + 2 + name_bytes.len();
        if total > MAX_PRIME_TOKEN_LEN || name_bytes.len() > u16::MAX as usize {
            return Err(EINVAL);
        }
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(&PRIME_TOKEN_MAGIC);
        out.extend_from_slice(&self.size.to_le_bytes());
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.iosurface_id.to_le_bytes());
        out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(name_bytes);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, i32> {
        if bytes.len() < 34 || bytes.len() > MAX_PRIME_TOKEN_LEN {
            return Err(EINVAL);
        }
        if bytes[0..4] != PRIME_TOKEN_MAGIC {
            return Err(EINVAL);
        }
        let size = u64::from_le_bytes(bytes[4..12].try_into().unwrap());
        let mut nonce = [0u8; 16];
        nonce.copy_from_slice(&bytes[12..28]);
        let iosurface_id = u32::from_le_bytes(bytes[28..32].try_into().unwrap());
        let nlen = u16::from_le_bytes(bytes[32..34].try_into().unwrap()) as usize;
        if 34 + nlen != bytes.len() {
            return Err(EINVAL);
        }
        let name = std::str::from_utf8(&bytes[34..]).map_err(|_| EINVAL)?.to_string();
        let tok = Self {
            size,
            nonce,
            name,
            iosurface_id,
        };
        if tok.encode()? != bytes {
            return Err(EINVAL);
        }
        Ok(tok)
    }
}

/// Dumb scanout buffer metadata (`DRM_IOCTL_MODE_CREATE_DUMB` / `MAP_DUMB`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DrmDumbBuffer {
    pub gem_id: u64,
    pub width: u32,
    pub height: u32,
    pub bpp: u32,
    pub pitch: u32,
    pub size: u64,
    pub mmap_offset: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GemBacking {
    Dumb(DrmDumbBuffer),
    Prime(PrimeToken),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GemObject {
    pub gem_id: u64,
    pub size: u64,
    pub backing: GemBacking,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DrmFramebuffer {
    pub fb_id: u32,
    pub gem_id: u64,
    pub width: u32,
    pub height: u32,
    pub stride: u32,
    pub fourcc: u32,
    pub modifier: u64,
}

/// Atomic commit request (`DRM_IOCTL_MODE_ATOMIC`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DrmAtomicRequest {
    pub crtc_id: u32,
    pub primary_fb_id: Option<u32>,
    pub active: Option<bool>,
    pub test_only: bool,
    pub allow_modeset: bool,
}

/// Scanout commit snapshot queued for Waycompose presentation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KmsScanoutCommit {
    pub commit_seq: u64,
    pub vblank_seq: u32,
    pub crtc_id: u32,
    pub active: bool,
    pub is_modeset: bool,
    pub fb_id: u32,
    pub gem_id: u64,
    pub width: u32,
    pub height: u32,
    pub stride: u32,
    pub fourcc: u32,
    pub modifier: u64,
    pub backing: GemBacking,
}

/// Shared DRM/KMS/PRIME object space across `/dev/dri/card0` and `/dev/dri/renderD128`.
#[derive(Debug)]
pub struct SharedDrmState {
    next_gem_id: u64,
    next_fb_id: u32,
    next_mmap_offset: u64,
    commit_seq: u64,
    vblank_seq: u32,
    master_client: Option<u64>,
    crtc: DrmCrtcInfo,
    encoder: DrmEncoderInfo,
    connector: DrmConnectorInfo,
    planes: Vec<DrmPlaneInfo>,
    gems: BTreeMap<u64, GemObject>,
    fbs: BTreeMap<u32, DrmFramebuffer>,
    commits: VecDeque<KmsScanoutCommit>,
}

impl SharedDrmState {
    pub fn new_default_1080p() -> Self {
        let mode = DrmModeInfo {
            name: "1920x1080".to_string(),
            hdisplay: 1920,
            vdisplay: 1080,
            vrefresh: 60,
            clock_khz: 148_500,
        };
        let xrgb8888 = u32::from_le_bytes(*b"XR24");
        let argb8888 = u32::from_le_bytes(*b"AR24");
        Self {
            next_gem_id: 1,
            next_fb_id: 1,
            next_mmap_offset: 0x1000_0000,
            commit_seq: 0,
            vblank_seq: 0,
            master_client: None,
            crtc: DrmCrtcInfo {
                crtc_id: 31,
                fb_id: 0,
                x: 0,
                y: 0,
                active: true,
                mode: mode.clone(),
            },
            encoder: DrmEncoderInfo {
                encoder_id: 32,
                encoder_type: 5, // DRM_MODE_ENCODER_VIRTUAL
                crtc_id: 31,
                possible_crtcs: 1,
            },
            connector: DrmConnectorInfo {
                connector_id: 33,
                encoder_id: 32,
                connector_type: 15, // DRM_MODE_CONNECTOR_VIRTUAL
                connected: true,
                modes: vec![mode],
            },
            planes: vec![
                DrmPlaneInfo {
                    plane_id: 34,
                    crtc_id: 31,
                    fb_id: 0,
                    possible_crtcs: 1,
                    plane_type: DrmPlaneType::Primary,
                    formats: vec![xrgb8888, argb8888],
                },
                DrmPlaneInfo {
                    plane_id: 35,
                    crtc_id: 0,
                    fb_id: 0,
                    possible_crtcs: 1,
                    plane_type: DrmPlaneType::Cursor,
                    formats: vec![argb8888],
                },
            ],
            gems: BTreeMap::new(),
            fbs: BTreeMap::new(),
            commits: VecDeque::new(),
        }
    }

    pub fn version(&self) -> DrmVersion {
        DrmVersion {
            major: 1,
            minor: 0,
            patchlevel: 0,
            name: "hypercage_drm".to_string(),
            date: "20261226".to_string(),
            desc: "HyperCage pure-safe virtual KMS/PRIME".to_string(),
        }
    }

    pub fn get_cap(&self, cap: u64) -> Result<DrmCap, i32> {
        let value = match cap {
            DRM_CAP_DUMB_BUFFER => 1,
            DRM_CAP_TIMESTAMP_MONOTONIC => 1,
            DRM_CAP_PRIME => DRM_PRIME_CAP_IMPORT | DRM_PRIME_CAP_EXPORT,
            DRM_CAP_ADDFB2_MODIFIERS => 1,
            _ => 0,
        };
        Ok(DrmCap {
            capability: cap,
            value,
        })
    }

    pub fn pop_scanout_commit(&mut self) -> Option<KmsScanoutCommit> {
        self.commits.pop_front()
    }

    pub fn gem_count(&self) -> usize {
        self.gems.len()
    }
}

/// Per-open-FD DRM session attached to [`SharedDrmState`].
#[derive(Debug)]
pub struct DrmNodeSession {
    shared: Arc<Mutex<SharedDrmState>>,
    kind: DrmNodeKind,
    client_id: u64,
    universal_planes: bool,
    atomic: bool,
    next_handle: u32,
    handles: BTreeMap<u32, u64>, // per-FD GEM handle -> global gem_id
}

impl DrmNodeSession {
    pub fn open(shared: Arc<Mutex<SharedDrmState>>, kind: DrmNodeKind, client_id: u64) -> Self {
        if kind == DrmNodeKind::Primary {
            let mut st = shared.lock().unwrap();
            if st.master_client.is_none() {
                st.master_client = Some(client_id);
            }
        }
        Self {
            shared,
            kind,
            client_id,
            universal_planes: false,
            atomic: false,
            next_handle: 1,
            handles: BTreeMap::new(),
        }
    }

    pub fn kind(&self) -> DrmNodeKind {
        self.kind
    }

    pub fn version(&self) -> DrmVersion {
        self.shared.lock().unwrap().version()
    }

    pub fn get_cap(&self, cap: u64) -> Result<DrmCap, i32> {
        self.shared.lock().unwrap().get_cap(cap)
    }

    pub fn set_client_cap(&mut self, cap: u64, value: u64) -> Result<(), i32> {
        match cap {
            DRM_CLIENT_CAP_UNIVERSAL_PLANES => {
                self.universal_planes = value != 0;
                Ok(())
            }
            DRM_CLIENT_CAP_ATOMIC => {
                self.atomic = value != 0;
                if self.atomic {
                    self.universal_planes = true;
                }
                Ok(())
            }
            _ => Err(EINVAL),
        }
    }

    pub fn set_master(&mut self) -> Result<(), i32> {
        if self.kind != DrmNodeKind::Primary {
            return Err(EACCES);
        }
        let mut st = self.shared.lock().unwrap();
        if let Some(m) = st.master_client {
            if m != self.client_id {
                return Err(EBUSY);
            }
        }
        st.master_client = Some(self.client_id);
        Ok(())
    }

    pub fn drop_master(&mut self) -> Result<(), i32> {
        if self.kind != DrmNodeKind::Primary {
            return Err(EACCES);
        }
        let mut st = self.shared.lock().unwrap();
        if st.master_client == Some(self.client_id) {
            st.master_client = None;
        }
        Ok(())
    }

    fn require_master(&self, st: &SharedDrmState) -> Result<(), i32> {
        if self.kind != DrmNodeKind::Primary || st.master_client != Some(self.client_id) {
            return Err(EACCES);
        }
        Ok(())
    }

    pub fn mode_get_resources(&self) -> Result<DrmResources, i32> {
        if self.kind != DrmNodeKind::Primary {
            return Err(EACCES);
        }
        let st = self.shared.lock().unwrap();
        Ok(DrmResources {
            fb_ids: st.fbs.keys().copied().collect(),
            crtc_ids: vec![st.crtc.crtc_id],
            connector_ids: vec![st.connector.connector_id],
            encoder_ids: vec![st.encoder.encoder_id],
            min_width: 1,
            max_width: 8192,
            min_height: 1,
            max_height: 8192,
        })
    }

    pub fn mode_get_crtc(&self, crtc_id: u32) -> Result<DrmCrtcInfo, i32> {
        let st = self.shared.lock().unwrap();
        if st.crtc.crtc_id != crtc_id {
            return Err(ENOENT);
        }
        Ok(st.crtc.clone())
    }

    pub fn mode_get_encoder(&self, encoder_id: u32) -> Result<DrmEncoderInfo, i32> {
        let st = self.shared.lock().unwrap();
        if st.encoder.encoder_id != encoder_id {
            return Err(ENOENT);
        }
        Ok(st.encoder.clone())
    }

    pub fn mode_get_connector(&self, connector_id: u32) -> Result<DrmConnectorInfo, i32> {
        let st = self.shared.lock().unwrap();
        if st.connector.connector_id != connector_id {
            return Err(ENOENT);
        }
        Ok(st.connector.clone())
    }

    pub fn mode_get_plane_resources(&self) -> Vec<u32> {
        let st = self.shared.lock().unwrap();
        st.planes
            .iter()
            .filter(|p| self.universal_planes || p.plane_type == DrmPlaneType::Overlay)
            .map(|p| p.plane_id)
            .collect()
    }

    pub fn mode_get_plane(&self, plane_id: u32) -> Result<DrmPlaneInfo, i32> {
        let st = self.shared.lock().unwrap();
        st.planes
            .iter()
            .find(|p| p.plane_id == plane_id)
            .cloned()
            .ok_or(ENOENT)
    }

    fn alloc_local_handle(&mut self, gem_id: u64) -> u32 {
        let h = self.next_handle;
        self.next_handle = self.next_handle.wrapping_add(1).max(1);
        self.handles.insert(h, gem_id);
        h
    }

    /// `DRM_IOCTL_MODE_CREATE_DUMB`: allocate a dumb GEM buffer and return `(handle, info)`.
    pub fn mode_create_dumb(
        &mut self,
        width: u32,
        height: u32,
        bpp: u32,
    ) -> Result<(u32, DrmDumbBuffer), i32> {
        if width == 0 || height == 0 || width > 8192 || height > 8192 || !matches!(bpp, 8 | 16 | 24 | 32) {
            return Err(EINVAL);
        }
        let bytes_per_px = bpp / 8;
        let pitch = width
            .checked_mul(bytes_per_px)
            .and_then(|v| v.checked_add(63))
            .map(|v| v & !63)
            .ok_or(EINVAL)?;
        let size = u64::from(pitch).checked_mul(u64::from(height)).ok_or(EINVAL)?;
        let aligned_size = (size + 4095) & !4095;
        let mut st = self.shared.lock().unwrap();
        let gem_id = st.next_gem_id;
        st.next_gem_id += 1;
        let mmap_offset = st.next_mmap_offset;
        st.next_mmap_offset = st.next_mmap_offset.saturating_add(aligned_size.max(4096));
        let dumb = DrmDumbBuffer {
            gem_id,
            width,
            height,
            bpp,
            pitch,
            size: aligned_size,
            mmap_offset,
        };
        st.gems.insert(
            gem_id,
            GemObject {
                gem_id,
                size: aligned_size,
                backing: GemBacking::Dumb(dumb.clone()),
            },
        );
        drop(st);
        let handle = self.alloc_local_handle(gem_id);
        Ok((handle, dumb))
    }

    /// `DRM_IOCTL_MODE_MAP_DUMB`: return the fake mmap offset for a dumb GEM handle.
    pub fn mode_map_dumb(&self, handle: u32) -> Result<u64, i32> {
        let gem_id = *self.handles.get(&handle).ok_or(ENOENT)?;
        let st = self.shared.lock().unwrap();
        let gem = st.gems.get(&gem_id).ok_or(ENOENT)?;
        match &gem.backing {
            GemBacking::Dumb(d) => Ok(d.mmap_offset),
            GemBacking::Prime(_) => Err(EINVAL),
        }
    }

    /// `DRM_IOCTL_GEM_CLOSE` / `DRM_IOCTL_MODE_DESTROY_DUMB`.
    pub fn gem_close(&mut self, handle: u32) -> Result<(), i32> {
        let gem_id = self.handles.remove(&handle).ok_or(ENOENT)?;
        let mut st = self.shared.lock().unwrap();
        st.gems.remove(&gem_id);
        Ok(())
    }

    /// `DRM_IOCTL_MODE_ADDFB2`.
    pub fn mode_add_fb2(
        &mut self,
        handle: u32,
        width: u32,
        height: u32,
        stride: u32,
        fourcc: u32,
        modifier: u64,
    ) -> Result<u32, i32> {
        let gem_id = *self.handles.get(&handle).ok_or(ENOENT)?;
        let mut st = self.shared.lock().unwrap();
        if !st.gems.contains_key(&gem_id) {
            return Err(ENOENT);
        }
        let fb_id = st.next_fb_id;
        st.next_fb_id += 1;
        st.fbs.insert(
            fb_id,
            DrmFramebuffer {
                fb_id,
                gem_id,
                width,
                height,
                stride,
                fourcc,
                modifier,
            },
        );
        Ok(fb_id)
    }

    /// `DRM_IOCTL_MODE_RMFB`.
    pub fn mode_rm_fb(&mut self, fb_id: u32) -> Result<(), i32> {
        let mut st = self.shared.lock().unwrap();
        st.fbs.remove(&fb_id).ok_or(ENOENT)?;
        if st.crtc.fb_id == fb_id {
            st.crtc.fb_id = 0;
        }
        for p in &mut st.planes {
            if p.fb_id == fb_id {
                p.fb_id = 0;
            }
        }
        Ok(())
    }

    /// `DRM_IOCTL_MODE_ATOMIC`: validate and queue a [`KmsScanoutCommit`].
    pub fn mode_atomic(&mut self, req: &DrmAtomicRequest) -> Result<Option<KmsScanoutCommit>, i32> {
        let mut st = self.shared.lock().unwrap();
        self.require_master(&st)?;
        if req.crtc_id != st.crtc.crtc_id {
            return Err(ENOENT);
        }
        let target_fb_id = req.primary_fb_id.unwrap_or(st.crtc.fb_id);
        let fb = st.fbs.get(&target_fb_id).cloned().ok_or(ENOENT)?;
        let gem = st.gems.get(&fb.gem_id).cloned().ok_or(ENOENT)?;
        let next_active = req.active.unwrap_or(st.crtc.active);
        let is_modeset = next_active != st.crtc.active;
        if is_modeset && !req.allow_modeset {
            return Err(EINVAL);
        }
        if req.test_only {
            return Ok(None);
        }
        st.crtc.fb_id = target_fb_id;
        st.crtc.active = next_active;
        if let Some(primary) = st.planes.iter_mut().find(|p| p.plane_type == DrmPlaneType::Primary) {
            primary.fb_id = target_fb_id;
        }
        st.commit_seq += 1;
        st.vblank_seq = st.vblank_seq.wrapping_add(1);
        let commit = KmsScanoutCommit {
            commit_seq: st.commit_seq,
            vblank_seq: st.vblank_seq,
            crtc_id: st.crtc.crtc_id,
            active: st.crtc.active,
            is_modeset,
            fb_id: fb.fb_id,
            gem_id: fb.gem_id,
            width: fb.width,
            height: fb.height,
            stride: fb.stride,
            fourcc: fb.fourcc,
            modifier: fb.modifier,
            backing: gem.backing,
        };
        if st.commits.len() >= MAX_SCANOUT_QUEUE {
            st.commits.pop_front();
        }
        st.commits.push_back(commit.clone());
        Ok(Some(commit))
    }

    /// `DRM_IOCTL_PRIME_HANDLE_TO_FD`: export a GEM handle as an anonymous host
    /// dma-buf/memfd file alongside its canonical [`PrimeToken`] bytes.
    pub fn prime_handle_to_fd(&self, handle: u32) -> Result<(File, PrimeToken), i32> {
        let gem_id = *self.handles.get(&handle).ok_or(ENOENT)?;
        let st = self.shared.lock().unwrap();
        let gem = st.gems.get(&gem_id).ok_or(ENOENT)?;
        let file = hypercage_sys::create_memfd("hypercage-prime").ok_or(ENOMEM)?;
        file.set_len(gem.size)
            .map_err(|e| hypercage_abi::errno::from_io_error(&e))?;
        let iosurface_id = hypercage_sys::iosurface_id_for_fd(file.as_raw_fd()).unwrap_or(0);
        let token = match &gem.backing {
            GemBacking::Prime(tok) => tok.clone(),
            GemBacking::Dumb(d) => {
                let mut nonce = [0u8; 16];
                nonce[0..8].copy_from_slice(&gem.gem_id.to_le_bytes());
                nonce[8..16].copy_from_slice(&d.mmap_offset.to_le_bytes());
                PrimeToken {
                    size: gem.size,
                    nonce,
                    name: format!("/hc-prime-{}", gem.gem_id),
                    iosurface_id,
                }
            }
        };
        Ok((file, token))
    }

    /// `DRM_IOCTL_PRIME_FD_TO_HANDLE`: validate canonical [`PrimeToken`] bytes and
    /// backing fd size, importing a new local GEM handle.
    pub fn prime_fd_to_handle(&mut self, fd: &File, token_bytes: &[u8]) -> Result<u32, i32> {
        let tok = PrimeToken::decode(token_bytes)?;
        let meta = fd
            .metadata()
            .map_err(|e| hypercage_abi::errno::from_io_error(&e))?;
        if meta.len() < tok.size {
            return Err(EINVAL);
        }
        let mut st = self.shared.lock().unwrap();
        let gem_id = st.next_gem_id;
        st.next_gem_id += 1;
        st.gems.insert(
            gem_id,
            GemObject {
                gem_id,
                size: tok.size,
                backing: GemBacking::Prime(tok),
            },
        );
        drop(st);
        Ok(self.alloc_local_handle(gem_id))
    }

    /// Minimal scalar ioctl dispatcher for simple DRM queries (`SET_MASTER`, `DROP_MASTER`).
    pub fn ioctl_scalar(&mut self, cmd: u64) -> Result<i64, i32> {
        match cmd {
            DRM_IOCTL_SET_MASTER => {
                self.set_master()?;
                Ok(0)
            }
            DRM_IOCTL_DROP_MASTER => {
                self.drop_master()?;
                Ok(0)
            }
            _ => Err(ENOTTY),
        }
    }
}

impl Drop for DrmNodeSession {
    fn drop(&mut self) {
        let _ = self.drop_master();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drm_kms_dumb_atomic_and_prime_roundtrip() {
        let shared = Arc::new(Mutex::new(SharedDrmState::new_default_1080p()));
        let mut card = DrmNodeSession::open(Arc::clone(&shared), DrmNodeKind::Primary, 1);
        let mut render = DrmNodeSession::open(Arc::clone(&shared), DrmNodeKind::Render, 2);

        assert_eq!(card.version().name, "hypercage_drm");
        assert_eq!(card.get_cap(DRM_CAP_DUMB_BUFFER).unwrap().value, 1);
        assert_eq!(
            card.get_cap(DRM_CAP_PRIME).unwrap().value,
            DRM_PRIME_CAP_IMPORT | DRM_PRIME_CAP_EXPORT
        );

        // Universal planes + atomic caps.
        assert!(card.mode_get_plane_resources().is_empty());
        card.set_client_cap(DRM_CLIENT_CAP_ATOMIC, 1).unwrap();
        let planes = card.mode_get_plane_resources();
        assert_eq!(planes, vec![34, 35]);
        assert_eq!(
            card.mode_get_plane(34).unwrap().plane_type,
            DrmPlaneType::Primary
        );

        let res = card.mode_get_resources().unwrap();
        assert_eq!(res.crtc_ids, vec![31]);
        assert_eq!(res.encoder_ids, vec![32]);
        assert_eq!(res.connector_ids, vec![33]);
        assert_eq!(card.mode_get_crtc(31).unwrap().mode.hdisplay, 1920);
        assert_eq!(card.mode_get_encoder(32).unwrap().crtc_id, 31);
        assert!(card.mode_get_connector(33).unwrap().connected);

        // Create dumb buffer -> map -> addfb2 -> atomic commit.
        let (h_dumb, dumb) = card.mode_create_dumb(1280, 720, 32).unwrap();
        assert_eq!(card.mode_map_dumb(h_dumb).unwrap(), dumb.mmap_offset);
        let fb_id = card
            .mode_add_fb2(
                h_dumb,
                1280,
                720,
                dumb.pitch,
                u32::from_le_bytes(*b"XR24"),
                0,
            )
            .unwrap();
        let commit = card
            .mode_atomic(&DrmAtomicRequest {
                crtc_id: 31,
                primary_fb_id: Some(fb_id),
                active: Some(true),
                test_only: false,
                allow_modeset: false,
            })
            .unwrap()
            .expect("scanout commit");
        assert_eq!(commit.commit_seq, 1);
        assert_eq!(commit.fb_id, fb_id);

        // PRIME export from card0 -> import into renderD128 -> GEM_CLOSE.
        let (prime_file, token) = card.prime_handle_to_fd(h_dumb).unwrap();
        let wire = token.encode().unwrap();
        assert!(wire.len() <= MAX_PRIME_TOKEN_LEN);
        let imported_h = render.prime_fd_to_handle(&prime_file, &wire).unwrap();
        render.gem_close(imported_h).unwrap();
        card.mode_rm_fb(fb_id).unwrap();
        card.gem_close(h_dumb).unwrap();
        assert_eq!(shared.lock().unwrap().gem_count(), 0);
    }
}
