//! Damage-driven native window capture and portable test backend.
use std::collections::HashMap;
use std::io;
use std::os::fd::OwnedFd;

use crate::wayland_wire::create_zeroed_shm_fd;
use crate::wayland_wire::opcodes::WL_SHM_FORMAT_ARGB8888;

/// Live capture state for a tracked native macOS window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaptureStatus {
    /// No capture stream running (default `NoRenderPlane` mode).
    Idle,
    /// Actively delivering zero-copy frames while screen recording is active.
    Active,
    /// macOS Screen Recording TCC permission has not been granted.
    PermissionDenied,
    /// ScreenCaptureKit or platform capture is unavailable on this host.
    Unavailable,
}

impl CaptureStatus {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Active => "active",
            Self::PermissionDenied => "permission_denied",
            Self::Unavailable => "unavailable",
        }
    }
}

/// Zero-copy buffer handle for one captured window frame.
#[derive(Debug)]
pub enum CaptureBuffer {
    /// Linux dma-buf / Waycompose native PRIME fd (e.g. imported from an
    /// `IOSurface` via the broker/PRIME handoff) attached directly through
    /// `zwp_linux_dmabuf_v1`.
    DmabufFd {
        fd: OwnedFd,
        width: i32,
        height: i32,
        stride: i32,
        format: u32,
        modifier: u64,
    },
    /// Shared-memory fd (zero-copy mmap or shared fd fallback) attached via
    /// `wl_shm`.
    ShmFd {
        fd: OwnedFd,
        offset: i32,
        width: i32,
        height: i32,
        stride: i32,
        format: u32,
    },
    /// Native macOS `IOSurface` handle (from `CVPixelBufferGetIOSurface` /
    /// `IOSurfaceCreate`), optionally paired with a Waycompose PRIME dmabuf fd
    /// for zero-copy handoff into KWin.
    Iosurface {
        iosurface_id: u32,
        width: i32,
        height: i32,
        stride: i32,
        pixel_format: u32,
        prime_fd: Option<OwnedFd>,
        #[cfg(target_os = "macos")]
        lease: macos_sck::FrameLease,
    },
}

/// One frame produced by an active window capture session.
#[derive(Debug)]
pub struct CapturedFrame {
    pub cg_window_id: u32,
    pub sequence: u64,
    pub buffer: CaptureBuffer,
}

/// Trait abstracting macOS ScreenCaptureKit so full lifecycle tests run on Linux.
pub trait WindowCaptureBackend: Send {
    /// None preserves explicit recording controls for on-demand backends.
    fn permission(&self) -> Option<bool> {
        None
    }
    fn watch_events(&mut self, _fd: Option<std::os::fd::RawFd>) {}
    fn event_fd(&self) -> Option<std::os::fd::RawFd> {
        None
    }
    fn drain_wake(&self) {}
    /// Start capturing a visible window.
    fn start_capture(
        &mut self,
        cg_window_id: u32,
        width: i32,
        height: i32,
    ) -> io::Result<CaptureStatus>;

    /// Immediately stop capturing `cg_window_id` and release all stream/surface handles.
    fn stop_capture(&mut self, cg_window_id: u32) -> io::Result<()>;

    /// Immediately stop all active capture sessions.
    fn stop_all(&mut self) -> io::Result<()>;

    /// Poll for the latest available frame (non-blocking). Returns `Ok(None)` when
    /// idle or when no new frame has arrived since the last poll.
    fn poll_frame(&mut self, cg_window_id: u32) -> io::Result<Option<CapturedFrame>>;

    /// Current capture status for `cg_window_id`.
    fn status(&self, cg_window_id: u32) -> CaptureStatus;

    /// True iff `cg_window_id` has an active capture session.
    fn is_capturing(&self, cg_window_id: u32) -> bool {
        self.status(cg_window_id) == CaptureStatus::Active
    }

    /// Number of currently active window capture streams.
    fn active_capture_count(&self) -> usize;
}

// ------------------------------------------------------------ Mock backend ---

/// Deterministic mock capture backend for Linux unit and integration tests.
#[derive(Debug, Default)]
pub struct MockCaptureBackend {
    active: HashMap<u32, MockStreamState>,
    pub start_calls: usize,
    pub stop_calls: usize,
    pub permission_denied: bool,
    pub permission: Option<bool>,
    pub blank: bool,
    pub use_dmabuf_frames: bool,
}

#[derive(Debug, Clone)]
struct MockStreamState {
    width: i32,
    height: i32,
    next_seq: u64,
}

impl MockCaptureBackend {
    pub fn new() -> Self {
        Self::default()
    }
}

impl WindowCaptureBackend for MockCaptureBackend {
    fn permission(&self) -> Option<bool> {
        self.permission
    }
    fn start_capture(
        &mut self,
        cg_window_id: u32,
        width: i32,
        height: i32,
    ) -> io::Result<CaptureStatus> {
        self.start_calls += 1;
        if self.permission_denied {
            return Ok(CaptureStatus::PermissionDenied);
        }
        self.active.insert(
            cg_window_id,
            MockStreamState {
                width: width.max(1),
                height: height.max(1),
                next_seq: 1,
            },
        );
        Ok(CaptureStatus::Active)
    }

    fn stop_capture(&mut self, cg_window_id: u32) -> io::Result<()> {
        if self.active.remove(&cg_window_id).is_some() {
            self.stop_calls += 1;
        }
        Ok(())
    }

    fn stop_all(&mut self) -> io::Result<()> {
        let ids: Vec<u32> = self.active.keys().copied().collect();
        for id in ids {
            self.stop_capture(id)?;
        }
        Ok(())
    }

    fn poll_frame(&mut self, cg_window_id: u32) -> io::Result<Option<CapturedFrame>> {
        if self.blank {
            return Err(io::Error::other("SCFrameStatusBlank"));
        }
        let Some(state) = self.active.get_mut(&cg_window_id) else {
            return Ok(None);
        };
        let seq = state.next_seq;
        state.next_seq += 1;
        let stride = state.width.saturating_mul(4);
        let byte_size = (stride as usize)
            .saturating_mul(state.height as usize)
            .max(4);
        let fd = create_zeroed_shm_fd(byte_size)?;
        let buffer = if self.use_dmabuf_frames {
            CaptureBuffer::DmabufFd {
                fd,
                width: state.width,
                height: state.height,
                stride,
                format: u32::from_le_bytes(*b"AR24"),
                modifier: 0,
            }
        } else {
            CaptureBuffer::ShmFd {
                fd,
                offset: 0,
                width: state.width,
                height: state.height,
                stride,
                format: WL_SHM_FORMAT_ARGB8888,
            }
        };
        Ok(Some(CapturedFrame {
            cg_window_id,
            sequence: seq,
            buffer,
        }))
    }

    fn status(&self, cg_window_id: u32) -> CaptureStatus {
        if self.active.contains_key(&cg_window_id) {
            CaptureStatus::Active
        } else if self.permission_denied {
            CaptureStatus::PermissionDenied
        } else {
            CaptureStatus::Idle
        }
    }

    fn active_capture_count(&self) -> usize {
        self.active.len()
    }
}

#[cfg(any(test, target_os = "macos"))]
fn prime_request(name: &str, nonce: [u8; 16], size: usize) -> io::Result<([u8; 452], usize)> {
    if !name.starts_with("ios.")
        || name.len() <= 4
        || name.len() > 64
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        || name.contains("..")
        || size == 0
    {
        return Err(io::Error::other("invalid IOSurface section"));
    }
    // sv-drm token_wire v1: complete SCK frames need no GPU fence.
    let len = 44 + name.len();
    let mut request = [0u8; 452];
    request[..4].copy_from_slice(&(len as u32).to_le_bytes());
    let h = &mut request[4..4 + len];
    h[..8].copy_from_slice(b"SVDMABF1");
    h[8..12].copy_from_slice(&1u32.to_le_bytes());
    h[12..16].copy_from_slice(&(len as u32).to_le_bytes());
    h[16..24].copy_from_slice(&(size as u64).to_le_bytes());
    h[24..40].copy_from_slice(&nonce);
    h[40..44].copy_from_slice(&(name.len() as u32).to_le_bytes());
    h[44..].copy_from_slice(name.as_bytes());
    Ok((request, len))
}

#[cfg(any(test, target_os = "macos"))]
fn complete_sample(status: isize) -> Result<bool, &'static str> {
    match status {
        0 => Ok(true),
        2 => Err("SCFrameStatusBlank"),
        5 => Err("SCFrameStatusStopped"),
        _ => Ok(false), // idle, suspended, starting or unknown
    }
}

#[cfg(test)]
mod capture_tests {
    use super::*;
    #[test]
    fn only_complete_samples_export() {
        assert_eq!(complete_sample(0), Ok(true));
        for status in [1, 3, 4, 99] {
            assert_eq!(complete_sample(status), Ok(false));
        }
        assert_eq!(complete_sample(2), Err("SCFrameStatusBlank"));
        assert!(complete_sample(5).is_err());
    }
    #[test]
    fn native_prime_v1_request() {
        let (bytes, len) = prime_request("ios.test", [9; 16], 8192).unwrap();
        assert_eq!(len, 52);
        assert_eq!(&bytes[..4], &52u32.to_le_bytes());
        assert_eq!(&bytes[4..12], b"SVDMABF1");
        assert_eq!(&bytes[12..16], &1u32.to_le_bytes());
        assert_eq!(&bytes[16..20], &52u32.to_le_bytes());
        assert_eq!(&bytes[20..28], &8192u64.to_le_bytes());
        assert_eq!(&bytes[28..44], &[9; 16]);
        assert_eq!(&bytes[44..48], &8u32.to_le_bytes());
        assert_eq!(&bytes[48..56], b"ios.test");
        assert!(bytes[56..].iter().all(|&b| b == 0));
        assert!(prime_request("ios...bad", [0; 16], 1).is_err());
    }
}

// --------------------------------------------------------- macOS backend ---

#[cfg(target_os = "macos")]
mod macos_sck {
    use super::*;
    use std::ffi::{CString, c_void};
    use std::ptr::NonNull;
    use std::sync::{Arc, Mutex};

    type CFTypeRef = *const c_void;
    type CFDictionaryRef = *const c_void;
    type IOSurfaceRef = *mut c_void;

    #[link(name = "CoreGraphics", kind = "framework")]
    unsafe extern "C" {
        fn CGPreflightScreenCaptureAccess() -> bool;
    }

    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        fn CFRelease(cf: CFTypeRef);
        fn CFRetain(cf: CFTypeRef) -> CFTypeRef;
        fn CFDictionaryCreate(
            allocator: CFTypeRef,
            keys: *const CFTypeRef,
            values: *const CFTypeRef,
            num_values: isize,
            key_callbacks: *const c_void,
            value_callbacks: *const c_void,
        ) -> CFDictionaryRef;
        fn CFNumberCreate(
            allocator: CFTypeRef,
            the_type: isize,
            value_ptr: *const c_void,
        ) -> CFTypeRef;
        static kCFTypeDictionaryKeyCallBacks: c_void;
        static kCFTypeDictionaryValueCallBacks: c_void;
    }

    #[link(name = "IOSurface", kind = "framework")]
    unsafe extern "C" {
        fn IOSurfaceCreate(properties: CFDictionaryRef) -> IOSurfaceRef;
        fn IOSurfaceGetID(buffer: IOSurfaceRef) -> u32;
        fn IOSurfaceGetWidth(buffer: IOSurfaceRef) -> usize;
        fn IOSurfaceGetHeight(buffer: IOSurfaceRef) -> usize;
        fn IOSurfaceGetBytesPerRow(buffer: IOSurfaceRef) -> usize;
        fn IOSurfaceGetPixelFormat(buffer: IOSurfaceRef) -> u32;
        static kIOSurfaceWidth: CFTypeRef;
        static kIOSurfaceHeight: CFTypeRef;
        static kIOSurfaceBytesPerElement: CFTypeRef;
        static kIOSurfacePixelFormat: CFTypeRef;
    }

    #[link(name = "CoreVideo", kind = "framework")]
    unsafe extern "C" {
        fn CVPixelBufferGetIOSurface(pixel_buffer: *mut c_void) -> IOSurfaceRef;
    }

    const K_CF_NUMBER_SINT32_TYPE: isize = 3;
    const BGRA_FOURCC: u32 = u32::from_be_bytes(*b"BGRA");

    struct OwnedIosurface(NonNull<c_void>);

    // SAFETY: IOSurfaceRef is a thread-safe CoreFoundation object.
    unsafe impl Send for OwnedIosurface {}

    impl OwnedIosurface {
        fn create_bgra(width: i32, height: i32) -> Option<Self> {
            let w = width.max(1);
            let h = height.max(1);
            let bpe: i32 = 4;
            let fmt: i32 = BGRA_FOURCC as i32;
            unsafe {
                let n_w = CFNumberCreate(
                    std::ptr::null(),
                    K_CF_NUMBER_SINT32_TYPE,
                    (&w as *const i32).cast(),
                );
                let n_h = CFNumberCreate(
                    std::ptr::null(),
                    K_CF_NUMBER_SINT32_TYPE,
                    (&h as *const i32).cast(),
                );
                let n_bpe = CFNumberCreate(
                    std::ptr::null(),
                    K_CF_NUMBER_SINT32_TYPE,
                    (&bpe as *const i32).cast(),
                );
                let n_fmt = CFNumberCreate(
                    std::ptr::null(),
                    K_CF_NUMBER_SINT32_TYPE,
                    (&fmt as *const i32).cast(),
                );
                let keys = [
                    kIOSurfaceWidth,
                    kIOSurfaceHeight,
                    kIOSurfaceBytesPerElement,
                    kIOSurfacePixelFormat,
                ];
                let vals = [n_w, n_h, n_bpe, n_fmt];
                let dict = CFDictionaryCreate(
                    std::ptr::null(),
                    keys.as_ptr(),
                    vals.as_ptr(),
                    4,
                    &kCFTypeDictionaryKeyCallBacks,
                    &kCFTypeDictionaryValueCallBacks,
                );
                let surf = IOSurfaceCreate(dict);
                CFRelease(dict);
                for v in vals {
                    if !v.is_null() {
                        CFRelease(v);
                    }
                }
                NonNull::new(surf).map(Self)
            }
        }

        fn retain_from_cv_pixel_buffer(pixel_buffer: *mut c_void) -> Option<Self> {
            if pixel_buffer.is_null() {
                return None;
            }
            unsafe {
                let surf = CVPixelBufferGetIOSurface(pixel_buffer);
                if surf.is_null() {
                    return None;
                }
                CFRetain(surf.cast());
                NonNull::new(surf).map(Self)
            }
        }

        fn id(&self) -> u32 {
            unsafe { IOSurfaceGetID(self.0.as_ptr()) }
        }

        fn width(&self) -> i32 {
            unsafe { IOSurfaceGetWidth(self.0.as_ptr()) as i32 }
        }

        fn height(&self) -> i32 {
            unsafe { IOSurfaceGetHeight(self.0.as_ptr()) as i32 }
        }

        fn bytes_per_row(&self) -> i32 {
            unsafe { IOSurfaceGetBytesPerRow(self.0.as_ptr()) as i32 }
        }

        fn pixel_format(&self) -> u32 {
            unsafe { IOSurfaceGetPixelFormat(self.0.as_ptr()) }
        }
    }

    impl Drop for OwnedIosurface {
        fn drop(&mut self) {
            unsafe { CFRelease(self.0.as_ptr().cast()) };
        }
    }

    use block2::RcBlock;
    use objc2::{
        AnyThread, DefinedClass, define_class, extern_protocol, msg_send,
        rc::{Allocated, Retained},
        runtime::{AnyObject, NSObject, NSObjectProtocol},
    };
    use std::io::{BufRead, BufReader, Read, Write};
    use std::os::{
        fd::{AsRawFd, FromRawFd, RawFd},
        unix::net::UnixStream,
    };
    use std::ptr::{null, null_mut};
    use std::time::Duration;

    #[link(name = "CoreMedia", kind = "framework")]
    unsafe extern "C" {
        fn CMSampleBufferGetImageBuffer(sample: CFTypeRef) -> *mut c_void;
        fn CMSampleBufferGetSampleAttachmentsArray(sample: CFTypeRef, create: u8)
        -> *mut AnyObject;
    }
    #[link(name = "ScreenCaptureKit", kind = "framework")]
    unsafe extern "C" {
        static SCStreamFrameInfoStatus: *mut AnyObject;
    }
    unsafe extern "C" {
        fn IOSurfaceCreateMachPort(surface: IOSurfaceRef) -> u32;
        static bootstrap_port: u32;
        static mach_task_self_: u32;
        fn bootstrap_look_up(bootstrap: u32, name: *const libc::c_char, port: *mut u32) -> i32;
        fn mach_port_allocate(task: u32, right: i32, port: *mut u32) -> i32;
        fn mach_port_deallocate(task: u32, port: u32) -> i32;
        fn mach_port_mod_refs(task: u32, port: u32, right: i32, delta: i32) -> i32;
        fn mach_msg(
            data: *mut u32,
            options: i32,
            send: u32,
            receive: u32,
            port: u32,
            timeout: u32,
            notify: u32,
        ) -> i32;
        fn mach_msg_destroy(data: *mut u32);
        fn dispatch_queue_create(label: *const libc::c_char, attr: *const c_void)
        -> *mut AnyObject;
        fn dispatch_release(queue: *mut AnyObject);
    }

    struct Right(u32, bool);
    impl Drop for Right {
        fn drop(&mut self) {
            unsafe {
                if self.1 {
                    mach_port_mod_refs(mach_task_self_, self.0, 1, -1);
                } else {
                    mach_port_deallocate(mach_task_self_, self.0);
                }
            }
        }
    }

    // wc-handle::iosection ADD (packed to four bytes). COPY_SEND leaves both
    // local send rights owned here, including on timeout. The receiver gets
    // MOVE_SEND. Wait for its audit/owner check before making PRIME discoverable.
    fn publish(surface: &OwnedIosurface, name: &str, run: u64, connection: u64) -> io::Result<()> {
        let service = CString::new(std::env::var("WC_GPU_SECTIONS").map_err(io::Error::other)?)?;
        if name.len() > 64 {
            return Err(io::Error::other("section name too long"));
        }
        let mut dest = 0;
        let mut reply = 0;
        unsafe {
            if bootstrap_look_up(bootstrap_port, service.as_ptr(), &mut dest) != 0 {
                return Err(io::Error::other("section service unavailable"));
            }
            let service = Right(dest, false);
            if mach_port_allocate(mach_task_self_, 1, &mut reply) != 0 {
                return Err(io::Error::other("Mach reply port"));
            }
            let reply = Right(reply, true);
            let port = IOSurfaceCreateMachPort(surface.0.as_ptr());
            if port == 0 {
                return Err(io::Error::other("IOSurface Mach port"));
            }
            let port = Right(port, false);
            let mut add = [0u32; 31];
            add[..11].copy_from_slice(&[
                0x80000000 | 19 | (21 << 8),
                124,
                service.0,
                reply.0,
                0,
                0x51530003,
                1,
                port.0,
                0,
                19 << 16,
                name.len() as u32,
            ]);
            std::ptr::copy_nonoverlapping(
                name.as_ptr(),
                add.as_mut_ptr().add(11).cast(),
                name.len(),
            );
            add[27..].copy_from_slice(&[
                run as u32,
                (run >> 32) as u32,
                connection as u32,
                (connection >> 32) as u32,
            ]);
            let mut ack = [0u32; 128];
            if mach_msg(add.as_mut_ptr(), 0x11, 124, 0, 0, 2000, 0) != 0
                || mach_msg(ack.as_mut_ptr(), 0x102, 0, 512, reply.0, 2000, 0) != 0
            {
                return Err(io::Error::other("section registration timed out"));
            }
            let valid = ack[..4] == [18 << 8, 28, 0, reply.0] && ack[5..7] == [0x51530005, 0];
            mach_msg_destroy(ack.as_mut_ptr());
            if !valid {
                return Err(io::Error::other("section rejected"));
            }
        }
        Ok(())
    }

    // One authenticated owner and one native_prime registration per surface
    // in the SCStream pool. Closing the connections revokes both registrations.
    #[derive(Debug)]
    struct Registration {
        _broker: UnixStream,
        _prime: UnixStream,
        fd: OwnedFd,
    }

    fn connect(path: impl AsRef<std::path::Path>) -> io::Result<UnixStream> {
        let s = UnixStream::connect(path)?;
        let timeout = Some(Duration::from_secs(2));
        s.set_read_timeout(timeout)?;
        s.set_write_timeout(timeout)?;
        Ok(s)
    }

    impl Registration {
        fn new(surface: &OwnedIosurface) -> io::Result<Self> {
            let mut broker = connect(
                std::env::var("WC_BROKER")
                    .unwrap_or_else(|_| "/var/run/waycompose/broker.sock".into()),
            )?;
            broker.write_all(b"owner\n")?;
            let mut line = String::new();
            BufReader::new(&broker).take(256).read_line(&mut line)?;
            let fields = line.split_whitespace().collect::<Vec<_>>();
            let ["ok", "owner", run, connection] = fields.as_slice() else {
                return Err(io::Error::other("broker owner refused"));
            };
            let run = run.parse::<u64>().map_err(io::Error::other)?;
            let connection = connection.parse::<u64>().map_err(io::Error::other)?;
            let mut nonce = [0u8; 16];
            std::fs::File::open("/dev/urandom")?.read_exact(&mut nonce)?;
            let name = format!(
                "ios.{}.{:032x}",
                std::process::id(),
                u128::from_le_bytes(nonce)
            );
            publish(surface, &name, run, connection)?;
            let size = (surface.bytes_per_row() as usize)
                .checked_mul(surface.height() as usize)
                .ok_or_else(|| io::Error::other("frame extent"))?;
            let (request, len) = prime_request(&name, nonce, size)?;
            let h = &request[4..4 + len];
            let mut file = std::fs::File::from(create_zeroed_shm_fd(size.max(len))?);
            file.write_all(h)?;
            let path = std::env::var_os("WC_NATIVE_PRIME_SOCKET")
                .map(std::path::PathBuf::from)
                .unwrap_or_else(|| {
                    let base = std::env::var_os("XDG_RUNTIME_DIR").unwrap_or_default();
                    std::path::PathBuf::from(base).join(format!(
                        "{}.prime",
                        std::env::var("WAYLAND_DISPLAY").unwrap_or_else(|_| "wayland-0".into())
                    ))
                });
            let mut prime = connect(path)?;
            let yes: libc::c_int = 1;
            if unsafe {
                libc::setsockopt(
                    prime.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_NOSIGPIPE,
                    (&raw const yes).cast(),
                    std::mem::size_of_val(&yes) as _,
                )
            } != 0
            {
                return Err(io::Error::last_os_error());
            }
            let (mut uid, mut gid) = (0, 0);
            if unsafe {
                libc::getpeereid(prime.as_raw_fd(), &mut uid, &mut gid) != 0
                    || uid != libc::geteuid()
            } {
                return Err(io::Error::other("PRIME endpoint UID"));
            }
            crate::wayland_wire::send_with_fds(
                prime.as_raw_fd(),
                &request[..1],
                &[file.as_raw_fd()],
            )?;
            prime.write_all(&request[1..])?;
            let mut ack = [1];
            prime.read_exact(&mut ack)?;
            if ack != [0] {
                return Err(io::Error::other("PRIME registration rejected"));
            }
            Ok(Self {
                _broker: broker,
                _prime: prime,
                fd: file.into(),
            })
        }
    }

    #[derive(Debug)]
    pub struct FrameLease {
        _registration: Arc<Registration>,
        pixel: Option<NonNull<c_void>>,
    }
    // Core Video buffers may be retained and released on different queues.
    unsafe impl Send for FrameLease {}
    impl Drop for FrameLease {
        fn drop(&mut self) {
            if let Some(pixel) = self.pixel {
                unsafe { CFRelease(pixel.as_ptr()) };
            }
        }
    }

    // Combine the AX pipe and damage notifications on the existing poll fd.
    struct Wake(OwnedFd);
    impl Wake {
        fn change(&self, ident: usize, filter: i16, flags: u16, fflags: u32) -> bool {
            let ev = libc::kevent {
                ident,
                filter,
                flags,
                fflags,
                data: 0,
                udata: null_mut(),
            };
            unsafe { libc::kevent(self.0.as_raw_fd(), &ev, 1, null_mut(), 0, null()) == 0 }
        }
        fn new(ax: Option<RawFd>) -> Option<Self> {
            let fd = unsafe { libc::kqueue() };
            if fd < 0 {
                return None;
            }
            let w = Self(unsafe { OwnedFd::from_raw_fd(fd) });
            if !w.change(1, libc::EVFILT_USER, libc::EV_ADD | libc::EV_CLEAR, 0) {
                return None;
            }
            if let Some(fd) = ax
                && !w.change(fd as usize, libc::EVFILT_READ, libc::EV_ADD, 0)
            {
                return None;
            }
            Some(w)
        }
        fn signal(&self) {
            self.change(1, libc::EVFILT_USER, 0, libc::NOTE_TRIGGER);
        }
        fn drain(&self) {
            let mut events = [std::mem::MaybeUninit::<libc::kevent>::uninit(); 2];
            let zero = libc::timespec {
                tv_sec: 0,
                tv_nsec: 0,
            };
            unsafe {
                libc::kevent(
                    self.0.as_raw_fd(),
                    null(),
                    0,
                    events.as_mut_ptr().cast(),
                    2,
                    &zero,
                );
            }
        }
    }

    struct Mailbox {
        latest: Mutex<Result<Option<CapturedFrame>, &'static str>>,
        wake: Arc<Wake>,
    }
    impl Mailbox {
        fn send(&self, result: Result<Option<CapturedFrame>, &'static str>) {
            if let Ok(mut slot) = self.latest.lock()
                && slot.is_ok()
            {
                *slot = result;
                self.wake.signal();
            }
        }
    }
    struct OutputState {
        id: u32,
        mailbox: Arc<Mailbox>,
        pool: Mutex<HashMap<u32, Arc<Registration>>>,
        sequence: std::sync::atomic::AtomicU64,
    }
    impl OutputState {
        fn deliver(
            &self,
            surface: OwnedIosurface,
            pixel: Option<NonNull<c_void>>,
        ) -> io::Result<()> {
            let (width, height, stride) =
                (surface.width(), surface.height(), surface.bytes_per_row());
            if width <= 0
                || height <= 0
                || stride / 4 < width
                || surface.pixel_format() != BGRA_FOURCC
            {
                return Err(io::Error::other("invalid BGRA surface"));
            }
            let mut pool = self
                .pool
                .lock()
                .map_err(|_| io::Error::other("stream pool"))?;
            if !pool.contains_key(&surface.id()) {
                if pool.len() >= 6 {
                    pool.retain(|_, r| Arc::strong_count(r) > 1);
                }
                pool.insert(surface.id(), Arc::new(Registration::new(&surface)?));
            }
            let registration = pool[&surface.id()].clone();
            let fd = registration.fd.try_clone()?;
            if let Some(p) = pixel {
                unsafe { CFRetain(p.as_ptr()) };
            }
            self.mailbox.send(Ok(Some(CapturedFrame {
                cg_window_id: self.id,
                sequence: self
                    .sequence
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed),
                buffer: CaptureBuffer::Iosurface {
                    iosurface_id: surface.id(),
                    width,
                    height,
                    stride,
                    pixel_format: BGRA_FOURCC,
                    prime_fd: Some(fd),
                    lease: FrameLease {
                        _registration: registration,
                        pixel,
                    },
                },
            })));
            Ok(())
        }
    }

    extern_protocol!(
        unsafe trait SCStreamOutput: NSObjectProtocol {}
    );
    extern_protocol!(
        unsafe trait SCStreamDelegate: NSObjectProtocol {}
    );
    define_class!(
        #[unsafe(super(NSObject))]
        #[name="WcCaptureOutput"]
        #[ivars=OutputState]
        struct Output;

        unsafe impl NSObjectProtocol for Output {}
        unsafe impl SCStreamOutput for Output {}
        unsafe impl SCStreamDelegate for Output {}
        impl Output {
            #[unsafe(method(stream:didStopWithError:))]
            fn stopped(&self, _stream: &AnyObject, _error: &AnyObject) {
                self.ivars().mailbox.send(Err("ScreenCaptureKit stopped"));
            }

            #[unsafe(method(stream:didOutputSampleBuffer:ofType:))]
            fn sample(&self, _stream: &AnyObject, sample: CFTypeRef, kind: isize) {
                if kind != 0 || sample.is_null() {
                    return;
                }
                // A blank sample may not have an image. Check metadata first.
                let state = self.ivars();
                unsafe {
                    let array = CMSampleBufferGetSampleAttachmentsArray(sample, 0);
                    if array.is_null() { return; }
                    let count: usize = msg_send![array, count];
                    if count == 0 { return; }
                    let dict: *mut AnyObject = msg_send![array, objectAtIndex: 0usize];
                    let number: *mut AnyObject = msg_send![dict, objectForKey: SCStreamFrameInfoStatus];
                    if number.is_null() { return; }
                    let status: isize = msg_send![number, integerValue];
                    match complete_sample(status) {
                        Ok(true) => {}
                        Ok(false) => return,
                        Err(reason) => return state.mailbox.send(Err(reason)),
                    }
                    let pixel = CMSampleBufferGetImageBuffer(sample);
                    if let Some(surface) = OwnedIosurface::retain_from_cv_pixel_buffer(pixel)
                        && state.deliver(surface, NonNull::new(pixel)).is_ok()
                    {
                        return;
                    }
                    state.mailbox.send(Err("IOSurface export unavailable"));
                }
            }
        }
    );

    struct Running {
        stream: Retained<AnyObject>,
        _output: Retained<Output>,
    }
    // SCStream's start/stop APIs are queue independent. No AppKit objects cross threads.
    unsafe impl Send for Running {}
    impl Drop for Running {
        fn drop(&mut self) {
            unsafe {
                let _: () = msg_send![&*self.stream, stopCaptureWithCompletionHandler: None::<&block2::DynBlock<dyn Fn(*mut AnyObject)>>];
            }
        }
    }
    struct Session {
        mailbox: Arc<Mailbox>,
        running: Mutex<Option<Running>>,
    }
    impl Session {
        fn start(self: &Arc<Self>, id: u32, width: i32, height: i32) {
            let weak = Arc::downgrade(self);
            let ready = RcBlock::new(move |content: *mut AnyObject, error: *mut AnyObject| {
                let Some(session) = weak.upgrade() else {
                    return;
                };
                if !error.is_null()
                    || content.is_null()
                    || !session.configure(content, id, width, height)
                {
                    session.mailbox.send(Err("SCWindow unavailable"));
                }
            });
            unsafe {
                let _: () = msg_send![objc2::class!(SCShareableContent),getShareableContentExcludingDesktopWindows:true,onScreenWindowsOnly:false,completionHandler:&*ready];
            }
        }
        fn configure(&self, content: *mut AnyObject, id: u32, width: i32, height: i32) -> bool {
            // The completion block owns content for the duration of this call.
            unsafe {
                let windows: *mut AnyObject = msg_send![content, windows];
                let count: usize = msg_send![windows, count];
                for i in 0..count {
                    let window: *mut AnyObject = msg_send![windows,objectAtIndex:i];
                    let wid: u32 = msg_send![window, windowID];
                    if wid != id {
                        continue;
                    }
                    let filter: Allocated<AnyObject> =
                        msg_send![objc2::class!(SCContentFilter), alloc];
                    let filter: Retained<AnyObject> =
                        msg_send![filter,initWithDesktopIndependentWindow:window];
                    let config: Retained<AnyObject> =
                        msg_send![objc2::class!(SCStreamConfiguration), new];
                    let _: () = msg_send![&*config,setWidth:width.max(1) as usize];
                    let _: () = msg_send![&*config,setHeight:height.max(1) as usize];
                    let _: () = msg_send![&*config,setPixelFormat:BGRA_FOURCC];
                    let _: () = msg_send![&*config,setShowsCursor:false];
                    let _: () = msg_send![&*config,setQueueDepth:3isize];
                    let output = Output::alloc().set_ivars(OutputState {
                        id,
                        mailbox: self.mailbox.clone(),
                        pool: Default::default(),
                        sequence: 1.into(),
                    });
                    let output: Retained<Output> = msg_send![super(output), init];
                    let stream: Allocated<AnyObject> = msg_send![objc2::class!(SCStream), alloc];
                    let stream: Retained<AnyObject> = msg_send![stream,initWithFilter:&*filter,configuration:&*config,delegate:&*output];
                    let mut error: *mut AnyObject = null_mut();
                    // Preserve sample order even when registration takes longer
                    // than one frame interval. SCStream retains the delivery queue.
                    let queue = dispatch_queue_create(c"org.waycompose.capture".as_ptr(), null());
                    if queue.is_null() {
                        return false;
                    }
                    let ok: bool = msg_send![&*stream,addStreamOutput:&*output,type:0isize,sampleHandlerQueue:queue,error:&mut error];
                    dispatch_release(queue);
                    if !ok {
                        return false;
                    }
                    let mailbox = self.mailbox.clone();
                    let started = RcBlock::new(move |err: *mut AnyObject| {
                        if !err.is_null() {
                            mailbox.send(Err("SCStream start failed"));
                        }
                    });
                    let _: () = msg_send![&*stream,startCaptureWithCompletionHandler:&*started];
                    if let Ok(mut running) = self.running.lock() {
                        *running = Some(Running {
                            stream,
                            _output: output,
                        });
                        return true;
                    }
                    return false;
                }
            }
            false
        }
    }

    #[derive(Default)]
    pub struct MacOsScreenCaptureBackend {
        sessions: HashMap<u32, Arc<Session>>,
        wake: Option<Arc<Wake>>,
        last_status: HashMap<u32, CaptureStatus>,
        test_windows: std::collections::HashSet<u32>,
    }
    impl MacOsScreenCaptureBackend {
        pub fn new() -> Self {
            Self {
                wake: Wake::new(None).map(Arc::new),
                ..Default::default()
            }
        }
        pub fn register_in_process_test_window(&mut self, id: u32) {
            self.test_windows.insert(id);
        }
        pub fn has_screen_recording_permission() -> bool {
            unsafe { CGPreflightScreenCaptureAccess() }
        }
    }
    impl WindowCaptureBackend for MacOsScreenCaptureBackend {
        fn watch_events(&mut self, fd: Option<RawFd>) {
            self.wake = Wake::new(fd).map(Arc::new);
        }
        fn event_fd(&self) -> Option<RawFd> {
            self.wake.as_ref().map(|w| w.0.as_raw_fd())
        }
        fn drain_wake(&self) {
            if let Some(w) = &self.wake {
                w.drain();
            }
        }
        fn permission(&self) -> Option<bool> {
            Some(Self::has_screen_recording_permission())
        }
        fn start_capture(&mut self, id: u32, width: i32, height: i32) -> io::Result<CaptureStatus> {
            if self.sessions.contains_key(&id) {
                return Ok(CaptureStatus::Active);
            }
            let Some(wake) = self.wake.clone() else {
                return Ok(CaptureStatus::Unavailable);
            };
            let session = Arc::new(Session {
                mailbox: Arc::new(Mailbox {
                    latest: Mutex::new(Ok(None)),
                    wake,
                }),
                running: Default::default(),
            });
            if !Self::has_screen_recording_permission() {
                if self.test_windows.contains(&id) {
                    // Explicit test-only fixture. Production windows never synthesize pixels.
                    let surface = OwnedIosurface::create_bgra(width, height)
                        .ok_or_else(|| io::Error::other("test surface"))?;
                    OutputState {
                        id,
                        mailbox: session.mailbox.clone(),
                        pool: Default::default(),
                        sequence: 1.into(),
                    }
                    .deliver(surface, None)?;
                } else {
                    self.last_status.insert(id, CaptureStatus::PermissionDenied);
                    return Ok(CaptureStatus::PermissionDenied);
                }
            } else {
                session.start(id, width, height);
            }
            self.sessions.insert(id, session);
            Ok(CaptureStatus::Active)
        }
        fn stop_capture(&mut self, id: u32) -> io::Result<()> {
            self.sessions.remove(&id);
            self.last_status.remove(&id);
            Ok(())
        }
        fn stop_all(&mut self) -> io::Result<()> {
            self.sessions.clear();
            self.last_status.clear();
            Ok(())
        }
        fn poll_frame(&mut self, id: u32) -> io::Result<Option<CapturedFrame>> {
            let Some(session) = self.sessions.get(&id) else {
                return Ok(None);
            };
            let mut slot = session
                .mailbox
                .latest
                .lock()
                .map_err(|_| io::Error::other("capture mailbox"))?;
            match &mut *slot {
                Ok(frame) => Ok(frame.take()),
                Err(e) => Err(io::Error::other(*e)),
            }
        }
        fn status(&self, id: u32) -> CaptureStatus {
            if self.sessions.contains_key(&id) {
                CaptureStatus::Active
            } else {
                self.last_status
                    .get(&id)
                    .copied()
                    .unwrap_or(CaptureStatus::Idle)
            }
        }
        fn active_capture_count(&self) -> usize {
            self.sessions.len()
        }
    }
}
#[cfg(target_os = "macos")]
pub use macos_sck::{FrameLease, MacOsScreenCaptureBackend};
