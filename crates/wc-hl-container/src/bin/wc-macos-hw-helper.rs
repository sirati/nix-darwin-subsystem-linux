#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]
//! Lightweight macOS `.app` TCC sidecar (`WaycomposeHardwareHelper.app`).
//!
//! Runs inside an `LSUIElement` macOS application bundle (`org.waycompose.hardware-helper`)
//! so macOS Location Services and Bluetooth TCC grants apply cleanly while `wc-macos-hw-dbus`
//! remains a plain CLI binary. Listens on a `0600` peer-UID-authenticated Unix domain socket
//! and serves JSON-lines requests at 0% idle CPU.

use std::collections::HashMap;
use std::io::{self, Write};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;
use wc_hl_container::hw_bluetooth as bt;
#[cfg(not(target_os = "macos"))]
use wc_hl_container::hw_camera as cam;
use wc_hl_container::hw_camera::{CameraDevice, CameraSessionInfo, CameraStartError};
use wc_hl_container::hw_location::{self as loc, LocationBackend, LocationEvent, LocationFix};
#[cfg(target_os = "macos")]
use wc_hl_container::hw_sidecar::{AxStreamEvent, VirtualDisplayInputKind};
use wc_hl_container::hw_sidecar::{
    self, AxStatusInfo, AxWindowInfo, CaptureSessionInfo, CaptureShmRing, CaptureStartError,
    CaptureStreamEvent, FrontmostAppInfo, GlassBackdropUpdate, HW_HELPER_SOCKET_ENV, MenuNode,
    RunningAppInfo, SidecarProvider, TccPermissionState, TccPermissionsStatus,
    VirtualDisplayConfig, VirtualDisplayInfo, VirtualDisplayInputRequest,
    VirtualDisplayScreenshotResult, is_valid_tcc_permission,
};
use wc_hl_container::hw_wifi as nm;

#[cfg(target_os = "macos")]
mod macos_capture {
    use super::*;
    use block2::RcBlock;
    use objc2::{
        AnyThread, DefinedClass, Encode, Encoding, define_class, extern_protocol, msg_send,
        rc::{Allocated, Retained},
        runtime::{AnyObject, NSObject, NSObjectProtocol},
    };
    use objc2_foundation::{NSPoint, NSRect, NSSize};
    use std::ffi::c_void;
    use std::ptr::{null, null_mut};
    use std::sync::atomic::{AtomicBool, Ordering};
    use wc_hl_container::hw_sidecar::{
        CaptureRect, CaptureWindowCandidate, compute_virtual_display_source_rect,
        select_virtual_display_excluded_windows_with_backdrop,
    };
    use wc_macos_abi::cf::CfRef;

    type CFTypeRef = *const c_void;
    type IOSurfaceRef = *mut c_void;

    const BGRA_FOURCC: u32 = u32::from_be_bytes(*b"BGRA");
    const K_IOSURFACE_LOCK_READ_ONLY: u32 = 1;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct CMTime {
        value: i64,
        timescale: i32,
        flags: u32,
        epoch: i64,
    }

    // SAFETY: Matches CoreMedia's `CMTime` C struct layout on Darwin (`{?=qiIq}`).
    unsafe impl Encode for CMTime {
        const ENCODING: Encoding = Encoding::Struct(
            "?",
            &[
                <i64 as Encode>::ENCODING,
                <i32 as Encode>::ENCODING,
                <u32 as Encode>::ENCODING,
                <i64 as Encode>::ENCODING,
            ],
        );
    }

    const FRAME_INTERVAL_60FPS: CMTime = CMTime {
        value: 1,
        timescale: 60,
        flags: 1, // kCMTimeFlags_Valid
        epoch: 0,
    };

    #[link(name = "CoreGraphics", kind = "framework")]
    unsafe extern "C" {
        fn CGPreflightScreenCaptureAccess() -> bool;
        fn CGRequestScreenCaptureAccess() -> bool;
    }

    #[link(name = "CoreMedia", kind = "framework")]
    unsafe extern "C" {
        fn CMSampleBufferGetImageBuffer(sample: CFTypeRef) -> *mut c_void;
        fn CMSampleBufferGetSampleAttachmentsArray(
            sample: CFTypeRef,
            create: u8,
        ) -> *mut AnyObject;
    }

    #[link(name = "CoreVideo", kind = "framework")]
    unsafe extern "C" {
        fn CVPixelBufferGetIOSurface(pixel_buffer: *mut c_void) -> IOSurfaceRef;
    }

    #[link(name = "IOSurface", kind = "framework")]
    unsafe extern "C" {
        fn IOSurfaceLock(buffer: IOSurfaceRef, options: u32, seed: *mut u32) -> i32;
        fn IOSurfaceUnlock(buffer: IOSurfaceRef, options: u32, seed: *mut u32) -> i32;
        fn IOSurfaceGetBaseAddress(buffer: IOSurfaceRef) -> *mut c_void;
        fn IOSurfaceGetWidth(buffer: IOSurfaceRef) -> usize;
        fn IOSurfaceGetHeight(buffer: IOSurfaceRef) -> usize;
        fn IOSurfaceGetBytesPerRow(buffer: IOSurfaceRef) -> usize;
        fn IOSurfaceGetPixelFormat(buffer: IOSurfaceRef) -> u32;
    }

    #[link(name = "ScreenCaptureKit", kind = "framework")]
    unsafe extern "C" {
        static SCStreamFrameInfoStatus: *mut AnyObject;
    }

    unsafe extern "C" {
        fn dispatch_queue_create(
            label: *const libc::c_char,
            attr: *const c_void,
        ) -> *mut AnyObject;
        fn dispatch_release(queue: *mut AnyObject);
    }

    struct OutputState {
        window_id: u32,
        ring: Mutex<CaptureShmRing>,
        tx: Mutex<mpsc::Sender<CaptureStreamEvent>>,
        cancelled: AtomicBool,
    }

    impl OutputState {
        fn send_stopped(&self, reason: &str) {
            if self.cancelled.load(Ordering::Acquire) {
                return;
            }
            if let Ok(tx) = self.tx.lock() {
                let _ = tx.send(CaptureStreamEvent::Stopped {
                    window_id: self.window_id,
                    reason: reason.to_string(),
                });
            }
        }
    }

    extern_protocol!(
        /// # Safety
        /// Implement the sample output selector with the ScreenCaptureKit ABI.
        #[expect(
            clippy::missing_safety_doc,
            reason = "Clippy misses the docs on objc2 macro-generated protocols"
        )]
        unsafe trait SCStreamOutput: NSObjectProtocol {}
    );
    extern_protocol!(
        /// # Safety
        /// Delegate selectors must match their ScreenCaptureKit signatures.
        #[expect(
            clippy::missing_safety_doc,
            reason = "Clippy misses the docs on objc2 macro-generated protocols"
        )]
        unsafe trait SCStreamDelegate: NSObjectProtocol {}
    );

    define_class!(
        #[unsafe(super(NSObject))]
        #[name = "WcHelperCaptureOutput"]
        #[ivars = OutputState]
        struct HelperOutput;

        // SAFETY: HelperOutput inherits NSObject.
        unsafe impl NSObjectProtocol for HelperOutput {}
        // SAFETY: HelperOutput implements SCStreamOutput selectors with matching ABI.
        unsafe impl SCStreamOutput for HelperOutput {}
        // SAFETY: HelperOutput implements SCStreamDelegate selectors with matching ABI.
        unsafe impl SCStreamDelegate for HelperOutput {}

        impl HelperOutput {
            #[unsafe(method(stream:didStopWithError:))]
            fn stopped(&self, _stream: &AnyObject, _error: &AnyObject) {
                self.ivars().send_stopped("ScreenCaptureKit stopped");
            }

            #[unsafe(method(stream:didOutputSampleBuffer:ofType:))]
            fn sample(&self, _stream: &AnyObject, sample: CFTypeRef, kind: isize) {
                if kind != 0 || sample.is_null() {
                    return;
                }
                let state = self.ivars();
                if state.cancelled.load(Ordering::Acquire) {
                    return;
                }
                objc2::rc::autoreleasepool(|_| {
                // SAFETY: ScreenCaptureKit lends the sample buffer and attachments for this callback.
                unsafe {
                    let array = CMSampleBufferGetSampleAttachmentsArray(sample, 0);
                    if array.is_null() {
                        return;
                    }
                    let count: usize = msg_send![array, count];
                    if count == 0 {
                        return;
                    }
                    let dict: *mut AnyObject = msg_send![array, objectAtIndex: 0usize];
                    let number: *mut AnyObject =
                        msg_send![dict, objectForKey: SCStreamFrameInfoStatus];
                    if number.is_null() {
                        return;
                    }
                    let status: isize = msg_send![number, integerValue];
                    match status {
                        0 => {} // SCFrameStatusComplete
                        2 => return state.send_stopped("SCFrameStatusBlank"),
                        5 => return state.send_stopped("SCFrameStatusStopped"),
                        _ => return, // idle, suspended, starting
                    }
                    let pixel = CMSampleBufferGetImageBuffer(sample);
                    if pixel.is_null() {
                        return;
                    }
                    let Some(surf) = CfRef::<()>::from_borrowed(CVPixelBufferGetIOSurface(pixel))
                    else {
                        return;
                    };
                    if IOSurfaceGetPixelFormat(surf.as_ptr()) != BGRA_FOURCC {
                        return;
                    }
                    if IOSurfaceLock(surf.as_ptr(), K_IOSURFACE_LOCK_READ_ONLY, null_mut()) != 0 {
                        return;
                    }
                    let w = IOSurfaceGetWidth(surf.as_ptr()) as i32;
                    let h = IOSurfaceGetHeight(surf.as_ptr()) as i32;
                    let bpr = IOSurfaceGetBytesPerRow(surf.as_ptr());
                    let base = IOSurfaceGetBaseAddress(surf.as_ptr()).cast::<u8>();
                    let write_res = if !base.is_null() && w > 0 && h > 0 {
                        state
                            .ring
                            .lock()
                            .ok()
                            .and_then(|mut ring| ring.write_bgra_frame(w, h, bpr, base).ok())
                    } else {
                        None
                    };
                    let _ =
                        IOSurfaceUnlock(surf.as_ptr(), K_IOSURFACE_LOCK_READ_ONLY, null_mut());
                    if let Some(notice) = write_res
                        && !state.cancelled.load(Ordering::Acquire)
                        && let Ok(tx) = state.tx.lock()
                    {
                        let _ = tx.send(CaptureStreamEvent::Frame(notice));
                    }
                }
                });
            }
        }
    );

    struct RunningStream {
        stream: Retained<AnyObject>,
        output: Retained<HelperOutput>,
    }

    // SAFETY: SCStream supports cross-queue stop and release; HelperOutput uses synchronized state.
    unsafe impl Send for RunningStream {}

    impl Drop for RunningStream {
        fn drop(&mut self) {
            self.output.ivars().cancelled.store(true, Ordering::Release);
            // SAFETY: The retained SCStream accepts a nullable completion block.
            unsafe {
                let _: () = msg_send![
                    &*self.stream,
                    stopCaptureWithCompletionHandler:
                        None::<&block2::DynBlock<dyn Fn(*mut AnyObject)>>
                ];
            }
        }
    }

    struct CaptureSession {
        cancelled: AtomicBool,
        ring_holder: Mutex<Option<CaptureShmRing>>,
        tx: Mutex<mpsc::Sender<CaptureStreamEvent>>,
        running: Mutex<Option<RunningStream>>,
    }

    impl CaptureSession {
        fn cancel(&self) {
            self.cancelled.store(true, Ordering::Release);
            if let Ok(mut guard) = self.running.lock() {
                *guard = None;
            }
            if let Ok(mut holder) = self.ring_holder.lock() {
                *holder = None;
            }
        }

        fn start(
            self: &Arc<Self>,
            window_id: u32,
            width: i32,
            height: i32,
            virtual_display: Option<VirtualDisplayInfo>,
            backdrop_window_id: Option<u32>,
        ) {
            let weak = Arc::downgrade(self);
            let ready = RcBlock::new(move |content: *mut AnyObject, error: *mut AnyObject| {
                let Some(session) = weak.upgrade() else {
                    return;
                };
                if session.cancelled.load(Ordering::Acquire) {
                    return;
                }
                if !error.is_null()
                    || content.is_null()
                    || !session.configure(
                        content,
                        window_id,
                        width,
                        height,
                        virtual_display,
                        backdrop_window_id,
                    )
                {
                    if let Ok(tx) = session.tx.lock() {
                        let _ = tx.send(CaptureStreamEvent::Stopped {
                            window_id,
                            reason: "SCWindow unavailable".to_string(),
                        });
                    }
                }
            });
            // SAFETY: Completion handler signature matches SCShareableContent API.
            unsafe {
                let _: () = msg_send![
                    objc2::class!(SCShareableContent),
                    getShareableContentExcludingDesktopWindows: true,
                    onScreenWindowsOnly: false,
                    completionHandler: &*ready
                ];
            }
        }

        fn refresh_filter(
            self: &Arc<Self>,
            window_id: u32,
            virtual_display: Option<VirtualDisplayInfo>,
            backdrop_window_id: Option<u32>,
        ) {
            let weak = Arc::downgrade(self);
            let ready = RcBlock::new(move |content: *mut AnyObject, error: *mut AnyObject| {
                let Some(session) = weak.upgrade() else {
                    return;
                };
                if session.cancelled.load(Ordering::Acquire) || !error.is_null() || content.is_null()
                {
                    return;
                }
                // SAFETY: Borrowed SCShareableContent is valid inside the completion callback.
                unsafe {
                    let windows: *mut AnyObject = msg_send![content, windows];
                    if windows.is_null() {
                        return;
                    }
                    let count: usize = msg_send![windows, count];
                    let mut target_window: *mut AnyObject = null_mut();
                    for i in 0..count {
                        let w: *mut AnyObject = msg_send![windows, objectAtIndex: i];
                        if w.is_null() {
                            continue;
                        }
                        let wid: u32 = msg_send![w, windowID];
                        if wid == window_id {
                            target_window = w;
                            break;
                        }
                    }
                    if target_window.is_null() {
                        return;
                    }
                    let filter = if let Some(vdisp) = virtual_display
                        && let Some((vd_filter, _sr)) = Self::build_virtual_display_filter(
                            content,
                            windows,
                            count,
                            target_window,
                            window_id,
                            vdisp,
                            backdrop_window_id,
                        ) {
                        vd_filter
                    } else {
                        let filter_alloc: Allocated<AnyObject> =
                            msg_send![objc2::class!(SCContentFilter), alloc];
                        let Some(f): Option<Retained<AnyObject>> =
                            msg_send![filter_alloc, initWithDesktopIndependentWindow: target_window]
                        else {
                            return;
                        };
                        f
                    };
                    if let Ok(guard) = session.running.lock()
                        && let Some(running) = guard.as_ref()
                    {
                        let _: () = msg_send![
                            &*running.stream,
                            updateContentFilter: &*filter,
                            completionHandler: None::<&block2::DynBlock<dyn Fn(*mut AnyObject)>>
                        ];
                    }
                }
            });
            // SAFETY: Completion handler signature matches SCShareableContent API.
            unsafe {
                let _: () = msg_send![
                    objc2::class!(SCShareableContent),
                    getShareableContentExcludingDesktopWindows: true,
                    onScreenWindowsOnly: false,
                    completionHandler: &*ready
                ];
            }
        }

        /// Build a virtual-display `SCContentFilter` (`initWithDisplay:includingApplications:exceptingWindows:`)
        /// and display-local `sourceRect` when `target_window` is staged on our active hidden
        /// `CGVirtualDisplay`, so child `NSMenu`, `<select>`, `NSPopover`, and tooltip windows
        /// owned by the same app AND the helper's per-window Liquid Glass backdrop window
        /// are captured zero-copy alongside the proxied window.
        ///
        /// # Safety
        /// `content`, `windows`, and `target_window` must be valid borrowed ScreenCaptureKit
        /// Objective-C pointers from the active `SCShareableContent` callback.
        unsafe fn build_virtual_display_filter(
            content: *mut AnyObject,
            windows: *mut AnyObject,
            window_count: usize,
            target_window: *mut AnyObject,
            window_id: u32,
            vdisp: VirtualDisplayInfo,
            backdrop_window_id: Option<u32>,
        ) -> Option<(Retained<AnyObject>, CaptureRect)> {
            if vdisp.display_id == 0 {
                return None;
            }
            // SAFETY: Caller guarantees borrowed ScreenCaptureKit objects are live for this call.
            unsafe {
                let displays: *mut AnyObject = msg_send![content, displays];
                if displays.is_null() {
                    return None;
                }
                let disp_count: usize = msg_send![displays, count];
                let mut matched_display: *mut AnyObject = null_mut();
                for d in 0..disp_count {
                    let disp: *mut AnyObject = msg_send![displays, objectAtIndex: d];
                    if disp.is_null() {
                        continue;
                    }
                    let did: u32 = msg_send![disp, displayID];
                    if did == vdisp.display_id {
                        matched_display = disp;
                        break;
                    }
                }
                if matched_display.is_null() {
                    return None;
                }

                let target_frame: NSRect = msg_send![target_window, frame];
                let display_frame: NSRect = msg_send![matched_display, frame];
                let target_rect = CaptureRect::new(
                    target_frame.origin.x,
                    target_frame.origin.y,
                    target_frame.size.width,
                    target_frame.size.height,
                );
                let disp_rect =
                    if display_frame.size.width > 0.0 && display_frame.size.height > 0.0 {
                        CaptureRect::new(
                            display_frame.origin.x,
                            display_frame.origin.y,
                            display_frame.size.width,
                            display_frame.size.height,
                        )
                    } else {
                        CaptureRect::new(vdisp.x, vdisp.y, vdisp.w, vdisp.h)
                    };

                let source_rect = compute_virtual_display_source_rect(target_rect, disp_rect)?;

                let owning_app: *mut AnyObject = msg_send![target_window, owningApplication];
                if owning_app.is_null() {
                    return None;
                }
                let target_pid: i32 = msg_send![owning_app, processID];
                if target_pid <= 0 {
                    return None;
                }

                let mut candidates = Vec::with_capacity(window_count);
                let mut win_ptrs: HashMap<u32, *mut AnyObject> =
                    HashMap::with_capacity(window_count);
                let mut backdrop_app: *mut AnyObject = null_mut();
                let mut helper_pid: i32 = 0;
                for j in 0..window_count {
                    let w_obj: *mut AnyObject = msg_send![windows, objectAtIndex: j];
                    if w_obj.is_null() {
                        continue;
                    }
                    let w_id: u32 = msg_send![w_obj, windowID];
                    let w_app: *mut AnyObject = msg_send![w_obj, owningApplication];
                    let w_pid: i32 = if w_app.is_null() {
                        0
                    } else {
                        msg_send![w_app, processID]
                    };
                    if backdrop_window_id == Some(w_id) && !w_app.is_null() && w_pid > 0 {
                        backdrop_app = w_app;
                        helper_pid = w_pid;
                    }
                    let w_layer: isize = msg_send![w_obj, windowLayer];
                    candidates.push(CaptureWindowCandidate {
                        window_id: w_id,
                        owner_pid: w_pid,
                        window_layer: w_layer,
                    });
                    win_ptrs.insert(w_id, w_obj);
                }

                let effective_backdrop = if !backdrop_app.is_null() && helper_pid > 0 {
                    backdrop_window_id
                } else {
                    None
                };
                let excluded_ids = select_virtual_display_excluded_windows_with_backdrop(
                    window_id,
                    target_pid,
                    effective_backdrop,
                    helper_pid,
                    &candidates,
                );
                let included_apps: Retained<AnyObject> =
                    msg_send![objc2::class!(NSMutableArray), new];
                let _: () = msg_send![&*included_apps, addObject: owning_app];
                if !backdrop_app.is_null() && helper_pid != target_pid {
                    let _: () = msg_send![&*included_apps, addObject: backdrop_app];
                }
                let excepting_windows: Retained<AnyObject> =
                    msg_send![objc2::class!(NSMutableArray), new];
                for excl_id in excluded_ids {
                    if let Some(&excl_ptr) = win_ptrs.get(&excl_id) {
                        let _: () = msg_send![&*excepting_windows, addObject: excl_ptr];
                    }
                }

                let filter_alloc: Allocated<AnyObject> =
                    msg_send![objc2::class!(SCContentFilter), alloc];
                let filter: Option<Retained<AnyObject>> = msg_send![
                    filter_alloc,
                    initWithDisplay: matched_display,
                    includingApplications: &*included_apps,
                    exceptingWindows: &*excepting_windows
                ];
                let filter = filter?;
                Some((filter, source_rect))
            }
        }

        fn configure(
            &self,
            content: *mut AnyObject,
            window_id: u32,
            width: i32,
            height: i32,
            virtual_display: Option<VirtualDisplayInfo>,
            backdrop_window_id: Option<u32>,
        ) -> bool {
            if self.cancelled.load(Ordering::Acquire) {
                return false;
            }
            let Some(ring) = self.ring_holder.lock().ok().and_then(|mut g| g.take()) else {
                return false;
            };
            let Some(tx_clone) = self.tx.lock().ok().map(|g| g.clone()) else {
                return false;
            };
            // SAFETY: Completion lends SCShareableContent and window indices are bounded by count.
            unsafe {
                let windows: *mut AnyObject = msg_send![content, windows];
                if windows.is_null() {
                    return false;
                }
                let count: usize = msg_send![windows, count];
                for i in 0..count {
                    let window: *mut AnyObject = msg_send![windows, objectAtIndex: i];
                    if window.is_null() {
                        continue;
                    }
                    let wid: u32 = msg_send![window, windowID];
                    if wid != window_id {
                        continue;
                    }
                    let (filter, source_rect) = if let Some(vdisp) = virtual_display
                        && let Some((vd_filter, sr)) = Self::build_virtual_display_filter(
                            content,
                            windows,
                            count,
                            window,
                            window_id,
                            vdisp,
                            backdrop_window_id,
                        ) {
                        (vd_filter, Some(sr))
                    } else {
                        let filter_alloc: Allocated<AnyObject> =
                            msg_send![objc2::class!(SCContentFilter), alloc];
                        let Some(filter): Option<Retained<AnyObject>> =
                            msg_send![filter_alloc, initWithDesktopIndependentWindow: window]
                        else {
                            return false;
                        };
                        (filter, None)
                    };
                    let config: Retained<AnyObject> =
                        msg_send![objc2::class!(SCStreamConfiguration), new];
                    let _: () = msg_send![&*config, setWidth: width.max(1) as usize];
                    let _: () = msg_send![&*config, setHeight: height.max(1) as usize];
                    if let Some(sr) = source_rect {
                        let cg_sr = NSRect::new(
                            NSPoint::new(sr.x, sr.y),
                            NSSize::new(sr.width, sr.height),
                        );
                        let _: () = msg_send![&*config, setSourceRect: cg_sr];
                    }
                    let _: () = msg_send![&*config, setPixelFormat: BGRA_FOURCC];
                    let _: () = msg_send![&*config, setShowsCursor: false];
                    let _: () = msg_send![&*config, setQueueDepth: 3isize];
                    let _: () = msg_send![&*config, setMinimumFrameInterval: FRAME_INTERVAL_60FPS];
                    let output = HelperOutput::alloc().set_ivars(OutputState {
                        window_id,
                        ring: Mutex::new(ring),
                        tx: Mutex::new(tx_clone),
                        cancelled: AtomicBool::new(false),
                    });
                    let output: Retained<HelperOutput> = msg_send![super(output), init];
                    let stream_alloc: Allocated<AnyObject> =
                        msg_send![objc2::class!(SCStream), alloc];
                    let Some(stream): Option<Retained<AnyObject>> = msg_send![
                        stream_alloc,
                        initWithFilter: &*filter,
                        configuration: &*config,
                        delegate: &*output
                    ] else {
                        return false;
                    };
                    let mut error: *mut AnyObject = null_mut();
                    let queue =
                        dispatch_queue_create(c"org.waycompose.hw-helper.capture".as_ptr(), null());
                    if queue.is_null() {
                        return false;
                    }
                    let ok: bool = msg_send![
                        &*stream,
                        addStreamOutput: &*output,
                        type: 0isize,
                        sampleHandlerQueue: queue,
                        error: &mut error
                    ];
                    dispatch_release(queue);
                    if !ok {
                        return false;
                    }
                    if self.cancelled.load(Ordering::Acquire) {
                        output.ivars().cancelled.store(true, Ordering::Release);
                        return false;
                    }
                    let tx_started = self.tx.lock().ok().map(|g| g.clone());
                    let started = RcBlock::new(move |err: *mut AnyObject| {
                        if !err.is_null()
                            && let Some(ref tx) = tx_started
                        {
                            let _ = tx.send(CaptureStreamEvent::Stopped {
                                window_id,
                                reason: "SCStream start failed".to_string(),
                            });
                        }
                    });
                    let _: () = msg_send![&*stream, startCaptureWithCompletionHandler: &*started];
                    // Wrap in `RunningStream` immediately so any cancellation or
                    // lock failure drops it and invokes `stopCaptureWithCompletionHandler:`.
                    let running_stream = RunningStream { stream, output };
                    if let Ok(mut running) = self.running.lock() {
                        if self.cancelled.load(Ordering::Acquire) {
                            drop(running_stream);
                            return false;
                        }
                        *running = Some(running_stream);
                        return true;
                    }
                    drop(running_stream);
                    return false;
                }
            }
            false
        }
    }

    pub struct MacOsCaptureManager {
        sessions: Mutex<HashMap<u32, Arc<CaptureSession>>>,
        prompted_once: AtomicBool,
    }

    impl MacOsCaptureManager {
        pub fn new() -> Self {
            Self {
                sessions: Mutex::new(HashMap::new()),
                prompted_once: AtomicBool::new(false),
            }
        }

        pub fn permission(&self, request: bool) -> bool {
            // SAFETY: Non-prompting Screen Recording TCC preflight query.
            let granted = unsafe { CGPreflightScreenCaptureAccess() };
            if granted {
                return true;
            }
            if request && !self.prompted_once.swap(true, Ordering::AcqRel) {
                // SAFETY: One-shot macOS TCC Screen Recording prompt for WaycomposeHardwareHelper.app.
                return unsafe { CGRequestScreenCaptureAccess() };
            }
            false
        }

        pub fn request_screen_capture_access(&self) -> bool {
            // SAFETY: Triggers macOS TCC Screen Recording registration/prompt for WaycomposeHardwareHelper.app.
            unsafe { CGRequestScreenCaptureAccess() }
        }

        pub fn start_capture(
            &self,
            window_id: u32,
            width: i32,
            height: i32,
            virtual_display: Option<VirtualDisplayInfo>,
            backdrop_window_id: Option<u32>,
            tx: mpsc::Sender<CaptureStreamEvent>,
        ) -> Result<CaptureSessionInfo, CaptureStartError> {
            if !self.permission(true) {
                return Err(CaptureStartError::permission_denied(
                    "macOS Screen Recording permission not granted for WaycomposeHardwareHelper.app",
                ));
            }
            self.stop_capture(window_id);
            let ring = CaptureShmRing::create(window_id, width, height)
                .map_err(|e| CaptureStartError::failed(format!("create capture shm: {e}")))?;
            let info = CaptureSessionInfo {
                window_id,
                shm_path: ring.path_str(),
                slots: ring.slots(),
                slot_bytes: ring.slot_bytes(),
            };
            let session = Arc::new(CaptureSession {
                cancelled: AtomicBool::new(false),
                ring_holder: Mutex::new(Some(ring)),
                tx: Mutex::new(tx),
                running: Mutex::new(None),
            });
            if let Ok(mut map) = self.sessions.lock() {
                map.insert(window_id, Arc::clone(&session));
            }
            session.start(window_id, width, height, virtual_display, backdrop_window_id);
            Ok(info)
        }

        pub fn refresh_backdrop_filter(
            &self,
            window_id: u32,
            virtual_display: Option<VirtualDisplayInfo>,
            backdrop_window_id: Option<u32>,
        ) {
            let session = self
                .sessions
                .lock()
                .ok()
                .and_then(|map| map.get(&window_id).cloned());
            if let Some(session) = session {
                session.refresh_filter(window_id, virtual_display, backdrop_window_id);
            }
        }

        pub fn stop_capture(&self, window_id: u32) {
            if let Ok(mut map) = self.sessions.lock()
                && let Some(session) = map.remove(&window_id)
            {
                session.cancel();
            }
        }

        pub fn stop_all(&self) {
            if let Ok(mut map) = self.sessions.lock() {
                for (_, session) in map.drain() {
                    session.cancel();
                }
            }
        }
    }

    impl Drop for MacOsCaptureManager {
        fn drop(&mut self) {
            if let Ok(mut map) = self.sessions.lock() {
                for (_, session) in map.drain() {
                    session.cancel();
                }
            }
        }
    }
}

#[cfg(target_os = "macos")]
mod macos_ax {
    use super::*;
    use block2::RcBlock;
    use objc2::runtime::AnyObject;
    use objc2::{class, msg_send};
    use objc2_foundation::NSString;
    use std::collections::{HashSet, VecDeque};
    use std::ffi::c_void;
    use std::ptr::NonNull;
    use std::sync::Condvar;
    use std::thread::JoinHandle;
    use wc_macos_abi::{
        ax::{self, AxElement},
        cf::{CfDict, CfRef, CfString},
        dylib::DynamicLibrary,
    };

    type CFTypeRef = *const c_void;
    type CFArrayRef = *const c_void;
    type CFDictionaryRef = *const c_void;
    type CFStringRef = *const c_void;
    type CFRunLoopRef = *mut c_void;
    type CFRunLoopSourceRef = *mut c_void;
    type AXUIElementRef = *mut c_void;
    type AXValueRef = *mut c_void;
    type AXObserverRef = *mut c_void;
    type AXError = i32;

    type AXObserverCallback = unsafe extern "C" fn(
        observer: AXObserverRef,
        element: AXUIElementRef,
        notification: CFStringRef,
        refcon: *mut c_void,
    );

    const K_AX_ERROR_SUCCESS: AXError = 0;
    const K_AX_VALUE_TYPE_CGPOINT: u32 = 1;
    const K_AX_VALUE_TYPE_CGSIZE: u32 = 2;
    const K_CG_WINDOW_LIST_OPTION_ALL: u32 = 0;
    const K_CG_WINDOW_LIST_OPTION_INCLUDING_WINDOW: u32 = 1 << 3;
    const K_CG_WINDOW_LIST_EXCLUDE_DESKTOP_ELEMENTS: u32 = 1 << 4;
    const DEFAULT_MACOS_TITLEBAR_PT: f64 = 28.0;
    const MENU_MAX_DEPTH: usize = 4;
    const MENU_MAX_ITEMS: usize = 512;
    const K_CF_NUMBER_SINT64_TYPE: isize = 4;
    const RUSAGE_INFO_V4: libc::c_int = 4;
    const NS_APP_ACTIVATION_POLICY_REGULAR: isize = 0;

    const AX_OBSERVED_NOTIFICATIONS: &[&str] = &[
        "AXMoved",
        "AXResized",
        "AXWindowMiniaturized",
        "AXWindowDeminiaturized",
        "AXTitleChanged",
        "AXFocusedWindowChanged",
        "AXWindowCreated",
        "AXUIElementDestroyed",
    ];

    const NS_WORKSPACE_NOTIFICATIONS: &[&str] = &[
        "NSWorkspaceDidLaunchApplicationNotification",
        "NSWorkspaceDidActivateApplicationNotification",
        "NSWorkspaceDidTerminateApplicationNotification",
    ];

    #[repr(C)]
    #[derive(Debug, Clone, Copy, Default)]
    struct CGPoint {
        x: f64,
        y: f64,
    }

    #[repr(C)]
    #[derive(Debug, Clone, Copy, Default)]
    struct CGSize {
        width: f64,
        height: f64,
    }

    #[repr(C)]
    #[derive(Debug, Clone, Copy, Default)]
    struct CGRect {
        origin: CGPoint,
        size: CGSize,
    }

    #[repr(C)]
    struct CFRunLoopSourceContext {
        version: isize,
        info: *mut c_void,
        retain: Option<unsafe extern "C" fn(*const c_void) -> *const c_void>,
        release: Option<unsafe extern "C" fn(*const c_void)>,
        copy_description: Option<unsafe extern "C" fn(*const c_void) -> CFStringRef>,
        equal: Option<unsafe extern "C" fn(*const c_void, *const c_void) -> u8>,
        hash: Option<unsafe extern "C" fn(*const c_void) -> usize>,
        schedule: Option<unsafe extern "C" fn(*mut c_void, CFRunLoopRef, CFStringRef)>,
        cancel: Option<unsafe extern "C" fn(*mut c_void, CFRunLoopRef, CFStringRef)>,
        perform: Option<unsafe extern "C" fn(*mut c_void)>,
    }

    #[link(name = "AppKit", kind = "framework")]
    unsafe extern "C" {}

    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        fn CFArrayGetCount(array: CFArrayRef) -> isize;
        fn CFArrayGetValueAtIndex(array: CFArrayRef, idx: isize) -> CFTypeRef;
        fn CFDictionaryGetValue(dict: CFDictionaryRef, key: CFTypeRef) -> CFTypeRef;
        fn CFBooleanGetValue(boolean: CFTypeRef) -> bool;
        fn CFNumberGetValue(number: CFTypeRef, the_type: isize, value_ptr: *mut c_void) -> bool;
        fn CFRunLoopGetCurrent() -> CFRunLoopRef;
        fn CFRunLoopRun();
        fn CFRunLoopStop(rl: CFRunLoopRef);
        fn CFRunLoopWakeUp(rl: CFRunLoopRef);
        fn CFRunLoopAddSource(
            rl: CFRunLoopRef,
            source: CFRunLoopSourceRef,
            mode: CFStringRef,
        );
        fn CFRunLoopRemoveSource(
            rl: CFRunLoopRef,
            source: CFRunLoopSourceRef,
            mode: CFStringRef,
        );
        fn CFRunLoopSourceCreate(
            allocator: CFTypeRef,
            order: isize,
            context: *mut CFRunLoopSourceContext,
        ) -> CFRunLoopSourceRef;
        fn CFRunLoopSourceSignal(source: CFRunLoopSourceRef);
        fn CFRunLoopSourceInvalidate(source: CFRunLoopSourceRef);
        fn CFDictionaryCreate(
            allocator: CFTypeRef,
            keys: *const CFTypeRef,
            values: *const CFTypeRef,
            num_values: isize,
            key_callbacks: *const c_void,
            value_callbacks: *const c_void,
        ) -> CFDictionaryRef;
        static kCFTypeDictionaryKeyCallBacks: u8;
        static kCFTypeDictionaryValueCallBacks: u8;
        static kCFRunLoopDefaultMode: CFStringRef;
        static kCFBooleanTrue: CFTypeRef;
        static kCFBooleanFalse: CFTypeRef;
    }

    #[link(name = "CoreGraphics", kind = "framework")]
    unsafe extern "C" {
        fn CGWindowListCopyWindowInfo(option: u32, relative_to_window: u32) -> CFArrayRef;
        fn CGRectMakeWithDictionaryRepresentation(dict: CFDictionaryRef, rect: *mut CGRect)
        -> bool;
        static kCGWindowBounds: CFStringRef;
    }

    #[link(name = "ApplicationServices", kind = "framework")]
    unsafe extern "C" {
        fn AXUIElementGetPid(element: AXUIElementRef, pid: *mut i32) -> AXError;
        fn AXUIElementCopyAttributeValue(
            element: AXUIElementRef,
            attribute: CFStringRef,
            value: *mut CFTypeRef,
        ) -> AXError;
        fn AXUIElementSetAttributeValue(
            element: AXUIElementRef,
            attribute: CFStringRef,
            value: CFTypeRef,
        ) -> AXError;
        fn AXUIElementIsAttributeSettable(
            element: AXUIElementRef,
            attribute: CFStringRef,
            settable: *mut u8,
        ) -> AXError;
        fn AXUIElementPerformAction(element: AXUIElementRef, action: CFStringRef) -> AXError;
        fn AXValueCreate(the_type: u32, value_ptr: *const c_void) -> AXValueRef;
        fn AXValueGetValue(
            value: AXValueRef,
            the_type: u32,
            value_ptr: *mut c_void,
        ) -> bool;
        fn AXObserverCreate(
            application: i32,
            callback: AXObserverCallback,
            out_observer: *mut AXObserverRef,
        ) -> AXError;
        fn AXObserverAddNotification(
            observer: AXObserverRef,
            element: AXUIElementRef,
            notification: CFStringRef,
            refcon: *mut c_void,
        ) -> AXError;
        fn AXObserverRemoveNotification(
            observer: AXObserverRef,
            element: AXUIElementRef,
            notification: CFStringRef,
        ) -> AXError;
        fn AXObserverGetRunLoopSource(observer: AXObserverRef) -> CFRunLoopSourceRef;
        fn AXIsProcessTrustedWithOptions(options: CFDictionaryRef) -> u8;
        static kAXTrustedCheckOptionPrompt: CFStringRef;
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct MachTimebaseInfo {
        numer: u32,
        denom: u32,
    }

    #[link(name = "System")]
    unsafe extern "C" {
        fn proc_pid_rusage(
            pid: libc::c_int,
            flavor: libc::c_int,
            buffer: *mut libc::rusage_info_v4,
        ) -> libc::c_int;
        fn mach_timebase_info(info: *mut MachTimebaseInfo) -> libc::c_int;
    }

    fn mach_ticks_to_ns(ticks: u64) -> u64 {
        let mut info = MachTimebaseInfo::default();
        // SAFETY: `info` is a valid writable MachTimebaseInfo struct.
        let rc = unsafe { mach_timebase_info(&mut info) };
        if rc != 0 || info.denom == 0 {
            return ticks;
        }
        ((u128::from(ticks) * u128::from(info.numer)) / u128::from(info.denom)) as u64
    }

    fn ax_copy_i64(elem: AXUIElementRef, attr: &str) -> Option<i64> {
        let val = ax_copy_attr(elem, attr)?;
        let mut out: i64 = 0;
        // SAFETY: Output pointer matches `K_CF_NUMBER_SINT64_TYPE` and `val` is retained.
        let ok = unsafe {
            CFNumberGetValue(
                val.as_ptr(),
                K_CF_NUMBER_SINT64_TYPE,
                (&mut out as *mut i64).cast(),
            )
        };
        ok.then_some(out)
    }

    fn format_ax_shortcut(elem: AXUIElementRef) -> Option<String> {
        let cmd_char = ax_copy_string(elem, "AXMenuItemCmdChar").filter(|s| !s.is_empty());
        let virtual_key = ax_copy_i64(elem, "AXMenuItemCmdVirtualKey").and_then(|vk| match vk {
            36 | 76 => Some("Return"),
            48 => Some("Tab"),
            49 => Some("Space"),
            51 => Some("Backspace"),
            53 => Some("Esc"),
            117 => Some("Delete"),
            123 => Some("Left"),
            124 => Some("Right"),
            125 => Some("Down"),
            126 => Some("Up"),
            _ => None,
        });
        let key_name = match (cmd_char, virtual_key) {
            (Some(c), _) => c,
            (None, Some(vk)) => vk.to_string(),
            (None, None) => return None,
        };
        let mods = ax_copy_i64(elem, "AXMenuItemCmdModifiers").unwrap_or(0);
        let mut parts: Vec<&str> = Vec::new();
        if (mods & (1 << 2)) != 0 {
            parts.push("Ctrl");
        }
        if (mods & (1 << 1)) != 0 {
            parts.push("Alt");
        }
        if (mods & (1 << 0)) != 0 {
            parts.push("Shift");
        }
        if (mods & (1 << 3)) == 0 {
            parts.push("Cmd");
        }
        parts.push(&key_name);
        Some(parts.join("+"))
    }

    fn ax_find_submenu(elem: AXUIElementRef) -> Option<CfRef<()>> {
        let children = ax_copy_attr(elem, "AXChildren")?;
        // SAFETY: `children` is a retained CFArray of AXUIElement references.
        let count = unsafe { CFArrayGetCount(children.as_ptr()) };
        for i in 0..count {
            // SAFETY: `i` is in bounds; retain matching AXMenu child.
            let child = unsafe { CFArrayGetValueAtIndex(children.as_ptr(), i) as AXUIElementRef };
            if child.is_null() {
                continue;
            }
            let role = ax_copy_string(child, "AXRole").unwrap_or_default();
            if role == "AXMenu" {
                // SAFETY: `child` is a borrowed CF object from `children`.
                return unsafe { CfRef::from_borrowed(child) };
            }
        }
        None
    }

    fn walk_ax_menu_children(
        menu_elem: AXUIElementRef,
        prefix_path: &[u32],
        depth: usize,
        next_id: &mut u32,
        total_items: &mut usize,
    ) -> Vec<MenuNode> {
        if depth > MENU_MAX_DEPTH || *total_items >= MENU_MAX_ITEMS {
            return Vec::new();
        }
        let Some(children) = ax_copy_attr(menu_elem, "AXChildren") else {
            return Vec::new();
        };
        // SAFETY: `children` is a retained CFArray of AXUIElement references.
        let count = unsafe { CFArrayGetCount(children.as_ptr()) };
        let mut out = Vec::new();
        for i in 0..count {
            if *total_items >= MENU_MAX_ITEMS {
                break;
            }
            // SAFETY: `i` is in bounds; element remains alive while `children` is retained.
            let item = unsafe { CFArrayGetValueAtIndex(children.as_ptr(), i) as AXUIElementRef };
            if item.is_null() {
                continue;
            }
            let label = ax_copy_string(item, "AXTitle").unwrap_or_default();
            let subrole = ax_copy_string(item, "AXSubrole").unwrap_or_default();
            let raw_enabled = ax_copy_bool(item, "AXEnabled").unwrap_or(true);
            let checked = ax_copy_string(item, "AXMenuItemMarkChar")
                .is_some_and(|mark| !mark.trim().is_empty());
            let shortcut = format_ax_shortcut(item);

            let mut path = Vec::with_capacity(prefix_path.len() + 1);
            path.extend_from_slice(prefix_path);
            path.push(i as u32);

            let id = *next_id;
            *next_id = next_id.saturating_add(1);
            *total_items += 1;

            let sub_children = if depth < MENU_MAX_DEPTH {
                if let Some(sub_menu) = ax_find_submenu(item) {
                    walk_ax_menu_children(
                        sub_menu.as_ptr(),
                        &path,
                        depth + 1,
                        next_id,
                        total_items,
                    )
                } else {
                    Vec::new()
                }
            } else {
                Vec::new()
            };

            let is_separator = subrole == "AXMenuItemSeparator"
                || (label.is_empty() && sub_children.is_empty() && !raw_enabled);
            let enabled = if is_separator { false } else { raw_enabled };

            out.push(MenuNode {
                id,
                path,
                label,
                enabled,
                checked,
                is_separator,
                shortcut,
                children: sub_children,
            });
        }
        out
    }

    fn cf_str(name: &str) -> Result<CfString, String> {
        CfString::new(name).ok_or_else(|| format!("CFString allocation failed for {name}"))
    }

    fn cf_string_to_rust(s: CFStringRef) -> Option<String> {
        // SAFETY: AX supplies a borrowed notification or string attribute.
        unsafe { CfString::from_borrowed(s.cast_mut()) }?.to_utf8()
    }

    fn window_dictionaries(options: u32, relative: u32) -> impl Iterator<Item = CfDict> {
        // SAFETY: CGWindowListCopyWindowInfo returns a +1 CFArray or null.
        let list = unsafe {
            CfRef::<()>::from_owned(CGWindowListCopyWindowInfo(options, relative).cast_mut())
        };
        list.into_iter().flat_map(|list| {
            // SAFETY: The iterator owns the array until the final indexed read.
            let count = unsafe { CFArrayGetCount(list.as_ptr()) };
            (0..count).filter_map(move |i| {
                // SAFETY: `i` is in bounds; retain the dictionary before yielding it.
                unsafe {
                    CfDict::from_borrowed(CFArrayGetValueAtIndex(list.as_ptr(), i).cast_mut())
                }
            })
        })
    }

    fn dict_i32(dict: &CfDict, key: &str) -> Option<i32> {
        dict.integer(key)?.try_into().ok()
    }

    fn bundle_id_for_pid(pid: i32) -> Option<String> {
        if pid <= 0 {
            return None;
        }
        // SAFETY: `NSRunningApplication` class method returns an autoreleased object or null.
        unsafe {
            let app: *mut AnyObject = msg_send![
                class!(NSRunningApplication),
                runningApplicationWithProcessIdentifier: pid
            ];
            if app.is_null() {
                return None;
            }
            let bundle_obj: *mut NSString = msg_send![app, bundleIdentifier];
            if bundle_obj.is_null() {
                None
            } else {
                Some((*bundle_obj).to_string())
            }
        }
    }

    fn ax_window_id(elem: AXUIElementRef) -> Option<u32> {
        type GetWindowFn = unsafe extern "C" fn(AXUIElementRef, *mut u32) -> AXError;
        static LIB: std::sync::OnceLock<Option<DynamicLibrary>> = std::sync::OnceLock::new();
        // SAFETY: Trusted Apple umbrella framework retained for process lifetime.
        let lib = LIB
            .get_or_init(|| unsafe {
                DynamicLibrary::open(
                    "/System/Library/Frameworks/ApplicationServices.framework/ApplicationServices",
                )
                .ok()
            })
            .as_ref()?;
        // SAFETY: Optional symbol takes an AX element and a writable CGWindowID.
        let func = unsafe { lib.symbol::<GetWindowFn>("_AXUIElementGetWindow") }.ok()?;
        let mut wid: u32 = 0;
        // SAFETY: `elem` is borrowed from a live array/callback and `wid` is writable.
        let err = unsafe { func(elem, &mut wid) };
        (err == K_AX_ERROR_SUCCESS && wid != 0).then_some(wid)
    }

    fn ax_attribute(elem: AXUIElementRef, name: &str) -> Result<CfRef<()>, AXError> {
        let key = cf_str(name).map_err(|_| -25200)?;
        let mut val: CFTypeRef = std::ptr::null();
        // SAFETY: `elem` is live through the call, `key` is a CFString, and Copy writes a +1 ref.
        unsafe {
            let err = AXUIElementCopyAttributeValue(elem, key.as_ptr(), &mut val);
            if err != K_AX_ERROR_SUCCESS {
                return Err(err);
            }
            CfRef::from_owned(val.cast_mut()).ok_or(err)
        }
    }

    fn ax_copy_attr(elem: AXUIElementRef, name: &str) -> Option<CfRef<()>> {
        ax_attribute(elem, name).ok()
    }

    fn ax_copy_point(elem: AXUIElementRef, attr: &str) -> Option<CGPoint> {
        let val = ax_copy_attr(elem, attr)?;
        let mut pt = CGPoint::default();
        // SAFETY: Output struct matches `K_AX_VALUE_TYPE_CGPOINT` and `val` is retained.
        let ok = unsafe {
            AXValueGetValue(
                val.as_ptr(),
                K_AX_VALUE_TYPE_CGPOINT,
                (&mut pt as *mut CGPoint).cast(),
            )
        };
        ok.then_some(pt)
    }

    fn ax_copy_size(elem: AXUIElementRef, attr: &str) -> Option<CGSize> {
        let val = ax_copy_attr(elem, attr)?;
        let mut sz = CGSize::default();
        // SAFETY: Output struct matches `K_AX_VALUE_TYPE_CGSIZE` and `val` is retained.
        let ok = unsafe {
            AXValueGetValue(
                val.as_ptr(),
                K_AX_VALUE_TYPE_CGSIZE,
                (&mut sz as *mut CGSize).cast(),
            )
        };
        ok.then_some(sz)
    }

    fn ax_copy_string(elem: AXUIElementRef, attr: &str) -> Option<String> {
        let val = ax_copy_attr(elem, attr)?;
        cf_string_to_rust(val.as_ptr())
    }

    fn ax_copy_bool(elem: AXUIElementRef, attr: &str) -> Option<bool> {
        let val = ax_copy_attr(elem, attr)?;
        // SAFETY: Requested AX attribute is boolean and `val` owns the reference.
        Some(unsafe { CFBooleanGetValue(val.as_ptr()) })
    }

    fn ax_copy_rect(elem: AXUIElementRef) -> Option<(f64, f64, f64, f64)> {
        let pos = ax_copy_point(elem, "AXPosition")?;
        let sz = ax_copy_size(elem, "AXSize")?;
        Some((pos.x, pos.y, sz.width, sz.height))
    }

    fn ax_is_size_settable(elem: AXUIElementRef) -> Option<bool> {
        let key = cf_str("AXSize").ok()?;
        let mut settable: u8 = 0;
        // SAFETY: `elem` is live through the call, `key` is a CFString, and `settable` is writable.
        let err = unsafe { AXUIElementIsAttributeSettable(elem, key.as_ptr(), &mut settable) };
        (err == K_AX_ERROR_SUCCESS).then_some(settable != 0)
    }

    fn emit_existing_ax_windows(pid: i32, app_elem: AXUIElementRef, tx: &mpsc::Sender<AxStreamEvent>) {
        let Some(windows) = ax_copy_attr(app_elem, "AXWindows") else {
            return;
        };
        let bundle_id = bundle_id_for_pid(pid).unwrap_or_default();
        // SAFETY: `AXWindows` is a retained CFArray of AXUIElement references.
        let count = unsafe { CFArrayGetCount(windows.as_ptr()) };
        for i in 0..count {
            // SAFETY: `i` is in bounds and element stays borrowed for this iteration.
            let win = unsafe { CFArrayGetValueAtIndex(windows.as_ptr(), i) as AXUIElementRef };
            if win.is_null() {
                continue;
            }
            let (Some(cg_window_id), Some((x, y, width, height))) =
                (ax_window_id(win), ax_copy_rect(win))
            else {
                continue;
            };
            if width < 1.0 || height < 1.0 {
                continue;
            }
            let title = ax_copy_string(win, "AXTitle")
                .filter(|t| !t.is_empty())
                .unwrap_or_else(|| bundle_id.clone());
            let minimized = ax_copy_bool(win, "AXMinimized").unwrap_or(false);
            let crop_top = compute_ax_crop_top(win);
            let _ = tx.send(AxStreamEvent::WindowCreated {
                info: AxWindowInfo {
                    cg_window_id,
                    host_pid: pid,
                    bundle_id: bundle_id.clone(),
                    title,
                    x,
                    y,
                    width,
                    height,
                    crop_top,
                    on_screen: !minimized,
                    minimized,
                    active: false,
                },
            });
        }
    }

    fn compute_crop_top_from_rects(
        window_y: f64,
        window_height: f64,
        content_y: Option<f64>,
        toolbar_bottom_y: Option<f64>,
        close_button_y_and_h: Option<(f64, f64)>,
        has_standard_titlebar: bool,
    ) -> f64 {
        if !window_height.is_finite() || window_height <= 1.0 {
            return 0.0;
        }
        let max_crop = (window_height * 0.5).max(0.0);
        let candidate = if let Some(cy) = content_y
            && cy.is_finite()
            && cy > window_y + 1.0
        {
            cy - window_y
        } else if let Some(tb) = toolbar_bottom_y
            && tb.is_finite()
            && tb > window_y + 1.0
        {
            tb - window_y
        } else if let Some((by, bh)) = close_button_y_and_h
            && by.is_finite()
            && bh.is_finite()
            && bh > 0.0
            && by >= window_y
        {
            (by - window_y) * 2.0 + bh
        } else if has_standard_titlebar {
            DEFAULT_MACOS_TITLEBAR_PT
        } else {
            0.0
        };
        if candidate.is_finite() && candidate > 0.0 {
            candidate.min(max_crop)
        } else {
            0.0
        }
    }

    fn compute_ax_crop_top(win: AXUIElementRef) -> f64 {
        let Some((_, win_y, _, win_h)) = ax_copy_rect(win) else {
            return 0.0;
        };
        let close_rect = ax_copy_attr(win, "AXCloseButton")
            .and_then(|btn| ax_copy_rect(btn.as_ptr()).map(|(_, y, _, h)| (y, h)));
        let toolbar_bottom_y = ax_copy_attr(win, "AXToolbar")
            .and_then(|tb| ax_copy_rect(tb.as_ptr()).map(|(_, y, _, h)| y + h));

        let mut content_y: Option<f64> = None;
        if let Some(children) = ax_copy_attr(win, "AXChildren") {
            // SAFETY: Retained AX attribute is a CFArray and outlives this loop.
            let count = unsafe { CFArrayGetCount(children.as_ptr()) };
            for i in 0..count {
                // SAFETY: `i` is in bounds; element stays borrowed for this iteration.
                let child =
                    unsafe { CFArrayGetValueAtIndex(children.as_ptr(), i) as AXUIElementRef };
                if child.is_null() {
                    continue;
                }
                let role = ax_copy_string(child, "AXRole").unwrap_or_default();
                let is_content_role = matches!(
                    role.as_str(),
                    "AXScrollArea"
                        | "AXWebArea"
                        | "AXSplitGroup"
                        | "AXTabGroup"
                        | "AXGroup"
                        | "AXTextArea"
                );
                if !is_content_role {
                    continue;
                }
                if let Some((_, cy, _, ch)) = ax_copy_rect(child)
                    && cy > win_y + 1.0
                    && ch >= win_h * 0.35
                {
                    content_y = Some(match content_y {
                        Some(prev) => prev.min(cy),
                        None => cy,
                    });
                }
            }
        }

        compute_crop_top_from_rects(
            win_y,
            win_h,
            content_y,
            toolbar_bottom_y,
            close_rect,
            close_rect.is_some(),
        )
    }

    fn with_ax_window<F>(host_pid: i32, cg_window_id: u32, f: F) -> Result<(), String>
    where
        F: FnOnce(AXUIElementRef) -> Result<(), String>,
    {
        if !ax::is_process_trusted() {
            return Err(
                "macOS Accessibility permission (AXIsProcessTrusted) is not granted for WaycomposeHardwareHelper.app"
                    .to_string(),
            );
        }
        let app = AxElement::application(host_pid)
            .ok_or_else(|| format!("AXUIElementCreateApplication failed for pid {host_pid}"))?;
        let value = ax_attribute(app.as_ptr(), "AXWindows").map_err(|err| {
            format!(
                "AXUIElementCopyAttributeValue(AXWindows) failed for pid {host_pid} (AXError={err})"
            )
        })?;
        // SAFETY: `AXWindows` is a retained CFArray of AXUIElement references.
        let count = unsafe { CFArrayGetCount(value.as_ptr()) };
        let mut matched: Option<AXUIElementRef> = None;
        let mut first: Option<AXUIElementRef> = None;
        for i in 0..count {
            // SAFETY: `i` is in bounds; element stays borrowed through `f`.
            let elem = unsafe { CFArrayGetValueAtIndex(value.as_ptr(), i) as AXUIElementRef };
            if elem.is_null() {
                continue;
            }
            if first.is_none() {
                first = Some(elem);
            }
            if ax_window_id(elem) == Some(cg_window_id) {
                matched = Some(elem);
                break;
            }
        }
        match matched.or(first) {
            Some(win_elem) => f(win_elem),
            None => Err(format!(
                "no AXWindow found for pid {host_pid} cg_window_id {cg_window_id}"
            )),
        }
    }

    enum ObserverCmd {
        WatchPid(i32),
        UnwatchPid(i32),
        Stop,
    }

    struct ObservedApp {
        observer: CfRef<()>,
        app_elem: AxElement,
        refcon: *mut AxCallbackContext,
    }

    // SAFETY: `observed_apps` is mutated exclusively on the dedicated observer CFRunLoop thread.
    unsafe impl Send for ObservedApp {}

    struct AxCallbackContext {
        pid: i32,
        tx: mpsc::Sender<AxStreamEvent>,
    }

    struct RunLoopControl {
        commands: Mutex<VecDeque<ObserverCmd>>,
        tx: mpsc::Sender<AxStreamEvent>,
        run_loop: Mutex<Option<(usize, usize)>>,
        ready_cv: Condvar,
        observed_apps: Mutex<HashMap<i32, ObservedApp>>,
    }

    unsafe extern "C" fn ax_observer_callback(
        _observer: AXObserverRef,
        element: AXUIElementRef,
        notification: CFStringRef,
        refcon: *mut c_void,
    ) {
        if refcon.is_null() {
            return;
        }
        // SAFETY: The observer retains its boxed callback context until deregistration.
        let ctx = unsafe { &*(refcon as *const AxCallbackContext) };
        let Some(notif) = cf_string_to_rust(notification) else {
            return;
        };

        let mut pid = ctx.pid;
        if !element.is_null() {
            let mut elem_pid: i32 = 0;
            // SAFETY: Callback lends a live element and `elem_pid` is writable.
            if unsafe { AXUIElementGetPid(element, &mut elem_pid) } == K_AX_ERROR_SUCCESS
                && elem_pid > 0
            {
                pid = elem_pid;
            }
        }
        let wid = if !element.is_null() {
            ax_window_id(element)
        } else {
            None
        };

        match notif.as_str() {
            "AXMoved" => {
                if let (Some(cg_window_id), Some((x, y, width, height))) =
                    (wid, ax_copy_rect(element))
                {
                    let _ = ctx.tx.send(AxStreamEvent::WindowMoved {
                        cg_window_id,
                        host_pid: pid,
                        x,
                        y,
                        width,
                        height,
                    });
                }
            }
            "AXResized" => {
                if let (Some(cg_window_id), Some((x, y, width, height))) =
                    (wid, ax_copy_rect(element))
                {
                    let crop_top = compute_ax_crop_top(element);
                    let _ = ctx.tx.send(AxStreamEvent::WindowResized {
                        cg_window_id,
                        host_pid: pid,
                        x,
                        y,
                        width,
                        height,
                        crop_top,
                    });
                }
            }
            "AXWindowMiniaturized" => {
                if let Some(cg_window_id) = wid {
                    let _ = ctx.tx.send(AxStreamEvent::WindowMiniaturized {
                        cg_window_id,
                        host_pid: pid,
                        minimized: true,
                    });
                }
            }
            "AXWindowDeminiaturized" => {
                if let Some(cg_window_id) = wid {
                    let _ = ctx.tx.send(AxStreamEvent::WindowMiniaturized {
                        cg_window_id,
                        host_pid: pid,
                        minimized: false,
                    });
                }
            }
            "AXTitleChanged" => {
                if let (Some(cg_window_id), Some(title)) =
                    (wid, ax_copy_string(element, "AXTitle"))
                {
                    let _ = ctx.tx.send(AxStreamEvent::WindowTitleChanged {
                        cg_window_id,
                        host_pid: pid,
                        title,
                    });
                }
            }
            "AXFocusedWindowChanged" => {
                let _ = ctx.tx.send(AxStreamEvent::FocusedWindowChanged {
                    cg_window_id: wid,
                    host_pid: pid,
                });
            }
            "AXWindowCreated" => {
                if let (Some(cg_window_id), Some((x, y, width, height))) =
                    (wid, ax_copy_rect(element))
                {
                    let bundle_id = bundle_id_for_pid(pid).unwrap_or_default();
                    let title = ax_copy_string(element, "AXTitle")
                        .filter(|t| !t.is_empty())
                        .unwrap_or_else(|| bundle_id.clone());
                    let minimized = ax_copy_bool(element, "AXMinimized").unwrap_or(false);
                    let crop_top = compute_ax_crop_top(element);
                    let _ = ctx.tx.send(AxStreamEvent::WindowCreated {
                        info: AxWindowInfo {
                            cg_window_id,
                            host_pid: pid,
                            bundle_id,
                            title,
                            x,
                            y,
                            width,
                            height,
                            crop_top,
                            on_screen: !minimized,
                            minimized,
                            active: false,
                        },
                    });
                }
            }
            "AXUIElementDestroyed" => {
                if let Some(cg_window_id) = wid {
                    let _ = ctx.tx.send(AxStreamEvent::WindowDestroyed {
                        cg_window_id,
                        host_pid: pid,
                    });
                }
            }
            _ => {}
        }
    }

    fn detach_observed_app(rl: CFRunLoopRef, app: ObservedApp) {
        // SAFETY: Runs once on the observer thread before freeing the boxed context.
        unsafe {
            for notif in AX_OBSERVED_NOTIFICATIONS {
                let Ok(cf_notif) = cf_str(notif) else {
                    continue;
                };
                let _ = AXObserverRemoveNotification(
                    app.observer.as_ptr(),
                    app.app_elem.as_ptr(),
                    cf_notif.as_ptr(),
                );
            }
            let src = AXObserverGetRunLoopSource(app.observer.as_ptr());
            if !src.is_null() {
                CFRunLoopRemoveSource(rl, src, kCFRunLoopDefaultMode);
            }
            drop(Box::from_raw(app.refcon));
        }
    }

    unsafe extern "C" fn runloop_source_perform(info: *mut c_void) {
        if info.is_null() {
            return;
        }
        // SAFETY: The observer thread holds `ctrl` for the source's entire lifetime.
        let ctrl = unsafe { &*(info as *const RunLoopControl) };
        let cmds: Vec<ObserverCmd> = match ctrl.commands.lock() {
            Ok(mut q) => q.drain(..).collect(),
            Err(_) => return,
        };
        // SAFETY: Current thread owns its CFRunLoop.
        let current_rl = unsafe { CFRunLoopGetCurrent() };

        for cmd in cmds {
            match cmd {
                ObserverCmd::WatchPid(pid) => {
                    if pid <= 0 || !ax::is_process_trusted() {
                        continue;
                    }
                    let Ok(mut map) = ctrl.observed_apps.lock() else {
                        continue;
                    };
                    if map.contains_key(&pid) {
                        continue;
                    }
                    let mut observer: AXObserverRef = std::ptr::null_mut();
                    // SAFETY: Callback matches `AXObserverCallback` and `observer` is writable.
                    let err = unsafe { AXObserverCreate(pid, ax_observer_callback, &mut observer) };
                    if err != K_AX_ERROR_SUCCESS || observer.is_null() {
                        continue;
                    }
                    // SAFETY: Successful `AXObserverCreate` transfers one reference.
                    let Some(observer) = (unsafe { CfRef::<()>::from_owned(observer) }) else {
                        continue;
                    };
                    let Some(app_elem) = AxElement::application(pid) else {
                        continue;
                    };
                    let refcon = Box::into_raw(Box::new(AxCallbackContext {
                        pid,
                        tx: ctrl.tx.clone(),
                    }));
                    for notif in AX_OBSERVED_NOTIFICATIONS {
                        let Ok(cf_notif) = cf_str(notif) else {
                            continue;
                        };
                        // SAFETY: App, observer, and refcon survive until notification removal.
                        let _ = unsafe {
                            AXObserverAddNotification(
                                observer.as_ptr(),
                                app_elem.as_ptr(),
                                cf_notif.as_ptr(),
                                refcon.cast::<c_void>(),
                            )
                        };
                    }
                    // SAFETY: Observer owns this borrowed runloop source while registered.
                    let src = unsafe { AXObserverGetRunLoopSource(observer.as_ptr()) };
                    if !src.is_null() {
                        // SAFETY: Source and runloop are live and default mode is a CF constant.
                        unsafe { CFRunLoopAddSource(current_rl, src, kCFRunLoopDefaultMode) };
                    }
                    // Immediately enumerate existing AXWindows so windows created
                    // right before AXObserver attached are never missed.
                    emit_existing_ax_windows(pid, app_elem.as_ptr(), &ctrl.tx);
                    map.insert(
                        pid,
                        ObservedApp {
                            observer,
                            app_elem,
                            refcon,
                        },
                    );
                }
                ObserverCmd::UnwatchPid(pid) => {
                    let removed = ctrl.observed_apps.lock().ok().and_then(|mut m| m.remove(&pid));
                    if let Some(app) = removed {
                        detach_observed_app(current_rl, app);
                    }
                }
                ObserverCmd::Stop => {
                    if let Ok(mut map) = ctrl.observed_apps.lock() {
                        let drained: Vec<ObservedApp> = map.drain().map(|(_, v)| v).collect();
                        for app in drained {
                            detach_observed_app(current_rl, app);
                        }
                    }
                    // SAFETY: Executing on this live runloop.
                    unsafe { CFRunLoopStop(current_rl) };
                }
            }
        }
    }

    fn extract_workspace_app(note: *mut AnyObject) -> Option<(i32, String)> {
        if note.is_null() {
            return None;
        }
        // SAFETY: Notification lends `userInfo` and `NSRunningApplication` for the callback.
        unsafe {
            let user_info: *mut AnyObject = msg_send![note, userInfo];
            if user_info.is_null() {
                return None;
            }
            let key = NSString::from_str("NSWorkspaceApplicationKey");
            let app: *mut AnyObject = msg_send![user_info, objectForKey: &*key];
            if app.is_null() {
                return None;
            }
            let pid: i32 = msg_send![app, processIdentifier];
            let bundle_obj: *mut NSString = msg_send![app, bundleIdentifier];
            let bundle_id = if bundle_obj.is_null() {
                String::new()
            } else {
                (*bundle_obj).to_string()
            };
            Some((pid, bundle_id))
        }
    }

    fn run_observer_thread(ctrl: Arc<RunLoopControl>) {
        // SAFETY: Current thread owns its CFRunLoop.
        let rl = unsafe { CFRunLoopGetCurrent() };
        // SAFETY: Borrowed loop retained for this function.
        let _loop_ref = unsafe { CfRef::<()>::from_borrowed(rl) };

        let mut ctx = CFRunLoopSourceContext {
            version: 0,
            info: Arc::as_ptr(&ctrl) as *mut c_void,
            retain: None,
            release: None,
            copy_description: None,
            equal: None,
            hash: None,
            schedule: None,
            cancel: None,
            perform: Some(runloop_source_perform),
        };
        // SAFETY: Context points to `ctrl`, held alive until source invalidation.
        let source = unsafe { CFRunLoopSourceCreate(std::ptr::null(), 0, &mut ctx) };
        // SAFETY: Create transfers a single reference or returns null.
        let _source_ref = unsafe { CfRef::<()>::from_owned(source) };
        if !source.is_null() {
            // SAFETY: Source and runloop are live and default mode is a CF constant.
            unsafe { CFRunLoopAddSource(rl, source, kCFRunLoopDefaultMode) };
        }

        let mut ws_tokens: Vec<*mut AnyObject> = Vec::new();
        let mut ws_blocks: Vec<RcBlock<dyn Fn(NonNull<AnyObject>)>> = Vec::new();
        // SAFETY: Shared workspace owns its notification center.
        let ws_center: *mut AnyObject = unsafe {
            let ws: *mut AnyObject = msg_send![class!(NSWorkspace), sharedWorkspace];
            if ws.is_null() {
                std::ptr::null_mut()
            } else {
                msg_send![ws, notificationCenter]
            }
        };
        if !ws_center.is_null() {
            for &notif_name in NS_WORKSPACE_NOTIFICATIONS {
                let tx = ctrl.tx.clone();
                let kind = notif_name;
                let block = RcBlock::new(move |note: NonNull<AnyObject>| {
                    if let Some((host_pid, bundle_id)) = extract_workspace_app(note.as_ptr()) {
                        let ev = match kind {
                            "NSWorkspaceDidLaunchApplicationNotification" => {
                                AxStreamEvent::AppLaunched {
                                    host_pid,
                                    bundle_id,
                                }
                            }
                            "NSWorkspaceDidActivateApplicationNotification" => {
                                AxStreamEvent::AppActivated {
                                    host_pid,
                                    bundle_id,
                                }
                            }
                            _ => AxStreamEvent::AppTerminated {
                                host_pid,
                                bundle_id,
                            },
                        };
                        let _ = tx.send(ev);
                    }
                });
                let ns_name = NSString::from_str(notif_name);
                // SAFETY: Notification center copies block and returns a token kept until removal.
                let token: *mut AnyObject = unsafe {
                    msg_send![
                        ws_center,
                        addObserverForName: &*ns_name,
                        object: std::ptr::null::<AnyObject>(),
                        queue: std::ptr::null::<AnyObject>(),
                        usingBlock: &*block
                    ]
                };
                if !token.is_null() {
                    ws_tokens.push(token);
                }
                ws_blocks.push(block);
            }
        }

        if let Ok(mut guard) = ctrl.run_loop.lock() {
            *guard = Some((rl as usize, source as usize));
            ctrl.ready_cv.notify_all();
        }

        if !source.is_null() {
            // SAFETY: Source and runloop are retained by this thread.
            unsafe {
                CFRunLoopSourceSignal(source);
                CFRunLoopWakeUp(rl);
            }
        }

        // Block at 0% idle CPU inside CFRunLoop.
        // SAFETY: Sources and contexts remain live until stopped.
        unsafe { CFRunLoopRun() };

        if !ws_center.is_null() {
            for token in ws_tokens {
                // SAFETY: Workspace center owns each token until this single removal.
                unsafe {
                    let _: () = msg_send![ws_center, removeObserver: token];
                }
            }
        }
        drop(ws_blocks);
        if let Ok(mut guard) = ctrl.run_loop.lock() {
            *guard = Some((0, 0));
        }
        if !source.is_null() {
            // SAFETY: Source is still retained and unpublished.
            unsafe {
                CFRunLoopSourceInvalidate(source);
            }
        }
    }

    struct RunningObserver {
        ctrl: Arc<RunLoopControl>,
        thread: Option<JoinHandle<()>>,
    }

    impl RunningObserver {
        fn spawn(tx: mpsc::Sender<AxStreamEvent>, initial_pids: &[i32]) -> Result<Self, String> {
            let mut cmds = VecDeque::with_capacity(initial_pids.len());
            for &pid in initial_pids {
                if pid > 0 {
                    cmds.push_back(ObserverCmd::WatchPid(pid));
                }
            }
            let ctrl = Arc::new(RunLoopControl {
                commands: Mutex::new(cmds),
                tx,
                run_loop: Mutex::new(None),
                ready_cv: Condvar::new(),
                observed_apps: Mutex::new(HashMap::new()),
            });
            let thread_ctrl = Arc::clone(&ctrl);
            let thread = std::thread::Builder::new()
                .name("wc-hw-helper-ax".to_string())
                .spawn(move || run_observer_thread(thread_ctrl))
                .map_err(|e| format!("spawn AX observer thread: {e}"))?;

            if let Ok(mut guard) = ctrl.run_loop.lock() {
                while guard.is_none() {
                    guard = match ctrl.ready_cv.wait(guard) {
                        Ok(g) => g,
                        Err(_) => break,
                    };
                }
            }
            Ok(Self {
                ctrl,
                thread: Some(thread),
            })
        }

        fn send_cmd(&self, cmd: ObserverCmd) {
            if let Ok(mut q) = self.ctrl.commands.lock() {
                q.push_back(cmd);
            }
            if let Ok(guard) = self.ctrl.run_loop.lock()
                && let Some((rl_ptr, src_ptr)) = *guard
                && rl_ptr != 0
                && src_ptr != 0
            {
                // SAFETY: `run_loop` mutex prevents teardown while signalling.
                unsafe {
                    CFRunLoopSourceSignal(src_ptr as CFRunLoopSourceRef);
                    CFRunLoopWakeUp(rl_ptr as CFRunLoopRef);
                }
            }
        }
    }

    impl Drop for RunningObserver {
        fn drop(&mut self) {
            self.send_cmd(ObserverCmd::Stop);
            if let Some(jh) = self.thread.take() {
                let _ = jh.join();
            }
        }
    }

    pub struct MacOsAxManager {
        watched_pids: Mutex<HashSet<i32>>,
        observer: Mutex<Option<RunningObserver>>,
    }

    impl MacOsAxManager {
        pub fn new() -> Self {
            Self {
                watched_pids: Mutex::new(HashSet::new()),
                observer: Mutex::new(None),
            }
        }

        pub fn status(&self) -> AxStatusInfo {
            let trusted = ax::is_process_trusted();
            AxStatusInfo {
                trusted,
                detail: if trusted {
                    "AXIsProcessTrusted() == true (WaycomposeHardwareHelper.app)".to_string()
                } else {
                    "AXIsProcessTrusted() == false (grant Accessibility to WaycomposeHardwareHelper.app)"
                        .to_string()
                },
            }
        }

        pub fn list_windows(
            &self,
            filter_pids: &[i32],
            filter_bundles: &[String],
        ) -> Result<Vec<AxWindowInfo>, String> {
            let mut out = Vec::new();
            let mut bundle_cache: HashMap<i32, Option<String>> = HashMap::new();
            for dict in window_dictionaries(
                K_CG_WINDOW_LIST_OPTION_ALL | K_CG_WINDOW_LIST_EXCLUDE_DESKTOP_ELEMENTS,
                0,
            ) {
                let layer = dict_i32(&dict, "kCGWindowLayer").unwrap_or(-1);
                if layer != 0 {
                    continue;
                }
                let Some(wid) = dict_i32(&dict, "kCGWindowNumber") else {
                    continue;
                };
                let Some(pid) = dict_i32(&dict, "kCGWindowOwnerPID") else {
                    continue;
                };

                let pid_match = !filter_pids.is_empty() && filter_pids.contains(&pid);
                if !filter_pids.is_empty() && filter_bundles.is_empty() && !pid_match {
                    continue;
                }

                let bundle_id = bundle_cache
                    .entry(pid)
                    .or_insert_with(|| bundle_id_for_pid(pid))
                    .clone()
                    .unwrap_or_else(|| dict.string("kCGWindowOwnerName").unwrap_or_default());

                let bundle_match =
                    !filter_bundles.is_empty() && filter_bundles.iter().any(|b| b == &bundle_id);
                if (!filter_pids.is_empty() || !filter_bundles.is_empty())
                    && !pid_match
                    && !bundle_match
                {
                    continue;
                }

                // SAFETY: Retained window dictionary owns the borrowed bounds value.
                let bounds_dict = unsafe { CFDictionaryGetValue(dict.as_ptr(), kCGWindowBounds) };
                let mut cg_rect = CGRect::default();
                if bounds_dict.is_null()
                    // SAFETY: Bounds dictionary is non-null and `cg_rect` is writable.
                    || !unsafe { CGRectMakeWithDictionaryRepresentation(bounds_dict, &mut cg_rect) }
                {
                    continue;
                }

                let title = dict
                    .string("kCGWindowName")
                    .filter(|t| !t.is_empty())
                    .or_else(|| dict.string("kCGWindowOwnerName"))
                    .unwrap_or_default();
                let on_screen = dict.boolean("kCGWindowIsOnscreen").unwrap_or(false);

                out.push(AxWindowInfo {
                    cg_window_id: wid as u32,
                    host_pid: pid,
                    bundle_id,
                    title,
                    x: cg_rect.origin.x,
                    y: cg_rect.origin.y,
                    width: cg_rect.size.width,
                    height: cg_rect.size.height,
                    crop_top: 0.0,
                    on_screen,
                    minimized: !on_screen,
                    active: false,
                });
            }
            Ok(out)
        }

        pub fn query_tracked_windows(
            &self,
            tracked_ids: &[u32],
        ) -> Result<Vec<AxWindowInfo>, String> {
            let mut out = Vec::with_capacity(tracked_ids.len());
            for &wid in tracked_ids {
                if let Some(dict) =
                    window_dictionaries(K_CG_WINDOW_LIST_OPTION_INCLUDING_WINDOW, wid).next()
                {
                    let pid = dict_i32(&dict, "kCGWindowOwnerPID").unwrap_or(0);
                    // SAFETY: Retained window dictionary owns the borrowed bounds value.
                    let bounds_dict =
                        unsafe { CFDictionaryGetValue(dict.as_ptr(), kCGWindowBounds) };
                    let mut cg_rect = CGRect::default();
                    if !bounds_dict.is_null()
                        // SAFETY: Bounds dictionary is non-null and `cg_rect` is writable.
                        && unsafe {
                            CGRectMakeWithDictionaryRepresentation(bounds_dict, &mut cg_rect)
                        }
                    {
                        let owner_name = dict.string("kCGWindowOwnerName").unwrap_or_default();
                        let title = dict
                            .string("kCGWindowName")
                            .filter(|t| !t.is_empty())
                            .unwrap_or_else(|| owner_name.clone());
                        let on_screen = dict.boolean("kCGWindowIsOnscreen").unwrap_or(false);
                        out.push(AxWindowInfo {
                            cg_window_id: wid,
                            host_pid: pid,
                            bundle_id: owner_name,
                            title,
                            x: cg_rect.origin.x,
                            y: cg_rect.origin.y,
                            width: cg_rect.size.width,
                            height: cg_rect.size.height,
                            crop_top: 0.0,
                            on_screen,
                            minimized: !on_screen,
                            active: false,
                        });
                    }
                }
            }
            Ok(out)
        }

        pub fn set_geometry(
            &self,
            cg_window_id: u32,
            host_pid: i32,
            x: f64,
            y: f64,
            width: f64,
            height: f64,
        ) -> Result<(), String> {
            with_ax_window(host_pid, cg_window_id, |win| {
                let pt = CGPoint { x, y };
                let sz = CGSize {
                    width: width.max(1.0),
                    height: height.max(1.0),
                };
                let k_pos = cf_str("AXPosition")?;
                let k_size = cf_str("AXSize")?;
                let size_settable = ax_is_size_settable(win);
                let size_unchanged = ax_copy_rect(win).is_some_and(|(_, _, cur_w, cur_h)| {
                    (cur_w - sz.width).abs() <= 1.0 && (cur_h - sz.height).abs() <= 1.0
                });
                let should_set_size = size_settable.unwrap_or(true) && !size_unchanged;
                // SAFETY: Type tags match input structs; `AXValueCreate` copies values into +1 CF objects.
                let (e1, e2, e3) = unsafe {
                    let pos = CfRef::<()>::from_owned(AXValueCreate(
                        K_AX_VALUE_TYPE_CGPOINT,
                        (&raw const pt).cast(),
                    ))
                    .ok_or_else(|| "AXValueCreate(CGPoint) failed".to_string())?;
                    let r1 = AXUIElementSetAttributeValue(win, k_pos.as_ptr(), pos.as_ptr());
                    let r2 = if should_set_size {
                        let size = CfRef::<()>::from_owned(AXValueCreate(
                            K_AX_VALUE_TYPE_CGSIZE,
                            (&raw const sz).cast(),
                        ))
                        .ok_or_else(|| "AXValueCreate(CGSize) failed".to_string())?;
                        AXUIElementSetAttributeValue(win, k_size.as_ptr(), size.as_ptr())
                    } else {
                        K_AX_ERROR_SUCCESS
                    };
                    let r3 = if should_set_size || r1 != K_AX_ERROR_SUCCESS {
                        AXUIElementSetAttributeValue(win, k_pos.as_ptr(), pos.as_ptr())
                    } else {
                        r1
                    };
                    (r1, r2, r3)
                };
                let pos_ok = e1 == K_AX_ERROR_SUCCESS || e3 == K_AX_ERROR_SUCCESS;
                // Fixed-size / SwiftUI windows (such as Calculator) may report AXSize as
                // settable or unknown yet reject AXSize mutations. Never fail a position-only
                // staging move when AXPosition succeeded.
                let size_ok = e2 == K_AX_ERROR_SUCCESS
                    || (pos_ok && (size_settable != Some(true) || matches!(e2, -25200 | -25201 | -25204 | -25205 | -25206 | -25208)));
                if !pos_ok || !size_ok {
                    return Err(format!(
                        "AX set_geometry failed (pos1_err={e1}, size_err={e2}, pos2_err={e3})"
                    ));
                }
                Ok(())
            })
        }

        pub fn set_minimized(
            &self,
            cg_window_id: u32,
            host_pid: i32,
            minimized: bool,
        ) -> Result<(), String> {
            with_ax_window(host_pid, cg_window_id, |win| {
                let k_min = cf_str("AXMinimized")?;
                // SAFETY: CFBoolean constants have process lifetime.
                let v = unsafe {
                    if minimized {
                        kCFBooleanTrue
                    } else {
                        kCFBooleanFalse
                    }
                };
                // SAFETY: `win` is borrowed through `with_ax_window` and `k_min`/`v` are live.
                let err = unsafe { AXUIElementSetAttributeValue(win, k_min.as_ptr(), v) };
                if err != K_AX_ERROR_SUCCESS {
                    return Err(format!("AX set_minimized({minimized}) failed (err={err})"));
                }
                Ok(())
            })
        }

        pub fn raise_and_focus(&self, cg_window_id: u32, host_pid: i32) -> Result<(), String> {
            // Raise within level 0 (`AXMain` + `AXRaise`) WITHOUT calling
            // `activateWithOptions:` so native apps never rise above Waycompose's overlay.
            let _ = with_ax_window(host_pid, cg_window_id, |win| {
                let k_main = cf_str("AXMain")?;
                let k_raise = cf_str("AXRaise")?;
                // SAFETY: `win` is borrowed through `with_ax_window` and keys/boolean are live.
                unsafe {
                    let _ = AXUIElementSetAttributeValue(win, k_main.as_ptr(), kCFBooleanTrue);
                    let _ = AXUIElementPerformAction(win, k_raise.as_ptr());
                }
                Ok(())
            });
            Ok(())
        }

        pub fn close_window(&self, cg_window_id: u32, host_pid: i32) -> Result<(), String> {
            with_ax_window(host_pid, cg_window_id, |win| {
                let btn = ax_attribute(win, "AXCloseButton")
                    .map_err(|err| format!("AXCloseButton lookup failed (err={err})"))?;
                let k_press = cf_str("AXPress")?;
                // SAFETY: Retained close button and action name outlive the call.
                let perr = unsafe { AXUIElementPerformAction(btn.as_ptr(), k_press.as_ptr()) };
                if perr != K_AX_ERROR_SUCCESS {
                    return Err(format!("AXCloseButton AXPress failed (err={perr})"));
                }
                Ok(())
            })
        }

        pub fn window_crop_top(&self, cg_window_id: u32, host_pid: i32) -> Result<f64, String> {
            let mut crop = 0.0;
            let _ = with_ax_window(host_pid, cg_window_id, |win| {
                crop = compute_ax_crop_top(win);
                Ok(())
            });
            Ok(crop)
        }

        pub fn watch_pid(&self, host_pid: i32) -> Result<(), String> {
            if host_pid <= 0 {
                return Ok(());
            }
            if let Ok(mut pids) = self.watched_pids.lock() {
                pids.insert(host_pid);
            }
            if let Ok(guard) = self.observer.lock()
                && let Some(obs) = guard.as_ref()
            {
                obs.send_cmd(ObserverCmd::WatchPid(host_pid));
            }
            Ok(())
        }

        pub fn unwatch_pid(&self, host_pid: i32) -> Result<(), String> {
            if let Ok(mut pids) = self.watched_pids.lock() {
                pids.remove(&host_pid);
            }
            if let Ok(guard) = self.observer.lock()
                && let Some(obs) = guard.as_ref()
            {
                obs.send_cmd(ObserverCmd::UnwatchPid(host_pid));
            }
            Ok(())
        }

        pub fn start_events(&self, tx: mpsc::Sender<AxStreamEvent>) -> Result<(), String> {
            let initial_pids: Vec<i32> = self
                .watched_pids
                .lock()
                .map(|s| s.iter().copied().collect())
                .unwrap_or_default();
            let running = RunningObserver::spawn(tx, &initial_pids)?;
            if let Ok(mut guard) = self.observer.lock() {
                *guard = Some(running);
            }
            Ok(())
        }

        pub fn stop_events(&self) {
            if let Ok(mut guard) = self.observer.lock() {
                *guard = None;
            }
        }

        pub fn get_menubar(&self, host_pid: i32) -> Result<Vec<MenuNode>, String> {
            if host_pid <= 0 {
                return Err(format!("invalid host_pid {host_pid}"));
            }
            if !ax::is_process_trusted() {
                return Err(
                    "macOS Accessibility permission (AXIsProcessTrusted) is not granted for WaycomposeHardwareHelper.app"
                        .to_string(),
                );
            }
            let app = AxElement::application(host_pid)
                .ok_or_else(|| format!("AXUIElementCreateApplication failed for pid {host_pid}"))?;
            let menubar = ax_attribute(app.as_ptr(), "AXMenuBar").map_err(|err| {
                format!(
                    "AXUIElementCopyAttributeValue(AXMenuBar) failed for pid {host_pid} (AXError={err})"
                )
            })?;
            let children = ax_attribute(menubar.as_ptr(), "AXChildren").map_err(|err| {
                format!("AXMenuBar AXChildren lookup failed for pid {host_pid} (AXError={err})")
            })?;
            // SAFETY: `children` is a retained CFArray of `AXMenuBarItem` elements.
            let count = unsafe { CFArrayGetCount(children.as_ptr()) };
            let mut next_id: u32 = 1;
            let mut total_items: usize = 0;
            let mut out = Vec::new();
            for i in 0..count {
                if total_items >= MENU_MAX_ITEMS {
                    break;
                }
                // Skip index 0 (Apple menu); preserve exact indices in `path` for AXPress.
                if i == 0 {
                    continue;
                }
                // SAFETY: `i` is in bounds and `children` stays retained through this loop.
                let bar_item =
                    unsafe { CFArrayGetValueAtIndex(children.as_ptr(), i) as AXUIElementRef };
                if bar_item.is_null() {
                    continue;
                }
                let label = ax_copy_string(bar_item, "AXTitle").unwrap_or_default();
                let enabled = ax_copy_bool(bar_item, "AXEnabled").unwrap_or(true);
                let path = vec![i as u32];
                let id = next_id;
                next_id = next_id.saturating_add(1);
                total_items += 1;

                let menu_children = if let Some(sub_menu) = ax_find_submenu(bar_item) {
                    walk_ax_menu_children(
                        sub_menu.as_ptr(),
                        &path,
                        2,
                        &mut next_id,
                        &mut total_items,
                    )
                } else {
                    Vec::new()
                };

                out.push(MenuNode {
                    id,
                    path,
                    label,
                    enabled,
                    checked: false,
                    is_separator: false,
                    shortcut: None,
                    children: menu_children,
                });
            }
            Ok(out)
        }

        pub fn press_menu_item(&self, host_pid: i32, path: &[u32]) -> Result<(), String> {
            if host_pid <= 0 || path.is_empty() {
                return Err("invalid host_pid or empty menu path".to_string());
            }
            if !ax::is_process_trusted() {
                return Err(
                    "macOS Accessibility permission (AXIsProcessTrusted) is not granted for WaycomposeHardwareHelper.app"
                        .to_string(),
                );
            }
            let app = AxElement::application(host_pid)
                .ok_or_else(|| format!("AXUIElementCreateApplication failed for pid {host_pid}"))?;
            let menubar = ax_attribute(app.as_ptr(), "AXMenuBar").map_err(|err| {
                format!("AXMenuBar lookup failed for pid {host_pid} (AXError={err})")
            })?;
            let bar_children = ax_attribute(menubar.as_ptr(), "AXChildren").map_err(|err| {
                format!("AXMenuBar AXChildren lookup failed (AXError={err})")
            })?;
            let top_idx = path[0] as isize;
            // SAFETY: `bar_children` is a retained CFArray.
            let top_count = unsafe { CFArrayGetCount(bar_children.as_ptr()) };
            if top_idx < 0 || top_idx >= top_count {
                return Err(format!("menu bar index {top_idx} out of bounds ({top_count})"));
            }
            // SAFETY: `top_idx` is bounds-checked and retained via `from_borrowed`.
            let mut current: CfRef<()> = unsafe {
                CfRef::from_borrowed(
                    CFArrayGetValueAtIndex(bar_children.as_ptr(), top_idx) as AXUIElementRef,
                )
            }
            .ok_or_else(|| "null AXMenuBarItem".to_string())?;

            let k_press = cf_str("AXPress")?;
            for &child_idx_u32 in &path[1..] {
                let mut sub_menu = ax_find_submenu(current.as_ptr());
                if sub_menu.is_none() {
                    // Open lazy menu once to populate children.
                    // SAFETY: `current` and `k_press` are retained live objects.
                    let _ = unsafe { AXUIElementPerformAction(current.as_ptr(), k_press.as_ptr()) };
                    sub_menu = ax_find_submenu(current.as_ptr());
                }
                let sub_menu = sub_menu
                    .ok_or_else(|| format!("submenu missing along menu path {path:?}"))?;
                let mut items = ax_copy_attr(sub_menu.as_ptr(), "AXChildren");
                let count_now = items
                    .as_ref()
                    // SAFETY: `items` is a retained CFArray.
                    .map_or(0, |a| unsafe { CFArrayGetCount(a.as_ptr()) });
                if count_now == 0 {
                    // SAFETY: `current` and `k_press` are retained live objects.
                    let _ = unsafe { AXUIElementPerformAction(current.as_ptr(), k_press.as_ptr()) };
                    items = ax_copy_attr(sub_menu.as_ptr(), "AXChildren");
                }
                let items = items
                    .ok_or_else(|| format!("AXMenu AXChildren missing along path {path:?}"))?;
                // SAFETY: `items` is a retained CFArray.
                let count = unsafe { CFArrayGetCount(items.as_ptr()) };
                let idx = child_idx_u32 as isize;
                if idx < 0 || idx >= count {
                    return Err(format!(
                        "menu item index {idx} out of bounds ({count}) for path {path:?}"
                    ));
                }
                // SAFETY: `idx` is bounds-checked and retained via `from_borrowed`.
                current = unsafe {
                    CfRef::from_borrowed(
                        CFArrayGetValueAtIndex(items.as_ptr(), idx) as AXUIElementRef,
                    )
                }
                .ok_or_else(|| "null AXMenuItem".to_string())?;
            }

            // SAFETY: `current` and `k_press` are retained live objects.
            let err = unsafe { AXUIElementPerformAction(current.as_ptr(), k_press.as_ptr()) };
            if err != K_AX_ERROR_SUCCESS {
                return Err(format!(
                    "AXPress failed on menu path {path:?} for pid {host_pid} (AXError={err})"
                ));
            }
            Ok(())
        }

        pub fn list_running_apps(&self) -> Result<Vec<RunningAppInfo>, String> {
            let mut window_counts: HashMap<i32, u32> = HashMap::new();
            for dict in window_dictionaries(
                K_CG_WINDOW_LIST_OPTION_ALL | K_CG_WINDOW_LIST_EXCLUDE_DESKTOP_ELEMENTS,
                0,
            ) {
                let layer = dict_i32(&dict, "kCGWindowLayer").unwrap_or(-1);
                if layer != 0 {
                    continue;
                }
                if let Some(pid) = dict_i32(&dict, "kCGWindowOwnerPID")
                    && pid > 0
                {
                    *window_counts.entry(pid).or_insert(0) += 1;
                }
            }

            let watched: HashSet<i32> = self
                .watched_pids
                .lock()
                .map(|g| g.clone())
                .unwrap_or_default();
            let self_pid = std::process::id() as i32;
            let mut out = Vec::new();

            // SAFETY: `NSWorkspace.sharedWorkspace.runningApplications` returns an autoreleased NSArray.
            objc2::rc::autoreleasepool(|_| unsafe {
                let ws: *mut AnyObject = msg_send![class!(NSWorkspace), sharedWorkspace];
                if ws.is_null() {
                    return;
                }
                let apps: *mut AnyObject = msg_send![ws, runningApplications];
                if apps.is_null() {
                    return;
                }
                let count: usize = msg_send![apps, count];
                for i in 0..count {
                    let app: *mut AnyObject = msg_send![apps, objectAtIndex: i];
                    if app.is_null() {
                        continue;
                    }
                    let pid: i32 = msg_send![app, processIdentifier];
                    if pid <= 0 || pid == self_pid {
                        continue;
                    }
                    let policy: isize = msg_send![app, activationPolicy];
                    if policy != NS_APP_ACTIVATION_POLICY_REGULAR && !watched.contains(&pid) {
                        continue;
                    }
                    let bundle_obj: *mut NSString = msg_send![app, bundleIdentifier];
                    let bundle_id = if bundle_obj.is_null() {
                        String::new()
                    } else {
                        (*bundle_obj).to_string()
                    };
                    // Exclude Waycompose helper / compositor processes themselves.
                    if bundle_id == hw_sidecar::HW_HELPER_BUNDLE_ID
                        || bundle_id.eq_ignore_ascii_case("org.waycompose.Waycompose")
                        || bundle_id.eq_ignore_ascii_case("org.waycompose.compositor")
                    {
                        continue;
                    }
                    let name_obj: *mut NSString = msg_send![app, localizedName];
                    let name = if name_obj.is_null() {
                        if bundle_id.is_empty() {
                            format!("PID {pid}")
                        } else {
                            bundle_id.clone()
                        }
                    } else {
                        (*name_obj).to_string()
                    };
                    let url_obj: *mut AnyObject = msg_send![app, bundleURL];
                    let bundle_path = if url_obj.is_null() {
                        None
                    } else {
                        let path_obj: *mut NSString = msg_send![url_obj, path];
                        if path_obj.is_null() {
                            None
                        } else {
                            Some((*path_obj).to_string())
                        }
                    };
                    let active: bool = msg_send![app, isActive];
                    let hidden: bool = msg_send![app, isHidden];
                    let window_count = window_counts.get(&pid).copied().unwrap_or(0);

                    let mut ri: libc::rusage_info_v4 = std::mem::zeroed();
                    let (phys_footprint_bytes, resident_bytes, compressed_swap_bytes, cpu_time_ns) =
                        if proc_pid_rusage(pid, RUSAGE_INFO_V4, &mut ri) == 0 {
                            let cpu_ticks = ri.ri_user_time.saturating_add(ri.ri_system_time);
                            (
                                ri.ri_phys_footprint,
                                ri.ri_resident_size,
                                ri.ri_wired_size,
                                mach_ticks_to_ns(cpu_ticks),
                            )
                        } else {
                            (0, 0, 0, 0)
                        };

                    out.push(RunningAppInfo {
                        pid,
                        bundle_id,
                        name,
                        bundle_path,
                        active,
                        hidden,
                        window_count,
                        phys_footprint_bytes,
                        resident_bytes,
                        compressed_swap_bytes,
                        cpu_time_ns,
                    });
                }
            });
            Ok(out)
        }

        pub fn quit_app(&self, pid: i32, force: bool) -> Result<(), String> {
            if pid <= 0 {
                return Err(format!("invalid pid {pid}"));
            }
            if pid == std::process::id() as i32 {
                return Err(hw_sidecar::PROTECTED_SYSTEM_APP_ERR.to_string());
            }
            // SAFETY: `NSRunningApplication` class method returns an autoreleased object or null.
            objc2::rc::autoreleasepool(|_| unsafe {
                let app: *mut AnyObject = msg_send![
                    class!(NSRunningApplication),
                    runningApplicationWithProcessIdentifier: pid
                ];
                if app.is_null() {
                    return Err(format!("no running macOS application with pid {pid}"));
                }
                let bundle_obj: *mut NSString = msg_send![app, bundleIdentifier];
                let bundle_id = if bundle_obj.is_null() {
                    String::new()
                } else {
                    (*bundle_obj).to_string()
                };
                let name_obj: *mut NSString = msg_send![app, localizedName];
                let name = if name_obj.is_null() {
                    String::new()
                } else {
                    (*name_obj).to_string()
                };
                if hw_sidecar::is_protected_system_app(&bundle_id, &name) {
                    return Err(hw_sidecar::PROTECTED_SYSTEM_APP_ERR.to_string());
                }
                let ok: bool = if force {
                    msg_send![app, forceTerminate]
                } else {
                    msg_send![app, terminate]
                };
                if ok {
                    Ok(())
                } else {
                    Err(format!(
                        "NSRunningApplication {} returned false for pid {pid}",
                        if force { "forceTerminate" } else { "terminate" }
                    ))
                }
            })
        }

        pub fn reopen_app(&self, bundle_id: &str) -> Result<(), String> {
            if bundle_id.trim().is_empty() {
                return Err("empty bundle_id".to_string());
            }
            std::process::Command::new("/usr/bin/open")
                .arg("-b")
                .arg(bundle_id)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .map(|_| ())
                .map_err(|e| format!("failed to spawn /usr/bin/open -b {bundle_id}: {e}"))
        }

        pub fn frontmost_app(&self) -> Option<FrontmostAppInfo> {
            query_frontmost_app()
        }

        pub fn activate_face_for_target(&self, target: &str) -> Result<bool, String> {
            activate_waycompose_face(target)
        }

        pub fn activate_app(
            &self,
            pid: Option<i32>,
            bundle_id: Option<&str>,
        ) -> Result<bool, String> {
            activate_macos_app(pid, bundle_id)
        }

        pub fn prompt_accessibility_trust(&self) -> bool {
            // SAFETY: Builds a 1-entry CFDictionary `{ kAXTrustedCheckOptionPrompt: kCFBooleanTrue }`
            // using standard CoreFoundation callbacks and passes it to `AXIsProcessTrustedWithOptions`
            // so macOS registers `WaycomposeHardwareHelper.app` directly in the Accessibility TCC list.
            unsafe {
                let keys: [CFTypeRef; 1] = [kAXTrustedCheckOptionPrompt];
                let values: [CFTypeRef; 1] = [kCFBooleanTrue];
                let dict = CFDictionaryCreate(
                    std::ptr::null(),
                    keys.as_ptr(),
                    values.as_ptr(),
                    1,
                    (&raw const kCFTypeDictionaryKeyCallBacks).cast(),
                    (&raw const kCFTypeDictionaryValueCallBacks).cast(),
                );
                let _guard = CfRef::<()>::from_owned(dict.cast_mut());
                AXIsProcessTrustedWithOptions(dict) != 0
            }
        }
    }

    pub fn query_frontmost_app() -> Option<FrontmostAppInfo> {
        objc2::rc::autoreleasepool(|_| {
            // SAFETY: `NSWorkspace.sharedWorkspace.frontmostApplication` returns an
            // autoreleased `NSRunningApplication` or null.
            unsafe {
                let ws: *mut AnyObject = msg_send![class!(NSWorkspace), sharedWorkspace];
                if ws.is_null() {
                    return None;
                }
                let app: *mut AnyObject = msg_send![ws, frontmostApplication];
                if app.is_null() {
                    return None;
                }
                let pid: i32 = msg_send![app, processIdentifier];
                if pid <= 0 {
                    return None;
                }
                let bundle_obj: *mut NSString = msg_send![app, bundleIdentifier];
                let bundle_id = if bundle_obj.is_null() {
                    String::new()
                } else {
                    (*bundle_obj).to_string()
                };
                Some(FrontmostAppInfo { pid, bundle_id })
            }
        })
    }

    pub fn activate_waycompose_face(target: &str) -> Result<bool, String> {
        let target_lc = target.trim().to_ascii_lowercase();
        let self_pid = std::process::id() as i32;
        objc2::rc::autoreleasepool(|_| {
            // SAFETY: `NSWorkspace.sharedWorkspace.runningApplications` returns an
            // autoreleased `NSArray<NSRunningApplication *>`.
            unsafe {
                let ws: *mut AnyObject = msg_send![class!(NSWorkspace), sharedWorkspace];
                if ws.is_null() {
                    return Ok(false);
                }
                let apps: *mut AnyObject = msg_send![ws, runningApplications];
                if apps.is_null() {
                    return Ok(false);
                }
                let count: usize = msg_send![apps, count];
                let mut best: Option<(u8, *mut AnyObject)> = None;
                for i in 0..count {
                    let app: *mut AnyObject = msg_send![apps, objectAtIndex: i];
                    if app.is_null() {
                        continue;
                    }
                    let pid: i32 = msg_send![app, processIdentifier];
                    if pid <= 0 || pid == self_pid {
                        continue;
                    }
                    let bundle_obj: *mut NSString = msg_send![app, bundleIdentifier];
                    if bundle_obj.is_null() {
                        continue;
                    }
                    let bundle = (*bundle_obj).to_string();
                    let bundle_lc = bundle.to_ascii_lowercase();
                    if bundle_lc == hw_sidecar::HW_HELPER_BUNDLE_ID {
                        continue;
                    }
                    let rank: Option<u8> = if target_lc == "kwin"
                        && matches!(
                            bundle_lc.as_str(),
                            "org.waycompose.hl-app.kwin"
                                | "org.waycompose.hl-app.kde"
                                | "org.waycompose.kwin"
                        ) {
                        Some(0)
                    } else if target_lc == "gnome"
                        && matches!(
                            bundle_lc.as_str(),
                            "org.waycompose.hl-app.gnome" | "org.waycompose.gnome"
                        )
                    {
                        Some(0)
                    } else if matches!(
                        bundle_lc.as_str(),
                        "org.waycompose.hl-app.waycompose"
                            | "org.waycompose.waycompose"
                            | "org.waycompose.compositor"
                    ) {
                        Some(1)
                    } else if bundle_lc.starts_with(hw_sidecar::WAYCOMPOSE_FACE_BUNDLE_PREFIX) {
                        Some(2)
                    } else {
                        None
                    };
                    if let Some(r) = rank
                        && best.is_none_or(|(prev_r, _)| r < prev_r)
                    {
                        best = Some((r, app));
                        if r == 0 {
                            break;
                        }
                    }
                }
                if let Some((_, app)) = best {
                    let _: bool = msg_send![app, unhide];
                    // Value 2 = NSApplicationActivateIgnoringOtherApps (1 << 1).
                    let ok: bool = msg_send![app, activateWithOptions: 2usize];
                    return Ok(ok);
                }
                Ok(false)
            }
        })
    }

    pub fn activate_macos_app(pid: Option<i32>, bundle_id: Option<&str>) -> Result<bool, String> {
        objc2::rc::autoreleasepool(|_| {
            // SAFETY: Uses standard `NSRunningApplication` / `NSWorkspace` activation APIs.
            unsafe {
                if let Some(p) = pid.filter(|&p| p > 0) {
                    let app: *mut AnyObject = msg_send![
                        class!(NSRunningApplication),
                        runningApplicationWithProcessIdentifier: p
                    ];
                    if app.is_null() {
                        return Ok(false);
                    }
                    let _: bool = msg_send![app, unhide];
                    let ok: bool = msg_send![app, activateWithOptions: 2usize];
                    return Ok(ok);
                }
                let Some(raw_bundle) = bundle_id.map(str::trim).filter(|s| !s.is_empty()) else {
                    return Err("activate_app requires pid or bundle_id".to_string());
                };
                let target_lc = raw_bundle.to_ascii_lowercase();
                let is_prefix = target_lc.ends_with('.');
                let self_pid = std::process::id() as i32;
                let ws: *mut AnyObject = msg_send![class!(NSWorkspace), sharedWorkspace];
                if ws.is_null() {
                    return Ok(false);
                }
                let apps: *mut AnyObject = msg_send![ws, runningApplications];
                if apps.is_null() {
                    return Ok(false);
                }
                let count: usize = msg_send![apps, count];
                for i in 0..count {
                    let app: *mut AnyObject = msg_send![apps, objectAtIndex: i];
                    if app.is_null() {
                        continue;
                    }
                    let app_pid: i32 = msg_send![app, processIdentifier];
                    if app_pid <= 0 || app_pid == self_pid {
                        continue;
                    }
                    let bundle_obj: *mut NSString = msg_send![app, bundleIdentifier];
                    if bundle_obj.is_null() {
                        continue;
                    }
                    let b_lc = (*bundle_obj).to_string().to_ascii_lowercase();
                    if b_lc == hw_sidecar::HW_HELPER_BUNDLE_ID {
                        continue;
                    }
                    let matched = if is_prefix {
                        b_lc.starts_with(&target_lc)
                    } else {
                        b_lc == target_lc
                    };
                    if matched {
                        let _: bool = msg_send![app, unhide];
                        let ok: bool = msg_send![app, activateWithOptions: 2usize];
                        return Ok(ok);
                    }
                }
                Ok(false)
            }
        })
    }

    pub fn query_helper_bundle_path() -> String {
        // SAFETY: `NSBundle.mainBundle.bundlePath` is safe to query on any thread.
        objc2::rc::autoreleasepool(|_| unsafe {
            let bundle: *mut AnyObject = msg_send![class!(NSBundle), mainBundle];
            if bundle.is_null() {
                return String::new();
            }
            let path_obj: *mut NSString = msg_send![bundle, bundlePath];
            if path_obj.is_null() {
                String::new()
            } else {
                (*path_obj).to_string()
            }
        })
    }

    pub fn query_location_tcc_state(fallback_label: &str) -> TccPermissionState {
        static CL_LIB: std::sync::OnceLock<Option<DynamicLibrary>> = std::sync::OnceLock::new();
        // SAFETY: System framework retained for process lifetime.
        let _ = CL_LIB.get_or_init(|| unsafe {
            DynamicLibrary::open("/System/Library/Frameworks/CoreLocation.framework/CoreLocation")
                .ok()
        });
        // SAFETY: `+[CLLocationManager authorizationStatus]` is guarded with `respondsToSelector:`.
        objc2::rc::autoreleasepool(|_| unsafe {
            if let Some(cls) = objc2::runtime::AnyClass::get(c"CLLocationManager") {
                let ok: bool =
                    msg_send![cls, respondsToSelector: objc2::sel!(authorizationStatus)];
                if ok {
                    let status: i32 = msg_send![cls, authorizationStatus];
                    return match status {
                        3 | 4 => TccPermissionState::Granted,
                        0 => TccPermissionState::NotDetermined,
                        1 | 2 => TccPermissionState::Denied,
                        _ => TccPermissionState::Unknown,
                    };
                }
            }
            TccPermissionState::parse(fallback_label)
        })
    }

    pub fn query_bluetooth_tcc_state() -> TccPermissionState {
        static CB_LIB: std::sync::OnceLock<Option<DynamicLibrary>> = std::sync::OnceLock::new();
        // SAFETY: System framework retained for process lifetime.
        let _ = CB_LIB.get_or_init(|| unsafe {
            DynamicLibrary::open("/System/Library/Frameworks/CoreBluetooth.framework/CoreBluetooth")
                .ok()
        });
        // SAFETY: `+[CBManager authorization]` is guarded with `respondsToSelector:`.
        objc2::rc::autoreleasepool(|_| unsafe {
            let Some(cls) = objc2::runtime::AnyClass::get(c"CBManager") else {
                return TccPermissionState::Unknown;
            };
            let ok: bool = msg_send![cls, respondsToSelector: objc2::sel!(authorization)];
            if !ok {
                return TccPermissionState::Unknown;
            }
            let auth: isize = msg_send![cls, authorization];
            match auth {
                3 => TccPermissionState::Granted,
                0 => TccPermissionState::NotDetermined,
                1 | 2 => TccPermissionState::Denied,
                _ => TccPermissionState::Unknown,
            }
        })
    }

    pub fn spawn_open_url(url: &str) -> Result<(), String> {
        std::process::Command::new("/usr/bin/open")
            .arg(url)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .map(|_| ())
            .map_err(|e| format!("failed to spawn /usr/bin/open {url}: {e}"))
    }
}

#[cfg(target_os = "macos")]
mod macos_camera {
    use super::*;
    use block2::RcBlock;
    use objc2::{
        AnyThread, DefinedClass, define_class, msg_send,
        rc::{Allocated, Retained},
        runtime::{AnyClass, AnyObject, Bool, NSObject, NSObjectProtocol},
        sel,
    };
    use objc2_foundation::NSString;
    use std::collections::HashSet;
    use std::ffi::c_void;
    use std::ptr::{null, null_mut};
    use std::sync::OnceLock;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use wc_hl_container::hw_camera::{
        CameraPixelFormat, CameraPosition, CameraShmRing, monotonic_timestamp_ns,
    };
    use wc_macos_abi::dylib::DynamicLibrary;

    const K_CV_PIXEL_BUFFER_LOCK_READ_ONLY: u64 = 1;
    const K_CV_PIXEL_FORMAT_32_BGRA: u32 = u32::from_be_bytes(*b"BGRA");
    const K_CV_PIXEL_FORMAT_420V: u32 = u32::from_be_bytes(*b"420v");
    const K_CV_PIXEL_FORMAT_420F: u32 = u32::from_be_bytes(*b"420f");

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct CMVideoDimensions {
        width: i32,
        height: i32,
    }

    type SampleBufferGetImageBufferFn = unsafe extern "C" fn(*const c_void) -> *mut c_void;
    type VideoFormatDescGetDimensionsFn = unsafe extern "C" fn(*const c_void) -> CMVideoDimensions;
    type PixelBufferLockFn = unsafe extern "C" fn(*mut c_void, u64) -> i32;
    type PixelBufferUnlockFn = unsafe extern "C" fn(*mut c_void, u64) -> i32;
    type PixelBufferGetUsizeFn = unsafe extern "C" fn(*mut c_void) -> usize;
    type PixelBufferGetBaseFn = unsafe extern "C" fn(*mut c_void) -> *mut c_void;
    type PixelBufferGetU32Fn = unsafe extern "C" fn(*mut c_void) -> u32;
    type PixelBufferIsPlanarFn = unsafe extern "C" fn(*mut c_void) -> u8;
    type PixelBufferGetPlaneBaseFn = unsafe extern "C" fn(*mut c_void, usize) -> *mut c_void;
    type PixelBufferGetPlaneStrideFn = unsafe extern "C" fn(*mut c_void, usize) -> usize;

    unsafe extern "C" {
        fn dispatch_queue_create(
            label: *const libc::c_char,
            attr: *const c_void,
        ) -> *mut AnyObject;
        fn dispatch_release(queue: *mut AnyObject);
    }

    struct CameraFrameworks {
        avf: DynamicLibrary,
        _cm: DynamicLibrary,
        cv: DynamicLibrary,
        cm_sample_get_image_buffer: SampleBufferGetImageBufferFn,
        cm_video_format_get_dims: Option<VideoFormatDescGetDimensionsFn>,
        cv_lock: PixelBufferLockFn,
        cv_unlock: PixelBufferUnlockFn,
        cv_get_width: PixelBufferGetUsizeFn,
        cv_get_height: PixelBufferGetUsizeFn,
        cv_get_bpr: PixelBufferGetUsizeFn,
        cv_get_base: PixelBufferGetBaseFn,
        cv_get_format: PixelBufferGetU32Fn,
        cv_is_planar: PixelBufferIsPlanarFn,
        cv_plane_count: PixelBufferGetUsizeFn,
        cv_plane_base: PixelBufferGetPlaneBaseFn,
        cv_plane_bpr: PixelBufferGetPlaneStrideFn,
    }

    // SAFETY: Loaded Apple system framework handles and resolved function pointers are immutable
    // and process-wide for the entire process lifetime.
    unsafe impl Send for CameraFrameworks {}
    // SAFETY: All function pointers are thread-safe C entry points in immutable Apple frameworks.
    unsafe impl Sync for CameraFrameworks {}

    fn frameworks() -> Option<&'static CameraFrameworks> {
        static FW: OnceLock<Option<CameraFrameworks>> = OnceLock::new();
        FW.get_or_init(|| {
            // SAFETY: Standard Apple system frameworks lazily opened only on first camera RPC.
            unsafe {
                let avf = DynamicLibrary::open(
                    "/System/Library/Frameworks/AVFoundation.framework/AVFoundation",
                )
                .ok()?;
                let cm = DynamicLibrary::open(
                    "/System/Library/Frameworks/CoreMedia.framework/CoreMedia",
                )
                .ok()?;
                let cv = DynamicLibrary::open(
                    "/System/Library/Frameworks/CoreVideo.framework/CoreVideo",
                )
                .ok()?;

                let cm_sample_get_image_buffer = *cm
                    .symbol::<SampleBufferGetImageBufferFn>("CMSampleBufferGetImageBuffer")
                    .ok()?;
                let cm_video_format_get_dims = cm
                    .symbol::<VideoFormatDescGetDimensionsFn>("CMVideoFormatDescriptionGetDimensions")
                    .ok()
                    .map(|s| *s);
                let cv_lock = *cv
                    .symbol::<PixelBufferLockFn>("CVPixelBufferLockBaseAddress")
                    .ok()?;
                let cv_unlock = *cv
                    .symbol::<PixelBufferUnlockFn>("CVPixelBufferUnlockBaseAddress")
                    .ok()?;
                let cv_get_width = *cv
                    .symbol::<PixelBufferGetUsizeFn>("CVPixelBufferGetWidth")
                    .ok()?;
                let cv_get_height = *cv
                    .symbol::<PixelBufferGetUsizeFn>("CVPixelBufferGetHeight")
                    .ok()?;
                let cv_get_bpr = *cv
                    .symbol::<PixelBufferGetUsizeFn>("CVPixelBufferGetBytesPerRow")
                    .ok()?;
                let cv_get_base = *cv
                    .symbol::<PixelBufferGetBaseFn>("CVPixelBufferGetBaseAddress")
                    .ok()?;
                let cv_get_format = *cv
                    .symbol::<PixelBufferGetU32Fn>("CVPixelBufferGetPixelFormatType")
                    .ok()?;
                let cv_is_planar = *cv
                    .symbol::<PixelBufferIsPlanarFn>("CVPixelBufferIsPlanar")
                    .ok()?;
                let cv_plane_count = *cv
                    .symbol::<PixelBufferGetUsizeFn>("CVPixelBufferGetPlaneCount")
                    .ok()?;
                let cv_plane_base = *cv
                    .symbol::<PixelBufferGetPlaneBaseFn>("CVPixelBufferGetBaseAddressOfPlane")
                    .ok()?;
                let cv_plane_bpr = *cv
                    .symbol::<PixelBufferGetPlaneStrideFn>("CVPixelBufferGetBytesPerRowOfPlane")
                    .ok()?;

                Some(CameraFrameworks {
                    avf,
                    _cm: cm,
                    cv,
                    cm_sample_get_image_buffer,
                    cm_video_format_get_dims,
                    cv_lock,
                    cv_unlock,
                    cv_get_width,
                    cv_get_height,
                    cv_get_bpr,
                    cv_get_base,
                    cv_get_format,
                    cv_is_planar,
                    cv_plane_count,
                    cv_plane_base,
                    cv_plane_bpr,
                })
            }
        })
        .as_ref()
    }

    fn lookup_nsstring_global(lib: &DynamicLibrary, symbol: &str) -> Option<*mut AnyObject> {
        // SAFETY: Apple framework string constants are exported as `NSString * const`.
        unsafe {
            let sym = lib.symbol::<*const *mut AnyObject>(symbol).ok()?;
            let ptr = *sym;
            if ptr.is_null() {
                return None;
            }
            let obj = *ptr;
            if obj.is_null() { None } else { Some(obj) }
        }
    }

    struct CameraOutputState {
        ring: Mutex<CameraShmRing>,
        cancelled: AtomicBool,
    }

    define_class!(
        #[unsafe(super(NSObject))]
        #[name = "WcHelperCameraOutput"]
        #[ivars = CameraOutputState]
        struct HelperCameraOutput;

        // SAFETY: `HelperCameraOutput` inherits `NSObject`.
        unsafe impl NSObjectProtocol for HelperCameraOutput {}

        impl HelperCameraOutput {
            #[unsafe(method(captureOutput:didOutputSampleBuffer:fromConnection:))]
            fn did_output_sample_buffer(
                &self,
                _output: &AnyObject,
                sample: *const c_void,
                _connection: &AnyObject,
            ) {
                if sample.is_null() {
                    return;
                }
                let state = self.ivars();
                if state.cancelled.load(Ordering::Acquire) {
                    return;
                }
                let Some(fw) = frameworks() else {
                    return;
                };
                // SAFETY: `AVCaptureVideoDataOutput` lends a valid `CMSampleBufferRef` for
                // the duration of this delegate callback on our serial GCD queue.
                unsafe {
                    let pixel = (fw.cm_sample_get_image_buffer)(sample);
                    if pixel.is_null() {
                        return;
                    }
                    if (fw.cv_lock)(pixel, K_CV_PIXEL_BUFFER_LOCK_READ_ONLY) != 0 {
                        return;
                    }
                    let width = (fw.cv_get_width)(pixel) as u32;
                    let height = (fw.cv_get_height)(pixel) as u32;
                    let fmt = (fw.cv_get_format)(pixel);
                    let ts = monotonic_timestamp_ns();

                    if width > 0 && height > 0 {
                        if let Ok(mut ring) = state.ring.lock() {
                            if fmt == K_CV_PIXEL_FORMAT_32_BGRA {
                                let base = (fw.cv_get_base)(pixel).cast::<u8>().cast_const();
                                let bpr = (fw.cv_get_bpr)(pixel);
                                if !base.is_null() {
                                    let _ = ring.write_strided_raw(
                                        width,
                                        height,
                                        bpr,
                                        CameraPixelFormat::Bgra32,
                                        ts,
                                        base,
                                    );
                                }
                            } else if (fmt == K_CV_PIXEL_FORMAT_420V
                                || fmt == K_CV_PIXEL_FORMAT_420F)
                                && (fw.cv_is_planar)(pixel) != 0
                                && (fw.cv_plane_count)(pixel) >= 2
                            {
                                let y_ptr = (fw.cv_plane_base)(pixel, 0).cast::<u8>().cast_const();
                                let y_bpr = (fw.cv_plane_bpr)(pixel, 0);
                                let uv_ptr = (fw.cv_plane_base)(pixel, 1).cast::<u8>().cast_const();
                                let uv_bpr = (fw.cv_plane_bpr)(pixel, 1);
                                if !y_ptr.is_null() && !uv_ptr.is_null() {
                                    let _ = ring.write_nv12_planes(
                                        width, height, y_bpr, y_ptr, uv_bpr, uv_ptr, ts,
                                    );
                                }
                            }
                        }
                    }
                    let _ = (fw.cv_unlock)(pixel, K_CV_PIXEL_BUFFER_LOCK_READ_ONLY);
                }
            }
        }
    );

    struct ActiveCameraStream {
        session: Retained<AnyObject>,
        output: Retained<AnyObject>,
        delegate: Retained<HelperCameraOutput>,
        shm_path: String,
        width: u32,
        height: u32,
        fps: u32,
        pixel_format: CameraPixelFormat,
        slots: u32,
        slot_bytes: u32,
        consumers: HashSet<String>,
    }

    // SAFETY: `AVCaptureSession` and `AVCaptureVideoDataOutput` support cross-thread `stopRunning`
    // and teardown; `HelperCameraOutput` synchronizes state behind `Mutex` and `AtomicBool`.
    unsafe impl Send for ActiveCameraStream {}

    impl Drop for ActiveCameraStream {
        fn drop(&mut self) {
            self.delegate.ivars().cancelled.store(true, Ordering::Release);
            // SAFETY: Detaching the delegate and stopping the capture session turns off the
            // macOS green camera indicator LED immediately.
            unsafe {
                let _: () = msg_send![
                    &*self.output,
                    setSampleBufferDelegate: null::<AnyObject>(),
                    queue: null::<AnyObject>()
                ];
                let _: () = msg_send![&*self.session, stopRunning];
            }
        }
    }

    pub struct MacOsCameraManager {
        streams: Mutex<HashMap<String, ActiveCameraStream>>,
        sessions: Mutex<HashMap<String, String>>,
        next_session: AtomicU64,
        prompted_once: AtomicBool,
    }

    impl MacOsCameraManager {
        pub fn new() -> Self {
            Self {
                streams: Mutex::new(HashMap::new()),
                sessions: Mutex::new(HashMap::new()),
                next_session: AtomicU64::new(1),
                prompted_once: AtomicBool::new(false),
            }
        }

        pub fn permission_state(&self) -> TccPermissionState {
            let Some(_fw) = frameworks() else {
                return TccPermissionState::Unknown;
            };
            objc2::rc::autoreleasepool(|_| {
                let Some(cls) = AnyClass::get(c"AVCaptureDevice") else {
                    return TccPermissionState::Unknown;
                };
                // SAFETY: `+[AVCaptureDevice authorizationStatusForMediaType:]` is guarded by
                // `respondsToSelector:` and takes `AVMediaTypeVideo` (`@"vide"`).
                unsafe {
                    let ok: bool = msg_send![
                        cls,
                        respondsToSelector: sel!(authorizationStatusForMediaType:)
                    ];
                    if !ok {
                        return TccPermissionState::Unknown;
                    }
                    let media_type = NSString::from_str("vide");
                    let status: isize = msg_send![
                        cls,
                        authorizationStatusForMediaType: &*media_type
                    ];
                    match status {
                        0 => TccPermissionState::NotDetermined,
                        1 | 2 => TccPermissionState::Denied,
                        3 => TccPermissionState::Granted,
                        _ => TccPermissionState::Unknown,
                    }
                }
            })
        }

        pub fn request_access_if_not_determined(&self) {
            if self.permission_state() != TccPermissionState::NotDetermined {
                return;
            }
            let Some(_fw) = frameworks() else {
                return;
            };
            objc2::rc::autoreleasepool(|_| {
                let Some(cls) = AnyClass::get(c"AVCaptureDevice") else {
                    return;
                };
                // SAFETY: `+[AVCaptureDevice requestAccessForMediaType:completionHandler:]`
                // registers `WaycomposeHardwareHelper.app` in macOS Camera TCC when NotDetermined.
                unsafe {
                    let ok: bool = msg_send![
                        cls,
                        respondsToSelector: sel!(requestAccessForMediaType:completionHandler:)
                    ];
                    if !ok {
                        return;
                    }
                    let media_type = NSString::from_str("vide");
                    let completion = RcBlock::new(move |_granted: Bool| {});
                    let _: () = msg_send![
                        cls,
                        requestAccessForMediaType: &*media_type,
                        completionHandler: &*completion
                    ];
                }
            });
        }

        fn enumerate_raw_devices(fw: &CameraFrameworks) -> Vec<Retained<AnyObject>> {
            let mut out = Vec::new();
            let media_type = NSString::from_str("vide");
            // SAFETY: Calls standard `AVCaptureDeviceDiscoverySession` / `AVCaptureDevice`
            // discovery class methods after `AVFoundation` has been dynamically loaded.
            unsafe {
                let mut device_types: Vec<*mut AnyObject> = Vec::new();
                for sym in [
                    "AVCaptureDeviceTypeBuiltInWideAngleCamera",
                    "AVCaptureDeviceTypeContinuityCamera",
                    "AVCaptureDeviceTypeExternal",
                    "AVCaptureDeviceTypeExternalUnknown",
                ] {
                    if let Some(obj) = lookup_nsstring_global(&fw.avf, sym) {
                        device_types.push(obj);
                    }
                }
                let mut array_ptr: *mut AnyObject = null_mut();
                if !device_types.is_empty()
                    && let Some(disc_cls) = AnyClass::get(c"AVCaptureDeviceDiscoverySession")
                    && let Some(arr_cls) = AnyClass::get(c"NSMutableArray")
                {
                    let ns_types: Retained<AnyObject> = msg_send![arr_cls, array];
                    for dt in device_types {
                        let _: () = msg_send![&*ns_types, addObject: dt];
                    }
                    let session: *mut AnyObject = msg_send![
                        disc_cls,
                        discoverySessionWithDeviceTypes: &*ns_types,
                        mediaType: &*media_type,
                        position: 0isize
                    ];
                    if !session.is_null() {
                        array_ptr = msg_send![session, devices];
                    }
                }
                if array_ptr.is_null()
                    && let Some(dev_cls) = AnyClass::get(c"AVCaptureDevice")
                {
                    let ok: bool =
                        msg_send![dev_cls, respondsToSelector: sel!(devicesWithMediaType:)];
                    if ok {
                        array_ptr = msg_send![dev_cls, devicesWithMediaType: &*media_type];
                    }
                }
                if !array_ptr.is_null() {
                    let count: usize = msg_send![array_ptr, count];
                    for i in 0..count {
                        let dev: *mut AnyObject = msg_send![array_ptr, objectAtIndex: i];
                        if let Some(retained) = Retained::retain(dev) {
                            out.push(retained);
                        }
                    }
                }
            }
            out
        }

        fn describe_device(fw: &CameraFrameworks, dev: &AnyObject) -> CameraDevice {
            // SAFETY: `dev` is a retained `AVCaptureDevice`.
            unsafe {
                let id_obj: *mut NSString = msg_send![dev, uniqueID];
                let id = if id_obj.is_null() {
                    String::new()
                } else {
                    (*id_obj).to_string()
                };
                let name_obj: *mut NSString = msg_send![dev, localizedName];
                let name = if name_obj.is_null() {
                    id.clone()
                } else {
                    (*name_obj).to_string()
                };
                let raw_pos: isize = msg_send![dev, position];
                let mut position = match raw_pos {
                    1 => CameraPosition::Back,
                    2 => CameraPosition::Front,
                    _ => CameraPosition::Unspecified,
                };
                if position == CameraPosition::Unspecified {
                    let has_type: bool = msg_send![dev, respondsToSelector: sel!(deviceType)];
                    if has_type {
                        let dt_obj: *mut NSString = msg_send![dev, deviceType];
                        if !dt_obj.is_null() {
                            let dt = (*dt_obj).to_string();
                            if dt.contains("External") || dt.contains("Continuity") {
                                position = CameraPosition::External;
                            } else if dt.contains("BuiltIn") {
                                position = CameraPosition::Front;
                            }
                        }
                    }
                }

                let mut width = 1280u32;
                let mut height = 720u32;
                let fps = 30u32;
                if let Some(get_dims) = fw.cm_video_format_get_dims {
                    let active_fmt: *mut AnyObject = msg_send![dev, activeFormat];
                    if !active_fmt.is_null() {
                        let desc: *const c_void = msg_send![active_fmt, formatDescription];
                        if !desc.is_null() {
                            let dims = get_dims(desc);
                            if dims.width > 0 && dims.height > 0 {
                                width = dims.width as u32;
                                height = dims.height as u32;
                            }
                        }
                    }
                }

                CameraDevice {
                    id,
                    name,
                    position,
                    width,
                    height,
                    fps,
                }
            }
        }

        pub fn list_devices(&self) -> Result<Vec<CameraDevice>, String> {
            let Some(fw) = frameworks() else {
                return Err("AVFoundation framework unavailable".to_string());
            };
            Ok(objc2::rc::autoreleasepool(|_| {
                Self::enumerate_raw_devices(fw)
                    .iter()
                    .map(|dev| Self::describe_device(fw, dev))
                    .collect()
            }))
        }

        fn select_session_preset(fw: &CameraFrameworks, width: u32, height: u32) -> Option<*mut AnyObject> {
            let sym = if width <= 640 && height <= 480 {
                "AVCaptureSessionPreset640x480"
            } else if width <= 1280 && height <= 720 {
                "AVCaptureSessionPreset1280x720"
            } else {
                "AVCaptureSessionPreset1920x1080"
            };
            lookup_nsstring_global(&fw.avf, sym)
                .or_else(|| lookup_nsstring_global(&fw.avf, "AVCaptureSessionPresetHigh"))
        }

        pub fn start_camera(
            &self,
            device_id: &str,
            width: u32,
            height: u32,
            fps: u32,
        ) -> Result<CameraSessionInfo, CameraStartError> {
            let perm = self.permission_state();
            if !perm.is_granted() {
                if perm == TccPermissionState::NotDetermined
                    && !self.prompted_once.swap(true, Ordering::AcqRel)
                {
                    self.request_access_if_not_determined();
                }
                return Err(CameraStartError::permission_denied(
                    "macOS Camera permission not granted for WaycomposeHardwareHelper.app",
                ));
            }
            let Some(fw) = frameworks() else {
                return Err(CameraStartError::unavailable(
                    "AVFoundation framework unavailable",
                ));
            };

            let req_w = if width == 0 { 1280 } else { width }.clamp(16, 3840) & !1;
            let req_h = if height == 0 { 720 } else { height }.clamp(16, 2160) & !1;
            let req_fps = if fps == 0 { 30 } else { fps }.clamp(1, 60);

            // Resolve requested device (or default camera if `device_id` is empty).
            let (resolved_id, target_dev): (String, Retained<AnyObject>) =
                objc2::rc::autoreleasepool(|_| {
                    let devices = Self::enumerate_raw_devices(fw);
                    if !device_id.is_empty() {
                        for dev in devices {
                            let desc = Self::describe_device(fw, &dev);
                            if desc.id == device_id {
                                return Ok((desc.id, dev));
                            }
                        }
                        return Err(CameraStartError::not_found(format!(
                            "camera device not found: {device_id}"
                        )));
                    }
                    // Prefer AVFoundation default video device, falling back to first discovered.
                    // SAFETY: `+[AVCaptureDevice defaultDeviceWithMediaType:]` returns autoreleased object or null.
                    unsafe {
                        if let Some(dev_cls) = AnyClass::get(c"AVCaptureDevice") {
                            let media_type = NSString::from_str("vide");
                            let def: *mut AnyObject =
                                msg_send![dev_cls, defaultDeviceWithMediaType: &*media_type];
                            if let Some(ret) = Retained::retain(def) {
                                let desc = Self::describe_device(fw, &ret);
                                return Ok((desc.id, ret));
                            }
                        }
                    }
                    if let Some(dev) = devices.into_iter().next() {
                        let desc = Self::describe_device(fw, &dev);
                        return Ok((desc.id, dev));
                    }
                    Err(CameraStartError::not_found(
                        "no macOS camera devices available",
                    ))
                })?;

            let session_id = format!(
                "cam-{}",
                self.next_session.fetch_add(1, Ordering::SeqCst)
            );

            // Fast path: refcount an already-active stream on the same camera device.
            if let Ok(mut streams) = self.streams.lock()
                && let Some(existing) = streams.get_mut(&resolved_id)
            {
                existing.consumers.insert(session_id.clone());
                let info = CameraSessionInfo {
                    session_id: session_id.clone(),
                    device_id: resolved_id.clone(),
                    shm_path: existing.shm_path.clone(),
                    width: existing.width,
                    height: existing.height,
                    fps: existing.fps,
                    pixel_format: existing.pixel_format,
                    slots: existing.slots,
                    slot_bytes: existing.slot_bytes,
                };
                if let Ok(mut sess_map) = self.sessions.lock() {
                    sess_map.insert(session_id, resolved_id);
                }
                return Ok(info);
            }

            // Allocate a `0600` double-buffered SHM ring large enough for up to 1080p BGRA frames
            // (or requested dimensions if larger) so preset fallback never truncates frames.
            let ring_w = req_w.max(1920);
            let ring_h = req_h.max(1080);
            let ring = CameraShmRing::create(&resolved_id, ring_w, ring_h)
                .map_err(|e| CameraStartError::failed(format!("create camera shm ring: {e}")))?;
            let shm_path = ring.path_str();
            let slots = ring.slots();
            let slot_bytes = ring.slot_bytes();

            let active = objc2::rc::autoreleasepool(|_| -> Result<ActiveCameraStream, CameraStartError> {
                let Some(sess_cls) = AnyClass::get(c"AVCaptureSession") else {
                    return Err(CameraStartError::unavailable("AVCaptureSession class missing"));
                };
                let Some(input_cls) = AnyClass::get(c"AVCaptureDeviceInput") else {
                    return Err(CameraStartError::unavailable("AVCaptureDeviceInput class missing"));
                };
                let Some(output_cls) = AnyClass::get(c"AVCaptureVideoDataOutput") else {
                    return Err(CameraStartError::unavailable(
                        "AVCaptureVideoDataOutput class missing",
                    ));
                };

                // SAFETY: Constructs and wires `AVCaptureSession`, `AVCaptureDeviceInput`, and
                // `AVCaptureVideoDataOutput` on a dedicated serial GCD queue.
                unsafe {
                    let session_alloc: Allocated<AnyObject> = msg_send![sess_cls, alloc];
                    let session: Retained<AnyObject> = msg_send![session_alloc, init];

                    let _: () = msg_send![&*session, beginConfiguration];

                    if let Some(preset) = Self::select_session_preset(fw, req_w, req_h) {
                        let can_set: bool = msg_send![&*session, canSetSessionPreset: preset];
                        if can_set {
                            let _: () = msg_send![&*session, setSessionPreset: preset];
                        }
                    }

                    let mut err_obj: *mut AnyObject = null_mut();
                    let raw_input: *mut AnyObject = msg_send![
                        input_cls,
                        deviceInputWithDevice: &*target_dev,
                        error: &mut err_obj
                    ];
                    let Some(input) = Retained::retain(raw_input) else {
                        let _: () = msg_send![&*session, commitConfiguration];
                        return Err(CameraStartError::failed(
                            "AVCaptureDeviceInput creation failed",
                        ));
                    };
                    let can_add_in: bool = msg_send![&*session, canAddInput: &*input];
                    if !can_add_in {
                        let _: () = msg_send![&*session, commitConfiguration];
                        return Err(CameraStartError::failed(
                            "AVCaptureSession cannot add camera input",
                        ));
                    }
                    let _: () = msg_send![&*session, addInput: &*input];

                    let output_alloc: Allocated<AnyObject> = msg_send![output_cls, alloc];
                    let output: Retained<AnyObject> = msg_send![output_alloc, init];
                    let _: () = msg_send![&*output, setAlwaysDiscardsLateVideoFrames: true];

                    if let Some(dict_cls) = AnyClass::get(c"NSDictionary")
                        && let Some(num_cls) = AnyClass::get(c"NSNumber")
                    {
                        let fmt_num: *mut AnyObject =
                            msg_send![num_cls, numberWithUnsignedInt: K_CV_PIXEL_FORMAT_32_BGRA];
                        let fallback_key = NSString::from_str("PixelFormatType");
                        let key_ptr: *mut AnyObject =
                            lookup_nsstring_global(&fw.cv, "kCVPixelBufferPixelFormatTypeKey")
                                .unwrap_or_else(|| (&*fallback_key as *const NSString).cast_mut().cast());
                        if !fmt_num.is_null() && !key_ptr.is_null() {
                            let settings: *mut AnyObject = msg_send![
                                dict_cls,
                                dictionaryWithObject: fmt_num,
                                forKey: key_ptr
                            ];
                            if !settings.is_null() {
                                let _: () = msg_send![&*output, setVideoSettings: settings];
                            }
                        }
                    }

                    let delegate = HelperCameraOutput::alloc().set_ivars(CameraOutputState {
                        ring: Mutex::new(ring),
                        cancelled: AtomicBool::new(false),
                    });
                    let delegate: Retained<HelperCameraOutput> = msg_send![super(delegate), init];

                    let queue =
                        dispatch_queue_create(c"org.waycompose.hw-helper.camera".as_ptr(), null());
                    if queue.is_null() {
                        let _: () = msg_send![&*session, commitConfiguration];
                        return Err(CameraStartError::failed(
                            "dispatch_queue_create failed for camera",
                        ));
                    }
                    let _: () = msg_send![
                        &*output,
                        setSampleBufferDelegate: &*delegate,
                        queue: queue
                    ];
                    dispatch_release(queue);

                    let can_add_out: bool = msg_send![&*session, canAddOutput: &*output];
                    if !can_add_out {
                        let _: () = msg_send![
                            &*output,
                            setSampleBufferDelegate: null::<AnyObject>(),
                            queue: null::<AnyObject>()
                        ];
                        let _: () = msg_send![&*session, commitConfiguration];
                        return Err(CameraStartError::failed(
                            "AVCaptureSession cannot add video data output",
                        ));
                    }
                    let _: () = msg_send![&*session, addOutput: &*output];
                    let _: () = msg_send![&*session, commitConfiguration];
                    let _: () = msg_send![&*session, startRunning];

                    let mut consumers = HashSet::new();
                    consumers.insert(session_id.clone());
                    Ok(ActiveCameraStream {
                        session,
                        output,
                        delegate,
                        shm_path: shm_path.clone(),
                        width: req_w,
                        height: req_h,
                        fps: req_fps,
                        pixel_format: CameraPixelFormat::Bgra32,
                        slots,
                        slot_bytes,
                        consumers,
                    })
                }
            })?;

            // Re-check under the lock in case another thread started the same camera
            // concurrently; if so, attach our consumer to the winning stream and drop
            // the duplicate session outside the lock so the first client is never disrupted.
            let mut duplicate_to_drop: Option<ActiveCameraStream> = None;
            let mut winner_info: Option<CameraSessionInfo> = None;
            if let Ok(mut streams) = self.streams.lock() {
                if let Some(existing) = streams.get_mut(&resolved_id) {
                    existing.consumers.insert(session_id.clone());
                    winner_info = Some(CameraSessionInfo {
                        session_id: session_id.clone(),
                        device_id: resolved_id.clone(),
                        shm_path: existing.shm_path.clone(),
                        width: existing.width,
                        height: existing.height,
                        fps: existing.fps,
                        pixel_format: existing.pixel_format,
                        slots: existing.slots,
                        slot_bytes: existing.slot_bytes,
                    });
                    duplicate_to_drop = Some(active);
                } else {
                    streams.insert(resolved_id.clone(), active);
                }
            } else {
                duplicate_to_drop = Some(active);
            }
            drop(duplicate_to_drop);
            if let Ok(mut sess_map) = self.sessions.lock() {
                sess_map.insert(session_id.clone(), resolved_id.clone());
            }
            if let Some(info) = winner_info {
                return Ok(info);
            }

            Ok(CameraSessionInfo {
                session_id,
                device_id: resolved_id,
                shm_path,
                width: req_w,
                height: req_h,
                fps: req_fps,
                pixel_format: CameraPixelFormat::Bgra32,
                slots,
                slot_bytes,
            })
        }

        pub fn stop_camera(&self, session_id: &str) {
            let device_id = self
                .sessions
                .lock()
                .ok()
                .and_then(|mut map| map.remove(session_id));
            let Some(device_id) = device_id else {
                return;
            };
            let to_drop = if let Ok(mut streams) = self.streams.lock() {
                let remove_device = if let Some(active) = streams.get_mut(&device_id) {
                    active.consumers.remove(session_id);
                    active.consumers.is_empty()
                } else {
                    false
                };
                if remove_device {
                    streams.remove(&device_id)
                } else {
                    None
                }
            } else {
                None
            };
            // Drop outside mutex so `stopRunning` never blocks other IPC operations.
            drop(to_drop);
        }

        pub fn stop_all(&self) {
            if let Ok(mut sess_map) = self.sessions.lock() {
                sess_map.clear();
            }
            let drained: Vec<ActiveCameraStream> = self
                .streams
                .lock()
                .map(|mut map| map.drain().map(|(_, s)| s).collect())
                .unwrap_or_default();
            drop(drained);
        }
    }

    impl Drop for MacOsCameraManager {
        fn drop(&mut self) {
            if let Ok(mut sess_map) = self.sessions.lock() {
                sess_map.clear();
            }
            let drained: Vec<ActiveCameraStream> = self
                .streams
                .lock()
                .map(|mut map| map.drain().map(|(_, s)| s).collect())
                .unwrap_or_default();
            drop(drained);
        }
    }
}

#[cfg(target_os = "macos")]
mod macos_virtual_display {
    use super::*;
    use objc2::rc::{Allocated, Retained};
    use objc2::runtime::{AnyClass, AnyObject};
    use objc2::{msg_send, sel};
    use block2::RcBlock;
    use objc2_foundation::{NSSize, NSString, NSURL};
    use std::ffi::c_void;
    use std::ptr::{null, null_mut};
    use std::time::Duration;

    const STAGE_LOGICAL_W: u32 = 1920;
    const STAGE_LOGICAL_H: u32 = 1200;
    const STAGE_REFRESH_HZ: f64 = 60.0;

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct CGPoint {
        x: f64,
        y: f64,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct CGSize {
        width: f64,
        height: f64,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct CGRect {
        origin: CGPoint,
        size: CGSize,
    }

    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        fn CFRelease(cf: *const c_void);
    }

    #[link(name = "CoreGraphics", kind = "framework")]
    unsafe extern "C" {
        fn CGDisplayBounds(display: u32) -> CGRect;
        fn CGDisplayCopyDisplayMode(display: u32) -> *mut c_void;
        fn CGDisplayModeGetWidth(mode: *mut c_void) -> usize;
        fn CGDisplayModeGetPixelWidth(mode: *mut c_void) -> usize;
        fn CGDisplayModeRelease(mode: *mut c_void);
        fn CGImageGetWidth(image: *const c_void) -> usize;
        fn CGImageGetHeight(image: *const c_void) -> usize;
        fn CGImageRetain(image: *mut c_void) -> *mut c_void;
        fn CGImageRelease(image: *mut c_void);
        fn CGEventCreateMouseEvent(
            source: *mut c_void,
            mouse_type: u32,
            mouse_cursor_position: CGPoint,
            mouse_button: u32,
        ) -> *mut c_void;
        fn CGEventCreateKeyboardEvent(
            source: *mut c_void,
            virtual_key: u16,
            key_down: bool,
        ) -> *mut c_void;
        fn CGEventSetFlags(event: *mut c_void, flags: u64);
        fn CGEventPost(tap: u32, event: *mut c_void);
    }

    #[link(name = "ImageIO", kind = "framework")]
    unsafe extern "C" {
        fn CGImageDestinationCreateWithURL(
            url: *const c_void,
            r#type: *const c_void,
            count: usize,
            options: *const c_void,
        ) -> *mut c_void;
        fn CGImageDestinationAddImage(
            idst: *mut c_void,
            image: *const c_void,
            properties: *const c_void,
        );
        fn CGImageDestinationFinalize(idst: *mut c_void) -> bool;
    }

    unsafe extern "C" {
        fn dispatch_queue_create(
            label: *const libc::c_char,
            attr: *const c_void,
        ) -> *mut AnyObject;
        fn dispatch_release(queue: *mut AnyObject);
    }

    fn virtual_display_disabled_by_env() -> bool {
        std::env::var("WC_DISABLE_VIRTUAL_DISPLAY")
            .ok()
            .is_some_and(|raw| {
                matches!(
                    raw.trim().to_ascii_lowercase().as_str(),
                    "1" | "true" | "yes" | "on"
                )
            })
    }

    struct ActiveVirtualDisplay {
        display: Option<Retained<AnyObject>>,
        queue: *mut AnyObject,
        info: VirtualDisplayInfo,
    }

    // SAFETY: The retained `CGVirtualDisplay` and its serial GCD queue are protected by
    // `MacOsVirtualDisplayManager`'s `Mutex` and released once on drop.
    unsafe impl Send for ActiveVirtualDisplay {}

    impl Drop for ActiveVirtualDisplay {
        fn drop(&mut self) {
            // Release the `CGVirtualDisplay` first so WindowServer tears down the display
            // before its dispatch queue is released.
            self.display = None;
            if !self.queue.is_null() {
                // SAFETY: Matches `dispatch_queue_create` in `create_stage`.
                unsafe { dispatch_release(self.queue) };
                self.queue = std::ptr::null_mut();
            }
        }
    }

    pub struct MacOsVirtualDisplayManager {
        active: Mutex<Option<ActiveVirtualDisplay>>,
    }

    impl MacOsVirtualDisplayManager {
        pub fn new() -> Self {
            Self {
                active: Mutex::new(None),
            }
        }

        pub fn ensure(&self) -> Option<VirtualDisplayInfo> {
            if virtual_display_disabled_by_env() {
                return None;
            }
            let Ok(mut guard) = self.active.lock() else {
                return None;
            };
            if let Some(existing) = guard.as_mut() {
                // Refresh live WindowServer bounds in case display arrangement shifted.
                if let Some(live) = query_display_info(existing.info.display_id) {
                    existing.info = live;
                    return Some(live);
                }
                // Display vanished unexpectedly; drop and recreate below.
                *guard = None;
            }
            let created = create_stage_with_size(STAGE_LOGICAL_W, STAGE_LOGICAL_H, 2.0)?;
            let info = created.info;
            *guard = Some(created);
            Some(info)
        }

        pub fn ensure_custom(&self, cfg: VirtualDisplayConfig) -> Option<VirtualDisplayInfo> {
            if virtual_display_disabled_by_env() {
                return None;
            }
            let Ok(mut guard) = self.active.lock() else {
                return None;
            };
            if let Some(existing) = guard.as_mut() {
                if let Some(live) = query_display_info(existing.info.display_id) {
                    let same_w = (live.w - f64::from(cfg.width)).abs() <= 1.0;
                    let same_h = (live.h - f64::from(cfg.height)).abs() <= 1.0;
                    let same_scale = (live.scale - cfg.scale).abs() <= 0.25;
                    if same_w && same_h && same_scale {
                        existing.info = live;
                        return Some(live);
                    }
                }
                let replaced_id = guard.as_ref().map(|d| d.info.display_id);
                let old = guard.take();
                objc2::rc::autoreleasepool(|_| {
                    drop(old);
                });
                if let Some(display_id) = replaced_id {
                    for _ in 0..20 {
                        if query_display_info(display_id).is_none() {
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(15));
                    }
                }
            }
            let created = create_stage_with_size(cfg.width, cfg.height, cfg.scale)?;
            let info = created.info;
            *guard = Some(created);
            Some(info)
        }

        pub fn current_info(&self) -> Option<VirtualDisplayInfo> {
            self.active.lock().ok().and_then(|g| g.as_ref().map(|a| a.info))
        }

        pub fn release(&self) {
            let dropped = self.active.lock().ok().and_then(|mut g| g.take());
            let released_id = dropped.as_ref().map(|d| d.info.display_id);
            objc2::rc::autoreleasepool(|_| {
                drop(dropped);
            });
            // Wait briefly for WindowServer to finish tearing down the virtual
            // display asynchronously so callers immediately observe a clean
            // display list after `virtual_display_release` returns.
            if let Some(display_id) = released_id {
                for _ in 0..40 {
                    if query_display_info(display_id).is_none() {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(25));
                }
            }
        }

        pub fn screenshot(
            &self,
            display_id: Option<u32>,
            path: &Path,
        ) -> Result<VirtualDisplayScreenshotResult, String> {
            let target_id = display_id
                .filter(|&id| id > 0)
                .or_else(|| self.current_info().map(|v| v.display_id))
                .ok_or_else(|| {
                    "no active virtual display and no display_id specified".to_string()
                })?;
            capture_display_png_sck(target_id, path)
        }

        pub fn send_input(&self, req: &VirtualDisplayInputRequest) -> Result<(), String> {
            let stage = req
                .display_id
                .and_then(query_display_info)
                .or_else(|| self.current_info());
            post_synthetic_input(req, stage)
        }
    }

    impl Drop for MacOsVirtualDisplayManager {
        fn drop(&mut self) {
            self.release();
        }
    }

    fn query_display_info(display_id: u32) -> Option<VirtualDisplayInfo> {
        if display_id == 0 {
            return None;
        }
        // SAFETY: Standard CoreGraphics display bounds & mode queries.
        let bounds = unsafe { CGDisplayBounds(display_id) };
        if !bounds.size.width.is_finite()
            || !bounds.size.height.is_finite()
            || bounds.size.width <= 0.0
            || bounds.size.height <= 0.0
        {
            return None;
        }
        // SAFETY: `CGDisplayCopyDisplayMode` returns a +1 mode ref or null.
        let scale = unsafe {
            let mode = CGDisplayCopyDisplayMode(display_id);
            if mode.is_null() {
                2.0
            } else {
                let logical_w = CGDisplayModeGetWidth(mode);
                let pixel_w = CGDisplayModeGetPixelWidth(mode);
                CGDisplayModeRelease(mode);
                if logical_w > 0 && pixel_w >= logical_w {
                    (pixel_w as f64) / (logical_w as f64)
                } else {
                    2.0
                }
            }
        };
        Some(VirtualDisplayInfo {
            display_id,
            x: bounds.origin.x,
            y: bounds.origin.y,
            w: bounds.size.width,
            h: bounds.size.height,
            scale,
        })
    }

    fn create_stage_with_size(
        logical_w: u32,
        logical_h: u32,
        scale: f64,
    ) -> Option<ActiveVirtualDisplay> {
        let scale_clamped = if scale.is_finite() {
            scale.clamp(1.0, 4.0)
        } else {
            2.0
        };
        let hidpi = scale_clamped >= 1.5;
        let phys_w = ((f64::from(logical_w) * scale_clamped)
            .round()
            .clamp(320.0, 7680.0)) as u32;
        let phys_h = ((f64::from(logical_h) * scale_clamped)
            .round()
            .clamp(240.0, 4320.0)) as u32;
        // Scale physical mm proportionally (~220 DPI at 2x, ~110 DPI at 1x) so macOS selects the requested backing scale.
        let mm_w = f64::from(phys_w) * 25.4 / (110.0 * scale_clamped);
        let mm_h = f64::from(phys_h) * 25.4 / (110.0 * scale_clamped);
        objc2::rc::autoreleasepool(|_| {
            let cls_display = AnyClass::get(c"CGVirtualDisplay")?;
            let cls_desc = AnyClass::get(c"CGVirtualDisplayDescriptor")?;
            let cls_settings = AnyClass::get(c"CGVirtualDisplaySettings")?;
            let cls_mode = AnyClass::get(c"CGVirtualDisplayMode")?;
            let cls_array = AnyClass::get(c"NSArray")?;

            // SAFETY: All four classes are dynamically resolved via `objc_getClass`
            // (`AnyClass::get`) and checked for null before sending any ObjC messages.
            unsafe {
                let queue =
                    dispatch_queue_create(c"org.waycompose.hw-helper.vdisplay".as_ptr(), null());
                if queue.is_null() {
                    return None;
                }

                let desc_alloc: Allocated<AnyObject> = msg_send![cls_desc, alloc];
                let Some(desc): Option<Retained<AnyObject>> = msg_send![desc_alloc, init] else {
                    dispatch_release(queue);
                    return None;
                };

                let name = NSString::from_str("Waycompose Stage");
                let _: () = msg_send![&*desc, setName: &*name];
                let _: () = msg_send![&*desc, setMaxPixelsWide: phys_w];
                let _: () = msg_send![&*desc, setMaxPixelsHigh: phys_h];
                let _: () = msg_send![&*desc, setSizeInMillimeters: NSSize::new(mm_w, mm_h)];
                let _: () = msg_send![&*desc, setProductID: 0x5743u32];
                let _: () = msg_send![&*desc, setVendorID: 0x1E6Du32];
                let _: () = msg_send![&*desc, setSerialNum: 1u32];
                let _: () = msg_send![&*desc, setQueue: queue];

                let disp_alloc: Allocated<AnyObject> = msg_send![cls_display, alloc];
                let Some(display): Option<Retained<AnyObject>> =
                    msg_send![disp_alloc, initWithDescriptor: &*desc]
                else {
                    dispatch_release(queue);
                    return None;
                };

                let mode_alloc: Allocated<AnyObject> = msg_send![cls_mode, alloc];
                let Some(mode): Option<Retained<AnyObject>> = msg_send![
                    mode_alloc,
                    initWithWidth: logical_w,
                    height: logical_h,
                    refreshRate: STAGE_REFRESH_HZ
                ] else {
                    drop(display);
                    dispatch_release(queue);
                    return None;
                };

                let modes_arr: *mut AnyObject = msg_send![cls_array, arrayWithObject: &*mode];
                if modes_arr.is_null() {
                    drop(display);
                    dispatch_release(queue);
                    return None;
                }

                let settings_alloc: Allocated<AnyObject> = msg_send![cls_settings, alloc];
                let Some(settings): Option<Retained<AnyObject>> = msg_send![settings_alloc, init]
                else {
                    drop(display);
                    dispatch_release(queue);
                    return None;
                };

                let has_hidpi: bool = msg_send![&*settings, respondsToSelector: sel!(setHiDPI:)];
                if has_hidpi {
                    let _: () = msg_send![&*settings, setHiDPI: if hidpi { 1u32 } else { 0u32 }];
                }
                let _: () = msg_send![&*settings, setModes: modes_arr];

                let applied: bool = msg_send![&*display, applySettings: &*settings];
                if !applied {
                    drop(display);
                    dispatch_release(queue);
                    return None;
                }

                let display_id: u32 = msg_send![&*display, displayID];
                if display_id == 0 {
                    drop(display);
                    dispatch_release(queue);
                    return None;
                }

                // Wait briefly for WindowServer to publish non-zero bounds on first creation.
                let mut info = None;
                for _ in 0..10 {
                    if let Some(live) = query_display_info(display_id) {
                        info = Some(live);
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                let Some(info) = info else {
                    drop(display);
                    dispatch_release(queue);
                    return None;
                };

                Some(ActiveVirtualDisplay {
                    display: Some(display),
                    queue,
                    info,
                })
            }
        })
    }

    fn write_cgimage_png(image: *const c_void, path: &Path) -> Result<(u32, u32), String> {
        if image.is_null() {
            return Err("captured CGImage is null".to_string());
        }
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("create screenshot parent dir failed: {e}"))?;
        }
        objc2::rc::autoreleasepool(|_| {
            let path_str = path.to_string_lossy();
            let ns_path = NSString::from_str(&path_str);
            let url = NSURL::fileURLWithPath(&ns_path);
            let uti_png = NSString::from_str("public.png");
            // SAFETY: `url` and `uti_png` are live toll-free bridged CFURL/CFString refs;
            // `image` is a valid non-null `CGImageRef` owned by the caller.
            unsafe {
                let width = CGImageGetWidth(image) as u32;
                let height = CGImageGetHeight(image) as u32;
                let dest = CGImageDestinationCreateWithURL(
                    (&*url as *const NSURL).cast(),
                    (&*uti_png as *const NSString).cast(),
                    1,
                    null(),
                );
                if dest.is_null() {
                    return Err(format!("CGImageDestinationCreateWithURL failed for {path_str}"));
                }
                CGImageDestinationAddImage(dest, image, null());
                let ok = CGImageDestinationFinalize(dest);
                CFRelease(dest.cast());
                if !ok {
                    return Err(format!("CGImageDestinationFinalize failed for {path_str}"));
                }
                Ok((width, height))
            }
        })
    }

    fn capture_display_png_sck(
        display_id: u32,
        path: &Path,
    ) -> Result<VirtualDisplayScreenshotResult, String> {
        objc2::rc::autoreleasepool(|_| {
        let Some(cls_shot) = AnyClass::get(c"SCScreenshotManager") else {
            return Err("SCScreenshotManager unavailable (requires macOS 14+)".to_string());
        };
        let Some(cls_content) = AnyClass::get(c"SCShareableContent") else {
            return Err("SCShareableContent unavailable".to_string());
        };
        let Some(cls_filter) = AnyClass::get(c"SCContentFilter") else {
            return Err("SCContentFilter unavailable".to_string());
        };
        let Some(cls_cfg) = AnyClass::get(c"SCStreamConfiguration") else {
            return Err("SCStreamConfiguration unavailable".to_string());
        };
        let Some(cls_array) = AnyClass::get(c"NSArray") else {
            return Err("NSArray unavailable".to_string());
        };

        let disp_info = query_display_info(display_id);
        let target_w = disp_info
            .map(|d| ((d.w * d.scale).round().max(1.0)) as usize)
            .unwrap_or(1920);
        let target_h = disp_info
            .map(|d| ((d.h * d.scale).round().max(1.0)) as usize)
            .unwrap_or(1200);

        let (tx, rx) = mpsc::sync_channel::<Result<usize, String>>(1);
        let tx_outer = tx.clone();

        let ready = RcBlock::new(move |content: *mut AnyObject, error: *mut AnyObject| {
            if !error.is_null() || content.is_null() {
                let _ = tx_outer.try_send(Err("SCShareableContent failed".to_string()));
                return;
            }
            // SAFETY: Borrowed SCShareableContent is valid inside the completion callback.
            unsafe {
                let displays: *mut AnyObject = msg_send![content, displays];
                if displays.is_null() {
                    let _ = tx_outer.try_send(Err("SCShareableContent returned no displays".to_string()));
                    return;
                }
                let count: usize = msg_send![displays, count];
                let mut matched: *mut AnyObject = null_mut();
                for i in 0..count {
                    let d: *mut AnyObject = msg_send![displays, objectAtIndex: i];
                    if d.is_null() {
                        continue;
                    }
                    let did: u32 = msg_send![d, displayID];
                    if did == display_id {
                        matched = d;
                        break;
                    }
                }
                if matched.is_null() {
                    let _ = tx_outer.try_send(Err(format!(
                        "display_id {display_id} not found in SCShareableContent"
                    )));
                    return;
                }

                let empty_windows: Retained<AnyObject> = msg_send![cls_array, array];
                let filter_alloc: Allocated<AnyObject> = msg_send![cls_filter, alloc];
                let Some(filter): Option<Retained<AnyObject>> = msg_send![
                    filter_alloc,
                    initWithDisplay: matched,
                    excludingWindows: &*empty_windows
                ] else {
                    let _ = tx_outer.try_send(Err("SCContentFilter initWithDisplay failed".to_string()));
                    return;
                };

                let cfg_alloc: Allocated<AnyObject> = msg_send![cls_cfg, alloc];
                let Some(cfg): Option<Retained<AnyObject>> = msg_send![cfg_alloc, init] else {
                    let _ = tx_outer.try_send(Err("SCStreamConfiguration init failed".to_string()));
                    return;
                };
                let _: () = msg_send![&*cfg, setWidth: target_w];
                let _: () = msg_send![&*cfg, setHeight: target_h];
                let _: () = msg_send![&*cfg, setShowsCursor: true];
                let _: () = msg_send![&*cfg, setCapturesAudio: false];

                let tx_shot = tx_outer.clone();
                let shot_done = RcBlock::new(move |image: *mut c_void, err: *mut AnyObject| {
                    if !err.is_null() || image.is_null() {
                        let _ = tx_shot.try_send(Err(
                            "SCScreenshotManager captureImageWithFilter failed".to_string(),
                        ));
                        return;
                    }
                    let retained = CGImageRetain(image);
                    if retained.is_null() {
                        let _ = tx_shot.try_send(Err("CGImageRetain returned null".to_string()));
                    } else if tx_shot.try_send(Ok(retained as usize)).is_err() {
                        // Receiver timed out or disconnected; release our retain to avoid leaking CGImage.
                        CGImageRelease(retained);
                    }
                });
                let _: () = msg_send![
                    cls_shot,
                    captureImageWithFilter: &*filter,
                    configuration: &*cfg,
                    completionHandler: &*shot_done
                ];
            }
        });

        // SAFETY: Completion handler signature matches `SCShareableContent`.
        unsafe {
            let _: () = msg_send![
                cls_content,
                getShareableContentExcludingDesktopWindows: false,
                onScreenWindowsOnly: true,
                completionHandler: &*ready
            ];
        }

        let img_addr = rx
            .recv_timeout(Duration::from_secs(5))
            .map_err(|_| "virtual_display_screenshot timed out waiting for ScreenCaptureKit".to_string())??;
        let img_ptr = img_addr as *mut c_void;
        let res = write_cgimage_png(img_ptr, path);
        // SAFETY: Matches `CGImageRetain` in `shot_done`.
        unsafe { CGImageRelease(img_ptr) };
        let (width, height) = res?;
        Ok(VirtualDisplayScreenshotResult {
            display_id,
            width,
            height,
            path: path.to_string_lossy().into_owned(),
        })
        })
    }

    fn post_synthetic_input(
        req: &VirtualDisplayInputRequest,
        stage: Option<VirtualDisplayInfo>,
    ) -> Result<(), String> {
        const K_CG_HID_EVENT_TAP: u32 = 0;
        const K_CG_EVENT_LEFT_MOUSE_DOWN: u32 = 1;
        const K_CG_EVENT_LEFT_MOUSE_UP: u32 = 2;
        const K_CG_EVENT_RIGHT_MOUSE_DOWN: u32 = 3;
        const K_CG_EVENT_RIGHT_MOUSE_UP: u32 = 4;
        const K_CG_EVENT_MOUSE_MOVED: u32 = 5;
        const K_CG_EVENT_OTHER_MOUSE_DOWN: u32 = 25;
        const K_CG_EVENT_OTHER_MOUSE_UP: u32 = 26;

        let post_mouse = |kind: u32, pt: CGPoint, button: u32, flags: u64| -> Result<(), String> {
            // SAFETY: CoreGraphics mouse event creation, flags update, post, and release.
            unsafe {
                let ev = CGEventCreateMouseEvent(null_mut(), kind, pt, button);
                if ev.is_null() {
                    return Err("CGEventCreateMouseEvent returned null".to_string());
                }
                if flags != 0 {
                    CGEventSetFlags(ev, flags);
                }
                CGEventPost(K_CG_HID_EVENT_TAP, ev);
                CFRelease(ev.cast());
            }
            Ok(())
        };

        let post_key = |keycode: u16, down: bool, flags: u64| -> Result<(), String> {
            // SAFETY: CoreGraphics keyboard event creation, flags update, post, and release.
            unsafe {
                let ev = CGEventCreateKeyboardEvent(null_mut(), keycode, down);
                if ev.is_null() {
                    return Err("CGEventCreateKeyboardEvent returned null".to_string());
                }
                if flags != 0 {
                    CGEventSetFlags(ev, flags);
                }
                CGEventPost(K_CG_HID_EVENT_TAP, ev);
                CFRelease(ev.cast());
            }
            Ok(())
        };

        let (down_kind, up_kind) = match req.button {
            0 => (K_CG_EVENT_LEFT_MOUSE_DOWN, K_CG_EVENT_LEFT_MOUSE_UP),
            1 => (K_CG_EVENT_RIGHT_MOUSE_DOWN, K_CG_EVENT_RIGHT_MOUSE_UP),
            _ => (K_CG_EVENT_OTHER_MOUSE_DOWN, K_CG_EVENT_OTHER_MOUSE_UP),
        };

        match req.kind {
            VirtualDisplayInputKind::MouseMove => {
                let (x, y) = hw_sidecar::resolve_virtual_display_input_point(req, stage)?;
                post_mouse(K_CG_EVENT_MOUSE_MOVED, CGPoint { x, y }, req.button, req.flags)
            }
            VirtualDisplayInputKind::MouseDown => {
                let (x, y) = hw_sidecar::resolve_virtual_display_input_point(req, stage)?;
                post_mouse(down_kind, CGPoint { x, y }, req.button, req.flags)
            }
            VirtualDisplayInputKind::MouseUp => {
                let (x, y) = hw_sidecar::resolve_virtual_display_input_point(req, stage)?;
                post_mouse(up_kind, CGPoint { x, y }, req.button, req.flags)
            }
            VirtualDisplayInputKind::MouseClick => {
                let (x, y) = hw_sidecar::resolve_virtual_display_input_point(req, stage)?;
                let pt = CGPoint { x, y };
                post_mouse(K_CG_EVENT_MOUSE_MOVED, pt, req.button, req.flags)?;
                post_mouse(down_kind, pt, req.button, req.flags)?;
                post_mouse(up_kind, pt, req.button, req.flags)
            }
            VirtualDisplayInputKind::KeyDown => post_key(req.keycode, true, req.flags),
            VirtualDisplayInputKind::KeyUp => post_key(req.keycode, false, req.flags),
            VirtualDisplayInputKind::KeyTap => {
                post_key(req.keycode, true, req.flags)?;
                post_key(req.keycode, false, req.flags)
            }
        }
    }
}

#[cfg(target_os = "macos")]
mod macos_focus_tap {
    use super::*;
    use std::ffi::c_void;
    use std::sync::atomic::{AtomicI32, Ordering};
    use std::thread::JoinHandle;
    use wc_macos_abi::ax;
    use wc_macos_abi::cf::CfRef;

    type CFMachPortRef = *mut c_void;
    type CFRunLoopRef = *mut c_void;
    type CFRunLoopSourceRef = *mut c_void;
    type CFStringRef = *const c_void;
    type CGEventTapProxy = *mut c_void;
    type CGEventRef = *mut c_void;

    const K_CG_SESSION_EVENT_TAP: u32 = 1;
    const K_CG_HEAD_INSERT_EVENT_TAP: u32 = 0;
    const K_CG_EVENT_TAP_OPTION_LISTEN_ONLY: u32 = 1;
    const K_CG_EVENT_KEY_DOWN: u32 = 10;
    const K_CG_EVENT_TAP_DISABLED_BY_TIMEOUT: u32 = 0xFFFF_FFFE;
    const K_CG_EVENT_TAP_DISABLED_BY_USER_INPUT: u32 = 0xFFFF_FFFF;
    const K_CG_KEYBOARD_EVENT_KEYCODE: u32 = 9;
    const K_CG_EVENT_SOURCE_USER_DATA: u32 = 42;

    type CGEventTapCallBack = unsafe extern "C" fn(
        proxy: CGEventTapProxy,
        event_type: u32,
        event: CGEventRef,
        user_info: *mut c_void,
    ) -> CGEventRef;

    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        fn CFMachPortCreateRunLoopSource(
            allocator: *const c_void,
            port: CFMachPortRef,
            order: isize,
        ) -> CFRunLoopSourceRef;
        fn CFMachPortInvalidate(port: CFMachPortRef);
        fn CFRunLoopGetCurrent() -> CFRunLoopRef;
        fn CFRunLoopRun();
        fn CFRunLoopStop(rl: CFRunLoopRef);
        fn CFRunLoopWakeUp(rl: CFRunLoopRef);
        fn CFRunLoopAddSource(rl: CFRunLoopRef, source: CFRunLoopSourceRef, mode: CFStringRef);
        fn CFRunLoopRemoveSource(rl: CFRunLoopRef, source: CFRunLoopSourceRef, mode: CFStringRef);
        static kCFRunLoopDefaultMode: CFStringRef;
    }

    #[link(name = "CoreGraphics", kind = "framework")]
    unsafe extern "C" {
        fn CGEventTapCreate(
            tap: u32,
            place: u32,
            options: u32,
            events_of_interest: u64,
            callback: CGEventTapCallBack,
            user_info: *mut c_void,
        ) -> CFMachPortRef;
        fn CGEventTapEnable(tap: CFMachPortRef, enable: bool);
        fn CGEventGetFlags(event: CGEventRef) -> u64;
        fn CGEventGetIntegerValueField(event: CGEventRef, field: u32) -> i64;
    }

    struct TapShared {
        hosted_pid: AtomicI32,
        target: Mutex<String>,
        tap_port: Mutex<usize>,
        handback_tx: mpsc::SyncSender<String>,
    }

    unsafe extern "C" fn wm_chord_tap_callback(
        _proxy: CGEventTapProxy,
        event_type: u32,
        event: CGEventRef,
        user_info: *mut c_void,
    ) -> CGEventRef {
        if user_info.is_null() {
            return event;
        }
        // SAFETY: `TapShared` lives inside `Arc` retained by the tap thread for the full
        // lifetime of the event tap.
        let shared = unsafe { &*(user_info as *const TapShared) };
        let hosted_pid = shared.hosted_pid.load(Ordering::Acquire);
        if event_type == K_CG_EVENT_TAP_DISABLED_BY_TIMEOUT
            || event_type == K_CG_EVENT_TAP_DISABLED_BY_USER_INPUT
        {
            if hosted_pid > 0
                && let Ok(port_addr) = shared.tap_port.lock()
                && *port_addr != 0
            {
                // SAFETY: `port_addr` is valid while the tap thread is alive.
                unsafe { CGEventTapEnable(*port_addr as CFMachPortRef, true) };
            }
            return event;
        }
        if hosted_pid <= 0 || event_type != K_CG_EVENT_KEY_DOWN || event.is_null() {
            return event;
        }
        // SAFETY: `event` is a valid `CGEventRef` lent by CoreGraphics for this callback.
        let (user_data, keycode, flags) = unsafe {
            (
                CGEventGetIntegerValueField(event, K_CG_EVENT_SOURCE_USER_DATA),
                CGEventGetIntegerValueField(event, K_CG_KEYBOARD_EVENT_KEYCODE),
                CGEventGetFlags(event),
            )
        };
        if user_data == hw_sidecar::WC_BRIDGE_SYNTHETIC_EVENT_TAG {
            return event;
        }
        if !hw_sidecar::is_wm_handback_chord(keycode, flags) {
            return event;
        }
        if let Some(front) = macos_ax::query_frontmost_app()
            && front.pid == hosted_pid
        {
            let target = shared
                .target
                .lock()
                .map(|g| g.clone())
                .unwrap_or_else(|_| "auto".to_string());
            // Hand back asynchronously so this HID callback never blocks.
            let _ = shared.handback_tx.try_send(target);
        }
        event
    }

    struct RunningTap {
        shared: Arc<TapShared>,
        run_loop: Arc<Mutex<usize>>,
        tap_thread: Option<JoinHandle<()>>,
        worker_thread: Option<JoinHandle<()>>,
    }

    impl Drop for RunningTap {
        fn drop(&mut self) {
            self.shared.hosted_pid.store(0, Ordering::Release);
            if let Ok(port_addr) = self.shared.tap_port.lock()
                && *port_addr != 0
            {
                // SAFETY: Disabling the tap is safe while the tap thread owns it.
                unsafe { CGEventTapEnable(*port_addr as CFMachPortRef, false) };
            }
            if let Ok(rl_addr) = self.run_loop.lock()
                && *rl_addr != 0
            {
                // SAFETY: `CFRunLoopStop`/`WakeUp` are thread-safe.
                unsafe {
                    CFRunLoopStop(*rl_addr as CFRunLoopRef);
                    CFRunLoopWakeUp(*rl_addr as CFRunLoopRef);
                }
            }
            if let Some(jh) = self.tap_thread.take() {
                let _ = jh.join();
            }
            // Dropping `RunningTap` drops `shared` -> `handback_tx` closes -> worker exits.
            if let Some(wh) = self.worker_thread.take() {
                // Worker exits once all clones of `handback_tx` drop; detach if tap thread held none.
                drop(wh);
            }
        }
    }

    pub struct MacOsWmChordTap {
        running: Mutex<Option<RunningTap>>,
    }

    impl MacOsWmChordTap {
        pub fn new() -> Self {
            Self {
                running: Mutex::new(None),
            }
        }

        pub fn set_hosted_pid(&self, pid: i32, target: Option<&str>) {
            let Ok(mut guard) = self.running.lock() else {
                return;
            };
            if pid <= 0 {
                // Immediately disable and tear down tap when no hosted macOS app is focused.
                *guard = None;
                return;
            }
            if !ax::is_process_trusted() {
                *guard = None;
                return;
            }
            if let Some(existing) = guard.as_ref() {
                if let Some(t) = target
                    && let Ok(mut tg) = existing.shared.target.lock()
                {
                    *tg = t.to_string();
                }
                existing.shared.hosted_pid.store(pid, Ordering::Release);
                if let Ok(port_addr) = existing.shared.tap_port.lock()
                    && *port_addr != 0
                {
                    // SAFETY: `port_addr` is live while `existing` is held.
                    unsafe { CGEventTapEnable(*port_addr as CFMachPortRef, true) };
                }
                return;
            }
            let (tx, rx) = mpsc::sync_channel::<String>(4);
            let shared = Arc::new(TapShared {
                hosted_pid: AtomicI32::new(pid),
                target: Mutex::new(target.unwrap_or("auto").to_string()),
                tap_port: Mutex::new(0),
                handback_tx: tx,
            });
            let run_loop = Arc::new(Mutex::new(0usize));
            let worker_shared = Arc::clone(&shared);
            let worker_thread = std::thread::Builder::new()
                .name("wc-hw-wm-handback".to_string())
                .spawn(move || {
                    while let Ok(target_name) = rx.recv() {
                        let active_pid = worker_shared.hosted_pid.load(Ordering::Acquire);
                        if active_pid <= 0 {
                            continue;
                        }
                        if let Some(front) = macos_ax::query_frontmost_app()
                            && front.pid == active_pid
                        {
                            let _ = macos_ax::activate_waycompose_face(&target_name);
                        }
                    }
                })
                .ok();
            let tap_shared = Arc::clone(&shared);
            let tap_rl = Arc::clone(&run_loop);
            let tap_thread = std::thread::Builder::new()
                .name("wc-hw-wm-chord-tap".to_string())
                .spawn(move || {
                    let mask = 1u64 << K_CG_EVENT_KEY_DOWN;
                    // SAFETY: `tap_shared` stays alive for the entire duration of this thread,
                    // which owns and invalidates the `CFMachPortRef` before returning.
                    let port = unsafe {
                        CGEventTapCreate(
                            K_CG_SESSION_EVENT_TAP,
                            K_CG_HEAD_INSERT_EVENT_TAP,
                            K_CG_EVENT_TAP_OPTION_LISTEN_ONLY,
                            mask,
                            wm_chord_tap_callback,
                            Arc::as_ptr(&tap_shared) as *mut c_void,
                        )
                    };
                    if port.is_null() {
                        // Fail-open if macOS denies event tap creation.
                        return;
                    }
                    // SAFETY: `CGEventTapCreate` returns a +1 `CFMachPortRef`.
                    let Some(port_ref) = (unsafe { CfRef::<()>::from_owned(port) }) else {
                        return;
                    };
                    // SAFETY: `port_ref` is valid for the duration of this thread.
                    let source =
                        unsafe { CFMachPortCreateRunLoopSource(std::ptr::null(), port_ref.as_ptr(), 0) };
                    // SAFETY: `CFMachPortCreateRunLoopSource` returns a +1 `CFRunLoopSourceRef`.
                    let Some(source_ref) = (unsafe { CfRef::<()>::from_owned(source) }) else {
                        unsafe { CFMachPortInvalidate(port_ref.as_ptr()) };
                        return;
                    };
                    // SAFETY: Current thread owns its CFRunLoop.
                    let rl = unsafe { CFRunLoopGetCurrent() };
                    if let Ok(mut g) = tap_shared.tap_port.lock() {
                        *g = port_ref.as_ptr() as usize;
                    }
                    if let Ok(mut g) = tap_rl.lock() {
                        *g = rl as usize;
                    }
                    // SAFETY: Source and run loop are live on this thread.
                    unsafe {
                        CFRunLoopAddSource(rl, source_ref.as_ptr(), kCFRunLoopDefaultMode);
                        CGEventTapEnable(port_ref.as_ptr(), true);
                        CFRunLoopRun();
                        CGEventTapEnable(port_ref.as_ptr(), false);
                        CFRunLoopRemoveSource(rl, source_ref.as_ptr(), kCFRunLoopDefaultMode);
                        CFMachPortInvalidate(port_ref.as_ptr());
                    }
                    if let Ok(mut g) = tap_shared.tap_port.lock() {
                        *g = 0;
                    }
                    if let Ok(mut g) = tap_rl.lock() {
                        *g = 0;
                    }
                })
                .ok();
            *guard = Some(RunningTap {
                shared,
                run_loop,
                tap_thread,
                worker_thread,
            });
        }
    }

    impl Drop for MacOsWmChordTap {
        fn drop(&mut self) {
            self.set_hosted_pid(0, None);
        }
    }
}

#[cfg(target_os = "macos")]
mod macos_glass_backdrop {
    use super::*;
    use objc2::rc::{Allocated, Retained};
    use objc2::runtime::AnyObject;
    use objc2::{class, msg_send};
    use objc2_foundation::{NSPoint, NSRect, NSSize, NSString};
    use std::ffi::c_void;
    use std::os::unix::fs::MetadataExt;
    use std::ptr::null_mut;
    use wc_hl_container::hw_sidecar::quartz_rect_to_cocoa_rect;
    use wc_macos_abi::cf::CfRef;

    type IOSurfaceRef = *mut c_void;
    type CFDictionaryRef = *const c_void;

    const BGRA_FOURCC: u32 = u32::from_be_bytes(*b"BGRA");
    const NS_WINDOW_STYLE_BORDERLESS: usize = 0;
    const NS_BACKING_STORE_BUFFERED: usize = 2;
    const NS_WINDOW_BELOW: isize = -1;
    // NSWindowCollectionBehaviorStationary (1<<4) | IgnoresCycle (1<<6) | FullScreenAuxiliary (1<<8)
    const BACKDROP_COLLECTION_BEHAVIOR: usize = (1 << 4) | (1 << 6) | (1 << 8);

    #[repr(C)]
    struct DispatchQueue {
        _private: [u8; 0],
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct CGPoint {
        x: f64,
        y: f64,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct CGSize {
        width: f64,
        height: f64,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct CGRect {
        origin: CGPoint,
        size: CGSize,
    }

    #[link(name = "AppKit", kind = "framework")]
    unsafe extern "C" {}

    #[link(name = "QuartzCore", kind = "framework")]
    unsafe extern "C" {}

    #[link(name = "CoreGraphics", kind = "framework")]
    unsafe extern "C" {
        fn CGMainDisplayID() -> u32;
        fn CGDisplayBounds(display: u32) -> CGRect;
    }

    #[link(name = "IOSurface", kind = "framework")]
    unsafe extern "C" {
        fn IOSurfaceCreate(properties: CFDictionaryRef) -> IOSurfaceRef;
        fn IOSurfaceLookup(csid: u32) -> IOSurfaceRef;
        fn IOSurfaceLock(buffer: IOSurfaceRef, options: u32, seed: *mut u32) -> i32;
        fn IOSurfaceUnlock(buffer: IOSurfaceRef, options: u32, seed: *mut u32) -> i32;
        fn IOSurfaceGetBaseAddress(buffer: IOSurfaceRef) -> *mut c_void;
        fn IOSurfaceGetBytesPerRow(buffer: IOSurfaceRef) -> usize;
    }

    #[link(name = "System")]
    unsafe extern "C" {
        static _dispatch_main_q: DispatchQueue;
        fn dispatch_sync_f(
            queue: *const DispatchQueue,
            context: *mut c_void,
            work: extern "C" fn(*mut c_void),
        );
    }

    fn glass_backdrop_disabled_by_env() -> bool {
        std::env::var("WC_DISABLE_GLASS_BACKDROP")
            .ok()
            .is_some_and(|raw| {
                matches!(
                    raw.trim().to_ascii_lowercase().as_str(),
                    "1" | "true" | "yes" | "on"
                )
            })
    }

    fn run_on_main<F, R>(f: F) -> R
    where
        F: FnOnce() -> R,
    {
        // SAFETY: `pthread_main_np` is thread-safe on Darwin.
        let is_main = unsafe { libc::pthread_main_np() != 0 };
        if is_main {
            return f();
        }
        struct Ctx<F, R> {
            func: Option<F>,
            out: Option<R>,
        }
        extern "C" fn trampoline<F: FnOnce() -> R, R>(ptr: *mut c_void) {
            // SAFETY: `ctx` lives on the caller's stack for the entire `dispatch_sync_f` call.
            let ctx = unsafe { &mut *(ptr as *mut Ctx<F, R>) };
            if let Some(func) = ctx.func.take() {
                ctx.out = Some(func());
            }
        }
        let mut ctx = Ctx {
            func: Some(f),
            out: None,
        };
        // SAFETY: `_dispatch_main_q` is Darwin's global main queue; `ctx` outlives `dispatch_sync_f`.
        unsafe {
            dispatch_sync_f(
                &raw const _dispatch_main_q,
                (&raw mut ctx).cast::<c_void>(),
                trampoline::<F, R>,
            );
        }
        match ctx.out {
            Some(v) => v,
            None => unreachable!("dispatch_sync_f always executes trampoline"),
        }
    }

    struct BackdropEntry {
        window: Retained<AnyObject>,
        backdrop_cg_window_id: u32,
        reusable_surface: Option<(i32, i32, CfRef<()>)>,
    }

    // SAFETY: `BackdropEntry` is only mutated inside `run_on_main` closures under `MacOsGlassBackdropManager`.
    unsafe impl Send for BackdropEntry {}

    struct BackdropStore {
        entries: HashMap<u32, BackdropEntry>,
    }

    impl BackdropStore {
        fn new() -> Self {
            Self {
                entries: HashMap::new(),
            }
        }
    }

    fn ensure_ns_application_on_main() {
        // SAFETY: Called strictly on macOS main thread.
        unsafe {
            let _: *mut AnyObject = msg_send![class!(NSApplication), sharedApplication];
        }
    }

    fn primary_display_height() -> f64 {
        // SAFETY: Standard CoreGraphics primary display bounds query.
        let bounds = unsafe { CGDisplayBounds(CGMainDisplayID()) };
        if bounds.size.height.is_finite() && bounds.size.height > 0.0 {
            bounds.size.height
        } else {
            900.0
        }
    }

    fn create_bgra_iosurface(pw: i32, ph: i32) -> Option<CfRef<()>> {
        if pw <= 0 || ph <= 0 {
            return None;
        }
        let bpr = (pw as usize).saturating_mul(4);
        let aligned_bpr = (bpr + 63) & !63;
        objc2::rc::autoreleasepool(|_| {
            // SAFETY: Standard NSMutableDictionary/NSNumber/IOSurfaceCreate calls.
            unsafe {
                let dict: Retained<AnyObject> = msg_send![class!(NSMutableDictionary), new];
                let set_u64 = |key: &str, val: usize| {
                    let k = NSString::from_str(key);
                    let n: *mut AnyObject =
                        msg_send![class!(NSNumber), numberWithUnsignedLongLong: val as u64];
                    if !n.is_null() {
                        let _: () = msg_send![&*dict, setObject: n, forKey: &*k];
                    }
                };
                set_u64("IOSurfaceWidth", pw as usize);
                set_u64("IOSurfaceHeight", ph as usize);
                set_u64("IOSurfaceBytesPerElement", 4);
                set_u64("IOSurfaceBytesPerRow", aligned_bpr);
                set_u64("IOSurfacePixelFormat", BGRA_FOURCC as usize);
                let surf = IOSurfaceCreate(Retained::as_ptr(&dict).cast::<c_void>());
                CfRef::<()>::from_owned(surf)
            }
        })
    }

    fn read_verified_shm_bytes(path: &str, pw: i32, ph: i32, stride: i32) -> Result<Vec<u8>, String> {
        if pw <= 0 || ph <= 0 || stride < pw.saturating_mul(4) {
            return Err("invalid backdrop pixel geometry".to_string());
        }
        let needed = (stride as usize)
            .checked_mul(ph as usize)
            .ok_or_else(|| "backdrop buffer size overflow".to_string())?;
        let file = std::fs::File::open(path).map_err(|e| format!("open backdrop shm: {e}"))?;
        let meta = file
            .metadata()
            .map_err(|e| format!("stat backdrop shm: {e}"))?;
        // SAFETY: `geteuid()` is always safe.
        let self_uid = unsafe { libc::geteuid() };
        if !meta.is_file() || meta.uid() != self_uid {
            return Err("backdrop shm file owner mismatch".to_string());
        }
        if (meta.len() as usize) < needed {
            return Err("backdrop shm file shorter than stride*ph".to_string());
        }
        let mut buf = vec![0u8; needed];
        use std::io::Read as _;
        let mut reader = file;
        reader
            .read_exact(&mut buf)
            .map_err(|e| format!("read backdrop shm: {e}"))?;
        Ok(buf)
    }

    fn upload_pixels_to_iosurface(
        surf: &CfRef<()>,
        pw: i32,
        ph: i32,
        src_stride: usize,
        pixels: &[u8],
    ) -> Result<(), String> {
        let row_bytes = (pw as usize).saturating_mul(4);
        // SAFETY: `surf` is a valid retained IOSurfaceRef; row copies stay strictly within bounds.
        unsafe {
            if IOSurfaceLock(surf.as_ptr(), 0, null_mut()) != 0 {
                return Err("IOSurfaceLock failed".to_string());
            }
            let dst_bpr = IOSurfaceGetBytesPerRow(surf.as_ptr());
            let dst_base = IOSurfaceGetBaseAddress(surf.as_ptr()).cast::<u8>();
            let ok = if !dst_base.is_null() && dst_bpr >= row_bytes {
                for row in 0..(ph as usize) {
                    let src_off = row.saturating_mul(src_stride);
                    let dst_off = row.saturating_mul(dst_bpr);
                    if src_off.saturating_add(row_bytes) <= pixels.len() {
                        std::ptr::copy_nonoverlapping(
                            pixels.as_ptr().add(src_off),
                            dst_base.add(dst_off),
                            row_bytes,
                        );
                    }
                }
                true
            } else {
                false
            };
            let _ = IOSurfaceUnlock(surf.as_ptr(), 0, null_mut());
            if ok {
                Ok(())
            } else {
                Err("IOSurface base address invalid".to_string())
            }
        }
    }

    fn create_backdrop_window_on_main(frame: NSRect) -> Option<(Retained<AnyObject>, u32)> {
        ensure_ns_application_on_main();
        objc2::rc::autoreleasepool(|_| {
            // SAFETY: Executed on macOS main thread with valid AppKit selectors.
            unsafe {
                let alloc: Allocated<AnyObject> = msg_send![class!(NSWindow), alloc];
                let window: Retained<AnyObject> = msg_send![
                    alloc,
                    initWithContentRect: frame,
                    styleMask: NS_WINDOW_STYLE_BORDERLESS,
                    backing: NS_BACKING_STORE_BUFFERED,
                    defer: false
                ];
                let _: () = msg_send![&*window, setOpaque: true];
                let _: () = msg_send![&*window, setHasShadow: false];
                let _: () = msg_send![&*window, setIgnoresMouseEvents: true];
                let _: () = msg_send![&*window, setReleasedWhenClosed: false];
                let _: () = msg_send![&*window, setCanHide: false];
                let _: () = msg_send![&*window, setHidesOnDeactivate: false];
                let _: () = msg_send![&*window, setExcludedFromWindowsMenu: true];
                let _: () = msg_send![
                    &*window,
                    setCollectionBehavior: BACKDROP_COLLECTION_BEHAVIOR
                ];
                let _: () = msg_send![&*window, setLevel: 0isize];
                let content_view: *mut AnyObject = msg_send![&*window, contentView];
                if !content_view.is_null() {
                    let _: () = msg_send![content_view, setWantsLayer: true];
                }
                let win_num: isize = msg_send![&*window, windowNumber];
                let wid = u32::try_from(win_num).unwrap_or(0);
                Some((window, wid))
            }
        })
    }

    fn apply_layer_surface_on_main(window: &AnyObject, surf_ptr: *mut c_void, scale: f64) {
        objc2::rc::autoreleasepool(|_| {
            // SAFETY: Executed strictly on macOS main thread; `surf_ptr` is a live `IOSurfaceRef`.
            unsafe {
                let content_view: *mut AnyObject = msg_send![window, contentView];
                if content_view.is_null() {
                    return;
                }
                let _: () = msg_send![content_view, setWantsLayer: true];
                let layer: *mut AnyObject = msg_send![content_view, layer];
                if layer.is_null() {
                    return;
                }
                let _: () = msg_send![class!(CATransaction), begin];
                let _: () = msg_send![class!(CATransaction), setDisableActions: true];
                let _: () = msg_send![layer, setContentsScale: scale.max(1.0)];
                // Toggle nil -> surface so CoreAnimation immediately re-composites a mutated reusable IOSurface.
                let _: () = msg_send![layer, setContents: null_mut::<AnyObject>()];
                let _: () = msg_send![layer, setContents: surf_ptr.cast::<AnyObject>()];
                let _: () = msg_send![class!(CATransaction), commit];
            }
        });
    }

    pub struct MacOsGlassBackdropManager {
        store: Mutex<BackdropStore>,
        backdrop_ids: Mutex<HashMap<u32, u32>>,
    }

    impl MacOsGlassBackdropManager {
        pub fn new() -> Self {
            Self {
                store: Mutex::new(BackdropStore::new()),
                backdrop_ids: Mutex::new(HashMap::new()),
            }
        }

        pub fn backdrop_window_id(&self, target_window_id: u32) -> Option<u32> {
            self.backdrop_ids
                .lock()
                .ok()
                .and_then(|map| map.get(&target_window_id).copied())
                .filter(|&id| id > 0)
        }

        /// Update or create the backdrop `NSWindow` behind `update.window_id`.
        /// Returns `Ok(true)` if the backdrop window ID changed (created or hidden)
        /// so an active `SCStream` can refresh its `SCContentFilter`.
        pub fn update(
            &self,
            update: &GlassBackdropUpdate,
            stage_scale: f64,
        ) -> Result<bool, String> {
            if glass_backdrop_disabled_by_env() {
                self.clear_all();
                return Ok(false);
            }
            if update.window_id == 0 {
                return Err("update_glass_backdrop requires positive window_id".to_string());
            }

            // Read shm bytes off the main thread so disk/shm I/O never stalls AppKit.
            let shm_pixels = if update.visible
                && update.iosurface_id == 0
                && !update.shm_path.is_empty()
                && update.pw > 0
                && update.ph > 0
            {
                Some(read_verified_shm_bytes(
                    &update.shm_path,
                    update.pw,
                    update.ph,
                    update.stride,
                )?)
            } else {
                None
            };

            let target_wid = update.window_id;
            let primary_h = primary_display_height();
            let (cx, cy, cw, ch) =
                quartz_rect_to_cocoa_rect(primary_h, update.x, update.y, update.width, update.height);
            let frame = NSRect::new(NSPoint::new(cx, cy), NSSize::new(cw, ch));
            let iosurface_id = update.iosurface_id;
            let pw = update.pw;
            let ph = update.ph;
            let stride = update.stride;
            let visible = update.visible;

            let mut store = self
                .store
                .lock()
                .map_err(|_| "glass backdrop store poisoned".to_string())?;

            let prev_bg_id = store
                .entries
                .get(&target_wid)
                .map(|e| e.backdrop_cg_window_id);

            let res: Result<Option<u32>, String> = run_on_main(|| {
                if !visible {
                    if let Some(entry) = store.entries.get(&target_wid) {
                        // SAFETY: Executed on main thread on retained NSWindow.
                        unsafe {
                            let _: () = msg_send![&*entry.window, orderOut: null_mut::<AnyObject>()];
                        }
                    }
                    return Ok(None);
                }

                let entry = match store.entries.entry(target_wid) {
                    std::collections::hash_map::Entry::Occupied(o) => o.into_mut(),
                    std::collections::hash_map::Entry::Vacant(v) => {
                        let (win, bg_wid) = create_backdrop_window_on_main(frame)
                            .ok_or_else(|| "create backdrop NSWindow failed".to_string())?;
                        v.insert(BackdropEntry {
                            window: win,
                            backdrop_cg_window_id: bg_wid,
                            reusable_surface: None,
                        })
                    }
                };

                // Update reusable IOSurface or lookup shared IOSurfaceRef.
                if iosurface_id != 0 {
                    // SAFETY: `IOSurfaceLookup` returns a +1 retained IOSurfaceRef or null.
                    let looked_up = unsafe { CfRef::<()>::from_owned(IOSurfaceLookup(iosurface_id)) };
                    if let Some(surf) = looked_up {
                        apply_layer_surface_on_main(&entry.window, surf.as_ptr(), stage_scale);
                    }
                } else if let Some(ref bytes) = shm_pixels {
                    let needs_alloc = entry
                        .reusable_surface
                        .as_ref()
                        .is_none_or(|(ew, eh, _)| *ew != pw || *eh != ph);
                    if needs_alloc {
                        let surf = create_bgra_iosurface(pw, ph)
                            .ok_or_else(|| "IOSurfaceCreate failed for backdrop".to_string())?;
                        entry.reusable_surface = Some((pw, ph, surf));
                    }
                    if let Some((_, _, ref surf)) = entry.reusable_surface {
                        upload_pixels_to_iosurface(surf, pw, ph, stride as usize, bytes)?;
                        apply_layer_surface_on_main(&entry.window, surf.as_ptr(), stage_scale);
                    }
                }

                // SAFETY: Position and order behind `target_wid` WITHOUT activating or stealing focus.
                unsafe {
                    let _: () = msg_send![&*entry.window, setFrame: frame, display: true];
                    let _: () = msg_send![
                        &*entry.window,
                        orderWindow: NS_WINDOW_BELOW,
                        relativeTo: target_wid as isize
                    ];
                    let win_num: isize = msg_send![&*entry.window, windowNumber];
                    if let Ok(wid) = u32::try_from(win_num)
                        && wid > 0
                    {
                        entry.backdrop_cg_window_id = wid;
                    }
                }
                Ok(Some(entry.backdrop_cg_window_id))
            });

            let new_bg_id = res?;
            if let Ok(mut ids) = self.backdrop_ids.lock() {
                match new_bg_id {
                    Some(bg_id) if bg_id > 0 => {
                        ids.insert(target_wid, bg_id);
                    }
                    _ => {
                        ids.remove(&target_wid);
                    }
                }
            }
            Ok(prev_bg_id != new_bg_id)
        }

        pub fn clear(&self, window_id: u32) -> bool {
            if window_id == 0 {
                return self.clear_all();
            }
            let removed = self
                .store
                .lock()
                .ok()
                .and_then(|mut s| s.entries.remove(&window_id));
            if let Ok(mut ids) = self.backdrop_ids.lock() {
                ids.remove(&window_id);
            }
            if let Some(entry) = removed {
                run_on_main(move || {
                    // SAFETY: Hide and close backdrop NSWindow on main thread.
                    unsafe {
                        let _: () = msg_send![&*entry.window, orderOut: null_mut::<AnyObject>()];
                        let _: () = msg_send![&*entry.window, close];
                    }
                    drop(entry);
                });
                true
            } else {
                false
            }
        }

        pub fn clear_all(&self) -> bool {
            let drained: Vec<BackdropEntry> = self
                .store
                .lock()
                .ok()
                .map(|mut s| s.entries.drain().map(|(_, e)| e).collect())
                .unwrap_or_default();
            if let Ok(mut ids) = self.backdrop_ids.lock() {
                ids.clear();
            }
            let had_any = !drained.is_empty();
            if had_any {
                run_on_main(move || {
                    for entry in drained {
                        // SAFETY: Hide and close backdrop NSWindow on main thread.
                        unsafe {
                            let _: () = msg_send![&*entry.window, orderOut: null_mut::<AnyObject>()];
                            let _: () = msg_send![&*entry.window, close];
                        }
                    }
                });
            }
            had_any
        }
    }

    impl Drop for MacOsGlassBackdropManager {
        fn drop(&mut self) {
            self.clear_all();
        }
    }
}

#[cfg(target_os = "macos")]
struct MacOsHelperProvider {
    location: Arc<loc::macos::MacOsLocationBackend>,
    capture: macos_capture::MacOsCaptureManager,
    ax: macos_ax::MacOsAxManager,
    camera: macos_camera::MacOsCameraManager,
    virtual_display: macos_virtual_display::MacOsVirtualDisplayManager,
    glass_backdrop: macos_glass_backdrop::MacOsGlassBackdropManager,
    focus_tap: macos_focus_tap::MacOsWmChordTap,
    restart_requested: Arc<AtomicBool>,
}

#[cfg(target_os = "macos")]
impl MacOsHelperProvider {
    fn new_on_main_thread(restart_requested: Arc<AtomicBool>) -> Self {
        let location = Arc::new(loc::macos::MacOsLocationBackend::new_on_main_runloop());
        let capture = macos_capture::MacOsCaptureManager::new();
        let ax = macos_ax::MacOsAxManager::new();
        let camera = macos_camera::MacOsCameraManager::new();
        let virtual_display = macos_virtual_display::MacOsVirtualDisplayManager::new();
        let glass_backdrop = macos_glass_backdrop::MacOsGlassBackdropManager::new();
        let focus_tap = macos_focus_tap::MacOsWmChordTap::new();
        Self {
            location,
            capture,
            ax,
            camera,
            virtual_display,
            glass_backdrop,
            focus_tap,
            restart_requested,
        }
    }

    fn prepare_for_restart(&self) {
        self.capture.stop_all();
        self.glass_backdrop.clear_all();
        self.camera.stop_all();
        self.virtual_display.release();
        self.focus_tap.set_hosted_pid(0, None);
    }
}

#[cfg(target_os = "macos")]
impl SidecarProvider for MacOsHelperProvider {
    fn bundle_id(&self) -> String {
        loc::macos::bundle_identifier().unwrap_or_default()
    }

    fn location_auth(&self) -> String {
        self.location.authorization_status_label()
    }

    fn wifi_snapshot(&self) -> Result<(nm::CwInterfaceReading, Vec<nm::AccessPointInfo>), String> {
        nm::macos::helper_wifi_snapshot().map_err(|e| e.to_string())
    }

    fn wifi_scan(&self) -> Result<(nm::CwInterfaceReading, Vec<nm::AccessPointInfo>), String> {
        nm::macos::helper_wifi_scan().map_err(|e| e.to_string())
    }

    fn bt_snapshot(&self) -> Result<bt::BtSnapshot, String> {
        bt::macos::helper_bt_snapshot().map_err(|e| e.to_string())
    }

    fn start_location(&self, tx: std::sync::mpsc::Sender<LocationEvent>) -> Result<(), String> {
        self.location.start_updates(tx).map_err(|e| e.to_string())
    }

    fn stop_location(&self) {
        self.location.stop_updates();
    }

    fn cached_location(&self) -> Option<LocationFix> {
        self.location.cached_fix()
    }

    fn capture_permission(&self, request: bool) -> bool {
        self.capture.permission(request)
    }

    fn start_capture(
        &self,
        window_id: u32,
        width: i32,
        height: i32,
        tx: mpsc::Sender<CaptureStreamEvent>,
    ) -> Result<CaptureSessionInfo, CaptureStartError> {
        let virtual_display = self.virtual_display.current_info();
        let backdrop_window_id = self.glass_backdrop.backdrop_window_id(window_id);
        self.capture.start_capture(
            window_id,
            width,
            height,
            virtual_display,
            backdrop_window_id,
            tx,
        )
    }

    fn stop_capture(&self, window_id: u32) {
        self.capture.stop_capture(window_id);
        self.glass_backdrop.clear(window_id);
    }

    fn ax_status(&self) -> AxStatusInfo {
        self.ax.status()
    }

    fn ax_list_windows(
        &self,
        filter_pids: &[i32],
        filter_bundles: &[String],
    ) -> Result<Vec<AxWindowInfo>, String> {
        self.ax.list_windows(filter_pids, filter_bundles)
    }

    fn ax_query_tracked_windows(
        &self,
        tracked_ids: &[u32],
        _filter_pids: &[i32],
        _filter_bundles: &[String],
    ) -> Result<Vec<AxWindowInfo>, String> {
        self.ax.query_tracked_windows(tracked_ids)
    }

    fn ax_set_geometry(
        &self,
        cg_window_id: u32,
        host_pid: i32,
        x: f64,
        y: f64,
        width: f64,
        height: f64,
    ) -> Result<(), String> {
        self.ax
            .set_geometry(cg_window_id, host_pid, x, y, width, height)
    }

    fn ax_set_minimized(
        &self,
        cg_window_id: u32,
        host_pid: i32,
        minimized: bool,
    ) -> Result<(), String> {
        self.ax.set_minimized(cg_window_id, host_pid, minimized)
    }

    fn ax_raise_and_focus(&self, cg_window_id: u32, host_pid: i32) -> Result<(), String> {
        self.ax.raise_and_focus(cg_window_id, host_pid)
    }

    fn ax_close_window(&self, cg_window_id: u32, host_pid: i32) -> Result<(), String> {
        self.ax.close_window(cg_window_id, host_pid)
    }

    fn ax_window_crop_top(&self, cg_window_id: u32, host_pid: i32) -> Result<f64, String> {
        self.ax.window_crop_top(cg_window_id, host_pid)
    }

    fn ax_watch_pid(&self, host_pid: i32) -> Result<(), String> {
        self.ax.watch_pid(host_pid)
    }

    fn ax_unwatch_pid(&self, host_pid: i32) -> Result<(), String> {
        self.ax.unwatch_pid(host_pid)
    }

    fn ax_start_events(&self, tx: mpsc::Sender<AxStreamEvent>) -> Result<(), String> {
        self.ax.start_events(tx)
    }

    fn ax_stop_events(&self) {
        self.ax.stop_events();
    }

    fn ax_get_menubar(&self, host_pid: i32) -> Result<Vec<MenuNode>, String> {
        self.ax.get_menubar(host_pid)
    }

    fn ax_press_menu_item(&self, host_pid: i32, path: &[u32]) -> Result<(), String> {
        self.ax.press_menu_item(host_pid, path)
    }

    fn ax_list_running_apps(&self) -> Result<Vec<RunningAppInfo>, String> {
        self.ax.list_running_apps()
    }

    fn ax_quit_app(&self, pid: i32, force: bool) -> Result<(), String> {
        self.ax.quit_app(pid, force)
    }

    fn ax_reopen_app(&self, bundle_id: &str) -> Result<(), String> {
        self.ax.reopen_app(bundle_id)
    }

    fn camera_permission(&self) -> TccPermissionState {
        self.camera.permission_state()
    }

    fn camera_list(&self) -> Result<Vec<CameraDevice>, String> {
        self.camera.list_devices()
    }

    fn camera_start(
        &self,
        device_id: &str,
        width: u32,
        height: u32,
        fps: u32,
    ) -> Result<CameraSessionInfo, CameraStartError> {
        self.camera.start_camera(device_id, width, height, fps)
    }

    fn camera_stop(&self, session_id: &str) {
        self.camera.stop_camera(session_id);
    }

    fn tcc_permissions_status(&self) -> TccPermissionsStatus {
        let accessibility = if self.ax.status().trusted {
            TccPermissionState::Granted
        } else {
            TccPermissionState::Denied
        };
        let screen_recording = if self.capture.permission(false) {
            TccPermissionState::Granted
        } else {
            TccPermissionState::Denied
        };
        let loc_label = self.location.authorization_status_label();
        let location = macos_ax::query_location_tcc_state(&loc_label);
        let bluetooth = macos_ax::query_bluetooth_tcc_state();
        let camera = self.camera.permission_state();
        let helper_app_path = macos_ax::query_helper_bundle_path();
        TccPermissionsStatus {
            accessibility,
            screen_recording,
            location,
            bluetooth,
            camera,
            helper_app_path,
        }
    }

    fn tcc_open_settings(&self, permission: &str) -> Result<(), String> {
        if !is_valid_tcc_permission(permission) {
            return Err(format!("unknown tcc permission: {permission}"));
        }
        match permission {
            "accessibility" => {
                let _ = self.ax.prompt_accessibility_trust();
                macos_ax::spawn_open_url(
                    "x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility",
                )
            }
            "screen_recording" => {
                let _ = self.capture.request_screen_capture_access();
                macos_ax::spawn_open_url(
                    "x-apple.systempreferences:com.apple.preference.security?Privacy_ScreenCapture",
                )
            }
            "location" => macos_ax::spawn_open_url(
                "x-apple.systempreferences:com.apple.preference.security?Privacy_LocationServices",
            ),
            "bluetooth" => macos_ax::spawn_open_url(
                "x-apple.systempreferences:com.apple.preference.security?Privacy_Bluetooth",
            ),
            "camera" => {
                self.camera.request_access_if_not_determined();
                macos_ax::spawn_open_url(
                    "x-apple.systempreferences:com.apple.preference.security?Privacy_Camera",
                )
            }
            other => Err(format!("unknown tcc permission: {other}")),
        }
    }

    fn virtual_display_ensure(&self) -> Option<VirtualDisplayInfo> {
        self.virtual_display.ensure()
    }

    fn virtual_display_ensure_custom(
        &self,
        cfg: VirtualDisplayConfig,
    ) -> Option<VirtualDisplayInfo> {
        self.virtual_display.ensure_custom(cfg)
    }

    fn virtual_display_release(&self) {
        self.glass_backdrop.clear_all();
        self.virtual_display.release();
    }

    fn virtual_display_screenshot(
        &self,
        display_id: Option<u32>,
        path: &Path,
    ) -> Result<VirtualDisplayScreenshotResult, String> {
        self.virtual_display.screenshot(display_id, path)
    }

    fn virtual_display_input(&self, req: &VirtualDisplayInputRequest) -> Result<(), String> {
        self.virtual_display.send_input(req)
    }

    fn update_glass_backdrop(&self, update: &GlassBackdropUpdate) -> Result<(), String> {
        let stage = self.virtual_display.current_info();
        let scale = stage.map_or(2.0, |s| s.scale);
        let filter_changed = self.glass_backdrop.update(update, scale)?;
        if filter_changed {
            let bg_wid = self.glass_backdrop.backdrop_window_id(update.window_id);
            self.capture
                .refresh_backdrop_filter(update.window_id, stage, bg_wid);
        }
        Ok(())
    }

    fn clear_glass_backdrop(&self, window_id: u32) {
        let changed = self.glass_backdrop.clear(window_id);
        if changed && window_id > 0 {
            let stage = self.virtual_display.current_info();
            self.capture
                .refresh_backdrop_filter(window_id, stage, None);
        }
    }

    fn frontmost_app(&self) -> Option<FrontmostAppInfo> {
        self.ax.frontmost_app()
    }

    fn activate_face_for_target(&self, target: &str) -> Result<bool, String> {
        self.ax.activate_face_for_target(target)
    }

    fn activate_app(&self, pid: Option<i32>, bundle_id: Option<&str>) -> Result<bool, String> {
        self.ax.activate_app(pid, bundle_id)
    }

    fn set_focus_sync_hosted_pid(&self, pid: i32, target: Option<&str>) -> Result<(), String> {
        self.focus_tap.set_hosted_pid(pid, target);
        Ok(())
    }

    fn restart_helper(&self) -> Result<(), String> {
        self.restart_requested.store(true, Ordering::SeqCst);
        Ok(())
    }
}

#[cfg(not(target_os = "macos"))]
struct MockHelperProvider {
    wifi: nm::MockWifiBackend,
    bluetooth: bt::MockBluetoothBackend,
    location: loc::MockLocationBackend,
    camera: cam::MockCameraBackend,
    captures: Mutex<HashMap<u32, CaptureShmRing>>,
    restart_requested: Arc<AtomicBool>,
}

#[cfg(not(target_os = "macos"))]
impl MockHelperProvider {
    fn new(restart_requested: Arc<AtomicBool>) -> Self {
        Self {
            wifi: nm::MockWifiBackend::with_sample_environment(),
            bluetooth: bt::MockBluetoothBackend::with_sample_devices(),
            location: loc::MockLocationBackend::with_sample_fix(),
            camera: cam::MockCameraBackend::with_sample_camera(),
            captures: Mutex::new(HashMap::new()),
            restart_requested,
        }
    }

    fn prepare_for_restart(&self) {
        if let Ok(mut map) = self.captures.lock() {
            map.clear();
        }
    }
}

#[cfg(not(target_os = "macos"))]
impl SidecarProvider for MockHelperProvider {
    fn bundle_id(&self) -> String {
        hw_sidecar::HW_HELPER_BUNDLE_ID.to_string()
    }

    fn location_auth(&self) -> String {
        self.location.authorization_status_label()
    }

    fn wifi_snapshot(&self) -> Result<(nm::CwInterfaceReading, Vec<nm::AccessPointInfo>), String> {
        use nm::WifiBackend as _;
        let snap = self.wifi.snapshot();
        let active_ap = snap.access_points.first();
        let cw = nm::CwInterfaceReading {
            bsd_name: Some("en0".to_string()),
            hw_address: snap.hw_address,
            power_on: snap.wireless_enabled,
            service_active: snap.active_ssid.is_some(),
            interface_mode: i32::from(snap.active_ssid.is_some()) as isize,
            has_wlan_channel: snap.active_ssid.is_some(),
            channel: 36,
            channel_band: Some(2),
            ssid: snap.active_ssid,
            bssid: snap.active_bssid,
            rssi_dbm: active_ap.map_or(0, |a| a.rssi_dbm),
            bitrate_kbps: snap.bitrate_kbps,
            security: active_ap.map_or(nm::WifiSecurity::Wpa2Psk, |a| a.security),
        };
        Ok((cw, snap.access_points))
    }

    fn wifi_scan(&self) -> Result<(nm::CwInterfaceReading, Vec<nm::AccessPointInfo>), String> {
        use nm::WifiBackend as _;
        let aps = self.wifi.request_scan().map_err(|e| e.to_string())?;
        let (cw, _) = self.wifi_snapshot()?;
        Ok((cw, aps))
    }

    fn bt_snapshot(&self) -> Result<bt::BtSnapshot, String> {
        use bt::BluetoothBackend as _;
        Ok(self.bluetooth.snapshot())
    }

    fn start_location(&self, tx: std::sync::mpsc::Sender<LocationEvent>) -> Result<(), String> {
        self.location.start_updates(tx).map_err(|e| e.to_string())
    }

    fn stop_location(&self) {
        self.location.stop_updates();
    }

    fn cached_location(&self) -> Option<LocationFix> {
        self.location.cached_fix()
    }

    fn capture_permission(&self, _request: bool) -> bool {
        true
    }

    fn start_capture(
        &self,
        window_id: u32,
        width: i32,
        height: i32,
        tx: mpsc::Sender<CaptureStreamEvent>,
    ) -> Result<CaptureSessionInfo, CaptureStartError> {
        let w = width.max(1);
        let h = height.max(1);
        let mut ring = CaptureShmRing::create(window_id, w, h)
            .map_err(|e| CaptureStartError::failed(e.to_string()))?;
        let info = CaptureSessionInfo {
            window_id,
            shm_path: ring.path_str(),
            slots: ring.slots(),
            slot_bytes: ring.slot_bytes(),
        };
        let stride = (w as usize).saturating_mul(4);
        let bytes = vec![0xFFu8; stride.saturating_mul(h as usize)];
        if let Ok(notice) = ring.write_bgra_slice(w, h, stride, &bytes) {
            let _ = tx.send(CaptureStreamEvent::Frame(notice));
        }
        if let Ok(mut map) = self.captures.lock() {
            map.insert(window_id, ring);
        }
        Ok(info)
    }

    fn stop_capture(&self, window_id: u32) {
        if let Ok(mut map) = self.captures.lock() {
            map.remove(&window_id);
        }
    }

    fn ax_status(&self) -> AxStatusInfo {
        AxStatusInfo {
            trusted: true,
            detail: "mock accessibility trusted (WaycomposeHardwareHelper.app)".to_string(),
        }
    }

    fn ax_list_windows(
        &self,
        _filter_pids: &[i32],
        _filter_bundles: &[String],
    ) -> Result<Vec<AxWindowInfo>, String> {
        Ok(Vec::new())
    }

    fn ax_set_geometry(
        &self,
        _cg_window_id: u32,
        _host_pid: i32,
        _x: f64,
        _y: f64,
        _width: f64,
        _height: f64,
    ) -> Result<(), String> {
        Ok(())
    }

    fn ax_set_minimized(
        &self,
        _cg_window_id: u32,
        _host_pid: i32,
        _minimized: bool,
    ) -> Result<(), String> {
        Ok(())
    }

    fn ax_raise_and_focus(&self, _cg_window_id: u32, _host_pid: i32) -> Result<(), String> {
        Ok(())
    }

    fn ax_close_window(&self, _cg_window_id: u32, _host_pid: i32) -> Result<(), String> {
        Ok(())
    }

    fn ax_get_menubar(&self, _host_pid: i32) -> Result<Vec<MenuNode>, String> {
        Ok(Vec::new())
    }

    fn ax_press_menu_item(&self, _host_pid: i32, _path: &[u32]) -> Result<(), String> {
        Ok(())
    }

    fn ax_list_running_apps(&self) -> Result<Vec<RunningAppInfo>, String> {
        Ok(Vec::new())
    }

    fn ax_quit_app(&self, _pid: i32, _force: bool) -> Result<(), String> {
        Ok(())
    }

    fn ax_reopen_app(&self, _bundle_id: &str) -> Result<(), String> {
        Ok(())
    }

    fn camera_permission(&self) -> TccPermissionState {
        use cam::CameraBackend as _;
        self.camera.permission_state()
    }

    fn camera_list(&self) -> Result<Vec<CameraDevice>, String> {
        use cam::CameraBackend as _;
        self.camera.list_devices().map_err(|e| e.to_string())
    }

    fn camera_start(
        &self,
        device_id: &str,
        width: u32,
        height: u32,
        fps: u32,
    ) -> Result<CameraSessionInfo, CameraStartError> {
        self.camera.start_session_raw(device_id, width, height, fps)
    }

    fn camera_stop(&self, session_id: &str) {
        self.camera.stop_session_raw(session_id);
    }

    fn tcc_permissions_status(&self) -> TccPermissionsStatus {
        use cam::CameraBackend as _;
        TccPermissionsStatus {
            accessibility: TccPermissionState::Granted,
            screen_recording: TccPermissionState::Granted,
            location: TccPermissionState::Granted,
            bluetooth: TccPermissionState::Granted,
            camera: self.camera.permission_state(),
            helper_app_path: "/Applications/WaycomposeHardwareHelper.app".to_string(),
        }
    }

    fn tcc_open_settings(&self, permission: &str) -> Result<(), String> {
        if !is_valid_tcc_permission(permission) {
            return Err(format!("unknown tcc permission: {permission}"));
        }
        Ok(())
    }

    fn virtual_display_ensure(&self) -> Option<VirtualDisplayInfo> {
        self.virtual_display_ensure_custom(VirtualDisplayConfig {
            width: 1920,
            height: 1200,
            scale: 2.0,
        })
    }

    fn virtual_display_ensure_custom(
        &self,
        cfg: VirtualDisplayConfig,
    ) -> Option<VirtualDisplayInfo> {
        if std::env::var("WC_DISABLE_VIRTUAL_DISPLAY")
            .ok()
            .is_some_and(|raw| {
                matches!(
                    raw.trim().to_ascii_lowercase().as_str(),
                    "1" | "true" | "yes" | "on"
                )
            })
        {
            return None;
        }
        Some(VirtualDisplayInfo {
            display_id: 9001,
            x: 1920.0,
            y: 0.0,
            w: f64::from(cfg.width),
            h: f64::from(cfg.height),
            scale: cfg.scale,
        })
    }

    fn virtual_display_release(&self) {}

    fn virtual_display_screenshot(
        &self,
        display_id: Option<u32>,
        path: &Path,
    ) -> Result<VirtualDisplayScreenshotResult, String> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        // Minimal valid 1x1 RGBA PNG header + IHDR + IDAT + IEND for non-macOS mock tests.
        const MINIMAL_PNG: &[u8] = &[
            0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, b'I', b'H',
            b'D', b'R', 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00,
            0x00, 0x1F, 0x15, 0xC4, 0x89, 0x00, 0x00, 0x00, 0x0A, b'I', b'D', b'A', b'T', 0x78,
            0x9C, 0x63, 0x00, 0x01, 0x00, 0x00, 0x05, 0x00, 0x01, 0x0D, 0x0A, 0x2D, 0xB4, 0x00,
            0x00, 0x00, 0x00, b'I', b'E', b'N', b'D', 0xAE, 0x42, 0x60, 0x82,
        ];
        std::fs::write(path, MINIMAL_PNG).map_err(|e| e.to_string())?;
        Ok(VirtualDisplayScreenshotResult {
            display_id: display_id.unwrap_or(9001),
            width: 1,
            height: 1,
            path: path.to_string_lossy().into_owned(),
        })
    }

    fn virtual_display_input(&self, req: &VirtualDisplayInputRequest) -> Result<(), String> {
        let stage = self.virtual_display_ensure();
        let _ = hw_sidecar::resolve_virtual_display_input_point(req, stage)?;
        Ok(())
    }

    fn update_glass_backdrop(&self, _update: &GlassBackdropUpdate) -> Result<(), String> {
        Ok(())
    }

    fn clear_glass_backdrop(&self, _window_id: u32) {}

    fn frontmost_app(&self) -> Option<FrontmostAppInfo> {
        Some(FrontmostAppInfo {
            pid: std::process::id() as i32,
            bundle_id: "org.waycompose.hl-app.kwin".to_string(),
        })
    }

    fn activate_face_for_target(&self, _target: &str) -> Result<bool, String> {
        Ok(true)
    }

    fn activate_app(&self, _pid: Option<i32>, _bundle_id: Option<&str>) -> Result<bool, String> {
        Ok(true)
    }

    fn set_focus_sync_hosted_pid(&self, _pid: i32, _target: Option<&str>) -> Result<(), String> {
        Ok(())
    }

    fn restart_helper(&self) -> Result<(), String> {
        self.restart_requested.store(true, Ordering::SeqCst);
        Ok(())
    }
}

fn spawn_detached_replacement(socket_path: &Path) -> io::Result<()> {
    let exe = std::env::current_exe()?;
    let mut args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    if args.is_empty() {
        args.push(std::ffi::OsString::from("--socket"));
        args.push(socket_path.as_os_str().to_os_string());
    }
    // Unlink old socket and own PID file before handoff so the replacement binds
    // cleanly with zero EADDRINUSE race.
    let _ = std::fs::remove_file(socket_path);
    hw_sidecar::remove_helper_pid_file_if_owned(socket_path);
    std::thread::sleep(Duration::from_millis(150));

    let mut cmd = std::process::Command::new(exe);
    cmd.args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    // SAFETY: `setsid` is async-signal-safe and detaches the replacement helper
    // from our process group so it cleanly outlives this process exiting `0`.
    unsafe {
        cmd.pre_exec(|| {
            let _ = libc::setsid();
            Ok(())
        });
    }
    cmd.spawn().map(|_| ())
}

fn parse_socket_arg() -> io::Result<PathBuf> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.len() == 2 && args[0] == "--socket" {
        return Ok(PathBuf::from(&args[1]));
    }
    if args.is_empty()
        && let Ok(env_path) = std::env::var(HW_HELPER_SOCKET_ENV)
        && !env_path.trim().is_empty()
    {
        return Ok(PathBuf::from(env_path));
    }
    Err(io::Error::other("usage: wc-macos-hw-helper --socket PATH"))
}

fn main() -> io::Result<()> {
    let socket_path = parse_socket_arg()?;
    // SAFETY: restore default signal dispositions so termination closes the socket cleanly.
    unsafe {
        libc::signal(libc::SIGINT, libc::SIG_DFL);
        libc::signal(libc::SIGTERM, libc::SIG_DFL);
    }

    let listener = hw_sidecar::bind_socket(&socket_path)?;
    hw_sidecar::write_helper_pid_file(&socket_path);
    let restart_requested = Arc::new(AtomicBool::new(false));
    #[cfg(target_os = "macos")]
    {
        let provider = Arc::new(MacOsHelperProvider::new_on_main_thread(Arc::clone(
            &restart_requested,
        )));
        let ipc_provider = Arc::clone(&provider);
        let ipc_socket_path = socket_path.clone();
        let ipc_thread = std::thread::Builder::new()
            .name("wc-hw-sidecar-ipc".to_string())
            .spawn(move || {
                let res = hw_sidecar::serve_blocking_watching_socket(
                    listener,
                    &ipc_socket_path,
                    ipc_provider,
                );
                loc::macos::stop_main_runloop();
                res
            })?;

        println!("ready");
        let _ = io::stdout().flush();

        // Keep the main thread parked inside CFRunLoopGetMain() at 0% idle CPU so
        // macOS CoreLocation XPC callbacks deliver reliably.
        loc::macos::run_main_runloop();

        let res = ipc_thread
            .join()
            .unwrap_or_else(|_| Err(io::Error::other("sidecar IPC thread panicked")));
        if restart_requested.load(Ordering::Acquire) {
            provider.prepare_for_restart();
            drop(provider);
            return spawn_detached_replacement(&socket_path);
        }
        drop(provider);
        hw_sidecar::remove_helper_pid_file_if_owned(&socket_path);
        res
    }
    #[cfg(not(target_os = "macos"))]
    {
        let provider = Arc::new(MockHelperProvider::new(Arc::clone(&restart_requested)));
        println!("ready");
        let _ = io::stdout().flush();
        let res = hw_sidecar::serve_blocking_watching_socket(
            listener,
            &socket_path,
            Arc::clone(&provider),
        );
        if restart_requested.load(Ordering::Acquire) {
            provider.prepare_for_restart();
            drop(provider);
            return spawn_detached_replacement(&socket_path);
        }
        drop(provider);
        hw_sidecar::remove_helper_pid_file_if_owned(&socket_path);
        res
    }
}
