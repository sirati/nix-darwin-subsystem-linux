//! Native macOS window discovery (CoreGraphics), event-driven Accessibility
//! observation (`AXObserver` on `CFRunLoop` + `NSWorkspace` notifications with
//! 0.0% idle CPU), and hole-punch-safe window control (Accessibility API +
//! direct in-process `NSWindow` support for `--test-cocoa-window`), behind a
//! cross-platform [`MacWindowBackend`] trait so full tests run on Linux.

use std::collections::{HashMap, HashSet, VecDeque};
use std::io;
use std::os::fd::{AsRawFd, RawFd};
use std::sync::{Arc, Mutex};

use crate::geometry::MacRect;

pub(crate) const WEBKIT_ID: &str = "org.waycompose.safari-webkit";

/// Accessibility notifications registered on every watched PID's `AXObserver`.
pub const AX_OBSERVED_NOTIFICATIONS: &[&str] = &[
    "AXMoved",
    "AXResized",
    "AXWindowMiniaturized",
    "AXWindowDeminiaturized",
    "AXTitleChanged",
    "AXFocusedWindowChanged",
    "AXWindowCreated",
    "AXUIElementDestroyed",
];

/// `NSWorkspace` notifications registered on macOS for zero-polling app lifecycle tracking.
pub const NS_WORKSPACE_NOTIFICATIONS: &[&str] = &[
    "NSWorkspaceDidLaunchApplicationNotification",
    "NSWorkspaceDidActivateApplicationNotification",
    "NSWorkspaceDidTerminateApplicationNotification",
];

/// Snapshot of a native macOS window discovered via CoreGraphics / AppKit / AX.
#[derive(Debug, Clone, PartialEq)]
pub struct NativeWindowInfo {
    pub cg_window_id: u32,
    pub host_pid: i32,
    pub bundle_id: String,
    pub title: String,
    /// Quartz top-left display points.
    pub quartz_rect: MacRect,
    /// Height in Quartz points of the native macOS titlebar/toolbar to crop for
    /// Mode A hole-punching (`0.0` when borderless or unknown).
    pub crop_top: f64,
    pub on_screen: bool,
    pub minimized: bool,
    pub active: bool,
}

/// Event-driven native macOS window / application notification delivered via
/// `AXObserver` (`CFRunLoop`) and `NSWorkspace` without polling.
#[derive(Debug, Clone, PartialEq)]
pub enum MacOsEvent {
    WindowMoved {
        cg_window_id: u32,
        host_pid: i32,
        quartz_rect: MacRect,
    },
    WindowResized {
        cg_window_id: u32,
        host_pid: i32,
        quartz_rect: MacRect,
        crop_top: f64,
    },
    WindowMiniaturized {
        cg_window_id: u32,
        host_pid: i32,
        minimized: bool,
    },
    WindowTitleChanged {
        cg_window_id: u32,
        host_pid: i32,
        title: String,
    },
    FocusedWindowChanged {
        cg_window_id: Option<u32>,
        host_pid: i32,
    },
    WindowCreated {
        info: NativeWindowInfo,
    },
    WindowDestroyed {
        cg_window_id: u32,
        host_pid: i32,
    },
    AppLaunched {
        host_pid: i32,
        bundle_id: String,
    },
    AppActivated {
        host_pid: i32,
        bundle_id: String,
    },
    AppTerminated {
        host_pid: i32,
        bundle_id: String,
    },
}

use wc_unix_ipc::WakePipe;

/// Cloneable, thread-safe sender half of [`MacEventChannel`] that pushes
/// [`MacOsEvent`] items and wakes the bridge's `poll()` loop via self-pipe.
#[derive(Clone)]
pub struct MacEventSender {
    pipe: Arc<WakePipe>,
    queue: Arc<Mutex<VecDeque<MacOsEvent>>>,
}

impl MacEventSender {
    pub fn push(&self, event: MacOsEvent) {
        if let Ok(mut q) = self.queue.lock() {
            q.push_back(event);
        }
        let _ = self.pipe.wake();
    }
}

/// Self-pipe-backed event queue bridging macOS `CFRunLoop`/`AXObserver` and
/// `NSWorkspace` callbacks into the main `libc::poll()` loop with 0 Hz idle polling.
pub struct MacEventChannel {
    pipe: Arc<WakePipe>,
    queue: Arc<Mutex<VecDeque<MacOsEvent>>>,
}

impl MacEventChannel {
    pub fn new() -> io::Result<Self> {
        Ok(Self {
            pipe: Arc::new(WakePipe::new()?),
            queue: Arc::new(Mutex::new(VecDeque::new())),
        })
    }

    pub fn sender(&self) -> MacEventSender {
        MacEventSender {
            pipe: Arc::clone(&self.pipe),
            queue: Arc::clone(&self.queue),
        }
    }

    pub fn raw_fd(&self) -> RawFd {
        self.pipe.read_fd().as_raw_fd()
    }

    pub fn drain(&self) -> Vec<MacOsEvent> {
        let _ = self.pipe.drain();
        match self.queue.lock() {
            Ok(mut q) => q.drain(..).collect(),
            Err(_) => Vec::new(),
        }
    }
}

/// Reports whether macOS Accessibility (AX) permission is granted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessibilityStatus {
    pub trusted: bool,
    pub detail: String,
}

/// Platform-independent interface for listing, observing, and driving native macOS windows.
pub trait MacWindowBackend: Send {
    /// Attach to an already-running application even if it has no visible windows.
    fn watch_bundle(&mut self, _bundle: &str) {}

    fn open_webkit(
        &mut self,
        _url: &str,
        _display: crate::geometry::DisplayGeometry,
        _rect: crate::geometry::Rect,
    ) -> io::Result<u32> {
        Err(io::ErrorKind::Unsupported.into())
    }

    fn accessibility_status(&self) -> AccessibilityStatus;

    fn list_windows(
        &self,
        filter_pids: &[i32],
        filter_bundles: &[String],
    ) -> io::Result<Vec<NativeWindowInfo>>;

    fn set_geometry(
        &mut self,
        cg_window_id: u32,
        host_pid: i32,
        quartz_rect: MacRect,
    ) -> io::Result<()>;

    fn set_minimized(
        &mut self,
        cg_window_id: u32,
        host_pid: i32,
        minimized: bool,
    ) -> io::Result<()>;

    /// Focus the native macOS app/window cleanly within level 0 WITHOUT raising
    /// it above Waycompose's level-3 floating desktop overlay.
    fn raise_and_focus(&mut self, cg_window_id: u32, host_pid: i32) -> io::Result<()>;

    fn close_window(&mut self, cg_window_id: u32, host_pid: i32) -> io::Result<()>;

    /// Compute or return the native macOS titlebar crop offset (`crop_top` in
    /// Quartz points) for Mode A hole-punching.
    fn window_crop_top(&self, _cg_window_id: u32, _host_pid: i32) -> f64 {
        0.0
    }

    /// Attach an event-driven `AXObserver` for `host_pid` on the backend's
    /// `CFRunLoop` (idempotent).
    fn watch_pid(&mut self, _host_pid: i32) -> io::Result<()> {
        Ok(())
    }

    /// Detach the `AXObserver` for `host_pid` once no windows remain for it.
    fn unwatch_pid(&mut self, _host_pid: i32) -> io::Result<()> {
        Ok(())
    }

    /// Pollable readiness file descriptor woken whenever a [`MacOsEvent`] arrives
    /// from `AXObserver` or `NSWorkspace`.
    fn event_fd(&self) -> Option<RawFd> {
        None
    }

    /// Drain all pending event-driven [`MacOsEvent`] notifications.
    fn drain_events(&mut self) -> Vec<MacOsEvent> {
        Vec::new()
    }

    /// True when `cg_window_id` is an in-process window whose state is owned
    /// directly by this backend (so external observation is unnecessary).
    fn is_in_process_window(&self, _cg_window_id: u32) -> bool {
        false
    }

    /// Query only the specified already-tracked `cg_window_id`s without
    /// scanning unrelated windows on the desktop or doing LaunchServices XPC
    /// lookups. Defaults to [`Self::list_windows`].
    fn query_tracked_windows(
        &self,
        tracked_ids: &[u32],
        filter_pids: &[i32],
        filter_bundles: &[String],
    ) -> io::Result<Vec<NativeWindowInfo>> {
        let _ = tracked_ids;
        self.list_windows(filter_pids, filter_bundles)
    }
}

// ------------------------------------------------------------ Mock backend ---

#[derive(Debug, Clone, PartialEq)]
pub enum MockMacCommand {
    SetGeometry {
        cg_window_id: u32,
        host_pid: i32,
        quartz_rect: MacRect,
    },
    SetMinimized {
        cg_window_id: u32,
        host_pid: i32,
        minimized: bool,
    },
    RaiseAndFocus {
        cg_window_id: u32,
        host_pid: i32,
    },
    CloseWindow {
        cg_window_id: u32,
        host_pid: i32,
    },
}

/// In-memory mock backend for Linux unit and integration tests.
pub struct MockMacWindowBackend {
    pub windows: HashMap<u32, NativeWindowInfo>,
    pub in_process_ids: HashSet<u32>,
    pub watched_pids: HashSet<i32>,
    pub commands: Vec<MockMacCommand>,
    pub trusted: bool,
    events: Option<MacEventChannel>,
}

impl Default for MockMacWindowBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl MockMacWindowBackend {
    pub fn new() -> Self {
        Self {
            windows: HashMap::new(),
            in_process_ids: HashSet::new(),
            watched_pids: HashSet::new(),
            commands: Vec::new(),
            trusted: true,
            events: MacEventChannel::new().ok(),
        }
    }

    pub fn insert_window(&mut self, info: NativeWindowInfo) {
        self.windows.insert(info.cg_window_id, info);
    }

    pub fn mark_in_process(&mut self, cg_window_id: u32) {
        self.in_process_ids.insert(cg_window_id);
    }

    pub fn window(&self, cg_window_id: u32) -> Option<&NativeWindowInfo> {
        self.windows.get(&cg_window_id)
    }

    /// Obtain a thread-safe sender to inject synthetic `AXObserver` / `NSWorkspace`
    /// events into the mock backend (waking `event_fd()` immediately).
    pub fn event_sender(&self) -> Option<MacEventSender> {
        self.events.as_ref().map(MacEventChannel::sender)
    }

    pub fn push_event(&self, event: MacOsEvent) {
        if let Some(ch) = &self.events {
            ch.sender().push(event);
        }
    }
}

impl MacWindowBackend for MockMacWindowBackend {
    fn open_webkit(
        &mut self,
        url: &str,
        display: crate::geometry::DisplayGeometry,
        rect: crate::geometry::Rect,
    ) -> io::Result<u32> {
        let id = self
            .windows
            .keys()
            .max()
            .copied()
            .unwrap_or(0)
            .saturating_add(1);
        self.insert_window(NativeWindowInfo {
            cg_window_id: id,
            host_pid: std::process::id() as i32,
            bundle_id: WEBKIT_ID.into(),
            title: url.into(),
            quartz_rect: display.kwin_to_quartz(rect),
            crop_top: 0.0,
            on_screen: true,
            active: true,
            minimized: false,
        });
        self.mark_in_process(id);
        Ok(id)
    }

    fn accessibility_status(&self) -> AccessibilityStatus {
        AccessibilityStatus {
            trusted: self.trusted,
            detail: if self.trusted {
                "mock accessibility trusted".into()
            } else {
                "mock accessibility denied".into()
            },
        }
    }

    fn list_windows(
        &self,
        filter_pids: &[i32],
        filter_bundles: &[String],
    ) -> io::Result<Vec<NativeWindowInfo>> {
        let mut out: Vec<NativeWindowInfo> = self
            .windows
            .values()
            .filter(|w| {
                let pid_ok = filter_pids.is_empty() || filter_pids.contains(&w.host_pid);
                let bundle_ok =
                    filter_bundles.is_empty() || filter_bundles.iter().any(|b| b == &w.bundle_id);
                if filter_pids.is_empty() && filter_bundles.is_empty() {
                    true
                } else if !filter_pids.is_empty() && !filter_bundles.is_empty() {
                    pid_ok || bundle_ok
                } else {
                    pid_ok && bundle_ok
                }
            })
            .cloned()
            .collect();
        out.sort_by_key(|w| w.cg_window_id);
        Ok(out)
    }

    fn set_geometry(
        &mut self,
        cg_window_id: u32,
        host_pid: i32,
        quartz_rect: MacRect,
    ) -> io::Result<()> {
        self.commands.push(MockMacCommand::SetGeometry {
            cg_window_id,
            host_pid,
            quartz_rect,
        });
        if let Some(w) = self.windows.get_mut(&cg_window_id) {
            w.quartz_rect = quartz_rect;
        }
        Ok(())
    }

    fn set_minimized(
        &mut self,
        cg_window_id: u32,
        host_pid: i32,
        minimized: bool,
    ) -> io::Result<()> {
        self.commands.push(MockMacCommand::SetMinimized {
            cg_window_id,
            host_pid,
            minimized,
        });
        if let Some(w) = self.windows.get_mut(&cg_window_id) {
            w.minimized = minimized;
            w.on_screen = !minimized;
        }
        Ok(())
    }

    fn raise_and_focus(&mut self, cg_window_id: u32, host_pid: i32) -> io::Result<()> {
        self.commands.push(MockMacCommand::RaiseAndFocus {
            cg_window_id,
            host_pid,
        });
        for (id, w) in &mut self.windows {
            w.active = *id == cg_window_id;
        }
        Ok(())
    }

    fn close_window(&mut self, cg_window_id: u32, host_pid: i32) -> io::Result<()> {
        self.commands.push(MockMacCommand::CloseWindow {
            cg_window_id,
            host_pid,
        });
        self.windows.remove(&cg_window_id);
        Ok(())
    }

    fn window_crop_top(&self, cg_window_id: u32, _host_pid: i32) -> f64 {
        self.windows
            .get(&cg_window_id)
            .map_or(0.0, |w| w.crop_top)
    }

    fn watch_pid(&mut self, host_pid: i32) -> io::Result<()> {
        if host_pid > 0 {
            self.watched_pids.insert(host_pid);
        }
        Ok(())
    }

    fn unwatch_pid(&mut self, host_pid: i32) -> io::Result<()> {
        self.watched_pids.remove(&host_pid);
        Ok(())
    }

    fn event_fd(&self) -> Option<RawFd> {
        self.events.as_ref().map(MacEventChannel::raw_fd)
    }

    fn drain_events(&mut self) -> Vec<MacOsEvent> {
        self.events
            .as_ref()
            .map(MacEventChannel::drain)
            .unwrap_or_default()
    }

    fn is_in_process_window(&self, cg_window_id: u32) -> bool {
        self.in_process_ids.contains(&cg_window_id)
    }
}

// --------------------------------------------------------- macOS backend ---

#[cfg(target_os = "macos")]
mod macos_impl {
    use super::*;
    use crate::geometry::{DisplayGeometry, compute_crop_top_from_rects};
    use std::ffi::c_void;
    use std::ptr::NonNull;
    use std::sync::{Arc, Condvar, Mutex};
    use std::thread::JoinHandle;
    use wc_macos_abi::{
        ax::{self, AxElement},
        cf::{CfDict, CfRef, CfString},
        display,
    };

    use block2::RcBlock;
    use objc2::rc::Retained;
    use objc2::runtime::AnyObject;
    use objc2::{MainThreadMarker, MainThreadOnly, class, msg_send};
    use objc2_app_kit::{
        NSApplication, NSApplicationActivationPolicy, NSBackingStoreType, NSRunningApplication,
        NSScreen, NSWindow, NSWindowStyleMask,
    };
    use objc2_foundation::{NSPoint, NSRect, NSSize, NSString};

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
    const K_CG_WINDOW_LIST_OPTION_INCLUDING_WINDOW: u32 = 1 << 3;
    const K_CG_WINDOW_LIST_EXCLUDE_DESKTOP_ELEMENTS: u32 = 1 << 4;
    const K_CG_WINDOW_LIST_OPTION_ALL: u32 = 0;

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

    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        fn CFArrayGetCount(array: CFArrayRef) -> isize;
        fn CFArrayGetValueAtIndex(array: CFArrayRef, idx: isize) -> CFTypeRef;
        fn CFDictionaryGetValue(dict: CFDictionaryRef, key: CFTypeRef) -> CFTypeRef;
        fn CFBooleanGetValue(boolean: CFTypeRef) -> bool;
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
        static kCFRunLoopDefaultMode: CFStringRef;
        static kCFBooleanTrue: CFTypeRef;
        static kCFBooleanFalse: CFTypeRef;
    }

    #[link(name = "CoreGraphics", kind = "framework")]
    unsafe extern "C" {
        fn CGWindowListCopyWindowInfo(option: u32, relative_to_window: u32) -> CFArrayRef;
        fn CGRectMakeWithDictionaryRepresentation(dict: CFDictionaryRef, rect: *mut CGRect)
        -> bool;
        fn CGDisplayBounds(display: u32) -> CGRect;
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
    }

    #[repr(C)]
    struct DispatchQueue {
        _private: [u8; 0],
    }

    #[link(name = "System")]
    unsafe extern "C" {
        static _dispatch_main_q: DispatchQueue;
        fn dispatch_sync_f(
            queue: *const DispatchQueue,
            context: *mut c_void,
            work: extern "C" fn(*mut c_void),
        );
        fn dispatch_async_f(
            queue: *const DispatchQueue,
            context: *mut c_void,
            work: extern "C" fn(*mut c_void),
        );
    }

    fn cf_str(name: &str) -> io::Result<CfString> {
        CfString::new(name).ok_or_else(|| io::ErrorKind::OutOfMemory.into())
    }

    fn cf_string_to_rust(s: CFStringRef) -> Option<String> {
        // SAFETY: AX supplies a borrowed notification or string attribute.
        unsafe { CfString::from_borrowed(s.cast_mut()) }?.to_utf8()
    }

    // The bridge needs minimized windows, bounds, and per-ID queries, which
    // are absent from the on-screen-only AX metadata snapshot.
    fn window_dictionaries(options: u32, relative: u32) -> impl Iterator<Item = CfDict> {
        // SAFETY: Copy returns a +1 array of CF dictionaries or null.
        let list = unsafe {
            CfRef::<()>::from_owned(CGWindowListCopyWindowInfo(options, relative).cast_mut())
        };
        list.into_iter().flat_map(|list| {
            // SAFETY: the iterator owns the array until the final indexed read.
            let count = unsafe { CFArrayGetCount(list.as_ptr()) };
            (0..count).filter_map(move |i| {
                // SAFETY: i is in bounds. Retain the dictionary before yielding it.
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
        let app = NSRunningApplication::runningApplicationWithProcessIdentifier(pid)?;
        app.bundleIdentifier().map(|s| s.to_string())
    }

    /// Resolve an `AXUIElementRef`'s `CGWindowID` via `_AXUIElementGetWindow` when available.
    fn ax_window_id(elem: AXUIElementRef) -> Option<u32> {
        type GetWindowFn = unsafe extern "C" fn(AXUIElementRef, *mut u32) -> AXError;
        use wc_macos_abi::dylib::DynamicLibrary;
        static LIB: std::sync::OnceLock<Option<DynamicLibrary>> = std::sync::OnceLock::new();
        // SAFETY: trusted Apple umbrella framework, retained for process lifetime.
        let lib = LIB
            .get_or_init(|| unsafe {
                DynamicLibrary::open(
                    "/System/Library/Frameworks/ApplicationServices.framework/ApplicationServices",
                )
                .ok()
            })
            .as_ref()?;
        // SAFETY: the optional export takes an AX element and a writable CGWindowID.
        let func = unsafe { lib.symbol::<GetWindowFn>("_AXUIElementGetWindow") }.ok()?;
        let mut wid: u32 = 0;
        // SAFETY: The AX element is borrowed from a live array and wid is writable.
        let err = unsafe { func(elem, &mut wid) };
        (err == K_AX_ERROR_SUCCESS && wid != 0).then_some(wid)
    }

    fn ax_attribute(elem: AXUIElementRef, name: &str) -> Result<CfRef<()>, AXError> {
        let key = cf_str(name).map_err(|_| -25200)?;
        let mut val: CFTypeRef = std::ptr::null();
        // SAFETY: elem is live through the call, key is a CFString, and Copy
        // writes a +1 reference on success.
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
        // SAFETY: The output struct matches the requested AXValue type and val is retained.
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
        // SAFETY: The output struct matches the requested AXValue type and val is retained.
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
        // SAFETY: The requested AX attribute is boolean and val owns the returned reference.
        let b = unsafe { CFBooleanGetValue(val.as_ptr()) };
        Some(b)
    }

    fn ax_copy_rect(elem: AXUIElementRef) -> Option<MacRect> {
        let pos = ax_copy_point(elem, "AXPosition")?;
        let sz = ax_copy_size(elem, "AXSize")?;
        Some(MacRect::new(pos.x, pos.y, sz.width, sz.height))
    }

    /// Compute the native macOS titlebar/toolbar crop offset (`crop_top` in
    /// Quartz points) from an `AXWindow` element for Mode A hole-punching.
    fn compute_ax_crop_top(win: AXUIElementRef) -> f64 {
        let Some(win_rect) = ax_copy_rect(win) else {
            return 0.0;
        };

        let close_rect = ax_copy_attr(win, "AXCloseButton").and_then(|btn| {
            let r = ax_copy_rect(btn.as_ptr());
            r.map(|r| (r.y, r.height))
        });

        let toolbar_bottom_y = ax_copy_attr(win, "AXToolbar").and_then(|tb| {
            let r = ax_copy_rect(tb.as_ptr());
            r.map(|r| r.y + r.height)
        });

        let mut content_y: Option<f64> = None;
        if let Some(children) = ax_copy_attr(win, "AXChildren") {
            // SAFETY: The retained AX attribute is an array and outlives this count query.
            let count = unsafe { CFArrayGetCount(children.as_ptr()) };
            for i in 0..count {
                // SAFETY: The index is below the retained array’s count and the element stays borrowed.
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
                if let Some(cr) = ax_copy_rect(child)
                    && cr.y > win_rect.y + 1.0
                    && cr.height >= win_rect.height * 0.35
                {
                    content_y = Some(match content_y {
                        Some(prev) => prev.min(cr.y),
                        None => cr.y,
                    });
                }
            }
        }

        compute_crop_top_from_rects(
            win_rect.y,
            win_rect.height,
            content_y,
            toolbar_bottom_y,
            close_rect,
            close_rect.is_some(),
        )
    }

    // ----------------------------- Zero-polling AXObserver + NSWorkspace ---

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

    struct AxCallbackContext {
        pid: i32,
        sender: MacEventSender,
    }

    struct RunLoopControl {
        commands: Mutex<VecDeque<ObserverCmd>>,
        sender: MacEventSender,
        run_loop: Mutex<Option<(usize, usize)>>, // (CFRunLoopRef, CFRunLoopSourceRef)
        ready_cv: Condvar,
        observed_apps: Mutex<HashMap<i32, ObservedApp>>,
    }

    // SAFETY: `CFRunLoopRef` / `CFRunLoopSourceRef` are thread-safe to signal/wake
    // across threads per Apple CoreFoundation documentation; `observed_apps` is
    // mutated exclusively on the dedicated observer CFRunLoop thread.
    unsafe impl Send for ObservedApp {}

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
            // SAFETY: The callback lends a live element and elem_pid is writable.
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
                if let (Some(cg_window_id), Some(quartz_rect)) = (wid, ax_copy_rect(element)) {
                    ctx.sender.push(MacOsEvent::WindowMoved {
                        cg_window_id,
                        host_pid: pid,
                        quartz_rect,
                    });
                }
            }
            "AXResized" => {
                if let (Some(cg_window_id), Some(quartz_rect)) = (wid, ax_copy_rect(element)) {
                    let crop_top = compute_ax_crop_top(element);
                    ctx.sender.push(MacOsEvent::WindowResized {
                        cg_window_id,
                        host_pid: pid,
                        quartz_rect,
                        crop_top,
                    });
                }
            }
            "AXWindowMiniaturized" => {
                if let Some(cg_window_id) = wid {
                    ctx.sender.push(MacOsEvent::WindowMiniaturized {
                        cg_window_id,
                        host_pid: pid,
                        minimized: true,
                    });
                }
            }
            "AXWindowDeminiaturized" => {
                if let Some(cg_window_id) = wid {
                    ctx.sender.push(MacOsEvent::WindowMiniaturized {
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
                    ctx.sender.push(MacOsEvent::WindowTitleChanged {
                        cg_window_id,
                        host_pid: pid,
                        title,
                    });
                }
            }
            "AXFocusedWindowChanged" => {
                ctx.sender.push(MacOsEvent::FocusedWindowChanged {
                    cg_window_id: wid,
                    host_pid: pid,
                });
            }
            "AXWindowCreated" => {
                if let (Some(cg_window_id), Some(quartz_rect)) = (wid, ax_copy_rect(element)) {
                    let bundle_id = bundle_id_for_pid(pid).unwrap_or_default();
                    let title = ax_copy_string(element, "AXTitle")
                        .filter(|t| !t.is_empty())
                        .unwrap_or_else(|| bundle_id.clone());
                    let minimized = ax_copy_bool(element, "AXMinimized").unwrap_or(false);
                    let crop_top = compute_ax_crop_top(element);
                    ctx.sender.push(MacOsEvent::WindowCreated {
                        info: NativeWindowInfo {
                            cg_window_id,
                            host_pid: pid,
                            bundle_id,
                            title,
                            quartz_rect,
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
                    ctx.sender.push(MacOsEvent::WindowDestroyed {
                        cg_window_id,
                        host_pid: pid,
                    });
                }
            }
            _ => {}
        }
    }

    unsafe extern "C" fn runloop_source_perform(info: *mut c_void) {
        if info.is_null() {
            return;
        }
        // SAFETY: The observer thread holds ctrl for the source’s entire lifetime.
        let ctrl = unsafe { &*(info as *const RunLoopControl) };
        let cmds: Vec<ObserverCmd> = match ctrl.commands.lock() {
            Ok(mut q) => q.drain(..).collect(),
            Err(_) => return,
        };
        // SAFETY: The returned loop belongs to the calling thread.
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
                    // SAFETY: The callback matches AXObserverCallback and observer is writable.
                    let err = unsafe { AXObserverCreate(pid, ax_observer_callback, &mut observer) };
                    if err != K_AX_ERROR_SUCCESS || observer.is_null() {
                        continue;
                    }
                    // SAFETY: successful AXObserverCreate transfers one reference.
                    let Some(observer) = (unsafe { CfRef::<()>::from_owned(observer) }) else {
                        continue;
                    };
                    let Some(app_elem) = AxElement::application(pid) else {
                        continue;
                    };
                    let refcon = Box::into_raw(Box::new(AxCallbackContext {
                        pid,
                        sender: ctrl.sender.clone(),
                    }));
                    for notif in AX_OBSERVED_NOTIFICATIONS {
                        let Ok(cf_notif) = cf_str(notif) else {
                            continue;
                        };
                        // SAFETY: The app, observer and callback context survive until notification removal.
                        let _ = unsafe {
                            AXObserverAddNotification(
                                observer.as_ptr(),
                                app_elem.as_ptr(),
                                cf_notif.as_ptr(),
                                refcon.cast::<c_void>(),
                            )
                        };
                    }
                    // SAFETY: The observer owns this borrowed source while registered.
                    let src = unsafe { AXObserverGetRunLoopSource(observer.as_ptr()) };
                    if !src.is_null() {
                        // SAFETY: The source and run loop are live and the default mode is a CF constant.
                        unsafe { CFRunLoopAddSource(current_rl, src, kCFRunLoopDefaultMode) };
                    }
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
                    // SAFETY: The callback is executing on this live run loop.
                    unsafe { CFRunLoopStop(current_rl) };
                }
            }
        }
    }

    fn detach_observed_app(rl: CFRunLoopRef, app: ObservedApp) {
        // SAFETY: Detach runs once on the observer thread before freeing the boxed context.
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

    fn extract_workspace_app(note: *mut AnyObject) -> Option<(i32, String)> {
        if note.is_null() {
            return None;
        }
        // SAFETY: The notification lends its userInfo and NSRunningApplication for the callback.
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

    /// Event-driven `AXObserver` + `NSWorkspace` observer running on a dedicated
    /// `CFRunLoop` thread (0.0% idle CPU, wakes the bridge `poll()` fd via self-pipe).
    pub struct MacOsAxObserver {
        channel: MacEventChannel,
        ctrl: Arc<RunLoopControl>,
        thread: Option<JoinHandle<()>>,
    }

    impl MacOsAxObserver {
        pub fn spawn() -> io::Result<Self> {
            let channel = MacEventChannel::new()?;
            let ctrl = Arc::new(RunLoopControl {
                commands: Mutex::new(VecDeque::new()),
                sender: channel.sender(),
                run_loop: Mutex::new(None),
                ready_cv: Condvar::new(),
                observed_apps: Mutex::new(HashMap::new()),
            });
            let thread_ctrl = Arc::clone(&ctrl);

            let thread = std::thread::Builder::new()
                .name("wc-ax-observer".to_string())
                .spawn(move || {
                    run_ax_observer_thread(thread_ctrl);
                })?;

            // Wait until the CFRunLoop & wakeup source are registered.
            if let Ok(mut guard) = ctrl.run_loop.lock() {
                while guard.is_none() {
                    guard = match ctrl.ready_cv.wait(guard) {
                        Ok(g) => g,
                        Err(_) => break,
                    };
                }
            }

            Ok(Self {
                channel,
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
                // SAFETY: The run-loop mutex prevents teardown while the source and loop are signalled.
                unsafe {
                    CFRunLoopSourceSignal(src_ptr as CFRunLoopSourceRef);
                    CFRunLoopWakeUp(rl_ptr as CFRunLoopRef);
                }
            }
        }

        pub fn watch_pid(&self, pid: i32) {
            self.send_cmd(ObserverCmd::WatchPid(pid));
        }

        pub fn unwatch_pid(&self, pid: i32) {
            self.send_cmd(ObserverCmd::UnwatchPid(pid));
        }

        pub fn raw_fd(&self) -> RawFd {
            self.channel.raw_fd()
        }

        pub fn drain(&self) -> Vec<MacOsEvent> {
            self.channel.drain()
        }
    }

    impl Drop for MacOsAxObserver {
        fn drop(&mut self) {
            self.send_cmd(ObserverCmd::Stop);
            if let Some(jh) = self.thread.take() {
                let _ = jh.join();
            }
        }
    }

    fn run_ax_observer_thread(ctrl: Arc<RunLoopControl>) {
        // SAFETY: The returned loop belongs to the calling thread.
        let rl = unsafe { CFRunLoopGetCurrent() };
        // SAFETY: the current thread owns the run loop for this function.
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
        // SAFETY: The context points to ctrl, held until the source is invalidated.
        let source = unsafe { CFRunLoopSourceCreate(std::ptr::null(), 0, &mut ctx) };
        // SAFETY: Create transfers a single reference or returns null.
        let _source_ref = unsafe { CfRef::<()>::from_owned(source) };
        if !source.is_null() {
            // SAFETY: The source and run loop are live and the default mode is a CF constant.
            unsafe { CFRunLoopAddSource(rl, source, kCFRunLoopDefaultMode) };
        }

        // Register NSWorkspace launch / activate / terminate notifications (0 Hz idle polling).
        let mut ws_tokens: Vec<*mut AnyObject> = Vec::new();
        let mut ws_blocks: Vec<RcBlock<dyn Fn(NonNull<AnyObject>)>> = Vec::new();
        // SAFETY: The shared workspace owns its notification center.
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
                let sender = ctrl.sender.clone();
                let kind = notif_name;
                let block = RcBlock::new(move |note: NonNull<AnyObject>| {
                    if let Some((host_pid, bundle_id)) = extract_workspace_app(note.as_ptr()) {
                        let ev = match kind {
                            "NSWorkspaceDidLaunchApplicationNotification" => {
                                MacOsEvent::AppLaunched {
                                    host_pid,
                                    bundle_id,
                                }
                            }
                            "NSWorkspaceDidActivateApplicationNotification" => {
                                MacOsEvent::AppActivated {
                                    host_pid,
                                    bundle_id,
                                }
                            }
                            _ => MacOsEvent::AppTerminated {
                                host_pid,
                                bundle_id,
                            },
                        };
                        sender.push(ev);
                    }
                });
                let ns_name = NSString::from_str(notif_name);
                // SAFETY: The notification center copies the block and the token is kept until removal.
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

        // Process any commands queued before the runloop became ready.
        if !source.is_null() {
            // SAFETY: this thread retains both the source and run loop.
            unsafe {
                CFRunLoopSourceSignal(source);
                CFRunLoopWakeUp(rl);
            }
        }

        // Block indefinitely inside CoreFoundation RunLoop (0.0% idle CPU).
        // SAFETY: Sources and callback contexts remain live until the loop stops.
        unsafe { CFRunLoopRun() };

        // Clean up NSWorkspace observers, CFRunLoopSource, and retained CFRunLoop.
        if !ws_center.is_null() {
            for token in ws_tokens {
                // SAFETY: The workspace center owns each token until this single removal.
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
            // SAFETY: The source is still retained here and has been unpublished.
            unsafe {
                CFRunLoopSourceInvalidate(source);
            }
        }
    }

    /// Query primary macOS display height and scale factor.
    pub fn primary_display_geometry(kwin_origin_x: f64, kwin_origin_y: f64) -> DisplayGeometry {
        // SAFETY: The display ID was obtained from CoreGraphics.
        let bounds = unsafe { CGDisplayBounds(display::main_display_id()) };
        let height = if bounds.size.height > 0.0 {
            bounds.size.height
        } else {
            900.0
        };
        DisplayGeometry::new(kwin_origin_x, kwin_origin_y, 1.0, height)
    }

    /// Real macOS CoreGraphics + Accessibility API backend with zero-polling
    /// `AXObserver` + `NSWorkspace` event delivery.
    pub struct MacOsAxBackend {
        primary_screen_height: f64,
        observer: Option<MacOsAxObserver>,
    }

    impl MacOsAxBackend {
        pub fn new(primary_screen_height: f64) -> Self {
            Self {
                primary_screen_height: if primary_screen_height > 0.0 {
                    primary_screen_height
                } else {
                    primary_display_geometry(0.0, 0.0).primary_screen_height
                },
                observer: MacOsAxObserver::spawn().ok(),
            }
        }

        fn with_ax_window<F>(&self, host_pid: i32, cg_window_id: u32, f: F) -> io::Result<()>
        where
            F: FnOnce(AXUIElementRef) -> io::Result<()>,
        {
            if !ax::is_process_trusted() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "macOS Accessibility permission (AXIsProcessTrusted) is not granted",
                ));
            }
            let app = AxElement::application(host_pid).ok_or_else(|| {
                io::Error::other(format!(
                    "AXUIElementCreateApplication failed for pid {host_pid}"
                ))
            })?;
            let value = ax_attribute(app.as_ptr(), "AXWindows").map_err(|err| io::Error::other(format!(
                "AXUIElementCopyAttributeValue(AXWindows) failed for pid {host_pid} (AXError={err})"
            )))?;
            // SAFETY: the AXWindows attribute is a retained array of AX elements.
            let count = unsafe { CFArrayGetCount(value.as_ptr()) };
            let mut matched: Option<AXUIElementRef> = None;
            let mut first: Option<AXUIElementRef> = None;
            for i in 0..count {
                // SAFETY: The index is below the retained array’s count and the element stays borrowed.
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
                None => Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("no AXWindow found for pid {host_pid} cg_window_id {cg_window_id}"),
                )),
            }
        }
    }

    impl MacWindowBackend for MacOsAxBackend {
        fn accessibility_status(&self) -> AccessibilityStatus {
            let trusted = ax::is_process_trusted();
            AccessibilityStatus {
                trusted,
                detail: if trusted {
                    "AXIsProcessTrusted() == true".into()
                } else {
                    "AXIsProcessTrusted() == false (grant Accessibility or use --test-cocoa-window)"
                        .into()
                },
            }
        }

        fn list_windows(
            &self,
            filter_pids: &[i32],
            filter_bundles: &[String],
        ) -> io::Result<Vec<NativeWindowInfo>> {
            let _ = self.primary_screen_height;
            let mut out = Vec::new();
            let mut bundle_cache: HashMap<i32, Option<String>> = HashMap::new();
            for dict in window_dictionaries(
                K_CG_WINDOW_LIST_OPTION_ALL | K_CG_WINDOW_LIST_EXCLUDE_DESKTOP_ELEMENTS,
                0,
            ) {
                // Only standard application windows (layer == 0).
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
                // When filtering strictly by PID (no bundle filter), reject non-matching
                // PIDs before touching NSRunningApplication / LaunchServices.
                if !filter_pids.is_empty() && filter_bundles.is_empty() && !pid_match {
                    continue;
                }

                let bundle_id = if filter_bundles.is_empty() {
                    dict.string("kCGWindowOwnerName").unwrap_or_default()
                } else {
                    bundle_cache
                        .entry(pid)
                        .or_insert_with(|| bundle_id_for_pid(pid))
                        .clone()
                        .unwrap_or_else(|| dict.string("kCGWindowOwnerName").unwrap_or_default())
                };

                let bundle_match =
                    !filter_bundles.is_empty() && filter_bundles.iter().any(|b| b == &bundle_id);
                if (!filter_pids.is_empty() || !filter_bundles.is_empty())
                    && !pid_match
                    && !bundle_match
                {
                    continue;
                }

                // SAFETY: The retained window dictionary owns the borrowed bounds value.
                let bounds_dict = unsafe { CFDictionaryGetValue(dict.as_ptr(), kCGWindowBounds) };
                let mut cg_rect = CGRect::default();
                if bounds_dict.is_null()
                    // SAFETY: The bounds dictionary is non-null and cg_rect is writable.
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

                out.push(NativeWindowInfo {
                    cg_window_id: wid as u32,
                    host_pid: pid,
                    bundle_id,
                    title,
                    quartz_rect: MacRect::new(
                        cg_rect.origin.x,
                        cg_rect.origin.y,
                        cg_rect.size.width,
                        cg_rect.size.height,
                    ),
                    crop_top: 0.0,
                    on_screen,
                    minimized: !on_screen,
                    active: false,
                });
            }
            Ok(out)
        }

        fn query_tracked_windows(
            &self,
            tracked_ids: &[u32],
            _filter_pids: &[i32],
            _filter_bundles: &[String],
        ) -> io::Result<Vec<NativeWindowInfo>> {
            let mut out = Vec::with_capacity(tracked_ids.len());
            for &wid in tracked_ids {
                // O(1) per tracked CGWindowID: avoids serializing every window on
                // macOS and avoids per-window NSRunningApplication LaunchServices XPC.
                if let Some(dict) =
                    window_dictionaries(K_CG_WINDOW_LIST_OPTION_INCLUDING_WINDOW, wid).next()
                {
                    let pid = dict_i32(&dict, "kCGWindowOwnerPID").unwrap_or(0);
                    // SAFETY: The retained window dictionary owns the borrowed bounds value.
                    let bounds_dict =
                        unsafe { CFDictionaryGetValue(dict.as_ptr(), kCGWindowBounds) };
                    let mut cg_rect = CGRect::default();
                    if !bounds_dict.is_null()
                            // SAFETY: The bounds dictionary is non-null and cg_rect is writable.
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
                        out.push(NativeWindowInfo {
                            cg_window_id: wid,
                            host_pid: pid,
                            bundle_id: owner_name,
                            title,
                            quartz_rect: MacRect::new(
                                cg_rect.origin.x,
                                cg_rect.origin.y,
                                cg_rect.size.width,
                                cg_rect.size.height,
                            ),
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

        fn set_geometry(
            &mut self,
            cg_window_id: u32,
            host_pid: i32,
            quartz_rect: MacRect,
        ) -> io::Result<()> {
            self.with_ax_window(host_pid, cg_window_id, |win| {
                let pt = CGPoint {
                    x: quartz_rect.x,
                    y: quartz_rect.y,
                };
                let sz = CGSize {
                    width: quartz_rect.width.max(1.0),
                    height: quartz_rect.height.max(1.0),
                };
                let k_pos = cf_str("AXPosition")?;
                let k_size = cf_str("AXSize")?;
                // SAFETY: each type tag matches its input struct. AXValueCreate
                // copies the value and returns a +1 CF object.
                let (e1, e2) = unsafe {
                    let pos = CfRef::<()>::from_owned(AXValueCreate(
                        K_AX_VALUE_TYPE_CGPOINT,
                        (&raw const pt).cast(),
                    ))
                    .ok_or(io::ErrorKind::OutOfMemory)?;
                    let size = CfRef::<()>::from_owned(AXValueCreate(
                        K_AX_VALUE_TYPE_CGSIZE,
                        (&raw const sz).cast(),
                    ))
                    .ok_or(io::ErrorKind::OutOfMemory)?;
                    (
                        AXUIElementSetAttributeValue(win, k_pos.as_ptr(), pos.as_ptr()),
                        AXUIElementSetAttributeValue(win, k_size.as_ptr(), size.as_ptr()),
                    )
                };
                if e1 != K_AX_ERROR_SUCCESS || e2 != K_AX_ERROR_SUCCESS {
                    return Err(io::Error::other(format!(
                        "AX set_geometry failed (pos_err={e1}, size_err={e2})"
                    )));
                }
                Ok(())
            })
        }

        fn set_minimized(
            &mut self,
            cg_window_id: u32,
            host_pid: i32,
            minimized: bool,
        ) -> io::Result<()> {
            self.with_ax_window(host_pid, cg_window_id, |win| {
                let k_min = cf_str("AXMinimized")?;
                // SAFETY: Both CFBoolean constants have process lifetime.
                let v = unsafe {
                    if minimized {
                        kCFBooleanTrue
                    } else {
                        kCFBooleanFalse
                    }
                };
                // SAFETY: The window is borrowed by with_ax_window and the key and boolean are live.
                let err = unsafe { AXUIElementSetAttributeValue(win, k_min.as_ptr(), v) };
                if err != K_AX_ERROR_SUCCESS {
                    return Err(io::Error::other(format!(
                        "AX set_minimized({minimized}) failed (err={err})"
                    )));
                }
                Ok(())
            })
        }

        fn raise_and_focus(&mut self, cg_window_id: u32, host_pid: i32) -> io::Result<()> {
            // Hole-punch-safe focus: activate the macOS app with empty options
            // (0usize, NOT NSApplicationActivateAllWindows or IgnoringOtherApps)
            // and do NOT invoke `AXRaise`, so level-0 native windows stay strictly
            // beneath Waycompose's level-3 floating desktop overlay.
            if let Some(app) =
                NSRunningApplication::runningApplicationWithProcessIdentifier(host_pid)
            {
                // SAFETY: NSRunningApplication takes an NSUInteger options mask and returns BOOL.
                let _: bool = unsafe { msg_send![&*app, activateWithOptions: 0usize] };
            }
            // Keep relative window ordering within level 0 by marking the target
            // window as AXMain (best-effort; never raises above level-3 overlay).
            let _ = self.with_ax_window(host_pid, cg_window_id, |win| {
                let k_main = cf_str("AXMain")?;
                // SAFETY: The window is borrowed by with_ax_window and the key and boolean are live.
                let _ =
                    unsafe { AXUIElementSetAttributeValue(win, k_main.as_ptr(), kCFBooleanTrue) };
                Ok(())
            });
            Ok(())
        }

        fn window_crop_top(&self, cg_window_id: u32, host_pid: i32) -> f64 {
            let mut crop = 0.0;
            let _ = self.with_ax_window(host_pid, cg_window_id, |win| {
                crop = compute_ax_crop_top(win);
                Ok(())
            });
            crop
        }

        fn watch_pid(&mut self, host_pid: i32) -> io::Result<()> {
            if let Some(obs) = &self.observer {
                obs.watch_pid(host_pid);
            }
            Ok(())
        }

        fn unwatch_pid(&mut self, host_pid: i32) -> io::Result<()> {
            if let Some(obs) = &self.observer {
                obs.unwatch_pid(host_pid);
            }
            Ok(())
        }

        fn event_fd(&self) -> Option<RawFd> {
            self.observer.as_ref().map(MacOsAxObserver::raw_fd)
        }

        fn drain_events(&mut self) -> Vec<MacOsEvent> {
            self.observer
                .as_ref()
                .map(MacOsAxObserver::drain)
                .unwrap_or_default()
        }

        fn close_window(&mut self, cg_window_id: u32, host_pid: i32) -> io::Result<()> {
            self.with_ax_window(host_pid, cg_window_id, |win| {
                let btn = ax_attribute(win, "AXCloseButton").map_err(|err| {
                    io::Error::other(format!("AXCloseButton lookup failed (err={err})"))
                })?;
                let k_press = cf_str("AXPress")?;
                // SAFETY: the retained close button and action name outlive the call.
                let perr = unsafe { AXUIElementPerformAction(btn.as_ptr(), k_press.as_ptr()) };
                if perr != K_AX_ERROR_SUCCESS {
                    return Err(io::Error::other(format!(
                        "AXCloseButton AXPress failed (err={perr})"
                    )));
                }
                Ok(())
            })
        }
    }

    // ----------------------------------------- In-process NSWindow control ---

    #[link(name = "WebKit", kind = "framework")]
    unsafe extern "C" {}

    use objc2::DefinedClass;
    use objc2_app_kit::{NSAutoresizingMaskOptions as Mask, NSTextField, NSView};
    use objc2_foundation::{NSURL, NSURLRequest};

    objc2::define_class!(
        // SAFETY: NSView supports subclassing and the action uses the
        // standard AppKit sender signature on the main thread.
        #[unsafe(super(NSView))]
        #[thread_kind = MainThreadOnly]
        #[name = "WaycomposeBrowserView"]
        #[ivars = Retained<NSView>]
        struct BrowserView;

        impl BrowserView {
            #[unsafe(method(navigate:))]
            fn navigate(&self, sender: &NSTextField) {
                let _ = self.load(&sender.stringValue().to_string());
            }
        }
    );

    impl BrowserView {
        fn load(&self, value: &str) -> io::Result<()> {
            if !crate::kwin_ipc::valid_web_url(value) {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            let url = NSURL::URLWithString(&NSString::from_str(value))
                .ok_or(io::ErrorKind::InvalidInput)?;
            let request = NSURLRequest::requestWithURL(&url);
            // SAFETY: The ivar always owns a WKWebView on the AppKit thread.
            let nav: *mut AnyObject = unsafe { msg_send![&**self.ivars(), loadRequest: &*request] };
            if nav.is_null() {
                return Err(io::Error::other("WebKit rejected navigation"));
            }
            Ok(())
        }

        fn install(mtm: MainThreadMarker, window: &NSWindow, url: &str) -> io::Result<()> {
            let frame = window
                .contentView()
                .ok_or(io::ErrorKind::NotFound)?
                .bounds();
            let mut page = frame;
            page.size.height = (page.size.height - 32.0).max(1.0);
            // SAFETY: WKWebView inherits NSView. The main thread initializes
            // it with WebKit's default media and content protection policy.
            let view: Retained<Self> = unsafe {
                let config: Retained<AnyObject> = msg_send![class!(WKWebViewConfiguration), new];
                let alloc: objc2::rc::Allocated<NSView> = msg_send![class!(WKWebView), alloc];
                let web: Retained<NSView> =
                    msg_send![alloc, initWithFrame: page, configuration: &*config];
                let this = Self::alloc(mtm).set_ivars(web);
                msg_send![super(this), initWithFrame: frame]
            };
            let field = NSTextField::textFieldWithString(&NSString::from_str(url), mtm);
            field.setFrame(NSRect::new(
                NSPoint::new(4.0, page.size.height + 4.0),
                NSSize::new((frame.size.width - 8.0).max(1.0), 24.0),
            ));
            field.setAutoresizingMask(Mask::ViewWidthSizable | Mask::ViewMinYMargin);
            // SAFETY: The parent outlives its field and implements navigate:.
            unsafe {
                field.setTarget(Some(&view));
                field.setAction(Some(objc2::sel!(navigate:)));
            }
            view.ivars()
                .setAutoresizingMask(Mask::ViewWidthSizable | Mask::ViewHeightSizable);
            view.addSubview(view.ivars());
            view.addSubview(&field);
            window.setContentView(Some(&view));
            window.makeFirstResponder(Some(view.ivars()));
            view.load(url)
        }
    }

    fn create_browser(
        url: &str,
        display: DisplayGeometry,
        rect: MacRect,
    ) -> io::Result<OwnedTestCocoaWindow> {
        struct Request<'a> {
            url: &'a str,
            display: DisplayGeometry,
            rect: MacRect,
            result: io::Result<OwnedTestCocoaWindow>,
        }
        extern "C" fn create(ctx: *mut c_void) {
            // SAFETY: Synchronous main-queue dispatch borrows this request exclusively.
            let req = unsafe { &mut *ctx.cast::<Request<'_>>() };
            let Some(mtm) = MainThreadMarker::new() else {
                return;
            };
            let owned = OwnedTestCocoaWindow::create_on_main_thread(
                mtm,
                "Safari WebKit (Embedded)",
                WEBKIT_ID,
                req.rect,
                req.display,
            );
            // SAFETY: owned holds the retained NSWindow and this is the main thread.
            let window = unsafe { &*(owned.window_ptr as *const NSWindow) };
            req.result = BrowserView::install(mtm, window, req.url).map(|()| owned);
        }
        let mut req = Request {
            url,
            display,
            rect,
            result: Err(io::Error::other("no AppKit thread")),
        };
        let ptr = std::ptr::from_mut(&mut req).cast();
        if MainThreadMarker::new().is_some() {
            create(ptr);
        } else {
            // SAFETY: dispatch_sync_f completes before req or url can be dropped.
            unsafe { dispatch_sync_f(&_dispatch_main_q, ptr, create) };
        }
        req.result
    }

    /// Shared state for a real self-owned Cocoa `NSWindow` (`--test-cocoa-window`).
    /// Controlled directly via AppKit on the main thread without needing TCC
    /// Accessibility consent.
    pub struct OwnedTestCocoaWindow {
        cg_window_id: u32,
        host_pid: i32,
        bundle_id: String,
        title: String,
        display: DisplayGeometry,
        window_ptr: usize,
        crop_top: f64,
        state: Arc<Mutex<OwnedWindowState>>,
    }

    struct OwnedWindowState {
        quartz_rect: MacRect,
        minimized: bool,
        active: bool,
        closed: bool,
    }

    // SAFETY: All AppKit calls on `window_ptr` are dispatched synchronously to `_dispatch_main_q`.
    unsafe impl Send for OwnedTestCocoaWindow {}

    impl OwnedTestCocoaWindow {
        /// Must be called on macOS main thread after `NSApplication::sharedApplication`.
        pub fn create_on_main_thread(
            mtm: MainThreadMarker,
            title: &str,
            bundle_id: &str,
            initial_quartz: MacRect,
            display: DisplayGeometry,
        ) -> Self {
            let app = NSApplication::sharedApplication(mtm);
            app.setActivationPolicy(NSApplicationActivationPolicy::Regular);

            let cocoa = display.quartz_to_cocoa(initial_quartz);
            let frame = NSRect::new(
                NSPoint::new(cocoa.x, cocoa.y),
                NSSize::new(cocoa.width.max(100.0), cocoa.height.max(80.0)),
            );
            // The Linux WM owns close/resize controls for browser windows.
            let style = if bundle_id == WEBKIT_ID {
                NSWindowStyleMask::Titled | NSWindowStyleMask::Miniaturizable
            } else {
                NSWindowStyleMask::Titled
                    | NSWindowStyleMask::Closable
                    | NSWindowStyleMask::Miniaturizable
                    | NSWindowStyleMask::Resizable
            };
            // SAFETY: The main-thread marker authorizes AppKit allocation and the initializer consumes it.
            let window = unsafe {
                NSWindow::initWithContentRect_styleMask_backing_defer(
                    NSWindow::alloc(mtm),
                    frame,
                    style,
                    NSBackingStoreType::Buffered,
                    false,
                )
            };
            // SAFETY: The newly created window is main-thread owned and retained by Rust.
            unsafe { window.setReleasedWhenClosed(false) };
            window.setTitle(&NSString::from_str(title));
            window.makeKeyAndOrderFront(None);

            let crop_top = if bundle_id == WEBKIT_ID {
                let frame = window.frame();
                (frame.size.height - window.contentRectForFrameRect(frame).size.height).max(0.0)
            } else {
                crate::geometry::DEFAULT_MACOS_TITLEBAR_PT
            };
            let wn = window.windowNumber();
            let cg_window_id = if wn > 0 { wn as u32 } else { 0x7fff_0001 };
            let raw_ptr = Retained::into_raw(window) as usize;
            let _ = NSScreen::mainScreen(mtm);

            Self {
                cg_window_id,
                host_pid: std::process::id() as i32,
                bundle_id: bundle_id.to_string(),
                title: title.to_string(),
                display,
                window_ptr: raw_ptr,
                crop_top,
                state: Arc::new(Mutex::new(OwnedWindowState {
                    quartz_rect: initial_quartz,
                    minimized: false,
                    active: true,
                    closed: false,
                })),
            }
        }

        pub fn cg_window_id(&self) -> u32 {
            self.cg_window_id
        }

        pub fn host_pid(&self) -> i32 {
            self.host_pid
        }

        pub fn info(&self) -> Option<NativeWindowInfo> {
            let st = self.state.lock().ok()?;
            if st.closed {
                return None;
            }
            Some(NativeWindowInfo {
                cg_window_id: self.cg_window_id,
                host_pid: self.host_pid,
                bundle_id: self.bundle_id.clone(),
                title: self.title.clone(),
                quartz_rect: st.quartz_rect,
                crop_top: self.crop_top,
                on_screen: !st.minimized,
                minimized: st.minimized,
                active: st.active,
            })
        }

        fn run_on_main<F: FnOnce(&NSWindow) + Send>(&self, f: F) {
            if MainThreadMarker::new().is_some() {
                // SAFETY: The window is retained until Drop and this access runs on the main thread.
                let win = unsafe { &*(self.window_ptr as *const NSWindow) };
                f(win);
                return;
            }
            struct Ctx<F> {
                ptr: usize,
                f: Option<F>,
            }
            extern "C" fn trampoline<F: FnOnce(&NSWindow)>(ctx: *mut c_void) {
                // SAFETY: dispatch_sync_f borrows the stack context exclusively until this callback returns.
                let ctx = unsafe { &mut *(ctx as *mut Ctx<F>) };
                if let Some(f) = ctx.f.take() {
                    // SAFETY: The window is retained until Drop and this access runs on the main thread.
                    let win = unsafe { &*(ctx.ptr as *const NSWindow) };
                    f(win);
                }
            }
            let mut ctx = Ctx {
                ptr: self.window_ptr,
                f: Some(f),
            };
            // SAFETY: Synchronous dispatch keeps the stack context live through the trampoline.
            unsafe {
                dispatch_sync_f(
                    &_dispatch_main_q,
                    (&mut ctx as *mut Ctx<F>).cast::<c_void>(),
                    trampoline::<F>,
                );
            }
        }

        pub fn apply_quartz_geometry(&self, quartz: MacRect) {
            let cocoa = self.display.quartz_to_cocoa(quartz);
            self.run_on_main(|win| {
                let frame = NSRect::new(
                    NSPoint::new(cocoa.x, cocoa.y),
                    NSSize::new(cocoa.width.max(1.0), cocoa.height.max(1.0)),
                );
                win.setFrame_display(frame, true);
            });
            if let Ok(mut st) = self.state.lock() {
                st.quartz_rect = quartz;
            }
        }

        pub fn apply_minimized(&self, minimized: bool) {
            self.run_on_main(|win| {
                if minimized {
                    win.miniaturize(None);
                } else {
                    win.deminiaturize(None);
                }
            });
            if let Ok(mut st) = self.state.lock() {
                st.minimized = minimized;
            }
        }

        pub fn apply_raise(&self) {
            self.run_on_main(|win| {
                // Keep test Cocoa window strictly at NSNormalWindowLevel (0) so
                // it never rises above Waycompose's level-3 desktop overlay.
                win.setLevel(0);
                win.makeKeyWindow();
                win.orderFront(None);
            });
            if let Ok(mut st) = self.state.lock() {
                st.active = true;
            }
        }

        pub fn apply_close(&self) {
            self.run_on_main(|win| {
                win.close();
            });
            if let Ok(mut st) = self.state.lock() {
                st.closed = true;
            }
        }
    }

    impl Drop for OwnedTestCocoaWindow {
        fn drop(&mut self) {
            let raw = std::mem::take(&mut self.window_ptr);
            if raw == 0 {
                return;
            }
            extern "C" fn close_and_release_window(ptr: *mut c_void) {
                // SAFETY: Drop transfers the one retained window reference to this main-thread callback.
                if let Some(window) = unsafe { Retained::<NSWindow>::from_raw(ptr.cast()) } {
                    window.close();
                    drop(window);
                }
            }
            if MainThreadMarker::new().is_some() {
                close_and_release_window(raw as *mut c_void);
            } else {
                // Dispatch asynchronously onto `_dispatch_main_q` so dropping from
                // a worker thread while the main thread is joining cannot deadlock,
                // while still closing and releasing the `NSWindow` on the main thread.
                // SAFETY: The callback takes ownership of the retained window on the main queue.
                unsafe {
                    dispatch_async_f(
                        &_dispatch_main_q,
                        raw as *mut c_void,
                        close_and_release_window,
                    );
                }
            }
        }
    }

    /// Hybrid macOS backend: drives in-process [`OwnedTestCocoaWindow`] directly
    /// via AppKit and delegates external macOS app windows to [`MacOsAxBackend`].
    pub struct HybridMacBackend {
        ax: MacOsAxBackend,
        owned: HashMap<u32, OwnedTestCocoaWindow>,
    }

    impl HybridMacBackend {
        pub fn new(primary_screen_height: f64, owned_test_window: Option<OwnedTestCocoaWindow>) -> Self {
            Self {
                ax: MacOsAxBackend::new(primary_screen_height),
                owned: owned_test_window
                    .into_iter()
                    .map(|w| (w.cg_window_id(), w))
                    .collect(),
            }
        }

        fn matches_owned(&self, cg_window_id: u32) -> Option<&OwnedTestCocoaWindow> {
            self.owned.get(&cg_window_id)
        }
    }

    impl MacWindowBackend for HybridMacBackend {
        fn watch_bundle(&mut self, bundle: &str) {
            let apps = NSRunningApplication::runningApplicationsWithBundleIdentifier(
                &NSString::from_str(bundle),
            );
            for app in apps.iter() {
                let pid = app.processIdentifier();
                if pid > 0 {
                    let _ = self.ax.watch_pid(pid);
                }
            }
        }

        fn open_webkit(
            &mut self,
            url: &str,
            display: DisplayGeometry,
            rect: crate::geometry::Rect,
        ) -> io::Result<u32> {
            let window = create_browser(url, display, display.kwin_to_quartz(rect))?;
            let id = window.cg_window_id();
            window.apply_quartz_geometry(crate::geometry::apply_crop_top_to_quartz(
                display.kwin_to_quartz(rect),
                window.crop_top,
            ));
            self.owned.insert(id, window);
            Ok(id)
        }

        fn accessibility_status(&self) -> AccessibilityStatus {
            self.ax.accessibility_status()
        }

        fn list_windows(
            &self,
            filter_pids: &[i32],
            filter_bundles: &[String],
        ) -> io::Result<Vec<NativeWindowInfo>> {
            let mut list = self.ax.list_windows(filter_pids, filter_bundles)?;
            list.retain(|info| !self.owned.contains_key(&info.cg_window_id));
            list.extend(self.owned.values().filter_map(OwnedTestCocoaWindow::info));

            Ok(list)
        }

        fn is_in_process_window(&self, cg_window_id: u32) -> bool {
            self.matches_owned(cg_window_id).is_some()
        }

        fn query_tracked_windows(
            &self,
            tracked_ids: &[u32],
            filter_pids: &[i32],
            filter_bundles: &[String],
        ) -> io::Result<Vec<NativeWindowInfo>> {
            let mut external_ids = Vec::new();
            let mut out = Vec::new();
            for &wid in tracked_ids {
                if let Some(owned) = self.matches_owned(wid) {
                    if let Some(info) = owned.info() {
                        out.push(info);
                    }
                } else {
                    external_ids.push(wid);
                }
            }
            if !external_ids.is_empty() {
                out.extend(self.ax.query_tracked_windows(
                    &external_ids,
                    filter_pids,
                    filter_bundles,
                )?);
            }
            Ok(out)
        }

        fn set_geometry(
            &mut self,
            cg_window_id: u32,
            host_pid: i32,
            quartz_rect: MacRect,
        ) -> io::Result<()> {
            if let Some(owned) = self.matches_owned(cg_window_id) {
                owned.apply_quartz_geometry(quartz_rect);
                return Ok(());
            }
            self.ax.set_geometry(cg_window_id, host_pid, quartz_rect)
        }

        fn set_minimized(
            &mut self,
            cg_window_id: u32,
            host_pid: i32,
            minimized: bool,
        ) -> io::Result<()> {
            if let Some(owned) = self.matches_owned(cg_window_id) {
                owned.apply_minimized(minimized);
                return Ok(());
            }
            self.ax.set_minimized(cg_window_id, host_pid, minimized)
        }

        fn raise_and_focus(&mut self, cg_window_id: u32, host_pid: i32) -> io::Result<()> {
            if let Some(owned) = self.matches_owned(cg_window_id) {
                owned.apply_raise();
                return Ok(());
            }
            self.ax.raise_and_focus(cg_window_id, host_pid)
        }

        fn close_window(&mut self, cg_window_id: u32, host_pid: i32) -> io::Result<()> {
            if let Some(owned) = self.owned.remove(&cg_window_id) {
                owned.apply_close();
                return Ok(());
            }
            self.ax.close_window(cg_window_id, host_pid)
        }

        fn window_crop_top(&self, cg_window_id: u32, host_pid: i32) -> f64 {
            if let Some(window) = self.matches_owned(cg_window_id) {
                return window.crop_top;
            }
            self.ax.window_crop_top(cg_window_id, host_pid)
        }

        fn watch_pid(&mut self, host_pid: i32) -> io::Result<()> {
            self.ax.watch_pid(host_pid)
        }

        fn unwatch_pid(&mut self, host_pid: i32) -> io::Result<()> {
            self.ax.unwatch_pid(host_pid)
        }

        fn event_fd(&self) -> Option<RawFd> {
            self.ax.event_fd()
        }

        fn drain_events(&mut self) -> Vec<MacOsEvent> {
            self.ax.drain_events()
        }
    }
}

#[cfg(target_os = "macos")]
pub use macos_impl::{
    HybridMacBackend, MacOsAxBackend, OwnedTestCocoaWindow, primary_display_geometry,
};
