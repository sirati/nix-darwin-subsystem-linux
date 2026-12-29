//! Asynchronous LocalAuthentication. Keep the context alive until completion.
//! Apps evaluating biometrics must supply the platform's usage descriptions.
use crate::Raw;
#[cfg(target_os = "macos")]
use crate::{
    cf::CfString,
    objc::{AutoreleasePool, ObjcClass, ObjcObject, msg_send},
};
use std::sync::{
    Arc, Mutex,
    mpsc::{self, Sender},
};
#[cfg(target_os = "macos")]
use std::{io, sync::mpsc::Receiver};

#[cfg(target_arch = "aarch64")]
type Bool = bool;
#[cfg(not(target_arch = "aarch64"))]
type Bool = i8;

#[cfg(target_os = "macos")]
#[link(name = "LocalAuthentication", kind = "framework")]
unsafe extern "C" {
    #[link_name = "OBJC_CLASS_$_LAContext"]
    static CLASS: u8;
}
#[cfg(target_os = "macos")]
unsafe extern "C" {
    static _NSConcreteStackBlock: u8;
}

#[cfg(target_os = "macos")]
#[repr(isize)]
#[derive(Clone, Copy, Debug)]
pub enum Policy {
    Biometrics = 1,
    DeviceOwner = 2,
}

#[cfg(target_os = "macos")]
pub struct LAContext(ObjcObject);
#[cfg(target_os = "macos")]
impl LAContext {
    pub fn new() -> Option<Self> {
        AutoreleasePool::scoped(|| {
            // Reference the class symbol so the linker keeps the framework.
            let class = ObjcClass::lookup(c"LAContext")?;
            if class.as_ptr() != std::ptr::addr_of!(CLASS).cast_mut().cast() {
                return None;
            }
            // SAFETY: +new returns an initialized +1 LAContext or nil.
            unsafe { ObjcObject::from_retained(msg_send!(class.as_ptr(),c"new";Raw)).map(Self) }
        })
    }
    pub fn can_evaluate_policy(&self, policy: Policy) -> bool {
        AutoreleasePool::scoped(|| {
            // SAFETY: valid LAPolicy, optional NSError** omitted, target-specific BOOL.
            unsafe {
                msg_send!(self.0.as_ptr(),c"canEvaluatePolicy:error:",policy as isize=>isize,std::ptr::null_mut()=>*mut Raw;Bool)
                    as u8
                    != 0
            }
        })
    }
    /// The receiver gets one success flag. A disconnected channel means
    /// the framework disposed the reply without invoking it.
    pub fn evaluate_policy(&self, policy: Policy, reason: &str) -> io::Result<Receiver<bool>> {
        if reason.trim().is_empty() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        AutoreleasePool::scoped(|| {
            let reason = CfString::new(reason).ok_or(io::ErrorKind::OutOfMemory)?;
            let (tx, rx) = mpsc::channel();
            let state = Arc::into_raw(Arc::new(Mutex::new(Some(tx))));
            let mut block = Reply {
                isa: std::ptr::addr_of!(_NSConcreteStackBlock),
                flags: 1 << 25, // BLOCK_HAS_COPY_DISPOSE
                reserved: 0,
                invoke,
                descriptor: &DESCRIPTOR,
                state,
            };
            // SAFETY: NSString bridges CFString. The stack block and state live
            // through dispatch. LA copies an escaping reply using our helpers.
            unsafe {
                msg_send!(self.0.as_ptr(), c"evaluatePolicy:localizedReason:reply:",
                    policy as isize => isize, reason.as_ptr() => Raw, &mut block => *mut Reply; ());
                // Release the stack count. Copies own independent counts.
                dispose(&block);
            }
            Ok(rx)
        })
    }
    pub fn invalidate(&self) {
        // SAFETY: LAContext -invalidate takes no arguments and returns void.
        unsafe { msg_send!(self.0.as_ptr(),c"invalidate";()) }
    }
}
#[repr(C)]
struct Descriptor {
    reserved: usize,
    size: usize,
    copy: unsafe extern "C" fn(*mut Reply, *const Reply),
    dispose: unsafe extern "C" fn(*const Reply),
}
#[repr(C)]
struct Reply {
    isa: *const u8,
    flags: i32,
    reserved: i32,
    invoke: unsafe extern "C" fn(*const Reply, Bool, Raw),
    descriptor: *const Descriptor,
    state: *const Mutex<Option<Sender<bool>>>,
}
static DESCRIPTOR: Descriptor = Descriptor {
    reserved: 0,
    size: size_of::<Reply>(),
    copy,
    dispose,
};
unsafe extern "C" fn copy(_: *mut Reply, src: *const Reply) {
    // SAFETY: Blocks runtime already bit-copied the pointer into the new
    // block. Source holds a live Arc, add one strong count for the copy.
    unsafe { Arc::increment_strong_count((*src).state) }
}
unsafe extern "C" fn dispose(block: *const Reply) {
    // SAFETY: one count per copy, plus the explicitly disposed stack reference.
    unsafe { Arc::decrement_strong_count((*block).state) }
}
unsafe extern "C" fn invoke(block: *const Reply, ok: Bool, _error: Raw) {
    // SAFETY: invoking block holds its Arc for this call. Mutex<Option<Sender<bool>>> is Send + Sync.
    let slot = unsafe { &*(*block).state };
    let tx = slot.lock().unwrap_or_else(|e| e.into_inner()).take();
    if let Some(tx) = tx {
        let _ = tx.send(ok as u8 != 0);
    }
}

#[test]
fn copied_reply_outlives_stack_and_releases_sender() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Arc<Mutex<Option<Sender<bool>>>>>();
    let (tx, rx) = mpsc::channel();
    let stack = Reply {
        isa: std::ptr::null(),
        flags: 1 << 25,
        reserved: 0,
        invoke,
        descriptor: &DESCRIPTOR,
        state: Arc::into_raw(Arc::new(Mutex::new(Some(tx)))),
    };
    // SAFETY: simulate the Blocks runtime's byte copy and copy helper, then
    // release each count exactly once. No Objective-C runtime is involved.
    unsafe {
        let mut heap = std::ptr::read(&stack);
        (DESCRIPTOR.copy)(&mut heap, &stack);
        dispose(&stack);
        (heap.invoke)(&heap, true as Bool, std::ptr::null_mut());
        // A second invocation must not send a second reply or race on Sender.
        (heap.invoke)(&heap, false as Bool, std::ptr::null_mut());
        (DESCRIPTOR.dispose)(&heap);
    }
    assert_eq!(rx.try_recv(), Ok(true));
    assert_eq!(rx.try_recv(), Err(mpsc::TryRecvError::Disconnected));
}
