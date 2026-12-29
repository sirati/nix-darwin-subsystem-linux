//! A library owns one loader reference. Symbols borrow that reference.
use std::{
    ffi::{CStr, CString, c_void},
    io,
    marker::PhantomData,
    ptr::NonNull,
};

pub struct DynamicLibrary(NonNull<c_void>);
// SAFETY: POSIX loader handles are process-wide and dlopen/dlsym/dlclose are thread-safe.
unsafe impl Send for DynamicLibrary {}
// SAFETY: lookups share an immutable handle and closing requires exclusive ownership.
unsafe impl Sync for DynamicLibrary {}

pub struct Symbol<'a, F>(F, PhantomData<&'a DynamicLibrary>);
impl<F> std::ops::Deref for Symbol<'_, F> {
    type Target = F;
    fn deref(&self) -> &F {
        &self.0
    }
}

fn loader_error() -> io::Error {
    // SAFETY: copy the thread-local diagnostic before another loader operation.
    unsafe {
        let p = libc::dlerror();
        if p.is_null() {
            io::Error::other("null loader result")
        } else {
            io::Error::other(CStr::from_ptr(p).to_string_lossy().into_owned())
        }
    }
}
impl DynamicLibrary {
    /// # Safety
    /// The library and its dependencies must have safe initialization and
    /// termination routines, including when unloaded on a different thread.
    pub unsafe fn open(path: &str) -> io::Result<Self> {
        let path = CString::new(path)?;
        // SAFETY: validated path and caller guarantees safe loader side effects.
        let handle = unsafe { libc::dlopen(path.as_ptr(), libc::RTLD_LAZY | libc::RTLD_LOCAL) };
        NonNull::new(handle).map(Self).ok_or_else(loader_error)
    }
    /// # Safety
    /// F must be the exact function pointer type of the export. Any copied
    /// pointer must remain unused after the library is dropped.
    pub unsafe fn symbol<F: Copy>(&self, name: &str) -> io::Result<Symbol<'_, F>> {
        let name = CString::new(name)?;
        if size_of::<F>() != size_of::<*mut c_void>() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "symbol type size does not match pointer size",
            ));
        }
        // SAFETY: clear any stale thread-local error before dlsym per POSIX;
        // self keeps the library open and name is NUL terminated.
        let ptr = unsafe {
            let _ = libc::dlerror();
            libc::dlsym(self.0.as_ptr(), name.as_ptr())
        };
        if ptr.is_null() {
            return Err(loader_error());
        }
        // SAFETY: caller guarantees the POSIX function pointer signature and size matches.
        Ok(Symbol(
            unsafe { std::mem::transmute_copy(&ptr) },
            PhantomData,
        ))
    }
}
impl Drop for DynamicLibrary {
    fn drop(&mut self) {
        // SAFETY: balance exactly one successful dlopen.
        unsafe {
            libc::dlclose(self.0.as_ptr());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn missing_file() {
        // SAFETY: nonexistent path cannot run initialization code.
        assert!(unsafe { DynamicLibrary::open("/dev/null/wc-missing") }.is_err());
    }
    #[test]
    fn rejects_nul() {
        // SAFETY: invalid path is rejected before loading.
        assert!(unsafe { DynamicLibrary::open("a\0b") }.is_err());
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn lookup() {
        let path = if cfg!(target_os = "macos") {
            "/usr/lib/libSystem.B.dylib"
        } else {
            "libc.so.6"
        };
        type GetPid = unsafe extern "C" fn() -> libc::pid_t;
        // SAFETY: system libc is already loaded, getpid has no arguments,
        // and the other names are invalid or absent.
        unsafe {
            let lib = DynamicLibrary::open(path).unwrap();
            assert!(lib.symbol::<GetPid>("wc_nonexistent_92817").is_err());
            assert!(lib.symbol::<GetPid>("getpid\0").is_err());
            assert_eq!(
                lib.symbol::<u8>("getpid").err().map(|e| e.kind()),
                Some(io::ErrorKind::InvalidInput)
            );
            assert_eq!(
                lib.symbol::<GetPid>("getpid").unwrap()() as u32,
                std::process::id()
            );
        }
    }
}
