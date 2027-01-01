//! Owned native session; the allocation outlives the loop and control calls.
#![allow(unsafe_code)]
use super::{Context, EncryptedFuse};
use crate::fuse::mount::{BackgroundSession, ShutdownHandle};
use std::ffi::{CStr, CString, c_char, c_void};
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

unsafe extern "C" {
    fn cipherfs_native_mount_status(path: *const c_char) -> i32;
    fn cipherfs_native_create(
        context: *mut c_void,
        path: *const c_char,
        volume_name: *const c_char,
        readonly: i32,
        error: *mut c_char,
        error_len_bytes: usize,
    ) -> *mut c_void;
    fn cipherfs_native_mount(
        handle: *mut c_void,
        raw_return: *mut i32,
        saved_errno: *mut i32,
    ) -> i32;
    fn cipherfs_native_loop(handle: *mut c_void) -> i32;
    fn cipherfs_native_mounted(handle: *mut c_void) -> i32;
    fn cipherfs_native_stop(handle: *mut c_void);
    fn cipherfs_native_cleanup(handle: *mut c_void);
    fn cipherfs_native_destroy(handle: *mut c_void);
    fn cipherfs_native_error(error: *mut c_char, error_len_bytes: usize);
}

pub(in crate::fuse) fn ensure_mount_point_unmounted(path: &Path) -> io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid mount path"))?;
    let status = unsafe { cipherfs_native_mount_status(path.as_ptr()) };
    match status {
        0 => Ok(()),
        value if value < 0 => Err(io::Error::from_raw_os_error(-value)),
        _ => Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "Mount point already has a mounted filesystem",
        )),
    }
}

#[cfg(test)]
mod preflight_tests {
    #[test]
    fn detects_an_existing_mount_without_reading_its_contents() {
        let error = super::ensure_mount_point_unmounted(std::path::Path::new("/")).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::AlreadyExists);
    }
}

// FUSE-T 1.2.7 has process-global helper/monitor state. Separate processes can
// mount independently; overlapping native sessions in one process are refused.
static ACTIVE: AtomicBool = AtomicBool::new(false);
struct State {
    pointer: usize,
    running: bool,
}
struct Inner {
    // Rust never dereferences this opaque allocation. The mutex serializes
    // control calls; only the loop uses it outside the mutex.
    state: Mutex<State>,
    context: Box<Context>,
    stopped: AtomicBool,
    mounting: AtomicBool,
    finished: AtomicBool,
}
impl Inner {
    fn stop(&self) -> io::Result<()> {
        self.stopped.store(true, Ordering::SeqCst);
        // mount has no safe concurrent-cancellation API. The phase is set
        // before checking stopped, so a cancellation cannot be lost in the
        // transition from Created to Mounting. Running controls serialize with
        // readiness/cleanup; they must not be silently skipped on contention.
        if self.mounting.load(Ordering::SeqCst) {
            return Ok(());
        }
        let state = self
            .state
            .lock()
            .map_err(|_| io::Error::other("native session lock failed"))?;
        if state.running {
            // libfuse's control operation wakes its Darwin socket reader.
            unsafe {
                cipherfs_native_stop(state.pointer as *mut c_void);
            }
        }
        Ok(())
    }
    fn run(self: &Arc<Self>) -> io::Result<()> {
        let pointer = {
            let mut state = self
                .state
                .lock()
                .map_err(|_| io::Error::other("native session lock failed"))?;
            self.mounting.store(true, Ordering::SeqCst);
            if self.stopped.load(Ordering::SeqCst) {
                self.mounting.store(false, Ordering::SeqCst);
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "mount cancelled",
                ));
            }
            let pointer = state.pointer as *mut c_void;
            let mut raw_return = 0;
            let mut saved_errno = 0;
            let result =
                unsafe { cipherfs_native_mount(pointer, &mut raw_return, &mut saved_errno) };
            self.mounting.store(false, Ordering::SeqCst);
            if result < 0 {
                let cause = io::Error::from_raw_os_error(-result);
                return Err(io::Error::new(
                    cause.kind(),
                    format!(
                        "FUSE-T native mount failed (return {raw_return}, errno {saved_errno}): {cause}"
                    ),
                ));
            }
            state.running = true;
            if self.stopped.load(Ordering::Acquire) {
                unsafe {
                    cipherfs_native_stop(pointer);
                }
            }
            pointer
        };
        let result = unsafe { cipherfs_native_loop(pointer) };
        let mut error = [0_i8; 512];
        unsafe {
            cipherfs_native_error(error.as_mut_ptr(), error.len());
        }
        let detail = unsafe { CStr::from_ptr(error.as_ptr()) }
            .to_string_lossy()
            .trim()
            .to_owned();
        {
            let mut state = self
                .state
                .lock()
                .map_err(|_| io::Error::other("native session lock failed"))?;
            // Only the loop owner unmounts and joins its owned helper/monitor.
            unsafe {
                cipherfs_native_cleanup(pointer);
            }
            state.running = false;
        }
        if self.context.callback_failed.load(Ordering::Acquire) {
            Err(io::Error::other("filesystem callback failed"))
        } else if result < 0 && !self.stopped.load(Ordering::Acquire) {
            let cause = io::Error::from_raw_os_error(-result);
            Err(io::Error::new(
                cause.kind(),
                format!(
                    "FUSE-T request loop failed (initialized {}, return {result}): {cause}; {}",
                    self.context.initialized.load(Ordering::Acquire),
                    detail
                ),
            ))
        } else if result > 0 {
            Err(io::Error::other(
                "native filesystem loop terminated by a signal",
            ))
        } else {
            Ok(())
        }
    }
    fn ready(&self) -> io::Result<bool> {
        if !self.context.initialized.load(Ordering::Acquire) {
            return Ok(false);
        }
        let state = self
            .state
            .lock()
            .map_err(|_| io::Error::other("native session lock failed"))?;
        if !state.running {
            return Ok(false);
        }
        let result = unsafe { cipherfs_native_mounted(state.pointer as *mut c_void) };
        if result < 0 {
            let cause = io::Error::from_raw_os_error(-result);
            Err(io::Error::new(
                cause.kind(),
                format!("FUSE-T mount readiness check failed: {cause}"),
            ))
        } else {
            Ok(result == 1)
        }
    }
}
impl Drop for Inner {
    fn drop(&mut self) {
        // Last Arc implies no loop/control access remains. Weak shutdown
        // handles do not keep Vault keys or retained file snapshots alive.
        let state = self
            .state
            .get_mut()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        unsafe {
            cipherfs_native_destroy(state.pointer as *mut c_void);
        }
        ACTIVE.store(false, Ordering::Release);
    }
}
pub(in crate::fuse) struct Session {
    inner: Arc<Inner>,
}
impl Session {
    pub(in crate::fuse) fn new(
        filesystem: EncryptedFuse,
        path: &Path,
        readonly: bool,
    ) -> io::Result<Self> {
        use std::os::unix::ffi::OsStrExt;
        // Finder shows the volume by this name; the mount point's own name tells
        // the user which vault it is.
        let volume_name = CString::new(
            path.file_name()
                .map(|name| name.as_bytes().to_vec())
                .unwrap_or_default(),
        )
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid mount path"))?;
        let path = CString::new(path.as_os_str().as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid mount path"))?;
        if ACTIVE
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "FUSE-T permits one native session per process",
            ));
        }
        let mut context = Box::new(Context::new(filesystem, readonly));
        let mut error = [0_i8; 512];
        let pointer = unsafe {
            cipherfs_native_create(
                (&mut *context as *mut Context).cast(),
                path.as_ptr(),
                volume_name.as_ptr(),
                i32::from(readonly),
                error.as_mut_ptr(),
                error.len(),
            )
        };
        if pointer.is_null() {
            ACTIVE.store(false, Ordering::Release);
            let message = unsafe { CStr::from_ptr(error.as_ptr()) }.to_string_lossy();
            return Err(io::Error::other(if message.is_empty() {
                "failed to create FUSE-T session".to_owned()
            } else {
                message.into_owned()
            }));
        }
        Ok(Self {
            inner: Arc::new(Inner {
                state: Mutex::new(State {
                    pointer: pointer as usize,
                    running: false,
                }),
                context,
                stopped: AtomicBool::new(false),
                mounting: AtomicBool::new(false),
                finished: AtomicBool::new(false),
            }),
        })
    }
    pub(in crate::fuse) fn shutdown_handle(&self) -> ShutdownHandle {
        let inner = Arc::downgrade(&self.inner);
        ShutdownHandle::new(move || inner.upgrade().map_or(Ok(()), |inner| inner.stop()))
    }
    pub(in crate::fuse) fn spawn(self) -> io::Result<BackgroundSession> {
        let shutdown = self.shutdown_handle();
        let inner = self.inner.clone();
        let thread = thread::Builder::new()
            .name("cipherfs-fuse-t".into())
            .spawn(move || {
                let result = inner.run();
                inner.finished.store(true, Ordering::Release);
                result
            })?;
        let background = BackgroundSession::new(thread, shutdown);
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            if self.inner.finished.load(Ordering::Acquire) {
                return match background.join() {
                    Err(error) => Err(error),
                    Ok(()) => Err(io::Error::other("FUSE-T exited before mounting")),
                };
            }
            match self.inner.ready() {
                Ok(true) if !self.inner.finished.load(Ordering::Acquire) => return Ok(background),
                Err(error) => {
                    drop(background);
                    return Err(error);
                }
                _ => {}
            }
            if Instant::now() >= deadline {
                drop(background);
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "FUSE-T did not mount within 30 seconds",
                ));
            }
            thread::sleep(Duration::from_millis(25));
        }
    }
}
