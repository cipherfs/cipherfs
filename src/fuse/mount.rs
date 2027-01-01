//! Backend selection and owned foreground/background mount lifecycle.
#![allow(unsafe_code)]
use super::EncryptedFuse;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
#[cfg(not(target_os = "macos"))]
use std::sync::Mutex;
use std::thread::JoinHandle;

pub type Result<T> = std::result::Result<T, Error>;
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid mount configuration: {0}")]
    InvalidConfig(String),
    #[error("mount I/O error: {0}")]
    Io(#[from] io::Error),
}

/// macOS defaults to native FUSE-T; other platforms use kernel FUSE.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MountBackend {
    #[default]
    Auto,
    Kernel,
    FuseT,
}

/// Controls this session alone. Repeated shutdown is harmless.
#[derive(Clone)]
pub struct ShutdownHandle {
    shutdown: Arc<dyn Fn() -> io::Result<()> + Send + Sync>,
}
impl ShutdownHandle {
    #[cfg(any(test, not(target_os = "macos"), feature = "fuse-t"))]
    pub(in crate::fuse) fn new(
        shutdown: impl Fn() -> io::Result<()> + Send + Sync + 'static,
    ) -> Self {
        Self {
            shutdown: Arc::new(shutdown),
        }
    }
    pub fn shutdown(&self) -> io::Result<()> {
        (self.shutdown)()
    }
}

/// Dropping the worker requests shutdown and waits for owned mount cleanup.
pub struct BackgroundSession {
    thread: Option<JoinHandle<io::Result<()>>>,
    shutdown: ShutdownHandle,
    /// Watchers hold only a weak reference: it dies with this session.
    #[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
    alive: Arc<()>,
}
impl BackgroundSession {
    /// Inspect completion without reaping or requesting shutdown.
    pub fn is_finished(&self) -> bool {
        self.thread.as_ref().is_none_or(JoinHandle::is_finished)
    }
    #[cfg(any(test, not(target_os = "macos"), feature = "fuse-t"))]
    pub(in crate::fuse) fn new(
        thread: JoinHandle<io::Result<()>>,
        shutdown: ShutdownHandle,
    ) -> Self {
        Self {
            thread: Some(thread),
            shutdown,
            alive: Arc::new(()),
        }
    }
    pub fn shutdown_handle(&self) -> ShutdownHandle {
        self.shutdown.clone()
    }
    #[cfg(any(target_os = "macos", test))]
    fn liveness(&self) -> std::sync::Weak<()> {
        Arc::downgrade(&self.alive)
    }
    /// Wait for exit without requesting shutdown. Worker panics become errors.
    pub fn join(mut self) -> io::Result<()> {
        let thread = self
            .thread
            .take()
            .ok_or_else(|| io::Error::other("session already joined"))?;
        thread
            .join()
            .map_err(|_| io::Error::other("filesystem worker panicked"))?
    }
}
impl Drop for BackgroundSession {
    fn drop(&mut self) {
        if let Some(thread) = self.thread.take() {
            let _ = self.shutdown.shutdown();
            let _ = thread.join();
        }
    }
}

enum SessionKind {
    #[cfg(not(target_os = "macos"))]
    Kernel(
        fuser::Session<super::kernel::KernelFuse>,
        Arc<std::sync::atomic::AtomicBool>,
    ),
    #[cfg(all(target_os = "macos", feature = "fuse-t"))]
    Native(super::native::Session),
}
/// Owned session; it can be started only once.
pub struct MountSession {
    kind: Option<SessionKind>,
    shutdown: ShutdownHandle,
    mount_point: PathBuf,
}
impl MountSession {
    pub fn shutdown_handle(&self) -> ShutdownHandle {
        self.shutdown.clone()
    }
    pub fn run(&mut self) -> io::Result<()> {
        let kind = self
            .kind
            .take()
            .ok_or_else(|| io::Error::other("session already started"))?;
        Self::start(kind, self.shutdown.clone(), &self.mount_point)?.join()
    }
    /// Return only after a mounted, initialized filesystem is ready.
    pub fn spawn(mut self) -> io::Result<BackgroundSession> {
        let kind = self
            .kind
            .take()
            .ok_or_else(|| io::Error::other("session already started"))?;
        Self::start(kind, self.shutdown.clone(), &self.mount_point)
    }
    fn start(
        kind: SessionKind,
        shutdown: ShutdownHandle,
        _path: &Path,
    ) -> io::Result<BackgroundSession> {
        #[cfg(target_os = "macos")]
        {
            let background = start_after_backup_checker_idle(&backup_checker(), || {
                Self::start_backend(kind, shutdown)
            })?;
            let item = _path.to_path_buf();
            guard_mounted_session(
                background,
                verify_time_machine_exclusion(&item),
                BACKUP_RECHECK_INTERVAL,
                move || verify_time_machine_exclusion(&item),
            )
        }
        #[cfg(not(target_os = "macos"))]
        {
            Self::start_backend(kind, shutdown)
        }
    }
    fn start_backend(
        kind: SessionKind,
        _shutdown: ShutdownHandle,
    ) -> io::Result<BackgroundSession> {
        match kind {
            #[cfg(all(target_os = "macos", feature = "fuse-t"))]
            SessionKind::Native(session) => session.spawn(),
            #[cfg(not(target_os = "macos"))]
            SessionKind::Kernel(session, ready) => {
                use std::sync::atomic::{AtomicBool, Ordering};
                use std::time::{Duration, Instant};
                let done = Arc::new(AtomicBool::new(false));
                let worker_done = done.clone();
                let thread = std::thread::Builder::new()
                    .name("cipherfs-fuse".into())
                    .spawn(move || {
                        let result = session.run();
                        worker_done.store(true, Ordering::Release);
                        result
                    })?;
                let background = BackgroundSession::new(thread, _shutdown);
                let deadline = Instant::now() + Duration::from_secs(30);
                loop {
                    if done.load(Ordering::Acquire) {
                        return match background.join() {
                            Err(error) => Err(error),
                            Ok(()) => {
                                Err(io::Error::other("kernel FUSE exited before initialization"))
                            }
                        };
                    }
                    if ready.load(Ordering::Acquire) {
                        return Ok(background);
                    }
                    if Instant::now() >= deadline {
                        drop(background);
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "kernel FUSE did not initialize",
                        ));
                    }
                    std::thread::sleep(Duration::from_millis(25));
                }
            }
        }
    }
}

/// Whole-check budget for one Time Machine exclusion verification.
#[cfg(target_os = "macos")]
const BACKUP_CHECK_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);
/// Budget for one tmutil invocation inside a check.
#[cfg(target_os = "macos")]
const TMUTIL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
/// Pause between background verifications of a mount whose check timed out.
#[cfg(target_os = "macos")]
const BACKUP_RECHECK_INTERVAL: std::time::Duration = std::time::Duration::from_secs(30);
/// How long a killed checker process may take to be reaped before a detached
/// reaper takes it over.
#[cfg(any(target_os = "macos", test))]
const CHECKER_REAP_GRACE: std::time::Duration = std::time::Duration::from_secs(2);
/// Killed checker processes still unreaped (stuck in the kernel). New checker
/// processes are not started beyond this many.
#[cfg(any(target_os = "macos", test))]
const MAX_UNREAPED_CHECKERS: usize = 4;
#[cfg(any(target_os = "macos", test))]
static UNREAPED_CHECKERS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// A timeout or a still-busy checker says nothing about the exclusion itself.
#[cfg(any(target_os = "macos", test))]
fn backup_check_inconclusive(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
    )
}

/// A definite verification failure closes the mount. A check that could not
/// finish in time (the NFS mount can stall xattr queries for a long time while
/// it is busy) keeps the mount up and retries in the background until the
/// exclusion is confirmed, refused, or the session ends.
#[cfg(any(target_os = "macos", test))]
fn guard_mounted_session(
    background: BackgroundSession,
    verified: io::Result<()>,
    interval: std::time::Duration,
    recheck: impl FnMut() -> io::Result<()> + Send + 'static,
) -> io::Result<BackgroundSession> {
    let guard_error = match verified {
        Ok(()) => return Ok(background),
        Err(error) if backup_check_inconclusive(&error) => {
            tracing::warn!(
                error_code = "mount_backup_guard_pending",
                io_error_kind = ?error.kind(),
                "Backup exclusion of the mounted volume is not confirmed yet; the mount stays up and verification continues in the background"
            );
            match spawn_backup_reverifier(
                background.liveness(),
                background.shutdown_handle(),
                interval,
                recheck,
            ) {
                Ok(()) => return Ok(background),
                Err(spawn_error) => io::Error::new(
                    error.kind(),
                    format!("{error}; background verification unavailable: {spawn_error}"),
                ),
            }
        }
        Err(error) => error,
    };
    tracing::warn!(
        error_code = "mount_backup_guard_failed",
        io_error_kind = ?guard_error.kind(),
        "Mounted volume failed backup exclusion verification"
    );
    let stop = background.shutdown_handle().shutdown();
    let joined = background.join();
    Err(io::Error::other(format!(
        "macOS mounted-volume protection failed: {guard_error}; shutdown: {stop:?}; worker exit: {joined:?}"
    )))
}

#[cfg(any(target_os = "macos", test))]
fn spawn_backup_reverifier(
    alive: std::sync::Weak<()>,
    shutdown: ShutdownHandle,
    interval: std::time::Duration,
    mut recheck: impl FnMut() -> io::Result<()> + Send + 'static,
) -> io::Result<()> {
    use std::time::{Duration, Instant};
    std::thread::Builder::new()
        .name("cipherfs-backup-reverify".into())
        .spawn(move || {
            let mut attempt_count: u64 = 0;
            loop {
                let wake = Instant::now() + interval;
                loop {
                    if alive.strong_count() == 0 {
                        return;
                    }
                    let now = Instant::now();
                    if now >= wake {
                        break;
                    }
                    std::thread::sleep((wake - now).min(Duration::from_millis(50)));
                }
                attempt_count += 1;
                match recheck() {
                    Ok(()) => {
                        tracing::info!(
                            event_code = "mount_backup_guard_verified",
                            attempt_count,
                            "Backup exclusion of the mounted volume confirmed"
                        );
                        return;
                    }
                    Err(error) if backup_check_inconclusive(&error) => {
                        tracing::warn!(
                            error_code = "mount_backup_guard_pending",
                            attempt_count,
                            io_error_kind = ?error.kind(),
                            "Backup exclusion of the mounted volume is still not confirmed"
                        );
                    }
                    Err(error) => {
                        if alive.strong_count() == 0 {
                            return;
                        }
                        tracing::warn!(
                            error_code = "mount_backup_guard_failed",
                            attempt_count,
                            io_error_kind = ?error.kind(),
                            "Mounted volume failed backup exclusion verification; unmounting"
                        );
                        if let Err(stop_error) = shutdown.shutdown() {
                            tracing::warn!(
                                error_code = "mount_backup_guard_shutdown_failed",
                                io_error_kind = ?stop_error.kind(),
                                "Could not unmount the unprotected volume"
                            );
                        }
                        return;
                    }
                }
            }
        })?;
    Ok(())
}

/// Builder. macOS uses native FUSE-T; other platforms use kernel FUSE.
pub struct FuseMount {
    fs: EncryptedFuse,
    mount_point: Option<PathBuf>,
    read_only: bool,
    backend: MountBackend,
    #[cfg(not(target_os = "macos"))]
    options: Vec<fuser::MountOption>,
}
impl FuseMount {
    pub fn new(fs: EncryptedFuse) -> Self {
        Self {
            fs,
            mount_point: None,
            read_only: false,
            backend: MountBackend::Auto,
            #[cfg(not(target_os = "macos"))]
            options: Vec::new(),
        }
    }
    pub fn mount_point(mut self, path: impl AsRef<Path>) -> Result<Self> {
        self.mount_point = Some(path.as_ref().to_owned());
        Ok(self)
    }
    pub fn read_only(mut self, read_only: bool) -> Self {
        self.read_only = read_only;
        self
    }
    pub fn backend(mut self, backend: MountBackend) -> Self {
        self.backend = backend;
        self
    }
    /// Kernel options are refused by the native FUSE-T backend.
    #[cfg(not(target_os = "macos"))]
    pub fn option(mut self, option: fuser::MountOption) -> Self {
        self.options.push(option);
        self
    }
    fn prepare_mount_view(&mut self) {
        self.fs.metadata_marker = cfg!(target_os = "macos");
    }

    pub fn mount(mut self) -> Result<MountSession> {
        if self.fs.vault.is_none() {
            return Err(Error::InvalidConfig("an unlocked Vault is required".into()));
        }
        let path = self
            .mount_point
            .as_ref()
            .ok_or_else(|| Error::InvalidConfig("mount point is required".into()))?;
        // A running backup checker may be talking to the previous NFS mount.
        // Refuse before even inspecting that mount point: read_dir on an
        // unresponsive old mount can itself block. A checker holds this gate
        // for at most about one check timeout.
        #[cfg(target_os = "macos")]
        start_after_backup_checker_idle(&backup_checker(), || Ok(()))?;
        #[cfg(all(target_os = "macos", feature = "fuse-t"))]
        super::native::ensure_mount_point_unmounted(path)?;
        if !path.exists() {
            std::fs::create_dir_all(path)?;
        }
        let path = std::fs::canonicalize(path)?;
        #[cfg(all(target_os = "macos", feature = "fuse-t"))]
        super::native::ensure_mount_point_unmounted(&path)?;
        if !path.is_dir() || path.parent().is_none() {
            return Err(Error::InvalidConfig(
                "mount point must be a directory below the filesystem root".into(),
            ));
        }
        let vault_path = {
            let vault = self
                .fs
                .vault()
                .map_err(|error| io::Error::from_raw_os_error(error))?;
            std::fs::canonicalize(vault.info().path)?
        };
        if path.starts_with(&vault_path) || vault_path.starts_with(&path) {
            return Err(Error::InvalidConfig(
                "mount point and Vault storage must not overlap".into(),
            ));
        }
        if std::fs::read_dir(&path)?.next().transpose()?.is_some() {
            return Err(Error::InvalidConfig("mount point must be empty".into()));
        }
        self.prepare_mount_view();
        let backend = match self.backend {
            MountBackend::Auto if cfg!(all(target_os = "macos", feature = "fuse-t")) => {
                MountBackend::FuseT
            }
            MountBackend::Auto => MountBackend::Kernel,
            backend => backend,
        };
        match backend {
            MountBackend::FuseT => {
                #[cfg(all(target_os = "macos", feature = "fuse-t"))]
                {
                    let session = super::native::Session::new(self.fs, &path, self.read_only)?;
                    let shutdown = session.shutdown_handle();
                    Ok(MountSession {
                        kind: Some(SessionKind::Native(session)),
                        shutdown,
                        mount_point: path,
                    })
                }
                #[cfg(not(all(target_os = "macos", feature = "fuse-t")))]
                Err(Error::InvalidConfig(
                    "native FUSE-T is not enabled for this platform".into(),
                ))
            }
            MountBackend::Kernel => {
                #[cfg(not(target_os = "macos"))]
                {
                    let mut options = self.options;
                    options.retain(|option| {
                        !matches!(option, fuser::MountOption::RO | fuser::MountOption::RW)
                    });
                    options.push(if self.read_only {
                        fuser::MountOption::RO
                    } else {
                        fuser::MountOption::RW
                    });
                    options.push(fuser::MountOption::FSName("cipherfs".into()));
                    let ready = self.fs.mount_ready.clone();
                    let mut config = fuser::Config::default();
                    config.mount_options = options;
                    let mut session = fuser::Session::new(
                        super::kernel::KernelFuse::new(self.fs),
                        &path,
                        &config,
                    )?;
                    let unmounter = Mutex::new(session.unmount_callable());
                    let shutdown = ShutdownHandle::new(move || {
                        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            unmounter
                                .lock()
                                .map_err(|_| io::Error::other("kernel mount lock failed"))?
                                .unmount()
                        }))
                        .map_err(|_| io::Error::other("kernel unmount failed"))?
                    });
                    Ok(MountSession {
                        kind: Some(SessionKind::Kernel(session, ready)),
                        shutdown,
                        mount_point: path,
                    })
                }
                #[cfg(target_os = "macos")]
                Err(Error::InvalidConfig(
                    "kernel FUSE is not available on macOS".into(),
                ))
            }
            MountBackend::Auto => unreachable!(),
        }
    }
}

#[cfg(target_os = "macos")]
fn backup_checker() -> Arc<std::sync::Mutex<()>> {
    static ACTIVE: std::sync::OnceLock<Arc<std::sync::Mutex<()>>> = std::sync::OnceLock::new();
    ACTIVE
        .get_or_init(|| Arc::new(std::sync::Mutex::new(())))
        .clone()
}

#[cfg(any(target_os = "macos", test))]
fn start_after_backup_checker_idle<T>(
    active: &std::sync::Mutex<()>,
    start: impl FnOnce() -> io::Result<T>,
) -> io::Result<T> {
    let guard = active.try_lock().map_err(|_| {
        tracing::warn!(
            error_code = "mount_backup_guard_busy",
            "Previous backup protection check is still active; no new mount started"
        );
        io::Error::new(
            io::ErrorKind::WouldBlock,
            "Previous backup protection check is still active; no new mount started",
        )
    })?;
    // Native sessions already serialize process-wide. Do not hold this gate
    // across startup: the verification worker must acquire it after mounting.
    drop(guard);
    start()
}

#[cfg(target_os = "macos")]
fn native_backup_query_slot() -> Arc<std::sync::atomic::AtomicBool> {
    static BUSY: std::sync::OnceLock<Arc<std::sync::atomic::AtomicBool>> =
        std::sync::OnceLock::new();
    BUSY.get_or_init(Default::default).clone()
}

#[cfg(target_os = "macos")]
fn verify_time_machine_exclusion(path: &Path) -> io::Result<()> {
    let item = path.to_path_buf();
    verify_exclusion_bounded(
        backup_checker(),
        native_backup_query_slot(),
        path,
        BACKUP_CHECK_TIMEOUT,
        |action, path, limit| {
            let mut command = std::process::Command::new("/usr/bin/tmutil");
            command.env("LC_ALL", "C").arg(action).arg(path);
            command_output_with_timeout(command, limit.min(TMUTIL_TIMEOUT))
        },
        move || backup_core_exclude(&item),
    )
}

/// One exclusion check that returns, and releases the checker gate, within
/// about `timeout`. tmutil runs as a child that is killed at the deadline.
/// Backup Core runs in-process and cannot be cancelled once it blocks in
/// getxattr on the NFS mount, so it runs outside the gate, at most one at a
/// time; while an earlier query is still blocked it counts as a timeout.
#[cfg(any(target_os = "macos", test))]
fn verify_exclusion_bounded(
    active: Arc<std::sync::Mutex<()>>,
    native_busy: Arc<std::sync::atomic::AtomicBool>,
    path: &Path,
    timeout: std::time::Duration,
    mut run: impl FnMut(&str, &Path, std::time::Duration) -> io::Result<std::process::Output>
    + Send
    + 'static,
    native: impl FnOnce() -> io::Result<bool> + Send + 'static,
) -> io::Result<()> {
    use std::time::{Duration, Instant};
    let item = path.to_path_buf();
    let deadline = Instant::now() + timeout;
    let remaining = move || {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "Backup exclusion check ran out of time",
            ))
        } else {
            Ok(left)
        }
    };
    // The inner check is itself bounded; the extra margin only covers reaping.
    bounded_backup_check(
        active,
        timeout + CHECKER_REAP_GRACE + Duration::from_secs(1),
        move || {
            verify_backup_with_fallback(
                || {
                    tracing::debug!(target: "cipherfs_fuse::native", phase = "backup_system_check_started", "Native backup protection check");
                    let result = verify_time_machine_exclusion_with(&item, |action, path| {
                        run(action, path, remaining()?)
                    });
                    tracing::debug!(target: "cipherfs_fuse::native", phase = "backup_system_check_completed", verified = result.is_ok(), "Native backup protection check");
                    result
                },
                || bounded_native_query(&native_busy, remaining()?, native),
            )
        },
    )
}

#[cfg(any(target_os = "macos", test))]
fn bounded_native_query(
    busy: &Arc<std::sync::atomic::AtomicBool>,
    wait: std::time::Duration,
    query: impl FnOnce() -> io::Result<bool> + Send + 'static,
) -> io::Result<bool> {
    use std::sync::atomic::Ordering;
    if busy
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "A previous native backup query is still blocked",
        ));
    }
    let (sender, receiver) = std::sync::mpsc::sync_channel(1);
    let flag = busy.clone();
    let spawned = std::thread::Builder::new()
        .name("cipherfs-backup-query".into())
        .spawn(move || {
            let result = query();
            flag.store(false, Ordering::Release);
            let _ = sender.send(result);
        });
    if let Err(error) = spawned {
        busy.store(false, Ordering::Release);
        return Err(error);
    }
    receiver.recv_timeout(wait).map_err(|_| {
        io::Error::new(
            io::ErrorKind::TimedOut,
            "Native backup query did not complete",
        )
    })?
}

#[cfg(any(target_os = "macos", test))]
fn verify_backup_with_fallback(
    system_check: impl FnOnce() -> io::Result<()>,
    native_check: impl FnOnce() -> io::Result<bool>,
) -> io::Result<()> {
    // A system-confirmed exclusion needs no item xattr probe. Such a probe can
    // block on NFS even when the mounted volume is already excluded.
    let system = match system_check() {
        Ok(()) => return Ok(()),
        Err(error) => error,
    };
    match native_check() {
        Ok(true) => Ok(()),
        Ok(false) if backup_check_inconclusive(&system) => Err(io::Error::other(format!(
            "Backup Core reports the mounted volume is not excluded ({system})"
        ))),
        Ok(false) => Err(system),
        // A definite system failure outranks a native query that ran out of time.
        Err(native)
            if backup_check_inconclusive(&native) && !backup_check_inconclusive(&system) =>
        {
            Err(system)
        }
        Err(native) => Err(native),
    }
}

#[cfg(any(target_os = "macos", test))]
fn bounded_backup_check<T: Send + 'static>(
    active: Arc<std::sync::Mutex<()>>,
    timeout: std::time::Duration,
    check: impl FnOnce() -> io::Result<T> + Send + 'static,
) -> io::Result<T> {
    let (sender, receiver) = std::sync::mpsc::sync_channel(1);
    std::thread::Builder::new()
        .name("cipherfs-backup-check".into())
        .spawn(move || {
            let result = match active.try_lock() {
                Ok(_guard) => check(),
                Err(_) => Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "A native backup exclusion checker is still active",
                )),
            };
            let _ = sender.send(result);
        })?;
    receiver.recv_timeout(timeout).map_err(|error| {
        io::Error::new(
            match error {
                std::sync::mpsc::RecvTimeoutError::Timeout => io::ErrorKind::TimedOut,
                std::sync::mpsc::RecvTimeoutError::Disconnected => io::ErrorKind::Other,
            },
            "Native backup exclusion checker did not complete",
        )
    })?
}

#[cfg(target_os = "macos")]
fn backup_core_exclude(path: &Path) -> io::Result<bool> {
    use std::{ffi::c_void, os::unix::ffi::OsStrExt};
    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        fn CFURLCreateFromFileSystemRepresentation(
            allocator: *const c_void,
            bytes: *const u8,
            length: isize,
            is_directory: u8,
        ) -> *const c_void;
        fn CFRelease(value: *const c_void);
    }
    #[link(name = "CoreServices", kind = "framework")]
    unsafe extern "C" {
        fn CSBackupIsItemExcluded(url: *const c_void, by_path: *mut u8) -> u8;
        fn CSBackupSetItemExcluded(url: *const c_void, excluded: u8, by_path: u8) -> i32;
    }
    let bytes = path.as_os_str().as_bytes();
    // The URL owns its bytes and is released on every path below. Both Backup
    // Core functions borrow it synchronously; Boolean is an unsigned byte.
    let url = unsafe {
        CFURLCreateFromFileSystemRepresentation(
            std::ptr::null(),
            bytes.as_ptr(),
            bytes.len() as isize,
            1,
        )
    };
    if url.is_null() {
        return Err(io::Error::other(
            "Cannot construct the mounted-volume backup URL",
        ));
    }
    let excluded = unsafe {
        tracing::debug!(target: "cipherfs_fuse::native", phase = "backup_query_started", "Native backup protection check");
        let initial = CSBackupIsItemExcluded(url, std::ptr::null_mut());
        tracing::debug!(target: "cipherfs_fuse::native", phase = "backup_query_completed", excluded = initial != 0, "Native backup protection check");
        if initial != 0 {
            true
        } else {
            // Item exclusion needs no administrator privileges. Never change
            // the user's location-based exclusion policy.
            tracing::debug!(target: "cipherfs_fuse::native", phase = "backup_set_started", "Native backup protection check");
            let status = CSBackupSetItemExcluded(url, 1, 0);
            tracing::debug!(target: "cipherfs_fuse::native", phase = "backup_set_completed", return_value = status, "Native backup protection check");
            if status == 0 {
                tracing::debug!(target: "cipherfs_fuse::native", phase = "backup_verify_started", "Native backup protection check");
                let verified = CSBackupIsItemExcluded(url, std::ptr::null_mut()) != 0;
                tracing::debug!(target: "cipherfs_fuse::native", phase = "backup_verify_completed", excluded = verified, "Native backup protection check");
                verified
            } else {
                false
            }
        }
    };
    unsafe { CFRelease(url) };
    Ok(excluded)
}

#[cfg(any(target_os = "macos", test))]
fn command_output_with_timeout(
    mut command: std::process::Command,
    timeout: std::time::Duration,
) -> io::Result<std::process::Output> {
    use std::process::Stdio;
    use std::sync::atomic::Ordering;
    if UNREAPED_CHECKERS.load(Ordering::Acquire) >= MAX_UNREAPED_CHECKERS {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "Earlier killed Time Machine checkers have not exited",
        ));
    }
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let deadline = std::time::Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return child.wait_with_output(),
            Ok(None) => {}
            Err(error) => {
                kill_and_reap_checker(child);
                return Err(error);
            }
        }
        if std::time::Instant::now() >= deadline {
            // Kill and reap this checker alone. A timed-out verification never
            // counts as an exclusion.
            kill_and_reap_checker(child);
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "Time Machine checker timed out",
            ));
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

/// SIGKILL and reap within a short grace. A process stuck in an uninterruptible
/// NFS wait cannot die until the kernel lets go; it is then reaped by a
/// detached thread so the caller (and the checker gate) never wait on it.
#[cfg(any(target_os = "macos", test))]
fn kill_and_reap_checker(mut child: std::process::Child) {
    use std::sync::atomic::Ordering;
    let _ = child.kill();
    let deadline = std::time::Instant::now() + CHECKER_REAP_GRACE;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return,
            Ok(None) if std::time::Instant::now() < deadline => {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            _ => break,
        }
    }
    tracing::warn!(
        error_code = "mount_backup_checker_unreaped",
        "Killed Time Machine checker has not exited; reaping it in the background"
    );
    UNREAPED_CHECKERS.fetch_add(1, Ordering::AcqRel);
    let reaper = std::thread::Builder::new()
        .name("cipherfs-checker-reap".into())
        .spawn(move || {
            let _ = child.wait();
            UNREAPED_CHECKERS.fetch_sub(1, Ordering::AcqRel);
        });
    // Without a reaper the zombie stays counted, which only limits new checkers.
    drop(reaper);
}

#[cfg(any(target_os = "macos", test))]
fn verify_time_machine_exclusion_with(
    path: &Path,
    mut run: impl FnMut(&str, &Path) -> io::Result<std::process::Output>,
) -> io::Result<()> {
    fn excluded(output: std::process::Output) -> io::Result<bool> {
        if !output.status.success() {
            return Err(io::Error::other(format!(
                "tmutil isexcluded failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            )));
        }
        let text = String::from_utf8_lossy(&output.stdout);
        match text.split_whitespace().next() {
            Some("[Excluded]") => Ok(true),
            Some("[Included]") => Ok(false),
            _ => Err(io::Error::other(
                "tmutil isexcluded returned an unrecognized status",
            )),
        }
    }
    if excluded(run("isexcluded", path)?)? {
        return Ok(());
    }
    let added = run("addexclusion", path)?;
    if !added.status.success() {
        return Err(io::Error::other(format!(
            "tmutil addexclusion failed: {}",
            String::from_utf8_lossy(&added.stderr).trim()
        )));
    }
    if !excluded(run("isexcluded", path)?)? {
        return Err(io::Error::other(
            "Time Machine still includes the mounted volume after addexclusion",
        ));
    }
    Ok(())
}

/// Unmount an externally recorded CipherFS mount after the caller validates its
/// private owner record. The expected mounted device prevents acting on a
/// replaced/unmounted target. In-process users should use ShutdownHandle.
#[cfg(unix)]
pub fn unmount_owned(path: &Path, expected_device_id: u64) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    let path = std::fs::canonicalize(path)?;
    if path.parent().is_none() || std::fs::metadata(&path)?.dev() != expected_device_id {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "mounted device does not match owner record",
        ));
    }
    #[cfg(target_os = "macos")]
    {
        use std::ffi::CStr;
        use std::os::unix::ffi::OsStrExt;
        let count = unsafe { libc::getfsstat(std::ptr::null_mut(), 0, libc::MNT_NOWAIT) };
        if !(0..=4096).contains(&count) {
            return Err(io::Error::other("cannot inspect mount table"));
        }
        let mut mounts: Vec<libc::statfs> = Vec::with_capacity(count as usize + 1);
        let actual = unsafe {
            libc::getfsstat(
                mounts.as_mut_ptr(),
                (mounts.capacity() * std::mem::size_of::<libc::statfs>()) as i32,
                libc::MNT_NOWAIT,
            )
        };
        if actual < 0 || actual as usize > mounts.capacity() {
            return Err(io::Error::other("cannot inspect mount table"));
        }
        unsafe {
            mounts.set_len(actual as usize);
        }
        let exact = mounts
            .iter()
            .find(|mount| unsafe {
                CStr::from_ptr(mount.f_mntonname.as_ptr()).to_bytes() == path.as_os_str().as_bytes()
            })
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    "owner target is not an exact mount point",
                )
            })?;
        let kind = unsafe { CStr::from_ptr(exact.f_fstypename.as_ptr()) }.to_bytes();
        if kind != b"nfs" && kind != b"osxfuse" && kind != b"macfuse" && kind != b"fuse" {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "owner target has an unexpected filesystem",
            ));
        }
        let status = std::process::Command::new("/sbin/umount")
            .arg(&path)
            .status()?;
        if !status.success() {
            return Err(io::Error::other("owned filesystem unmount failed"));
        }
        Ok(())
    }
    #[cfg(target_os = "linux")]
    {
        use std::io::Read;
        use std::os::unix::ffi::OsStrExt;
        let mut bytes = Vec::new();
        std::fs::File::open("/proc/self/mountinfo")?
            .take(1024 * 1024 + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() > 1024 * 1024 {
            return Err(io::Error::other("mount table exceeds limit"));
        }
        let unescape = |value: &[u8]| -> Vec<u8> {
            let mut output = Vec::new();
            let mut index = 0;
            while index < value.len() {
                if value[index] == b'\\'
                    && index + 3 < value.len()
                    && value[index + 1..index + 4]
                        .iter()
                        .all(|byte| (b'0'..=b'7').contains(byte))
                {
                    output.push(
                        (value[index + 1] - b'0') * 64
                            + (value[index + 2] - b'0') * 8
                            + value[index + 3]
                            - b'0',
                    );
                    index += 4;
                } else {
                    output.push(value[index]);
                    index += 1;
                }
            }
            output
        };
        let exact = bytes.split(|byte| *byte == b'\n').any(|line| {
            let fields: Vec<&[u8]> = line.split(|byte| *byte == b' ').collect();
            let separator = fields.iter().position(|field| *field == b"-");
            fields
                .get(4)
                .is_some_and(|target| unescape(target) == path.as_os_str().as_bytes())
                && separator.is_some_and(|index| {
                    fields
                        .get(index + 1)
                        .is_some_and(|kind| kind.starts_with(b"fuse"))
                        && fields
                            .get(index + 2)
                            .is_some_and(|source| *source == b"cipherfs")
                })
        });
        if !exact {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "owner target is not a CipherFS FUSE mount",
            ));
        }
        let helper = [
            "/usr/bin/fusermount3",
            "/bin/fusermount3",
            "/usr/bin/fusermount",
            "/bin/fusermount",
        ]
        .into_iter()
        .find(|helper| Path::new(helper).is_file())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "FUSE unmount helper is unavailable",
            )
        })?;
        let status = std::process::Command::new(helper)
            .arg("-u")
            .arg("--")
            .arg(&path)
            .status()?;
        if !status.success() {
            return Err(io::Error::other("owned filesystem unmount failed"));
        }
        Ok(())
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "external unmount is unsupported on this platform",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    /// A worker that runs until its shutdown handle is called.
    fn owned_test_session() -> (BackgroundSession, Arc<std::sync::atomic::AtomicBool>) {
        use std::sync::atomic::{AtomicBool, Ordering};
        let exited = Arc::new(AtomicBool::new(false));
        let worker_exited = exited.clone();
        let (stop, receive) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            receive.recv().unwrap();
            worker_exited.store(true, Ordering::Release);
            Ok(())
        });
        let stop = std::sync::Mutex::new(stop);
        let shutdown = ShutdownHandle::new(move || {
            stop.lock()
                .unwrap()
                .send(())
                .map_err(|_| io::Error::other("worker stopped"))
        });
        (BackgroundSession::new(worker, shutdown), exited)
    }

    fn wait_until(what: &str, condition: impl Fn() -> bool) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !condition() {
            assert!(
                std::time::Instant::now() < deadline,
                "timed out waiting: {what}"
            );
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }

    #[test]
    fn failed_macos_protection_stops_and_joins_owned_worker() {
        use std::sync::atomic::Ordering;
        let (background, exited) = owned_test_session();
        let error = guard_mounted_session(
            background,
            Err(io::Error::other("not excluded")),
            std::time::Duration::from_millis(10),
            || panic!("a refused exclusion must not be rechecked"),
        )
        .err()
        .unwrap();
        assert!(error.to_string().contains("not excluded"));
        assert!(exited.load(Ordering::Acquire));
    }

    #[test]
    fn unconfirmed_exclusion_keeps_the_mount_and_confirms_it_in_background() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::Duration;
        let (background, exited) = owned_test_session();
        let attempts = Arc::new(AtomicUsize::new(0));
        let counted = attempts.clone();
        let background = guard_mounted_session(
            background,
            Err(io::Error::new(io::ErrorKind::TimedOut, "checker stalled")),
            Duration::from_millis(10),
            move || match counted.fetch_add(1, Ordering::AcqRel) {
                0 => Err(io::Error::new(io::ErrorKind::TimedOut, "still stalled")),
                _ => Ok(()),
            },
        )
        .unwrap();
        wait_until("second background check", || {
            attempts.load(Ordering::Acquire) >= 2
        });
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(
            attempts.load(Ordering::Acquire),
            2,
            "confirmed: no more checks"
        );
        assert!(!exited.load(Ordering::Acquire), "mount stays up");
        drop(background);
        assert!(exited.load(Ordering::Acquire));
    }

    #[test]
    fn background_refusal_unmounts_an_unconfirmed_volume() {
        use std::sync::atomic::Ordering;
        let (background, exited) = owned_test_session();
        let background = guard_mounted_session(
            background,
            Err(io::Error::new(io::ErrorKind::TimedOut, "checker stalled")),
            std::time::Duration::from_millis(10),
            || Err(io::Error::other("still included after addexclusion")),
        )
        .unwrap();
        wait_until("refused volume unmounted", || {
            exited.load(Ordering::Acquire)
        });
        assert!(background.join().is_ok());
    }

    #[test]
    fn background_checks_end_with_the_session() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::time::Duration;
        let (background, _exited) = owned_test_session();
        let attempts = Arc::new(AtomicUsize::new(0));
        let counted = attempts.clone();
        let background = guard_mounted_session(
            background,
            Err(io::Error::new(io::ErrorKind::TimedOut, "checker stalled")),
            Duration::from_millis(10),
            move || {
                counted.fetch_add(1, Ordering::AcqRel);
                Err(io::Error::new(io::ErrorKind::TimedOut, "still stalled"))
            },
        )
        .unwrap();
        wait_until("background checks running", || {
            attempts.load(Ordering::Acquire) >= 2
        });
        drop(background);
        // One check may already be in flight when the session ends.
        std::thread::sleep(Duration::from_millis(100));
        let settled = attempts.load(Ordering::Acquire);
        std::thread::sleep(Duration::from_millis(200));
        assert_eq!(attempts.load(Ordering::Acquire), settled);
    }

    #[cfg(unix)]
    #[test]
    fn hung_backup_checker_is_killed_and_a_later_mount_is_not_refused() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::sync::{Mutex, mpsc};
        use std::time::{Duration, Instant};
        let directory = tempfile::tempdir().unwrap();
        let pid_path = directory.path().join("tmutil.pid");
        let active = Arc::new(Mutex::new(()));
        let native_busy = Arc::new(AtomicBool::new(false));
        let (release_native, native_blocked) = mpsc::channel::<()>();
        let pids = pid_path.clone();
        let started = Instant::now();
        // tmutil never answers, and the in-process Backup Core query blocks
        // like getxattr on a stalled NFS mount.
        let error = verify_exclusion_bounded(
            active.clone(),
            native_busy.clone(),
            Path::new("/mounted"),
            Duration::from_millis(500),
            move |_, _, limit| {
                let mut command = std::process::Command::new("/bin/sh");
                command
                    .arg("-c")
                    .arg("echo $$ > \"$1\"; exec /bin/sleep 60")
                    .arg("tmutil")
                    .arg(&pids);
                command_output_with_timeout(command, limit.min(Duration::from_millis(150)))
            },
            move || {
                let _ = native_blocked.recv();
                Ok(true)
            },
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(started.elapsed() < Duration::from_secs(3));
        // The checker gate is free again although the native query is stuck.
        assert!(native_busy.load(Ordering::Acquire));
        assert_eq!(
            start_after_backup_checker_idle(&active, || Ok(7)).unwrap(),
            7
        );
        // The hung checker process was killed and reaped.
        let pid: i32 = std::fs::read_to_string(&pid_path)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert_eq!(unsafe { libc::kill(pid, 0) }, -1);
        assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::ESRCH));
        // A later check neither waits for nor duplicates the stuck query.
        let runs = Arc::new(AtomicUsize::new(0));
        let counted = runs.clone();
        let started = Instant::now();
        let error = verify_exclusion_bounded(
            active.clone(),
            native_busy.clone(),
            Path::new("/mounted"),
            Duration::from_millis(300),
            move |_, _, _| {
                counted.fetch_add(1, Ordering::AcqRel);
                Err(io::Error::new(io::ErrorKind::TimedOut, "tmutil stalled"))
            },
            || panic!("a second native query was admitted"),
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(runs.load(Ordering::Acquire), 1);
        assert!(started.elapsed() < Duration::from_secs(2));
        assert!(active.try_lock().is_ok());
        release_native.send(()).unwrap();
        wait_until("native query slot released", || {
            !native_busy.load(Ordering::Acquire)
        });
        // Once the system recovers, the same path confirms the exclusion.
        verify_exclusion_bounded(
            active,
            native_busy,
            Path::new("/mounted"),
            Duration::from_secs(5),
            |_, _, _| {
                use std::os::unix::process::ExitStatusExt;
                Ok(std::process::Output {
                    status: std::process::ExitStatus::from_raw(0),
                    stdout: b"[Excluded] /mounted\n".to_vec(),
                    stderr: Vec::new(),
                })
            },
            || panic!("a confirmed system exclusion needs no native query"),
        )
        .unwrap();
    }
    #[cfg(unix)]
    #[test]
    fn time_machine_checker_timeout_kills_and_reaps_its_process() {
        use std::time::{Duration, Instant};
        let directory = tempfile::tempdir().unwrap();
        let pid_path = directory.path().join("checker.pid");
        let mut command = std::process::Command::new("/bin/sh");
        command
            .arg("-c")
            .arg("echo $$ > \"$1\"; exec /bin/sleep 60")
            .arg("checker")
            .arg(&pid_path);
        let started = Instant::now();
        let error = command_output_with_timeout(command, Duration::from_millis(200)).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(started.elapsed() < Duration::from_secs(2));
        let pid: i32 = std::fs::read_to_string(pid_path)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert_eq!(unsafe { libc::kill(pid, 0) }, -1);
        assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::ESRCH));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn backup_core_confirms_item_exclusion_without_tmutil() {
        let directory = tempfile::tempdir().unwrap();
        assert!(backup_core_exclude(directory.path()).unwrap());
        assert!(backup_core_exclude(directory.path()).unwrap());
        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 0);
    }

    #[test]
    fn native_backup_timeout_does_not_admit_another_blocked_checker() {
        use std::sync::{Mutex, mpsc};
        use std::time::{Duration, Instant};
        let active = Arc::new(Mutex::new(()));
        let (release, wait) = mpsc::channel();
        let (entered, received) = mpsc::channel();
        let started = Instant::now();
        let error = bounded_backup_check(active.clone(), Duration::from_millis(100), move || {
            entered.send(()).unwrap();
            wait.recv().unwrap();
            Ok(true)
        })
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(started.elapsed() < Duration::from_secs(2));
        received.recv_timeout(Duration::from_secs(1)).unwrap();
        let error = bounded_backup_check::<bool>(active.clone(), Duration::from_secs(1), || {
            panic!("a second native checker was admitted")
        })
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
        release.send(()).unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        while active.try_lock().is_err() {
            assert!(Instant::now() < deadline);
            std::thread::yield_now();
        }
        assert!(bounded_backup_check(active, Duration::from_secs(1), || Ok(true)).unwrap());
    }

    #[test]
    fn timed_out_backup_checker_prevents_another_mount_from_starting() {
        use std::sync::{Mutex, mpsc};
        use std::time::{Duration, Instant};
        let active = Arc::new(Mutex::new(()));
        let (release, wait) = mpsc::channel();
        let error = bounded_backup_check(active.clone(), Duration::from_millis(100), move || {
            wait.recv().unwrap();
            Ok(())
        })
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        let error = start_after_backup_checker_idle::<()>(&active, || {
            panic!("a blocked checker must prevent native mount/helper startup")
        })
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
        release.send(()).unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        while active.try_lock().is_err() {
            assert!(Instant::now() < deadline);
            std::thread::yield_now();
        }
        assert_eq!(
            start_after_backup_checker_idle(&active, || Ok(42)).unwrap(),
            42
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn busy_backup_checker_rejects_before_mount_point_filesystem_access() {
        let storage = tempfile::tempdir().unwrap();
        let vault = Arc::new(cipherfs::core::Vault::create(storage.path(), "password").unwrap());
        let parent = tempfile::tempdir().unwrap();
        let target = parent.path().join("must-not-be-created");
        let active = backup_checker();
        let guard = active.lock().unwrap();
        let result = FuseMount::new(EncryptedFuse::with_shared_vault(vault))
            .mount_point(&target)
            .unwrap()
            .mount();
        assert!(
            matches!(result, Err(Error::Io(error)) if error.kind() == io::ErrorKind::WouldBlock)
        );
        assert!(!target.exists());
        drop(guard);
    }

    #[test]
    fn confirmed_system_exclusion_never_probes_item_xattrs() {
        verify_backup_with_fallback(|| Ok(()), || panic!("item xattr probe must not run")).unwrap();
    }

    #[test]
    fn unavailable_system_checker_can_use_a_confirmed_native_exclusion() {
        verify_backup_with_fallback(|| Err(io::Error::other("checker failed")), || Ok(true))
            .unwrap();
    }

    #[test]
    fn failed_backup_checkers_keep_the_mount_unverified() {
        let error = verify_backup_with_fallback(
            || {
                Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "not excluded",
                ))
            },
            || Ok(false),
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        // A definite system failure is not softened by a stalled native query.
        let error = verify_backup_with_fallback(
            || Err(io::Error::other("checker failed")),
            || {
                Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "native query stalled",
                ))
            },
        )
        .unwrap_err();
        assert!(!backup_check_inconclusive(&error));
        assert!(error.to_string().contains("checker failed"));
        // A stalled system check with a definite native refusal is definite.
        let error = verify_backup_with_fallback(
            || Err(io::Error::new(io::ErrorKind::TimedOut, "tmutil stalled")),
            || Ok(false),
        )
        .unwrap_err();
        assert!(!backup_check_inconclusive(&error));
        // Only when neither checker could answer is the result inconclusive.
        let error = verify_backup_with_fallback(
            || Err(io::Error::new(io::ErrorKind::TimedOut, "tmutil stalled")),
            || {
                Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "native query stalled",
                ))
            },
        )
        .unwrap_err();
        assert!(backup_check_inconclusive(&error));
    }

    #[cfg(unix)]
    #[test]
    fn time_machine_guard_verifies_exclusion_without_mutating_excluded_volumes() {
        use std::os::unix::process::ExitStatusExt;
        let output = |text: &str| std::process::Output {
            status: std::process::ExitStatus::from_raw(0),
            stdout: text.as_bytes().to_vec(),
            stderr: Vec::new(),
        };
        let mut actions = Vec::new();
        verify_time_machine_exclusion_with(Path::new("/mounted"), |action, _| {
            actions.push(action.to_owned());
            Ok(output("[Excluded] /mounted\n"))
        })
        .unwrap();
        assert_eq!(actions, ["isexcluded"]);
        actions.clear();
        verify_time_machine_exclusion_with(Path::new("/mounted"), |action, _| {
            actions.push(action.to_owned());
            Ok(output(if actions.len() == 1 {
                "[Included] /mounted\n"
            } else if action == "isexcluded" {
                "[Excluded] /mounted\n"
            } else {
                ""
            }))
        })
        .unwrap();
        assert_eq!(actions, ["isexcluded", "addexclusion", "isexcluded"]);
        actions.clear();
        let error = verify_time_machine_exclusion_with(Path::new("/mounted"), |action, _| {
            actions.push(action.to_owned());
            Ok(output(if action == "isexcluded" {
                "[Included] /mounted\n"
            } else {
                ""
            }))
        })
        .unwrap_err();
        assert!(error.to_string().contains("still includes"));
        assert_eq!(actions, ["isexcluded", "addexclusion", "isexcluded"]);
        assert!(
            verify_time_machine_exclusion_with(Path::new("/mounted"), |_, _| Ok(output(
                "excluded but not a tmutil status"
            )))
            .is_err()
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_marker_preserves_real_entries_and_direct_adapter_namespace() {
        use std::ffi::OsStr;
        let storage = tempfile::tempdir().unwrap();
        let vault = Arc::new(cipherfs::core::Vault::create(storage.path(), "password").unwrap());
        let mut direct = EncryptedFuse::with_shared_vault(vault.clone());
        assert_eq!(
            direct.lookup_path("/.metadata_never_index"),
            Err(libc::ENOENT)
        );
        let mut mount = FuseMount::new(EncryptedFuse::with_shared_vault(vault.clone()));
        mount.prepare_mount_view();
        let synthetic = mount.fs.lookup_path("/.metadata_never_index").unwrap();
        let retained_marker = mount.fs.open_inode(synthetic, libc::O_RDONLY).unwrap();
        vault
            .write_file(".metadata_never_index", b"real user marker")
            .unwrap();
        let real = mount.fs.lookup_path("/.metadata_never_index").unwrap();
        assert_ne!(synthetic, real);
        assert_eq!(
            mount.fs.read_inode(real, 0, 100).unwrap(),
            b"real user marker"
        );
        assert!(
            mount
                .fs
                .read_handle(synthetic, retained_marker, 0, 100)
                .unwrap()
                .is_empty()
        );
        assert_eq!(mount.fs.stat_inode(synthetic).unwrap().size, 0);
        mount.fs.release_handle(synthetic, retained_marker).unwrap();
        assert_eq!(mount.fs.write_inode(real, 0, b"REAL").unwrap(), 4);
        mount.fs.unlink_path("/.metadata_never_index").unwrap();
        let restored = mount.fs.lookup_path("/.metadata_never_index").unwrap();
        assert_eq!(mount.fs.stat_inode(restored).unwrap().size, 0);
        vault.create_directory(".metadata_never_index").unwrap();
        let directory = mount.fs.lookup_path("/.metadata_never_index").unwrap();
        assert!(matches!(
            mount.fs.stat_inode(directory).unwrap().kind,
            super::super::FileType::Directory
        ));
        mount.fs.mkdir_path(directory, OsStr::new("child")).unwrap();
        mount.fs.rmdir_path("/.metadata_never_index/child").unwrap();
        mount.fs.rmdir_path("/.metadata_never_index").unwrap();
        let marker = mount.fs.lookup_path("/.metadata_never_index").unwrap();
        assert_eq!(mount.fs.stat_inode(marker).unwrap().perm, 0o400);
    }
    #[cfg(target_os = "macos")]
    #[test]
    fn macos_mounted_marker_is_read_only_and_does_not_enter_core() {
        use std::ffi::OsStr;
        let storage = tempfile::tempdir().unwrap();
        let vault = Arc::new(cipherfs::core::Vault::create(storage.path(), "password").unwrap());
        vault
            .write_file("._ordinary", b"ordinary user content")
            .unwrap();
        let before_bytes = vault.cached_content_bytes().unwrap();
        let before_entries = vault.list("").unwrap().len();
        let mut mount =
            FuseMount::new(EncryptedFuse::with_shared_vault(vault.clone())).read_only(true);
        mount.prepare_mount_view();
        let marker = mount
            .fs
            .lookup_path("/.metadata_never_index")
            .expect("macOS mounted view must expose the missing indexing marker");
        assert!(
            mount
                .fs
                .entries("/")
                .unwrap()
                .iter()
                .any(|entry| entry.mounted_path == "/.metadata_never_index")
        );
        let attr = mount.fs.stat_inode(marker).unwrap();
        assert_eq!(attr.size, 0);
        assert_eq!(attr.perm, 0o400);
        let handle = mount.fs.open_inode(marker, libc::O_RDONLY).unwrap();
        assert!(
            mount
                .fs
                .read_handle(marker, handle, 0, 4096)
                .unwrap()
                .is_empty()
        );
        assert!(
            mount
                .fs
                .read_handle(marker, handle, 100, 4096)
                .unwrap()
                .is_empty()
        );
        mount.fs.flush_handle(marker, handle).unwrap();
        mount.fs.release_handle(marker, handle).unwrap();
        assert_eq!(
            mount.fs.open_inode(marker, libc::O_WRONLY),
            Err(libc::EROFS)
        );
        assert_eq!(
            mount.fs.unlink_path("/.metadata_never_index"),
            Err(libc::EROFS)
        );
        assert_eq!(
            mount
                .fs
                .rename_path("/.metadata_never_index", "/renamed", true),
            Err(libc::EROFS)
        );
        assert_eq!(
            mount
                .fs
                .create_path(1, OsStr::new(".metadata_never_index"), libc::O_WRONLY),
            Err(libc::EROFS)
        );
        assert_eq!(vault.cached_content_bytes().unwrap(), before_bytes);
        assert_eq!(vault.list("").unwrap().len(), before_entries);
        assert!(!vault.exists(".metadata_never_index").unwrap());
        assert_eq!(
            vault.read_file("._ordinary").unwrap(),
            b"ordinary user content"
        );
    }
    #[test]
    fn test_create_mount() {
        let mount = FuseMount::new(EncryptedFuse::new())
            .mount_point("./test-mnt")
            .unwrap();
        assert!(matches!(mount.mount(), Err(Error::InvalidConfig(_))));
    }
    #[test]
    fn test_read_only() {
        let mount = FuseMount::new(EncryptedFuse::new())
            .read_only(true)
            .read_only(false);
        assert!(!mount.read_only);
    }
}

/// Capacity of the file system holding `path`, as the mount reports it to the OS.
pub(in crate::fuse) fn disk_space(
    path: &std::path::Path,
) -> std::result::Result<super::SpaceReport, i32> {
    use std::os::unix::ffi::OsStrExt;
    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes()).map_err(|_| libc::EINVAL)?;
    let mut stats: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c_path.as_ptr(), &mut stats) } != 0 {
        return Err(std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EIO));
    }
    let fragment = if stats.f_frsize > 0 {
        stats.f_frsize
    } else {
        stats.f_bsize
    };
    Ok(super::SpaceReport {
        block_size_bytes: u32::try_from(fragment).unwrap_or(u32::MAX),
        total_blocks: stats.f_blocks as u64,
        free_blocks: stats.f_bfree as u64,
        available_blocks: stats.f_bavail as u64,
        total_inodes: stats.f_files as u64,
        free_inodes: stats.f_ffree as u64,
    })
}
