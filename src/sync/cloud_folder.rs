//! Filesystem-provider observations and bounded native reads. A timed-out OS
//! call cannot be cancelled safely; at most eight such workers may exist in
//! this process, across all store instances. Content and metadata each reserve
//! four workers, so provider status probes cannot exhaust content reads.
//! Workers own no vault/DB lease.
use crate::sync::object_store::{
    ObjectStore, ObjectStoreError, ObjectStoreResult, UploadState, UploadTarget,
};
use cipherfs::core::performance::{OperationGuard, OperationMetrics, OperationSnapshot};
#[cfg(test)]
use std::time::Duration;
use std::{
    io,
    path::Path,
    sync::{
        Condvar, Mutex,
        atomic::{AtomicU64, Ordering},
        mpsc,
    },
    time::Instant,
};

pub(in crate::sync) mod read_gate;

/// Process-wide observation of one bounded native worker pool.
#[derive(Debug, Clone, Copy, serde::Serialize)]
pub struct CloudReadPoolSnapshot {
    /// Fixed native capacity; prefetch leaves one slot for foreground work.
    pub worker_limit_count: usize,
    /// Includes workers whose callers already timed out.
    pub active_workers_count: usize,
    /// Null when idle; the admission time of the oldest occupied worker.
    pub oldest_active_worker_age_ms: Option<u64>,
    /// Foreground admission wall time, including capacity waits and failures.
    pub admission: OperationSnapshot,
    /// How many foreground calls encountered occupied capacity at least once.
    pub capacity_wait_count: u64,
    /// Native job lifetime, including jobs outliving a caller and prefetch jobs.
    /// Success means the job exited normally, not that the backend returned data.
    pub worker: OperationSnapshot,
    /// Caller result deadlines exceeded; active workers are not cancelled.
    pub result_timeout_count: u64,
}

/// Native workers remain counted until their jobs exit, even after caller timeout.
#[derive(Debug, Clone, Copy, serde::Serialize)]
pub struct CloudReadDiagnostics {
    pub content: CloudReadPoolSnapshot,
    pub metadata: CloudReadPoolSnapshot,
    /// Request registration time before native admission, including duplicates.
    pub request_wait: OperationSnapshot,
}

/// No Core lock, filesystem operation or provider callback is taken here.
pub fn cloud_read_diagnostics() -> CloudReadDiagnostics {
    CloudReadDiagnostics {
        content: CONTENT_READS.snapshot(),
        metadata: METADATA_READS.snapshot(),
        request_wait: read_gate::request_wait_snapshot(),
    }
}

/// Conservative whole-store barrier: a pending unrelated object can delay an
/// acknowledgement, but can never turn a partial upload into coverage. Listings
/// include only canonical format-1 objects; unrelated transport objects do not block them.
pub fn uploads_confirmed(store: &dyn ObjectStore) -> ObjectStoreResult<bool> {
    store.uploads_confirmed()
}

pub(in crate::sync) fn check_uploads<S: ObjectStore + ?Sized>(
    store: &S,
) -> ObjectStoreResult<bool> {
    if !store.requires_upload_confirmation() {
        return Ok(true);
    }
    if store.upload_state(UploadTarget::Descriptor)? != UploadState::Uploaded {
        return Ok(false);
    }
    let mut after = None;
    loop {
        let page = store.list(
            "",
            after.as_deref(),
            crate::sync::object_store::MAX_LIST_PAGE_ENTRIES,
        )?;
        for entry in page.entries {
            if let Ok(name) = crate::sync::ObjectName::parse_checked(&entry.name) {
                // Audit has its own publication barrier and never contributes content coverage.
                if matches!(name, crate::sync::ObjectName::AuditSegment { .. }) {
                    continue;
                }
                if store.upload_state(UploadTarget::Object(&name))? != UploadState::Uploaded {
                    return Ok(false);
                }
            }
        }
        match page.next_after {
            Some(next) if after.as_ref().is_none_or(|previous| &next > previous) => {
                after = Some(next)
            }
            Some(_) => {
                return Err(ObjectStoreError::Transport(
                    "non-advancing upload confirmation listing",
                ));
            }
            None => return Ok(true),
        }
    }
}

pub(in crate::sync) fn directory_io_error(error: io::Error) -> ObjectStoreError {
    tracing::warn!(
        error_code = "cloud_directory_io_failed",
        io_error_kind = ?error.kind(),
        os_errno = error.raw_os_error(),
        "Directory store filesystem operation failed"
    );
    if cfg!(target_os = "macos")
        && (error.kind() == io::ErrorKind::PermissionDenied || error.raw_os_error() == Some(1))
    {
        authorization_error()
    } else if error.kind() == io::ErrorKind::TimedOut {
        ObjectStoreError::ContentUnavailable
    } else {
        error.into()
    }
}

fn responsible_program() -> String {
    let executable = std::env::current_exe().ok();
    if let Some(path) = &executable {
        for component in path.components() {
            let name = component.as_os_str().to_string_lossy();
            if let Some(app) = name.strip_suffix(".app") {
                return app.to_owned();
            }
        }
        if path.to_string_lossy().contains("/.codex/") {
            return "Codex".into();
        }
    }
    match std::env::var("TERM_PROGRAM").as_deref() {
        Ok("Apple_Terminal") => "Terminal".into(),
        Ok("iTerm.app") => "iTerm".into(),
        Ok("vscode") => "Visual Studio Code".into(),
        _ => executable
            .and_then(|p| {
                p.file_name().map(|s| {
                    let name = s.to_string_lossy();
                    if name.eq_ignore_ascii_case("cipherfs") {
                        "CipherFS".to_owned()
                    } else {
                        name.into_owned()
                    }
                })
            })
            .unwrap_or_else(|| "the application running CipherFS".into()),
    }
}
pub(in crate::sync) fn authorization_error() -> ObjectStoreError {
    ObjectStoreError::AuthorizationRequired {
        program: responsible_program(),
    }
}

#[derive(Clone, Copy, Debug)]
pub(in crate::sync) enum ReadClass {
    Content,
    Metadata,
}

struct ReadPool {
    active: Mutex<Vec<Instant>>,
    changed: Condvar,
    admission: OperationMetrics,
    worker: OperationMetrics,
    capacity_waits: AtomicU64,
    result_timeouts: AtomicU64,
}

impl ReadPool {
    const fn new() -> Self {
        Self {
            active: Mutex::new(Vec::new()),
            changed: Condvar::new(),
            admission: OperationMetrics::new(),
            worker: OperationMetrics::new(),
            capacity_waits: AtomicU64::new(0),
            result_timeouts: AtomicU64::new(0),
        }
    }

    fn snapshot(&self) -> CloudReadPoolSnapshot {
        let active = self
            .active
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        CloudReadPoolSnapshot {
            worker_limit_count: READ_WORKERS_COUNT,
            active_workers_count: active.len(),
            oldest_active_worker_age_ms: oldest_worker_age_ms(&active),
            admission: self.admission.snapshot(),
            capacity_wait_count: self.capacity_waits.load(Ordering::Relaxed),
            worker: self.worker.snapshot(),
            result_timeout_count: self.result_timeouts.load(Ordering::Relaxed),
        }
    }
}

fn oldest_worker_age_ms(active: &[Instant]) -> Option<u64> {
    active
        .iter()
        .min()
        .map(|started| started.elapsed().as_millis() as u64)
}

/// Cloud reads one pool runs at once. File Provider downloads one file at
/// about the same rate however many run, so parallel reads set the cold read
/// rate: on a Mac with Google Drive one file came at about 3.4 MB/s and eight
/// at once at about 29 MB/s.
const READ_WORKERS_COUNT: usize = 8;

static CONTENT_READS: ReadPool = ReadPool::new();
static METADATA_READS: ReadPool = ReadPool::new();

struct ReadPermit(&'static ReadPool, Instant, Option<OperationGuard<'static>>);

#[cfg(test)]
std::thread_local! {
    static TEST_CONTENT_POOL: std::cell::Cell<Option<&'static ReadPool>> = const { std::cell::Cell::new(None) };
}

/// Keep blocking fixtures independent of parallel tests using the global pool.
#[cfg(test)]
pub(in crate::sync) struct TestContentReadPool(ReadPool);

#[cfg(test)]
impl TestContentReadPool {
    pub(in crate::sync) const fn new() -> Self {
        Self(ReadPool::new())
    }

    pub(in crate::sync) fn scope<T>(&'static self, job: impl FnOnce() -> T) -> T {
        struct Restore(Option<&'static ReadPool>);
        impl Drop for Restore {
            fn drop(&mut self) {
                TEST_CONTENT_POOL.with(|pool| pool.set(self.0));
            }
        }
        let _restore = Restore(TEST_CONTENT_POOL.with(|pool| pool.replace(Some(&self.0))));
        job()
    }

    fn snapshot(&self) -> CloudReadPoolSnapshot {
        self.0.snapshot()
    }
}

impl ReadPermit {
    fn acquire(class: ReadClass, deadline: Instant) -> ObjectStoreResult<Self> {
        #[cfg(test)]
        if matches!(class, ReadClass::Content) {
            if let Some(pool) = TEST_CONTENT_POOL.with(std::cell::Cell::get) {
                return Self::acquire_from(pool, class, deadline);
            }
        }
        let pool = match class {
            ReadClass::Content => &CONTENT_READS,
            ReadClass::Metadata => &METADATA_READS,
        };
        Self::acquire_from(pool, class, deadline)
    }

    fn acquire_from(
        pool: &'static ReadPool,
        class: ReadClass,
        deadline: Instant,
    ) -> ObjectStoreResult<Self> {
        let admission = pool.admission.begin();
        let mut active = pool
            .active
            .lock()
            .map_err(|_| ObjectStoreError::ContentUnavailable)?;
        if active.len() >= READ_WORKERS_COUNT {
            pool.capacity_waits.fetch_add(1, Ordering::Relaxed);
        }
        while active.len() >= READ_WORKERS_COUNT {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                tracing::warn!(
                    error_code = "cloud_read_capacity_timeout",
                    read_class = ?class,
                    active_workers_count = active.len(),
                    oldest_active_worker_age_ms = oldest_worker_age_ms(&active).unwrap_or(0),
                    "Cloud read worker capacity remained occupied until the deadline"
                );
                return Err(ObjectStoreError::ContentUnavailable);
            }
            active = pool
                .changed
                .wait_timeout(active, remaining)
                .map_err(|_| ObjectStoreError::ContentUnavailable)?
                .0;
        }
        if Instant::now() >= deadline {
            return Err(ObjectStoreError::ContentUnavailable);
        }
        let started = Instant::now();
        active.push(started);
        admission.finish(true, 0);
        Ok(Self(pool, started, Some(pool.worker.begin())))
    }

    #[cfg(any(target_os = "macos", test))]
    fn try_prefetch(pool: &'static ReadPool) -> Option<Self> {
        let mut active = pool.active.try_lock().ok()?;
        // Preparation must never occupy the last foreground worker. This also
        // bounds abandoned OS materializations without keeping a vault lease.
        if active.len() >= READ_WORKERS_COUNT - 1 {
            return None;
        }
        let started = Instant::now();
        active.push(started);
        Some(Self(pool, started, Some(pool.worker.begin())))
    }
}
impl Drop for ReadPermit {
    fn drop(&mut self) {
        if let Some(worker) = self.2.take() {
            worker.finish(!std::thread::panicking(), 0);
        }
        let mut active = self
            .0
            .active
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        if let Some(index) = active.iter().position(|started| *started == self.1) {
            active.swap_remove(index);
        }
        self.0.changed.notify_one();
    }
}

#[cfg(any(target_os = "macos", test))]
fn spawn_prefetch_in(
    pool: &'static ReadPool,
    job: impl FnOnce() + Send + 'static,
) -> io::Result<bool> {
    let Some(permit) = ReadPermit::try_prefetch(pool) else {
        return Ok(false);
    };
    std::thread::Builder::new()
        .name("cipherfs-cloud-prefetch".into())
        .spawn(move || {
            let _permit = permit;
            job();
        })?;
    Ok(true)
}

#[cfg(target_os = "macos")]
pub(in crate::sync) fn prefetch_read(job: impl FnOnce() + Send + 'static) {
    if let Err(error) = spawn_prefetch_in(&CONTENT_READS, job) {
        tracing::debug!(
            error_code = "cloud_content_prefetch_spawn_failed",
            io_error_kind = ?error.kind(),
            os_errno = error.raw_os_error(),
            "Optional cloud materialization worker was not started"
        );
    }
}

#[cfg(test)]
mod prefetch_tests {
    use super::*;

    #[test]
    fn timed_out_callers_leave_native_jobs_visible_until_exit() {
        static POOL: TestContentReadPool = TestContentReadPool::new();
        let (release, blocked) = mpsc::channel();
        let result = POOL.scope(|| {
            bounded_read(
                ReadClass::Content,
                Instant::now() + Duration::from_millis(30),
                move || {
                    let _ = blocked.recv();
                    Ok(())
                },
            )
        });
        assert!(result.is_err());
        let snapshot = POOL.snapshot();
        assert_eq!(snapshot.result_timeout_count, 1);
        assert_eq!(snapshot.active_workers_count, 1);
        assert_eq!(snapshot.worker.in_flight_count, 1);
        assert_eq!(snapshot.worker.completed_count, 0);
        release.send(()).unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        while POOL.snapshot().active_workers_count != 0 {
            assert!(Instant::now() < deadline);
            std::thread::yield_now();
        }
        assert_eq!(POOL.snapshot().worker.completed_count, 1);
    }

    #[test]
    fn occupied_capacity_wait_and_failed_admission_are_counted() {
        static POOL: ReadPool = ReadPool::new();
        let permits: Vec<_> = (0..READ_WORKERS_COUNT)
            .map(|_| {
                ReadPermit::acquire_from(
                    &POOL,
                    ReadClass::Content,
                    Instant::now() + Duration::from_secs(1),
                )
                .unwrap()
            })
            .collect();
        assert!(
            ReadPermit::acquire_from(
                &POOL,
                ReadClass::Content,
                Instant::now() + Duration::from_millis(20)
            )
            .is_err()
        );
        let snapshot = POOL.snapshot();
        assert_eq!(snapshot.capacity_wait_count, 1);
        assert_eq!(snapshot.admission.failed_count, 1);
        assert_eq!(
            snapshot.admission.succeeded_count,
            READ_WORKERS_COUNT as u64
        );
        assert_eq!(snapshot.active_workers_count, READ_WORKERS_COUNT);
        drop(permits);
        assert_eq!(
            POOL.snapshot().worker.completed_count,
            READ_WORKERS_COUNT as u64
        );
    }

    #[test]
    fn speculative_materialization_never_occupies_the_last_foreground_slot() {
        static POOL: ReadPool = ReadPool::new();
        let release = std::sync::Arc::new((Mutex::new(false), Condvar::new()));
        let (entered, arrivals) = mpsc::channel();
        let (done, finished) = mpsc::channel();
        for _ in 0..READ_WORKERS_COUNT - 1 {
            let release = release.clone();
            let entered = entered.clone();
            let done = done.clone();
            assert!(
                spawn_prefetch_in(&POOL, move || {
                    let _ = entered.send(());
                    let (lock, changed) = &*release;
                    let mut ready = lock.lock().unwrap_or_else(|e| e.into_inner());
                    while !*ready {
                        ready = changed.wait(ready).unwrap_or_else(|e| e.into_inner());
                    }
                    let _ = done.send(());
                })
                .unwrap_or(false)
            );
        }
        for _ in 0..READ_WORKERS_COUNT - 1 {
            assert!(arrivals.recv_timeout(Duration::from_secs(1)).is_ok());
        }
        let extra = spawn_prefetch_in(&POOL, || {}).unwrap_or(true);
        let foreground = ReadPermit::acquire_from(
            &POOL,
            ReadClass::Content,
            Instant::now() + Duration::from_millis(200),
        );
        {
            let (lock, changed) = &*release;
            *lock.lock().unwrap_or_else(|e| e.into_inner()) = true;
            changed.notify_all();
        }
        for _ in 0..READ_WORKERS_COUNT - 1 {
            assert!(finished.recv_timeout(Duration::from_secs(1)).is_ok());
        }
        assert!(
            !extra,
            "Preparation must be skipped rather than consume foreground capacity"
        );
        assert!(
            foreground.is_ok(),
            "A foreground read must proceed while all preparation jobs are blocked"
        );
    }
}

pub(in crate::sync) fn spawn_read(
    class: ReadClass,
    deadline: Instant,
    job: impl FnOnce() + Send + 'static,
) -> ObjectStoreResult<()> {
    let permit = ReadPermit::acquire(class, deadline)?;
    std::thread::Builder::new()
        .name("cipherfs-cloud-read".into())
        .spawn(move || {
            let _permit = permit;
            job();
        })?;
    Ok(())
}
pub(in crate::sync) fn bounded_read<T: Send + 'static>(
    class: ReadClass,
    deadline: Instant,
    job: impl FnOnce() -> ObjectStoreResult<T> + Send + 'static,
) -> ObjectStoreResult<T> {
    let (send, receive) = mpsc::sync_channel(1);
    let started = Instant::now();
    let timeout = deadline.saturating_duration_since(started);
    spawn_read(class, deadline, move || {
        let _ = send.send(job());
    })?;
    receive
        .recv_timeout(deadline.saturating_duration_since(Instant::now()))
        .map_err(|error| {
            if matches!(error, mpsc::RecvTimeoutError::Timeout) {
                record_result_timeout(class);
            }
            let snapshot = match class {
                ReadClass::Content => CONTENT_READS.snapshot(),
                ReadClass::Metadata => METADATA_READS.snapshot(),
            };
            tracing::warn!(
                error_code = "cloud_read_worker_incomplete",
                read_class = ?class,
                receive_status = ?error,
                elapsed_ms = started.elapsed().as_millis() as u64,
                timeout_ms = timeout.as_millis() as u64,
                active_workers_count = snapshot.active_workers_count,
                oldest_active_worker_age_ms = snapshot.oldest_active_worker_age_ms.unwrap_or(0),
                "Cloud read worker did not return a result before the deadline"
            );
            ObjectStoreError::ContentUnavailable
        })?
}

pub(in crate::sync) fn record_result_timeout(class: ReadClass) {
    #[cfg(test)]
    if matches!(class, ReadClass::Content) {
        if let Some(pool) = TEST_CONTENT_POOL.with(std::cell::Cell::get) {
            pool.result_timeouts.fetch_add(1, Ordering::Relaxed);
            return;
        }
    }
    let pool = match class {
        ReadClass::Content => &CONTENT_READS,
        ReadClass::Metadata => &METADATA_READS,
    };
    pool.result_timeouts.fetch_add(1, Ordering::Relaxed);
}

/// Coordinate materialization inside the already bounded worker. Provider
/// callbacks may block, so neither coordination nor the accessor runs on the UI.
#[cfg(target_os = "macos")]
pub(in crate::sync) fn coordinated_read<T>(
    path: &Path,
    cloud_folder: bool,
    job: impl FnOnce(&Path) -> ObjectStoreResult<T>,
) -> ObjectStoreResult<T> {
    if cloud_folder {
        macos::read(path, job)
    } else {
        job(path)
    }
}
#[cfg(not(target_os = "macos"))]
pub(in crate::sync) fn coordinated_read<T>(
    path: &Path,
    _cloud_folder: bool,
    job: impl FnOnce(&Path) -> ObjectStoreResult<T>,
) -> ObjectStoreResult<T> {
    job(path)
}

#[cfg(any(target_os = "macos", test))]
mod release;
#[cfg(target_os = "macos")]
use release::EvictionFailure;

#[cfg(target_os = "macos")]
static RELEASER: release::Releaser = release::Releaser::new(
    &METADATA_READS,
    macos::release,
    macos::is_materialized,
    macos::uploaded,
);

/// A cloud-folder store root was opened: release this device's uploaded
/// objects that the provider still keeps locally.
#[cfg(target_os = "macos")]
pub(in crate::sync) fn release_register_root(root: &Path) {
    RELEASER.register_root(root);
}
#[cfg(not(target_os = "macos"))]
pub(in crate::sync) fn release_register_root(_root: &Path) {}

/// An owner opened a store for `device`; its object directories are its own.
#[cfg(target_os = "macos")]
pub(in crate::sync) fn release_note_own_device(device: &cipherfs::core::DeviceId) {
    RELEASER.note_device(device.to_string());
}
#[cfg(not(target_os = "macos"))]
pub(in crate::sync) fn release_note_own_device(_device: &cipherfs::core::DeviceId) {}

/// The provider confirmed an upload below `root`.
#[cfg(target_os = "macos")]
pub(in crate::sync) fn release_upload_confirmed(root: &Path) {
    RELEASER.upload_confirmed(root);
}
#[cfg(not(target_os = "macos"))]
pub(in crate::sync) fn release_upload_confirmed(_root: &Path) {}

#[cfg(not(target_os = "macos"))]
pub(in crate::sync) fn native_upload_state(_path: &Path) -> ObjectStoreResult<UploadState> {
    Ok(UploadState::Unsupported)
}
#[cfg(not(target_os = "macos"))]
pub(in crate::sync) fn is_cloud_item(_path: &Path) -> bool {
    false
}

#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
mod macos {
    use super::*;
    use objc2::rc::autoreleasepool;
    use objc2_foundation::{
        NSArray, NSFileManager, NSNumber, NSString, NSURL, NSURLIsUbiquitousItemKey,
        NSURLUbiquitousItemIsUploadedKey, NSURLUbiquitousItemIsUploadingKey,
        NSURLUbiquitousItemUploadingErrorKey,
    };

    pub(super) fn read<T>(
        path: &Path,
        job: impl FnOnce(&Path) -> ObjectStoreResult<T>,
    ) -> ObjectStoreResult<T> {
        use objc2_foundation::{NSFileCoordinator, NSFileCoordinatorReadingOptions};
        use std::{cell::RefCell, ptr::NonNull};
        // These are immutable, authenticated objects. A local regular file
        // needs no presenter save or access claim. Recoordinating every range
        // can stall cached content behind unrelated File Provider work.
        // Missing/unknown metadata and actual placeholders retain the
        // coordinated materialization path.
        if is_materialized(path) {
            RELEASER.touch(path, Instant::now());
            return job(path);
        }
        let result = autoreleasepool(|_| {
            let text = path.to_str().ok_or(ObjectStoreError::InvalidConfiguration(
                "cloud folder path must be valid UTF-8",
            ))?;
            let url = NSURL::fileURLWithPath(&NSString::from_str(text));
            let coordinator = NSFileCoordinator::new();
            let job = RefCell::new(Some(job));
            let result = RefCell::new(None);
            let accessor = block2::RcBlock::new(|coordinated_url: NonNull<NSURL>| {
                // Foundation lends a valid URL for this synchronous accessor;
                // the URL and all borrows remain inside the coordinate call.
                let coordinated_url = unsafe { coordinated_url.as_ref() };
                let outcome = match coordinated_url.path() {
                    Some(path) => match job.borrow_mut().take() {
                        Some(job) => job(Path::new(&path.to_string())),
                        None => Err(ObjectStoreError::ContentUnavailable),
                    },
                    None => Err(ObjectStoreError::ContentUnavailable),
                };
                *result.borrow_mut() = Some(outcome);
            });
            let mut error = None;
            coordinator.coordinateReadingItemAtURL_options_error_byAccessor(
                &url,
                // Immutable ciphertext never needs file presenters to save
                // pending edits before every authenticated range read.
                NSFileCoordinatorReadingOptions::WithoutChanges,
                Some(&mut error),
                &accessor,
            );
            drop(accessor);
            if let Some(outcome) = result.into_inner() {
                // Preserve the accessor's concrete POSIX error. A surrounding
                // Cocoa error must not turn a download timeout into TCC denial.
                return outcome;
            }
            match (error, job.into_inner()) {
                (Some(error), Some(job)) => read_failure(&error, path, job),
                _ => Err(ObjectStoreError::ContentUnavailable),
            }
        });
        // Hydrated here, not chosen by the user or provider: a candidate for
        // release once idle, as the bytes now live in CipherFS's own cache.
        if result.is_ok()
            && path.file_name()
                != Some(std::ffi::OsStr::new(
                    crate::sync::object_store::STORE_DESCRIPTOR_NAME,
                ))
            && is_materialized(path)
        {
            RELEASER.hydrated(path.to_path_buf(), Instant::now());
        }
        result
    }

    fn read_failure<T>(
        error: &objc2_foundation::NSError,
        path: &Path,
        job: impl FnOnce(&Path) -> ObjectStoreResult<T>,
    ) -> ObjectStoreResult<T> {
        let domain = error.domain().to_string();
        let code = error.code();
        let error_domain = match domain.as_str() {
            "NSPOSIXErrorDomain" => "NSPOSIXErrorDomain",
            "NSCocoaErrorDomain" => "NSCocoaErrorDomain",
            "NSFileProviderErrorDomain" => "NSFileProviderErrorDomain",
            _ => "other",
        };
        tracing::warn!(
            error_code = "cloud_read_coordination_failed",
            error_domain,
            os_error_code = code,
            "Cloud file coordination failed before invoking the reader"
        );
        if domain == "NSPOSIXErrorDomain" && matches!(code, 1 | 13) {
            return Err(authorization_error());
        }
        if domain == "NSCocoaErrorDomain" && matches!(code, 4 | 257 | 260) {
            // OneDrive also wraps offline materialization failures in Cocoa
            // 257. Only when coordination never ran the accessor, make one
            // bounded POSIX attempt to obtain the real filesystem result.
            // Immutable names and payload verification make this safe without
            // a coordination lease. Confirmed EPERM/EACCES is never retried.
            return job(path);
        }
        Err(ObjectStoreError::ContentUnavailable)
    }

    /// A regular file whose blocks are local, not a dataless placeholder.
    pub(super) fn is_materialized(path: &Path) -> bool {
        use std::os::macos::fs::MetadataExt;
        // SF_DATALESS is the Darwin stat flag for a provider placeholder.
        const SF_DATALESS: u32 = 0x4000_0000;
        std::fs::metadata(path)
            .is_ok_and(|metadata| metadata.is_file() && metadata.st_flags() & SF_DATALESS == 0)
    }

    /// Runs on a release worker after the upload check; returns the size.
    pub(super) fn release(path: &Path) -> Result<u64, EvictionFailure> {
        let size_bytes = std::fs::metadata(path).map_or(0, |metadata| metadata.len());
        evict(path).map(|()| size_bytes)
    }

    pub(super) fn uploaded(path: &Path) -> bool {
        matches!(inspect(path), Ok((true, UploadState::Uploaded)))
    }

    fn evict(path: &Path) -> Result<(), EvictionFailure> {
        autoreleasepool(|_| {
            let Some(text) = path.to_str() else {
                return Err(EvictionFailure {
                    error_domain: "path",
                    os_error_code: 0,
                });
            };
            let url = NSURL::fileURLWithPath(&NSString::from_str(text));
            NSFileManager::defaultManager()
                .evictUbiquitousItemAtURL_error(&url)
                .map_err(|error| EvictionFailure {
                    error_domain: match error.domain().to_string().as_str() {
                        "NSPOSIXErrorDomain" => "NSPOSIXErrorDomain",
                        "NSCocoaErrorDomain" => "NSCocoaErrorDomain",
                        "NSFileProviderErrorDomain" => "NSFileProviderErrorDomain",
                        _ => "other",
                    },
                    os_error_code: error.code(),
                })
        })
    }

    pub(super) fn inspect(path: &Path) -> ObjectStoreResult<(bool, UploadState)> {
        autoreleasepool(|_| {
            let Some(path) = path.to_str() else {
                return Ok((false, UploadState::Unknown));
            };
            let url = NSURL::fileURLWithPath(&NSString::from_str(path));
            // Foundation exports immutable, process-lifetime NSString constants.
            let (ubiquitous, uploaded, uploading, error_key) = unsafe {
                (
                    NSURLIsUbiquitousItemKey,
                    NSURLUbiquitousItemIsUploadedKey,
                    NSURLUbiquitousItemIsUploadingKey,
                    NSURLUbiquitousItemUploadingErrorKey,
                )
            };
            let keys = NSArray::from_slice(&[ubiquitous, uploaded, uploading, error_key]);
            let values = match url.resourceValuesForKeys_error(&keys) {
                Ok(values) => values,
                Err(error) => {
                    // Cocoa 257 can mean an offline provider. Check metadata
                    // without reading content before calling it authorization.
                    if error.domain().to_string() == "NSCocoaErrorDomain" && error.code() == 257 {
                        if let Err(io) = std::fs::metadata(path) {
                            let failure = directory_io_error(io);
                            if matches!(failure, ObjectStoreError::AuthorizationRequired { .. }) {
                                return Err(failure);
                            }
                        }
                    }
                    return Ok((false, UploadState::Unknown));
                }
            };
            let flag = |key| {
                values.objectForKey(key).and_then(|value| {
                    value
                        .downcast_ref::<NSNumber>()
                        .map(|number| number.boolValue())
                })
            };
            let cloud = flag(ubiquitous) == Some(true);
            let state = if cloud
                && flag(uploaded) == Some(true)
                && flag(uploading) == Some(false)
                && values.objectForKey(error_key).is_none()
            {
                UploadState::Uploaded
            } else if cloud && flag(uploading) == Some(true) {
                UploadState::Uploading
            } else {
                UploadState::Unknown
            };
            Ok((cloud, state))
        })
    }

    #[cfg(test)]
    #[allow(clippy::unwrap_used)]
    mod tests {
        use super::*;
        use objc2_foundation::NSError;
        fn error(domain: &str, code: isize) -> objc2::rc::Retained<NSError> {
            // No userInfo values or foreign pointers are supplied.
            unsafe {
                NSError::errorWithDomain_code_userInfo(&NSString::from_str(domain), code, None)
            }
        }
        #[test]
        fn materialized_immutable_content_does_not_wait_for_a_presenter_write_claim() {
            use objc2_foundation::{NSFileCoordinator, NSFileCoordinatorWritingOptions};
            use std::ptr::NonNull;
            let root = tempfile::tempdir().unwrap();
            let path = root.path().join("immutable-pack");
            let payload = b"authenticated immutable ciphertext fixture";
            std::fs::write(&path, payload).unwrap();
            let (entered, entry) = mpsc::channel();
            let (release, released) = mpsc::channel();
            let writer_path = path.clone();
            let presenter = std::thread::spawn(move || {
                autoreleasepool(|_| {
                    let url =
                        NSURL::fileURLWithPath(&NSString::from_str(writer_path.to_str().unwrap()));
                    let coordinator = NSFileCoordinator::new();
                    let accessor = block2::RcBlock::new(|_: NonNull<NSURL>| {
                        entered.send(()).unwrap();
                        // Hold a write claim without changing the immutable body.
                        let _ = released.recv();
                    });
                    let mut error = None;
                    coordinator.coordinateWritingItemAtURL_options_error_byAccessor(
                        &url,
                        NSFileCoordinatorWritingOptions::empty(),
                        Some(&mut error),
                        &accessor,
                    );
                    assert!(error.is_none());
                });
            });
            // Only the precondition waits here: the first coordinated write on a
            // machine can take several seconds to be granted. The writer
            // holds the claim until the read finishes or hits its deadline.
            let claim = entry.recv_timeout(Duration::from_secs(30));
            let result = if claim.is_ok() {
                bounded_read(
                    ReadClass::Content,
                    Instant::now() + Duration::from_secs(5),
                    move || {
                        read(&path, |path| {
                            std::fs::read(path).map_err(ObjectStoreError::from)
                        })
                    },
                )
            } else {
                Err(ObjectStoreError::ContentUnavailable)
            };
            let _ = release.send(());
            presenter.join().unwrap();
            claim.unwrap();
            assert_eq!(result.unwrap(), payload);
        }
        #[test]
        fn cocoa_permission_wrapper_preserves_offline_and_real_denial_results() {
            let wrapped = error("NSCocoaErrorDomain", 257);
            let offline = read_failure(&wrapped, Path::new("unused"), |_| {
                Err::<(), _>(directory_io_error(io::Error::from_raw_os_error(60)))
            });
            assert!(matches!(offline, Err(ObjectStoreError::ContentUnavailable)));
            let denied = read_failure(&wrapped, Path::new("unused"), |_| {
                Err::<(), _>(directory_io_error(io::Error::from_raw_os_error(1)))
            });
            assert!(matches!(
                denied,
                Err(ObjectStoreError::AuthorizationRequired { .. })
            ));
            let denied = error("NSPOSIXErrorDomain", 1);
            let result = read_failure::<()>(&denied, Path::new("unused"), |_| {
                panic!("confirmed authorization denial must not retry")
            });
            assert!(matches!(
                result,
                Err(ObjectStoreError::AuthorizationRequired { .. })
            ));
        }
    }
}
#[cfg(target_os = "macos")]
pub(in crate::sync) fn native_upload_state(path: &Path) -> ObjectStoreResult<UploadState> {
    macos::inspect(path).map(|(_, state)| state)
}
#[cfg(target_os = "macos")]
pub(in crate::sync) fn is_cloud_item(path: &Path) -> bool {
    macos::inspect(path).is_ok_and(|(cloud, _)| cloud)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn busy_content_workers_wait_for_capacity_without_extending_the_deadline() {
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut permits = (0..READ_WORKERS_COUNT)
            .map(|_| ReadPermit::acquire(ReadClass::Content, deadline).unwrap())
            .collect::<Vec<_>>();
        let (entered, entries) = mpsc::channel();
        let worker = std::thread::spawn(move || {
            bounded_read(
                ReadClass::Content,
                Instant::now() + Duration::from_secs(2),
                move || {
                    entered.send(()).unwrap();
                    Ok(7)
                },
            )
        });
        assert!(entries.recv_timeout(Duration::from_millis(30)).is_err());
        drop(permits.pop());
        assert_eq!(worker.join().unwrap().unwrap(), 7);
        drop(permits);

        let permits = (0..READ_WORKERS_COUNT)
            .map(|_| ReadPermit::acquire(ReadClass::Content, deadline).unwrap())
            .collect::<Vec<_>>();
        let started = Instant::now();
        let result: ObjectStoreResult<()> = bounded_read(
            ReadClass::Content,
            Instant::now() + Duration::from_millis(25),
            || panic!("an expired queued read must not submit native I/O"),
        );
        drop(permits);
        assert!(matches!(result, Err(ObjectStoreError::ContentUnavailable)));
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn blocked_native_read_has_deadline_and_bounded_workers() {
        static POOL: TestContentReadPool = TestContentReadPool::new();
        POOL.scope(|| {
            let (release, wait) = mpsc::channel();
            let (entered, arrivals) = mpsc::channel();
            let start = std::time::Instant::now();
            let result = bounded_read(
                ReadClass::Content,
                Instant::now() + Duration::from_millis(25),
                move || {
                    let _ = entered.send(());
                    let _ = wait.recv();
                    Ok(())
                },
            );
            let worker_started = arrivals.recv_timeout(Duration::from_secs(1));
            let snapshot = POOL.snapshot();
            let _ = release.send(());
            assert!(matches!(result, Err(ObjectStoreError::ContentUnavailable)));
            assert!(start.elapsed() < Duration::from_secs(1));
            assert!(worker_started.is_ok());
            assert!(
                snapshot.active_workers_count >= 1,
                "caller timeout must not report a stuck worker as idle"
            );
            assert!(
                snapshot
                    .oldest_active_worker_age_ms
                    .is_some_and(|age| age >= 20)
            );
        });
    }
    #[test]
    fn authorization_error_names_application_and_settings() {
        let message = authorization_error().to_string();
        assert!(message.contains(&responsible_program()));
        assert!(message.contains("System Settings > Privacy & Security > Files and Folders"));
        assert!(message.contains("retry explicitly"));
        if cfg!(target_os = "macos") {
            assert!(matches!(
                directory_io_error(io::Error::from_raw_os_error(1)),
                ObjectStoreError::AuthorizationRequired { .. }
            ));
        }
    }
}
