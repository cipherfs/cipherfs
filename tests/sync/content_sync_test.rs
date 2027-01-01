//! Content follows the index: a new full device lists everything before
//! its content arrives, then fetches newest first and resumes after an
//! interruption; partial devices evict within their budget and never fetch
//! just to relay; positions tell which versions only one device holds; a
//! snapshot bootstrap equals a full replay.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "support/configured_store.rs"]
mod configured_store;
use configured_store::configure_test_store;

use cipherfs::core::chunking::ChunkingStrategy;
use cipherfs::core::index::{ObjectName, Role};
use cipherfs::core::storage::CiphertextSource;
use cipherfs::core::{ContentFetchOptions, Holder, ImportOutcome, Vault, VaultWriteOptions};
use cipherfs::sync::{
    DirectoryObjectStore, Fetch, ObjectPage, ObjectStore, ObjectStoreError, ObjectStoreLimits,
    ObjectStoreResult, PutResult, SyncReport, VaultSyncEngine, register_store_content_source,
};
use std::io::Read;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

fn directory_store(path: &Path) -> Arc<DirectoryObjectStore> {
    std::fs::create_dir_all(path).unwrap();
    Arc::new(DirectoryObjectStore::open(path, ObjectStoreLimits::default()).unwrap())
}

fn sync(vault: &Vault, store: &dyn ObjectStore) -> SyncReport {
    // These fixtures explicitly wait for a complete published exchange.
    let options = vault.write_options().unwrap();
    let mut publishing = options.clone();
    publishing.publisher.publish_window_ms = 0;
    vault.set_write_options(publishing).unwrap();
    vault.flush_pending_records().unwrap();
    if !store.carries_content() {
        while vault.flush_remote_pack(true).unwrap().is_some() {}
    }
    configure_test_store(&vault, store, false).expect("configure store");
    let report = VaultSyncEngine::new(vault, store).synchronize().unwrap();
    vault.set_write_options(options).unwrap();
    report
}

fn noise(seed: u32, len: usize) -> Vec<u8> {
    let mut state = seed.wrapping_mul(2_654_435_761) | 1;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state as u8
        })
        .collect()
}

fn small_units(vault: &Vault) {
    vault
        .set_write_options(VaultWriteOptions {
            chunking: ChunkingStrategy::Fixed {
                chunk_size_bytes: 64 * 1024,
            },
            ..VaultWriteOptions::default()
        })
        .unwrap();
}

/// Records range reads in order, can refuse pack reads after a budget, and
/// can pretend to be a peer (no content).
struct Recording {
    inner: Arc<DirectoryObjectStore>,
    ranges: Mutex<Vec<(ObjectName, u64)>>,
    pack_reads_left: AtomicU64,
    pack_puts_left: AtomicU64,
    carries_content: bool,
}

impl Recording {
    fn new(inner: Arc<DirectoryObjectStore>) -> Self {
        Self {
            inner,
            ranges: Mutex::new(Vec::new()),
            pack_reads_left: AtomicU64::new(u64::MAX),
            pack_puts_left: AtomicU64::new(u64::MAX),
            carries_content: true,
        }
    }

    fn index_only(inner: Arc<DirectoryObjectStore>) -> Self {
        Self {
            carries_content: false,
            ..Self::new(inner)
        }
    }
}

impl ObjectStore for Recording {
    fn index_container_target_bytes(&self) -> u64 {
        self.inner.index_container_target_bytes()
    }
    fn index_appendable(&self) -> bool {
        self.inner.index_appendable()
    }
    fn append_index(
        &self,
        device: &cipherfs::core::index::DeviceId,
        through_seq: u64,
        return_start: Option<u64>,
        segment: &mut dyn FnMut(u64) -> ObjectStoreResult<Option<Vec<u8>>>,
    ) -> ObjectStoreResult<cipherfs::sync::IndexAppendReport> {
        self.inner
            .append_index(device, through_seq, return_start, segment)
    }
    fn list_index_tails(&self) -> ObjectStoreResult<Vec<cipherfs::sync::IndexTail>> {
        self.inner.list_index_tails()
    }
    fn read_index_tail(&self, tail: &cipherfs::sync::IndexTail) -> ObjectStoreResult<Fetch> {
        self.inner.read_index_tail(tail)
    }
    fn limits(&self) -> ObjectStoreLimits {
        self.inner.limits()
    }
    fn put(&self, name: &ObjectName, payload: &mut dyn Read) -> ObjectStoreResult<PutResult> {
        if matches!(name, ObjectName::Pack { .. }) {
            let left = self.pack_puts_left.load(Ordering::SeqCst);
            if left == 0 {
                return Err(ObjectStoreError::Transport("store went away"));
            }
            self.pack_puts_left.store(left - 1, Ordering::SeqCst);
        }
        self.inner.put(name, payload)
    }
    fn get(&self, name: &ObjectName) -> ObjectStoreResult<Fetch> {
        self.inner.get(name)
    }
    fn get_range(&self, name: &ObjectName, offset: u64, len: u64) -> ObjectStoreResult<Fetch> {
        if matches!(name, ObjectName::Pack { .. }) {
            let left = self.pack_reads_left.load(Ordering::SeqCst);
            if left == 0 {
                return Err(ObjectStoreError::Transport("store went away"));
            }
            self.pack_reads_left.store(left - 1, Ordering::SeqCst);
            self.ranges.lock().unwrap().push((*name, offset));
        }
        self.inner.get_range(name, offset, len)
    }
    fn list(
        &self,
        prefix: &str,
        after: Option<&str>,
        page: usize,
    ) -> ObjectStoreResult<ObjectPage> {
        self.inner.list(prefix, after, page)
    }
    fn delete(&self, name: &ObjectName) -> ObjectStoreResult<()> {
        self.inner.delete(name)
    }
    fn supports_range(&self) -> bool {
        true
    }
    fn carries_content(&self) -> bool {
        self.carries_content
    }
}

/// A content source that counts every request.
struct CountingSource {
    inner: Arc<dyn CiphertextSource>,
    requests: AtomicU64,
}

/// Real ciphertext, with cancellation raised while the first batch is read.
struct CancelSource {
    inner: Arc<dyn CiphertextSource>,
    cancel: Arc<AtomicBool>,
    requests: AtomicU64,
    requested_bytes: AtomicU64,
}

impl CiphertextSource for CancelSource {
    fn fetch_ciphertext(&self, hash: &[u8]) -> cipherfs::core::Result<Option<Vec<u8>>> {
        let result = self.inner.fetch_ciphertext(hash)?;
        self.requests.fetch_add(1, Ordering::SeqCst);
        if let Some(bytes) = &result {
            self.requested_bytes
                .fetch_add(bytes.len() as u64, Ordering::SeqCst);
        }
        self.cancel.store(true, Ordering::Release);
        Ok(result)
    }
}

#[test]
fn a_large_version_obeys_unit_budget_and_cancellation_resumes() {
    let root = tempfile::tempdir().unwrap();
    let a = Vault::create(root.path().join("a"), "password").unwrap();
    small_units(&a);
    let data = noise(81, 12 * 1024 * 1024);
    a.write_file("large", &data).unwrap();
    let store = directory_store(&root.path().join("store"));
    sync(&a, store.as_ref());
    let pending = cipherfs::core::vault::PendingDevice::new("budget-device").unwrap();
    let bundle = a.enroll_device(&pending.request().unwrap()).unwrap();
    let b = pending
        .complete(
            root.path().join("b"),
            "password",
            &bundle,
            cipherfs::core::LogicalArtifactLimits::default(),
        )
        .unwrap();
    sync(&b, store.as_ref());
    let cancel = Arc::new(AtomicBool::new(true));
    let source = Arc::new(CancelSource {
        inner: a.cached_ciphertext_source().unwrap(),
        cancel: cancel.clone(),
        requests: AtomicU64::new(0),
        requested_bytes: AtomicU64::new(0),
    });
    b.set_content_source(source.clone()).unwrap();
    let options = ContentFetchOptions {
        batch_bytes: 128 * 1024,
        cancel: Some(cancel.clone()),
    };
    let before = b.fetch_missing_content_with(&options).unwrap();
    assert!(
        before.missing_units > 0,
        "cancel-before-start must report queued content missing"
    );
    assert!(!before.is_complete());
    assert_eq!(source.requests.load(Ordering::SeqCst), 0);
    cancel.store(false, Ordering::Release);
    let first = b.fetch_missing_content_with(&options).unwrap();
    assert!(
        !first.is_complete(),
        "cancellation inside the first batch must leave later units queued"
    );
    assert_eq!(
        source.requests.load(Ordering::SeqCst),
        2,
        "cancellation takes effect at the batch boundary"
    );
    assert_eq!(first.fetched_units, 2);
    assert!(
        source.requested_bytes.load(Ordering::SeqCst)
            <= options.batch_bytes
                + 64 * 1024
                + u64::from(cipherfs::core::index::PACKED_UNIT_OVERHEAD_BYTES)
    );
    assert!(
        b.list_devices()
            .unwrap()
            .iter()
            .any(|device| device.is_self && device.catching_up)
    );
    for batch_bytes in [0, 1] {
        source.requests.store(0, Ordering::SeqCst);
        source.requested_bytes.store(0, Ordering::SeqCst);
        cancel.store(false, Ordering::Release);
        let report = b
            .fetch_missing_content_with(&ContentFetchOptions {
                batch_bytes,
                cancel: Some(cancel.clone()),
            })
            .unwrap();
        assert_eq!(report.fetched_units, 1);
        assert_eq!(source.requests.load(Ordering::SeqCst), 1);
        assert_eq!(
            source.requested_bytes.load(Ordering::SeqCst),
            64 * 1024 + u64::from(cipherfs::core::index::PACKED_UNIT_OVERHEAD_BYTES)
        );
        assert!(
            !report.is_complete(),
            "an oversized unit must close its own batch"
        );
    }
    b.set_content_source(a.cached_ciphertext_source().unwrap())
        .unwrap();
    let resumed = b.fetch_missing_content().unwrap();
    assert!(resumed.is_complete());
    assert_eq!(b.read_file("large").unwrap(), data);
    assert!(
        !b.list_devices()
            .unwrap()
            .iter()
            .any(|device| device.is_self && device.catching_up)
    );
}

impl CiphertextSource for CountingSource {
    fn fetch_ciphertext(&self, hash: &[u8]) -> cipherfs::core::Result<Option<Vec<u8>>> {
        self.requests.fetch_add(1, Ordering::SeqCst);
        self.inner.fetch_ciphertext(hash)
    }
}

/// Write files a pause apart so their versions have distinct times.
fn write_spaced(vault: &Vault, files: &[(&str, Vec<u8>)]) {
    for (path, data) in files {
        vault.write_file(path, data).unwrap();
        vault.flush_remote_pack(true).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
}

fn all_cached(vault: &Vault, writer: &Vault, path: &str) -> bool {
    writer
        .content_units(path)
        .unwrap()
        .iter()
        .all(|unit| vault.get_cached_ciphertext(unit).unwrap().is_some())
}

fn none_cached(vault: &Vault, writer: &Vault, path: &str) -> bool {
    writer
        .content_units(path)
        .unwrap()
        .iter()
        .all(|unit| vault.get_cached_ciphertext(unit).unwrap().is_none())
}

#[test]
fn a_new_full_device_gets_the_index_first_then_content_newest_first() {
    let root = tempfile::tempdir().unwrap();
    let a = Vault::create(root.path().join("a"), "password").unwrap();
    small_units(&a);
    let paths = ["f0", "f1", "f2", "f3"];
    let files: Vec<(&str, Vec<u8>)> = paths
        .iter()
        .enumerate()
        .map(|(index, path)| (*path, noise(index as u32 + 1, 150_000 + index * 1000)))
        .collect();
    write_spaced(&a, &files);
    let store = directory_store(&root.path().join("store"));
    sync(&a, store.as_ref());

    let b = {
        let pending = cipherfs::core::vault::PendingDevice::new("test-device").unwrap();
        pending
            .request()
            .and_then(|request| (&a).enroll_device(&request))
            .and_then(|bundle| {
                pending.complete(
                    root.path().join("b"),
                    "password",
                    &bundle,
                    cipherfs::core::LogicalArtifactLimits::default(),
                )
            })
    }
    .unwrap();
    assert_eq!(b.role().unwrap(), Role::Full);
    let recording = Arc::new(Recording::new(store.clone()));
    sync(&b, recording.as_ref());
    // The listing shows every file and size before any content arrived.
    let listed = b.list_file_entries("").unwrap();
    assert_eq!(listed.len(), files.len());
    for ((path, data), entry) in files.iter().zip(&listed) {
        assert_eq!(entry.path, *path);
        assert_eq!(entry.size_bytes, data.len() as u64);
        assert!(none_cached(&b, &a, path));
    }
    assert!(recording.ranges.lock().unwrap().is_empty());
    let devices = b.list_devices().unwrap();
    assert!(
        devices
            .iter()
            .any(|device| device.is_self && device.catching_up)
    );

    register_store_content_source(&b, recording.clone()).unwrap();
    let report = b
        .fetch_missing_content_with(&ContentFetchOptions {
            batch_bytes: 1,
            ..ContentFetchOptions::default()
        })
        .unwrap();
    assert_eq!(report.queued_versions, files.len() as u64);
    assert!(report.is_complete());
    // Map each range read to the file whose units it starts at.
    let locator = a.pack_locator_index().unwrap();
    let file_of =
        |pack: &ObjectName, offset: u64| -> &str {
            paths
                .iter()
                .copied()
                .find(|path| {
                    a.content_units(path).unwrap().iter().any(|unit| {
                        locator.locate(unit).unwrap().iter().any(|location| {
                            location.pack == *pack && location.offset_bytes == offset
                        })
                    })
                })
                .unwrap()
        };
    let mut order: Vec<&str> = Vec::new();
    for (pack, offset) in recording.ranges.lock().unwrap().iter() {
        let path = file_of(pack, *offset);
        if order.last() != Some(&path) {
            order.push(path);
        }
    }
    assert_eq!(order, vec!["f3", "f2", "f1", "f0"]);
    for (path, data) in &files {
        assert!(all_cached(&b, &a, path));
        assert_eq!(&b.read_file(path).unwrap(), data);
    }
    let devices = b.list_devices().unwrap();
    assert!(
        devices
            .iter()
            .any(|device| device.is_self && !device.catching_up)
    );
}

#[test]
fn an_interrupted_content_fetch_resumes_after_reopening() {
    let root = tempfile::tempdir().unwrap();
    let a = Vault::create(root.path().join("a"), "password").unwrap();
    small_units(&a);
    let files: Vec<(String, Vec<u8>)> = (0..6)
        .map(|index| (format!("doc-{index}"), noise(index + 20, 100_000)))
        .collect();
    let borrowed: Vec<(&str, Vec<u8>)> = files
        .iter()
        .map(|(path, data)| (path.as_str(), data.clone()))
        .collect();
    write_spaced(&a, &borrowed);
    let store = directory_store(&root.path().join("store"));
    sync(&a, store.as_ref());

    let b_path = root.path().join("b");
    let b = {
        let pending = cipherfs::core::vault::PendingDevice::new("test-device").unwrap();
        pending
            .request()
            .and_then(|request| (&a).enroll_device(&request))
            .and_then(|bundle| {
                pending.complete(
                    &b_path,
                    "password",
                    &bundle,
                    cipherfs::core::LogicalArtifactLimits::default(),
                )
            })
    }
    .unwrap();
    let failing = Arc::new(Recording::new(store.clone()));
    failing.pack_reads_left.store(2, Ordering::SeqCst);
    sync(&b, failing.as_ref());
    register_store_content_source(&b, failing.clone()).unwrap();
    let first = b
        .fetch_missing_content_with(&ContentFetchOptions {
            batch_bytes: 1,
            ..ContentFetchOptions::default()
        })
        .unwrap();
    assert_eq!(first.queued_versions, 6);
    assert!(!first.is_complete());
    assert!(first.fetched_units > 0);
    // The device goes away mid-fetch.
    drop(b);

    let b = Vault::open(&b_path, "password").unwrap();
    register_store_content_source(&b, store.clone()).unwrap();
    let second = b.fetch_missing_content().unwrap();
    assert!(second.is_complete());
    assert!(
        second.queued_versions < 6,
        "already fetched versions are not queued again"
    );
    let counter = Arc::new(CountingSource {
        inner: a.cached_ciphertext_source().unwrap(),
        requests: AtomicU64::new(0),
    });
    b.set_content_source(counter.clone()).unwrap();
    for (path, data) in &files {
        assert!(all_cached(&b, &a, path));
        assert_eq!(&b.read_file(path).unwrap(), data);
    }
    assert_eq!(counter.requests.load(Ordering::SeqCst), 0);
    assert_eq!(b.fetch_missing_content().unwrap().queued_versions, 0);
}

#[test]
fn a_partial_device_evicts_beyond_its_budget_and_a_full_device_never_does() {
    let root = tempfile::tempdir().unwrap();
    let a = Vault::create(root.path().join("a"), "password").unwrap();
    let file = |seed| noise(seed, 200_000);
    write_spaced(
        &a,
        &[
            ("keep/pinned", file(1)),
            ("other/b", file(2)),
            ("other/c", file(3)),
            ("other/d", file(4)),
            ("other/e", file(5)),
        ],
    );
    let store = directory_store(&root.path().join("store"));
    sync(&a, store.as_ref());

    let partial = {
        let pending = cipherfs::core::vault::PendingDevice::new("test-device").unwrap();
        pending
            .request()
            .and_then(|request| (&a).enroll_device(&request))
            .and_then(|bundle| {
                pending.complete(
                    root.path().join("p"),
                    "password",
                    &bundle,
                    cipherfs::core::LogicalArtifactLimits::default(),
                )
            })
    }
    .unwrap();
    partial.set_role(Role::Partial).unwrap();
    let mut policy = partial.local_content_policy().unwrap();
    policy.read_cache_max_bytes = 450_000;
    policy.pin("keep").unwrap();
    partial.set_local_content_policy(&policy).unwrap();
    sync(&partial, store.as_ref());
    register_store_content_source(&partial, store.clone()).unwrap();
    // Content no other holder has yet is never evicted.
    partial
        .write_file("own/unsynced", &file(9)[..10_000])
        .unwrap();
    // A partial device fetches pinned directories only.
    partial.fetch_missing_content().unwrap();
    assert!(all_cached(&partial, &a, "keep/pinned"));
    assert!(none_cached(&partial, &a, "other/b"));
    for path in ["other/b", "other/c", "other/d", "other/e"] {
        partial.read_file(path).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    assert!(partial.cached_content_bytes().unwrap() > 800_000);
    let report = partial.evict_read_cache().unwrap();
    assert!(report.evicted_bytes > 0);
    assert!(report.cached_bytes <= 450_000, "{report:?}");
    assert!(all_cached(&partial, &a, "keep/pinned"));
    assert!(
        all_cached(&partial, &a, "other/e"),
        "most recently read stays"
    );
    assert!(none_cached(&partial, &a, "other/b"));
    assert!(
        partial
            .content_units("own/unsynced")
            .unwrap()
            .iter()
            .all(|unit| partial.get_cached_ciphertext(unit).unwrap().is_some())
    );
    // Evicted content is fetched again when read.
    assert_eq!(partial.read_file("other/b").unwrap(), file(2));

    let full = {
        let pending = cipherfs::core::vault::PendingDevice::new("test-device").unwrap();
        pending
            .request()
            .and_then(|request| (&a).enroll_device(&request))
            .and_then(|bundle| {
                pending.complete(
                    root.path().join("f"),
                    "password",
                    &bundle,
                    cipherfs::core::LogicalArtifactLimits::default(),
                )
            })
    }
    .unwrap();
    let mut policy = full.local_content_policy().unwrap();
    policy.read_cache_max_bytes = 1;
    full.set_local_content_policy(&policy).unwrap();
    sync(&full, store.as_ref());
    register_store_content_source(&full, store.clone()).unwrap();
    full.fetch_missing_content().unwrap();
    assert_eq!(full.cached_content_bytes().unwrap(), 0);
    let report = full.evict_read_cache().unwrap();
    assert_eq!(report.evicted_bytes, 0);
    assert_eq!(full.cached_content_bytes().unwrap(), 0);
    assert!(all_cached(&full, &a, "other/e"));
}

fn relay_index(from: &Vault, to: &Vault) {
    from.flush_pending_records().unwrap();
    let frontier = to
        .local_frontier()
        .unwrap()
        .into_iter()
        .map(|entry| (entry.device, entry.seq))
        .collect::<Vec<_>>();
    for (_, bytes) in from.export_segments_since(&frontier).unwrap() {
        to.import_segment(&bytes).unwrap();
    }
}

async fn idle_content(background: &cipherfs::sync::BackgroundSync) {
    // Allow the initial round to finish before the action under test. With no
    // peers or stores, the service cannot receive an unrelated exchange wake.
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        while background.content_status().is_fetching {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the initial content round did not finish");
    assert!(!background.content_status().is_fetching);
}

async fn wait_until_evicted(vault: &Vault, units: &[[u8; 32]]) {
    wait_for_eviction(|| {
        units
            .iter()
            .any(|unit| vault.get_cached_ciphertext(unit).unwrap().is_some())
    })
    .await;
}

async fn wait_for_eviction(still_cached: impl Fn() -> bool) {
    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        while still_cached() {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("ordinary content activity did not schedule budget eviction");
}

fn budget_fixture(root: &Path) -> (Vault, Arc<Vault>) {
    let full = Vault::create(root.join("full"), "password").unwrap();
    for (path, seed) in [("old", 1), ("recent", 2), ("unread", 3), ("keep/pinned", 4)] {
        full.write_file(path, &noise(seed, 32_000)).unwrap();
        full.flush_remote_pack(true).unwrap();
    }
    let pending = cipherfs::core::vault::PendingDevice::new("partial").unwrap();
    let bundle = full.enroll_device(&pending.request().unwrap()).unwrap();
    let partial = pending
        .complete(
            root.join("partial"),
            "password",
            &bundle,
            cipherfs::core::LogicalArtifactLimits::default(),
        )
        .unwrap();
    partial.set_role(Role::Partial).unwrap();
    full.publish_sync_position().unwrap();
    relay_index(&full, &partial);
    partial
        .add_content_source(full.cached_ciphertext_source().unwrap())
        .unwrap();
    (full, Arc::new(partial))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn background_core_reads_schedule_partial_budget_without_explicit_wake() {
    let root = tempfile::tempdir().unwrap();
    let (full, partial) = budget_fixture(root.path());
    let mut policy = partial.local_content_policy().unwrap();
    policy.read_cache_max_bytes = 40_000;
    partial.set_local_content_policy(&policy).unwrap();
    let background = cipherfs::sync::BackgroundSync::start(
        partial.clone(),
        cipherfs::sync::BackgroundSyncOptions {
            #[cfg(feature = "iroh-p2p")]
            relay: cipherfs::sync::RelayConfig::no_relay(),
            ..Default::default()
        },
        cipherfs::core::LogicalArtifactLimits::default(),
    )
    .await
    .unwrap();
    idle_content(&background).await;
    assert!(none_cached(&partial, &full, "unread"));
    assert_eq!(partial.read_file("old").unwrap(), noise(1, 32_000));
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    assert_eq!(
        partial.read_range("recent", 0, 32_000).unwrap(),
        noise(2, 32_000)
    );
    // Inspect presence without touching the cache order being tested.
    wait_for_eviction(|| partial.is_content_cached("old").unwrap()).await;
    assert!(none_cached(&partial, &full, "old"));
    assert!(all_cached(&partial, &full, "recent"));
    assert!(
        none_cached(&partial, &full, "unread"),
        "a partial read must not prefetch the whole vault"
    );
    background.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cached_reads_reschedule_eviction_after_protection_changes() {
    let root = tempfile::tempdir().unwrap();
    let (full, partial) = budget_fixture(root.path());
    let mut policy = partial.local_content_policy().unwrap();
    policy.read_cache_max_bytes = 1_000_000;
    policy.pin("keep").unwrap();
    partial.set_local_content_policy(&policy).unwrap();
    partial
        .write_file("own/unsynced", b"must stay until confirmed")
        .unwrap();
    partial.read_file("old").unwrap();
    partial.read_file("recent").unwrap();
    let background = cipherfs::sync::BackgroundSync::start(
        partial.clone(),
        cipherfs::sync::BackgroundSyncOptions {
            #[cfg(feature = "iroh-p2p")]
            relay: cipherfs::sync::RelayConfig::no_relay(),
            ..Default::default()
        },
        cipherfs::core::LogicalArtifactLimits::default(),
    )
    .await
    .unwrap();
    idle_content(&background).await;
    policy.read_cache_max_bytes = 70_000;
    partial.set_local_content_policy(&policy).unwrap();
    let requests = Arc::new(CountingSource {
        inner: full.cached_ciphertext_source().unwrap(),
        requests: AtomicU64::new(0),
    });
    partial.set_content_source(requests.clone()).unwrap();
    assert_eq!(partial.read_file("recent").unwrap(), noise(2, 32_000));
    wait_for_eviction(|| partial.is_content_cached("old").unwrap()).await;
    assert!(none_cached(&partial, &full, "old"));
    assert_eq!(
        requests.requests.load(Ordering::SeqCst),
        0,
        "cache-hit reads should schedule eviction without fetching"
    );
    assert!(all_cached(&partial, &full, "recent"));
    assert!(all_cached(&partial, &full, "keep/pinned"));
    assert!(
        partial
            .content_units("own/unsynced")
            .unwrap()
            .iter()
            .all(|unit| partial.get_cached_ciphertext(unit).unwrap().is_some())
    );
    assert!(none_cached(&partial, &full, "unread"));
    background.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_reads_schedule_eviction_of_the_cached_prefix() {
    struct PrefixSource {
        inner: Arc<dyn CiphertextSource>,
        first: [u8; 32],
    }
    impl CiphertextSource for PrefixSource {
        fn fetch_ciphertext(&self, hash: &[u8]) -> cipherfs::core::Result<Option<Vec<u8>>> {
            if hash == self.first {
                self.inner.fetch_ciphertext(hash)
            } else {
                Ok(None)
            }
        }
    }
    let root = tempfile::tempdir().unwrap();
    let full = Vault::create(root.path().join("full"), "password").unwrap();
    small_units(&full);
    let bytes = noise(9, 100_000);
    full.write_file("interrupted", &bytes).unwrap();
    full.flush_remote_pack(true).unwrap();
    let units = full.content_units("interrupted").unwrap();
    assert_eq!(units.len(), 2);
    let pending = cipherfs::core::vault::PendingDevice::new("partial").unwrap();
    let bundle = full.enroll_device(&pending.request().unwrap()).unwrap();
    let partial = Arc::new(
        pending
            .complete(
                root.path().join("partial"),
                "password",
                &bundle,
                cipherfs::core::LogicalArtifactLimits::default(),
            )
            .unwrap(),
    );
    partial.set_role(Role::Partial).unwrap();
    full.publish_sync_position().unwrap();
    relay_index(&full, &partial);
    partial
        .set_content_source(Arc::new(PrefixSource {
            inner: full.cached_ciphertext_source().unwrap(),
            first: units[0],
        }))
        .unwrap();
    let mut policy = partial.local_content_policy().unwrap();
    policy.read_cache_max_bytes = 0;
    partial.set_local_content_policy(&policy).unwrap();
    let background = cipherfs::sync::BackgroundSync::start(
        partial.clone(),
        cipherfs::sync::BackgroundSyncOptions {
            #[cfg(feature = "iroh-p2p")]
            relay: cipherfs::sync::RelayConfig::no_relay(),
            ..Default::default()
        },
        cipherfs::core::LogicalArtifactLimits::default(),
    )
    .await
    .unwrap();
    idle_content(&background).await;
    let mut received = Vec::new();
    assert!(matches!(
        partial.read_to_writer("interrupted", &mut received),
        Err(cipherfs::core::Error::ContentUnavailable)
    ));
    assert_eq!(
        received,
        bytes[..64 * 1024],
        "the failure must occur after a real cached prefix was read"
    );
    wait_until_evicted(&partial, &units[..1]).await;
    assert!(partial.get_cached_ciphertext(&units[1]).unwrap().is_none());
    background.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn core_policy_changes_schedule_eviction_without_reads_or_exchanges() {
    let root = tempfile::tempdir().unwrap();
    let (full, partial) = budget_fixture(root.path());
    let mut policy = partial.local_content_policy().unwrap();
    policy.read_cache_max_bytes = 1_000_000;
    policy.pin("keep").unwrap();
    partial.set_local_content_policy(&policy).unwrap();
    assert_eq!(partial.read_file("old").unwrap(), noise(1, 32_000));
    let background = cipherfs::sync::BackgroundSync::start(
        partial.clone(),
        cipherfs::sync::BackgroundSyncOptions {
            #[cfg(feature = "iroh-p2p")]
            relay: cipherfs::sync::RelayConfig::no_relay(),
            ..Default::default()
        },
        cipherfs::core::LogicalArtifactLimits::default(),
    )
    .await
    .unwrap();
    idle_content(&background).await;
    assert!(all_cached(&partial, &full, "keep/pinned"));
    policy.read_cache_max_bytes = 0;
    partial.set_local_content_policy(&policy).unwrap();
    wait_until_evicted(&partial, &full.content_units("old").unwrap()).await;
    assert!(
        all_cached(&partial, &full, "keep/pinned"),
        "the budget must still honor pins"
    );
    policy.pinned_directories.clear();
    partial.set_local_content_policy(&policy).unwrap();
    wait_until_evicted(&partial, &full.content_units("keep/pinned").unwrap()).await;
    assert!(none_cached(&partial, &full, "unread"));
    background.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn role_changes_preserve_confirmed_volume_content_and_protect_staging() {
    let root = tempfile::tempdir().unwrap();
    let (full, device) = budget_fixture(root.path());
    device.set_role(Role::Full).unwrap();
    let background = cipherfs::sync::BackgroundSync::start(
        device.clone(),
        cipherfs::sync::BackgroundSyncOptions {
            #[cfg(feature = "iroh-p2p")]
            relay: cipherfs::sync::RelayConfig::no_relay(),
            ..Default::default()
        },
        cipherfs::core::LogicalArtifactLimits::default(),
    )
    .await
    .unwrap();
    idle_content(&background).await;
    for path in ["old", "recent", "unread", "keep/pinned"] {
        assert!(all_cached(&device, &full, path));
    }
    let mut policy = device.local_content_policy().unwrap();
    policy.read_cache_max_bytes = 0;
    device.set_local_content_policy(&policy).unwrap();
    idle_content(&background).await;
    for path in ["old", "recent", "unread", "keep/pinned"] {
        assert!(
            all_cached(&device, &full, path),
            "full devices retain confirmed content despite a zero budget"
        );
    }
    device.write_file("unsynced", b"still protected").unwrap();
    device.set_role(Role::Partial).unwrap();
    idle_content(&background).await;
    assert!(all_cached(&device, &full, "old"));
    assert_eq!(device.cached_content_bytes().unwrap(), 0);
    assert!(
        device
            .content_units("unsynced")
            .unwrap()
            .iter()
            .all(|unit| device.get_cached_ciphertext(unit).unwrap().is_some())
    );
    background.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn zero_segment_exchange_evicts_newly_confirmed_content_without_prefetching_unpinned_files() {
    let root = tempfile::tempdir().unwrap();
    let (full, partial) = budget_fixture(root.path());
    let store = directory_store(&root.path().join("store"));
    sync(&full, store.as_ref());
    sync(&partial, store.as_ref());
    let mut policy = partial.local_content_policy().unwrap();
    policy.read_cache_max_bytes = 0;
    partial.set_local_content_policy(&policy).unwrap();
    let background = cipherfs::sync::BackgroundSync::start(
        partial.clone(),
        cipherfs::sync::BackgroundSyncOptions {
            #[cfg(feature = "iroh-p2p")]
            relay: cipherfs::sync::RelayConfig::no_relay(),
            stores: vec![cipherfs::sync::StoreTarget {
                creation_layout: None,
                name: "store".into(),
                store: store.clone(),
            }],
            poll_interval: std::time::Duration::from_secs(60),
            ..Default::default()
        },
        cipherfs::core::LogicalArtifactLimits::default(),
    )
    .await
    .unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        while background.store_status()[0].successful_sync_count == 0 {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    idle_content(&background).await;
    partial
        .write_file("new", b"newly confirmed ciphertext")
        .unwrap();
    let units = partial.content_units("new").unwrap();
    assert!(
        partial
            .only_local_versions()
            .unwrap()
            .contains(&partial.get_file_info("new").unwrap().version)
    );
    // No remote segment is applied: uploading our own content makes it safe
    // to evict, even when the content worker's previous queue was complete.
    assert_eq!(sync(&partial, store.as_ref()).applied_segments, 0);
    background.notify_change();
    wait_until_evicted(&partial, &units).await;
    for path in ["old", "recent", "unread", "keep/pinned"] {
        assert!(none_cached(&partial, &full, path));
    }
    background.shutdown().await.unwrap();
}

#[test]
fn positions_tell_which_versions_only_this_device_holds() {
    let root = tempfile::tempdir().unwrap();
    let a = Vault::create(root.path().join("a"), "password").unwrap();
    let exchange = Arc::new(Recording::index_only(directory_store(
        &root.path().join("exchange"),
    )));
    a.write_file("doc", b"only on a for now").unwrap();
    let version = a.get_file_info("doc").unwrap().version;
    assert_eq!(a.only_local_versions().unwrap(), vec![version]);
    assert_eq!(
        a.version_availability(&version).unwrap(),
        vec![Holder::Device(a.device_id().unwrap())]
    );

    // B learns the index through a store that carries no content and gets
    // the content straight from A.
    let b = {
        let pending = cipherfs::core::vault::PendingDevice::new("test-device").unwrap();
        pending
            .request()
            .and_then(|request| (&a).enroll_device(&request))
            .and_then(|bundle| {
                pending.complete(
                    root.path().join("b"),
                    "password",
                    &bundle,
                    cipherfs::core::LogicalArtifactLimits::default(),
                )
            })
    }
    .unwrap();
    sync(&a, exchange.as_ref());
    sync(&b, exchange.as_ref());
    assert!(!a.only_local_versions().unwrap().is_empty());
    b.add_content_source(a.cached_ciphertext_source().unwrap())
        .unwrap();
    assert!(b.fetch_missing_content().unwrap().is_complete());
    assert!(sync(&b, exchange.as_ref()).position_published);
    sync(&a, exchange.as_ref());
    assert!(a.only_local_versions().unwrap().is_empty());
    let holders = a.version_availability(&version).unwrap();
    assert!(holders.contains(&Holder::Device(a.device_id().unwrap())));
    assert!(holders.contains(&Holder::Device(b.device_id().unwrap())));

    // A full device still catching up counts as partial.
    let c = {
        let pending = cipherfs::core::vault::PendingDevice::new("test-device").unwrap();
        pending
            .request()
            .and_then(|request| (&a).enroll_device(&request))
            .and_then(|bundle| {
                pending.complete(
                    root.path().join("c"),
                    "password",
                    &bundle,
                    cipherfs::core::LogicalArtifactLimits::default(),
                )
            })
    }
    .unwrap();
    sync(&c, exchange.as_ref());
    sync(&a, exchange.as_ref());
    let holders = a.version_availability(&version).unwrap();
    assert!(!holders.contains(&Holder::Device(c.device_id().unwrap())));
    let devices = a.list_devices().unwrap();
    let c_info = devices
        .iter()
        .find(|device| device.device == c.device_id().unwrap())
        .unwrap();
    assert_eq!(c_info.role, Role::Full);
    assert!(c_info.catching_up);
    assert!(c_info.last_sync_ms.is_some());
    assert!(
        !devices
            .iter()
            .find(|device| device.device == b.device_id().unwrap())
            .unwrap()
            .catching_up
    );

    // A content store counts as a holder once its frontier covers a write.
    a.write_file("second", b"stored").unwrap();
    let second = a.get_file_info("second").unwrap().version;
    assert_eq!(a.only_local_versions().unwrap(), vec![second]);
    let store = directory_store(&root.path().join("store"));
    sync(&a, store.as_ref());
    assert!(a.only_local_versions().unwrap().is_empty());
    assert!(
        a.version_availability(&second)
            .unwrap()
            .iter()
            .any(|holder| matches!(holder, Holder::Store(_)))
    );
    // Without new writes, positions settle and nothing is republished.
    for _ in 0..3 {
        for vault in [&a, &b, &c] {
            sync(vault, store.as_ref());
        }
    }
    for vault in [&a, &b, &c] {
        let report = sync(vault, store.as_ref());
        assert!(!report.position_published);
        assert_eq!(report.uploaded_segments, 0);
    }
}

#[test]
fn a_full_device_restores_evicted_content_without_claiming_a_stale_copy() {
    let root = tempfile::tempdir().unwrap();
    let a = Vault::create(root.path().join("a"), "password").unwrap();
    a.write_file("doc", b"historical content").unwrap();
    let historical = a.get_file_info("doc").unwrap().version;
    let historical_units = a.content_units("doc").unwrap();
    a.write_file("doc", b"current content").unwrap();
    let current = a.get_file_info("doc").unwrap().version;
    let exchange = Recording::index_only(directory_store(&root.path().join("exchange")));
    let pending = cipherfs::core::vault::PendingDevice::new("b").unwrap();
    let bundle = a.enroll_device(&pending.request().unwrap()).unwrap();
    let b = pending
        .complete(
            root.path().join("b"),
            "password",
            &bundle,
            cipherfs::core::LogicalArtifactLimits::default(),
        )
        .unwrap();
    b.set_role(Role::Partial).unwrap();
    sync(&a, &exchange);
    sync(&b, &exchange);
    b.add_content_source(a.cached_ciphertext_source().unwrap())
        .unwrap();
    let mut history = Vec::new();
    b.read_version_to_writer(&historical, &mut history).unwrap();
    assert_eq!(history, b"historical content");
    assert_eq!(b.read_file("doc").unwrap(), b"current content");
    sync(&b, &exchange);
    sync(&a, &exchange);
    assert_eq!(a.only_local_versions().unwrap(), vec![historical, current]);
    let mut policy = b.local_content_policy().unwrap();
    policy.read_cache_max_bytes = 0;
    b.set_local_content_policy(&policy).unwrap();
    assert!(b.evict_read_cache().unwrap().evicted_bytes > 0);
    assert!(none_cached(&b, &a, "doc"));
    assert!(
        historical_units
            .iter()
            .all(|unit| b.get_cached_ciphertext(unit).unwrap().is_none())
    );

    // Exchange exactly what B already published, without recomputing its
    // position or fetching content as a side effect of synchronization.
    let relay_b_to_a = || {
        let frontier = a
            .local_frontier()
            .unwrap()
            .into_iter()
            .map(|entry| (entry.device, entry.seq))
            .collect::<Vec<_>>();
        for (_, bytes) in b.export_segments_since(&frontier).unwrap() {
            assert_eq!(a.import_segment(&bytes).unwrap(), ImportOutcome::Imported);
        }
    };
    relay_b_to_a();
    assert!(
        a.list_devices()
            .unwrap()
            .iter()
            .find(|device| device.device == b.device_id().unwrap())
            .unwrap()
            .content_frontier
            .is_empty()
    );
    b.set_role(Role::Full).unwrap();
    relay_b_to_a();
    assert_eq!(a.only_local_versions().unwrap(), vec![historical, current]);
    for version in [historical, current] {
        assert_eq!(
            a.version_availability(&version).unwrap(),
            vec![Holder::Device(a.device_id().unwrap())]
        );
    }
    assert!(
        b.list_devices()
            .unwrap()
            .iter()
            .find(|device| device.is_self)
            .unwrap()
            .catching_up
    );

    // The normal fetch round restores history as well as the current file.
    let report = b.fetch_missing_content().unwrap();
    assert_eq!(report.queued_versions, 2);
    assert_eq!(report.fetched_units, 2);
    assert!(report.is_complete());
    assert!(all_cached(&b, &a, "doc"));
    assert!(
        historical_units
            .iter()
            .all(|unit| b.get_cached_ciphertext(unit).unwrap().is_some())
    );
    sync(&b, &exchange);
    sync(&a, &exchange);
    assert!(a.only_local_versions().unwrap().is_empty());
    assert!(
        !b.list_devices()
            .unwrap()
            .iter()
            .find(|device| device.is_self)
            .unwrap()
            .catching_up
    );
}

#[cfg(feature = "iroh-p2p")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn promotion_to_full_wakes_background_restoration_of_evicted_history() {
    use cipherfs::sync::{BackgroundSyncOptions, RelayConfig, SyncedVault};
    use tokio::time::{Duration, sleep, timeout};

    async fn wait_for_cache(vault: &Vault, units: &[[u8; 32]], cached: bool) {
        timeout(Duration::from_secs(30), async {
            while !units
                .iter()
                .all(|unit| vault.get_cached_ciphertext(unit).unwrap().is_some() == cached)
            {
                sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the background content task did not reach the expected cache state");
    }

    fn relay(from: &Vault, to: &Vault) {
        let frontier = to
            .local_frontier()
            .unwrap()
            .into_iter()
            .map(|entry| (entry.device, entry.seq))
            .collect::<Vec<_>>();
        for (_, bytes) in from.export_segments_since(&frontier).unwrap() {
            assert_eq!(to.import_segment(&bytes).unwrap(), ImportOutcome::Imported);
        }
    }

    let root = tempfile::tempdir().unwrap();
    let a = Vault::create(root.path().join("a"), "password").unwrap();
    a.write_file("doc", b"historical content").unwrap();
    let historical = a.get_file_info("doc").unwrap().version;
    let mut units = a.content_units("doc").unwrap();
    a.write_file("doc", b"current content").unwrap();
    let current = a.get_file_info("doc").unwrap().version;
    units.extend(a.content_units("doc").unwrap());
    let pending = cipherfs::core::vault::PendingDevice::new("b").unwrap();
    let bundle = a.enroll_device(&pending.request().unwrap()).unwrap();
    let b = pending
        .complete(
            root.path().join("b"),
            "password",
            &bundle,
            cipherfs::core::LogicalArtifactLimits::default(),
        )
        .unwrap();
    b.set_role(Role::Partial).unwrap();
    a.flush_remote_pack(true).unwrap();
    a.flush_pending_records().unwrap();
    a.publish_sync_position().unwrap();
    relay(&a, &b);
    b.add_content_source(a.cached_ciphertext_source().unwrap())
        .unwrap();
    b.read_version_to_writer(&historical, &mut std::io::sink())
        .unwrap();
    assert_eq!(b.read_file("doc").unwrap(), b"current content");
    let client = SyncedVault::new(b.clone());
    client
        .enable_sync(BackgroundSyncOptions {
            relay: RelayConfig::no_relay(),
            peers: Vec::new(),
            stores: Vec::new(),
            ..BackgroundSyncOptions::default()
        })
        .await
        .unwrap();
    wait_for_cache(&b, &units, true).await;
    b.publish_sync_position().unwrap();
    b.flush_pending_records().unwrap();
    relay(&b, &a);
    assert_eq!(a.only_local_versions().unwrap(), vec![historical, current]);
    let mut policy = client.local_content_policy().await.unwrap();
    policy.read_cache_max_bytes = 0;
    client.set_local_content_policy(&policy).await.unwrap();
    wait_for_cache(&b, &units, false).await;
    relay(&b, &a);
    assert_eq!(a.only_local_versions().unwrap(), vec![historical, current]);

    // A role change alone wakes the content task: no explicit fetch or read
    // is allowed to refill either the historical or the current version.
    client.set_role(Role::Full).await.unwrap();
    wait_for_cache(&b, &units, true).await;
    let receiver = b.device_id().unwrap();
    timeout(Duration::from_secs(30), async {
        while ![historical, current].iter().all(|version| {
            b.version_durability(version)
                .unwrap()
                .full_devices
                .contains(&receiver)
        }) {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("both versions must reach the Full volumes");
    b.publish_sync_position().unwrap();
    b.flush_pending_records().unwrap();
    relay(&b, &a);
    assert_eq!(
        a.only_local_versions().unwrap(),
        Vec::new(),
        "peer position: {:?}",
        a.list_devices()
            .unwrap()
            .into_iter()
            .find(|member| member.device == receiver)
    );
    client.close().await.unwrap();
}

#[test]
fn a_partial_device_serves_cached_ranges_without_producing_store_packs() {
    let root = tempfile::tempdir().unwrap();
    let a = Vault::create(root.path().join("a"), "password").unwrap();
    a.write_file("on-a", &noise(4, 50_000)).unwrap();
    a.flush_remote_pack(true).unwrap();
    a.flush_pending_records().unwrap();
    let partial = {
        let pending = cipherfs::core::vault::PendingDevice::new("test-device").unwrap();
        pending
            .request()
            .and_then(|request| (&a).enroll_device(&request))
            .and_then(|bundle| {
                pending.complete(
                    root.path().join("p"),
                    "password",
                    &bundle,
                    cipherfs::core::LogicalArtifactLimits::default(),
                )
            })
    }
    .unwrap();
    partial.set_role(Role::Partial).unwrap();
    for (_, bytes) in a.export_segments_since(&[]).unwrap() {
        partial.import_segment(&bytes).unwrap();
    }
    let source = Arc::new(CountingSource {
        inner: a.cached_ciphertext_source().unwrap(),
        requests: AtomicU64::new(0),
    });
    partial.add_content_source(source.clone()).unwrap();
    let store = directory_store(&root.path().join("store"));
    let report = sync(&partial, store.as_ref());
    assert!(report.waiting_for_content_segments >= 1);
    assert_eq!(source.requests.load(Ordering::SeqCst), 0);
    assert_eq!(report.uploaded_packs, 0);
    // After the read, the device can serve the range without fetching it again.
    partial.read_file("on-a").unwrap();
    let requests = source.requests.load(Ordering::SeqCst);
    assert!(all_cached(&partial, &a, "on-a"));
    assert_eq!(source.requests.load(Ordering::SeqCst), requests);
    let report = sync(&partial, store.as_ref());
    assert_eq!(report.uploaded_packs, 0);
    assert!(report.waiting_for_content_segments >= 1);
    sync(&a, store.as_ref());
    assert_eq!(
        sync(&partial, store.as_ref()).waiting_for_content_segments,
        0
    );
}

#[test]
fn a_round_at_its_upload_budget_says_so_until_the_backlog_has_drained() {
    let root = tempfile::tempdir().unwrap();
    let vault = Vault::create(root.path().join("vault"), "pw").unwrap();
    let store = directory_store(&root.path().join("store"));
    // More than one round's 8 MiB local upload budget.
    for n in 0..6 {
        vault
            .write_file(&format!("bulk-{n}"), &noise(n + 1, 3 * 1024 * 1024))
            .unwrap();
    }
    let mut exhausted_rounds = 0;
    loop {
        let report = sync(&vault, store.as_ref());
        if !report.content_budget_exhausted {
            break;
        }
        exhausted_rounds += 1;
        assert!(exhausted_rounds < 16, "the backlog never drained");
    }
    // A background loop starts the next round at once after each of these.
    assert!(exhausted_rounds >= 1);
    let last = sync(&vault, store.as_ref());
    assert!(!last.content_budget_exhausted);
    assert_eq!(last.uploaded_packs, 0);
}

/// Packs in the store, by name.
fn stored_packs(store: &DirectoryObjectStore) -> Vec<ObjectName> {
    let mut packs = Vec::new();
    let mut after: Option<String> = None;
    loop {
        let page = store.list("", after.as_deref(), 1000).unwrap();
        for entry in page.entries {
            if let Some(name) = ObjectName::parse(&entry.name)
                && matches!(name, ObjectName::Pack { .. })
            {
                packs.push(name);
            }
        }
        match page.next_after {
            Some(next) => after = Some(next),
            None => return packs,
        }
    }
}

#[test]
fn a_store_added_to_a_full_without_one_receives_every_pack() {
    let tmp = tempfile::tempdir().unwrap();
    let vault_path = tmp.path().join("full");
    let vault = Vault::create(&vault_path, "pw").unwrap();
    vault.set_role(Role::Full).unwrap();
    let mut packs = Vec::new();
    for index in 0..6 {
        vault
            .write_file(
                &format!("before/{index}"),
                format!("body {index}").as_bytes(),
            )
            .unwrap();
        packs.push(vault.flush_remote_pack(true).unwrap().unwrap().locator.pack);
    }
    // Without a store nothing waits in staging for one.
    assert!(vault.pending_remote_packs(8).unwrap().is_empty());

    // The store is added, then goes away after two packs; the device
    // restarts in the middle of the upload.
    let directory = directory_store(&tmp.path().join("store"));
    let failing = Recording::new(directory.clone());
    configure_test_store(&vault, &failing, false).unwrap();
    failing.pack_puts_left.store(2, Ordering::SeqCst);
    assert!(
        VaultSyncEngine::new(&vault, &failing)
            .synchronize()
            .is_err()
    );
    assert_eq!(stored_packs(&directory).len(), 2);
    vault.close().unwrap();

    let vault = Vault::open(&vault_path, "pw").unwrap();
    for index in 0..3 {
        vault
            .write_file(
                &format!("after/{index}"),
                format!("later {index}").as_bytes(),
            )
            .unwrap();
        packs.push(vault.flush_remote_pack(true).unwrap().unwrap().locator.pack);
    }
    let store = Recording::new(directory.clone());
    let engine = VaultSyncEngine::new(&vault, &store);
    engine.synchronize().unwrap();
    let store_id = engine.store_id().unwrap();
    let stored = stored_packs(&directory);
    for pack in &packs {
        assert!(stored.contains(pack), "pack {pack} was not uploaded");
    }
    assert!(
        vault
            .pending_remote_packs_for_store(store_id, 8)
            .unwrap()
            .is_empty()
    );
    // Every pack is confirmed, so a later round uploads nothing.
    let again = engine.synchronize().unwrap();
    assert_eq!(again.uploaded_packs, 0);
    assert_eq!(stored_packs(&directory).len(), stored.len());
}
