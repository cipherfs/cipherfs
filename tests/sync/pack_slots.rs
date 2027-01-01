//! Real store exchanges with independent metadata and content progress.

#[path = "support/configured_store.rs"]
mod configured_store;
use configured_store::configure_test_store;

use cipherfs::core::index::ObjectName;
use cipherfs::core::{Clock, Vault};
use cipherfs::sync::{
    DirectoryObjectStore, Fetch, ObjectPage, ObjectStore, ObjectStoreError, ObjectStoreLimits,
    ObjectStoreResult, PutResult, VaultSyncEngine, register_store_content_source,
};
use std::io::Read;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicU64, Ordering},
};

type TestResult = Result<(), Box<dyn std::error::Error>>;
struct ClockMs(AtomicU64);
impl Clock for ClockMs {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

fn store(root: &std::path::Path) -> Result<Arc<DirectoryObjectStore>, Box<dyn std::error::Error>> {
    std::fs::create_dir(root)?;
    Ok(Arc::new(DirectoryObjectStore::open(
        root,
        ObjectStoreLimits::default(),
    )?))
}
// A store that cannot be configured fails the test that builds the engine.
#[allow(clippy::expect_used)]
fn engine<'a>(vault: &'a Vault, store: &'a dyn ObjectStore) -> VaultSyncEngine<'a> {
    configure_test_store(vault, store, false).expect("configure store");
    VaultSyncEngine::new(vault, store)
}

#[test]
fn cross_round_tail_offers_metadata_before_content_and_seals_when_confirmation_waits() -> TestResult
{
    let root = tempfile::tempdir()?;
    let clock = Arc::new(ClockMs(AtomicU64::new(100)));
    let source = Vault::create_with_clock(root.path().join("source"), "password", clock.clone())?;
    let pending = cipherfs::core::vault::PendingDevice::new("cross-round-peer")?;
    let enrollment = source.enroll_device(&pending.request()?)?;
    let peer = pending.complete(
        root.path().join("peer"),
        "password",
        &enrollment,
        cipherfs::core::LogicalArtifactLimits::default(),
    )?;
    let store = store(&root.path().join("store"))?;
    register_store_content_source(&peer, store.clone())?;
    source.write_file("first", b"first cross-round content")?;
    source.flush_pending_records()?;
    let first = engine(&source, store.as_ref())
        .with_remote_pack_barrier(false)
        .synchronize()?;
    assert!(first.uploaded_segments > 0);
    assert_eq!(first.uploaded_packs, 0);
    assert!(first.waiting_for_content_segments > 0);
    assert!(store.list("p/", None, 100)?.entries.is_empty());
    assert!(store.list("u/", None, 100)?.entries.is_empty());
    assert_eq!(source.only_local_versions()?.len(), 1);
    engine(&peer, store.as_ref()).synchronize()?;
    assert!(peer.exists("first")?);
    assert!(peer.read_file("first").is_err());
    source.write_file("second", b"second cross-round content")?;
    source.flush_pending_records()?;
    // Confirmation waits for the first tail, so the previous round sealed it:
    // this round uploads it at once, long before its idle bound.
    let second = engine(&source, store.as_ref())
        .with_remote_pack_barrier(false)
        .synchronize()?;
    assert_eq!(second.uploaded_packs, 1);
    assert_eq!(second.waiting_for_content_segments, 1);
    assert_eq!(source.pending_remote_packs(1)?.len(), 1);
    let flushed = engine(&source, store.as_ref())
        .with_remote_pack_barrier(false)
        .synchronize()?;
    assert_eq!(flushed.uploaded_packs, 1);
    assert_eq!(flushed.waiting_for_content_segments, 0);
    assert!(source.pending_remote_packs(1)?.is_empty());
    let mut slots = Vec::new();
    for entry in store.list("p/", None, 100)?.entries {
        let id = ObjectName::parse_checked(&entry.name)?
            .pack_id()
            .ok_or("pack identity missing")?;
        assert_eq!(id.owner(), source.device_id()?);
        slots.push(id.slot());
    }
    slots.sort_unstable();
    assert_eq!(slots, [1, 2]);
    assert!(store.list("u/", None, 100)?.entries.is_empty());
    assert!(source.only_local_versions()?.is_empty());
    engine(&peer, store.as_ref()).synchronize()?;
    peer.fetch_missing_content()?;
    assert_eq!(peer.read_file("first")?, b"first cross-round content");
    assert_eq!(peer.read_file("second")?, b"second cross-round content");
    source.fsck(true)?;
    peer.fsck(true)?;
    Ok(())
}

struct FailOnePack {
    inner: Arc<DirectoryObjectStore>,
    fail: AtomicBool,
    attempts: Mutex<Vec<(ObjectName, Vec<u8>)>>,
}
impl ObjectStore for FailOnePack {
    fn limits(&self) -> ObjectStoreLimits {
        self.inner.limits()
    }
    fn put(&self, name: &ObjectName, payload: &mut dyn Read) -> ObjectStoreResult<PutResult> {
        if matches!(name, ObjectName::Pack { .. }) {
            let mut bytes = Vec::new();
            payload.read_to_end(&mut bytes)?;
            self.attempts
                .lock()
                .map_err(|_| ObjectStoreError::Transport("test state poisoned"))?
                .push((*name, bytes.clone()));
            if self.fail.swap(false, Ordering::SeqCst) {
                return Err(ObjectStoreError::Transport(
                    "injected pack upload interruption",
                ));
            }
            self.inner.put(name, &mut bytes.as_slice())
        } else {
            self.inner.put(name, payload)
        }
    }
    fn get(&self, name: &ObjectName) -> ObjectStoreResult<Fetch> {
        self.inner.get(name)
    }
    fn list(
        &self,
        prefix: &str,
        after: Option<&str>,
        page_size: usize,
    ) -> ObjectStoreResult<ObjectPage> {
        self.inner.list(prefix, after, page_size)
    }
    fn delete(&self, name: &ObjectName) -> ObjectStoreResult<()> {
        self.inner.delete(name)
    }
    fn read_descriptor(&self) -> ObjectStoreResult<Option<Vec<u8>>> {
        self.inner.read_descriptor()
    }
    fn create_descriptor(&self, bytes: &[u8]) -> ObjectStoreResult<PutResult> {
        self.inner.create_descriptor(bytes)
    }
}

#[test]
fn interrupted_pack_upload_reopens_and_reuses_exact_slot_name_and_bytes() -> TestResult {
    let root = tempfile::tempdir()?;
    let path = root.path().join("source");
    let source = Vault::create(&path, "password")?;
    source.write_file("body", b"durable exact-name remote retry")?;
    let store = FailOnePack {
        inner: store(&root.path().join("store"))?,
        fail: AtomicBool::new(true),
        attempts: Mutex::new(Vec::new()),
    };
    assert!(engine(&source, &store).synchronize().is_err());
    let prepared = source.pending_remote_packs(1)?;
    assert_eq!(prepared.len(), 1);
    assert_eq!(prepared[0].prepared.pack_id.slot(), 1);
    let bytes = source.prepared_remote_pack_bytes(&prepared[0])?;
    assert_eq!(source.only_local_versions()?.len(), 1);
    source.close()?;
    let source = Vault::open(&path, "password")?;
    assert_eq!(source.pending_remote_packs(1)?, prepared);
    assert_eq!(source.prepared_remote_pack_bytes(&prepared[0])?, bytes);
    let mut options = source.write_options()?;
    options.publisher.publish_window_ms = 0;
    source.set_write_options(options)?;
    let report = engine(&source, &store).synchronize()?;
    assert_eq!(report.waiting_for_content_segments, 0);
    assert!(source.pending_remote_packs(1)?.is_empty());
    let attempts = store.attempts.lock().map_err(|_| "test state poisoned")?;
    assert_eq!(attempts.len(), 2);
    assert_eq!(attempts[0], attempts[1]);
    assert_eq!(attempts[0].0, prepared[0].locator.pack);
    assert_eq!(attempts[0].1, bytes);
    assert_eq!(store.list("p/", None, 100)?.entries.len(), 1);
    assert!(store.list("u/", None, 100)?.entries.is_empty());
    assert_eq!(
        source.read_file("body")?,
        b"durable exact-name remote retry"
    );
    source.fsck(true)?;
    Ok(())
}

#[test]
fn default_small_unit_threshold_keeps_large_units_out_of_the_shared_tail() -> TestResult {
    let root = tempfile::tempdir()?;
    let vault = Vault::create(root.path(), "password")?;
    assert_eq!(
        vault
            .write_options()?
            .remote_packs
            .pack_small_unit_max_bytes,
        4 * 1024 * 1024
    );
    let mut invalid = vault.write_options()?;
    invalid.remote_packs.pack_small_unit_max_bytes = 64 * 1024 - 1;
    assert!(vault.set_write_options(invalid).is_err());
    let overhead = cipherfs::core::index::PACKED_UNIT_OVERHEAD_BYTES as usize;
    // Incompressible bodies keep the stored lengths either side of 4 MiB.
    let mut body = vec![0; 8 * 1024 * 1024 + 1 - 2 * overhead];
    blake3::Hasher::new()
        .update(b"small unit threshold")
        .finalize_xof()
        .fill(&mut body);
    let (small_body, large_body) = body.split_at(4 * 1024 * 1024 - overhead);
    let (small_hash, small) = vault.seal_unit_for_test(small_body)?;
    let (large_hash, large) = vault.seal_unit_for_test(large_body)?;
    assert_eq!(small.len(), 4 * 1024 * 1024);
    assert_eq!(large.len(), 4 * 1024 * 1024 + 1);
    assert!(
        vault
            .append_remote_pack_unit(small_hash, &small)?
            .is_empty()
    );
    let prepared = vault.append_remote_pack_unit(large_hash, &large)?;
    assert_eq!(prepared.len(), 1);
    assert_eq!(
        prepared[0].locator.units(),
        vec![(large_hash, 0, large.len() as u64)]
    );
    assert_eq!(vault.prepared_remote_pack_bytes(&prepared[0])?, large);
    assert!(vault.remote_pack_contains(&small_hash)?);
    let tail = vault
        .flush_remote_pack(true)?
        .ok_or("Missing shared tail")?;
    assert_ne!(tail.prepared.pack_id, prepared[0].prepared.pack_id);
    assert_eq!(
        tail.locator.units(),
        vec![(small_hash, 0, small.len() as u64)]
    );
    assert_eq!(vault.prepared_remote_pack_bytes(&tail)?, small);
    vault.close()?;
    let vault = Vault::open(root.path(), "password")?;
    assert_eq!(vault.pending_remote_packs(8)?.len(), 2);
    vault.fsck(false)?;
    Ok(())
}

#[test]
fn units_between_one_and_four_mib_share_a_regular_pack() -> TestResult {
    let root = tempfile::tempdir()?;
    let vault = Vault::create(root.path(), "password")?;
    let mib = 1024 * 1024;
    let mut finished = Vec::new();
    for (index, length) in [mib + mib / 5, mib + 4 * mib / 5, mib + mib / 2, mib]
        .into_iter()
        .enumerate()
    {
        let (hash, bytes) = vault.seal_unit_for_test(&vec![index as u8 + 1; length - 40])?;
        finished.extend(vault.append_remote_pack_unit(hash, &bytes)?);
    }
    assert!(finished.is_empty(), "no unit leaves as its own small pack");
    let pack = vault
        .flush_remote_pack(true)?
        .ok_or("Missing shared pack")?;
    assert_eq!(pack.locator.unit_count(), 4);
    Ok(())
}

#[test]
fn an_open_pack_waits_for_its_target_size_until_the_long_idle_bound() -> TestResult {
    let root = tempfile::tempdir()?;
    let vault = Vault::create(root.path(), "password")?;
    let (hash, bytes) = vault.seal_unit_for_test(&[9u8; 100 * 1024])?;
    vault.append_remote_pack_unit(hash, &bytes)?;
    std::thread::sleep(std::time::Duration::from_millis(1200));
    assert!(vault.flush_remote_pack(false)?.is_none());
    assert!(vault.flush_remote_pack(true)?.is_some());
    Ok(())
}
