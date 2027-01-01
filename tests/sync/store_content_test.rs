//! Stores carry content: devices that never connect read each other's files
//! through one store; partial objects are "not arrived"; range reads fetch
//! only what is needed; packs stay within bounds; a segment waits until its
//! content can be uploaded.
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "support/configured_store.rs"]
mod configured_store;
use configured_store::configure_test_store;

use cipherfs::core::Vault;
use cipherfs::core::chunking::ChunkingStrategy;
use cipherfs::core::index::{ObjectName, PACK_PREFIX};
use cipherfs::sync::{
    DirectoryObjectStore, Fetch, ObjectPage, ObjectStore, ObjectStoreError, ObjectStoreLimits,
    ObjectStoreResult, PACK_MIN_BYTES, PutResult, SyncEngineError, VaultSyncEngine,
    register_store_content_source,
};
use std::io::{Read, Write};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

#[path = "support/index_objects.rs"]
mod index_objects;
use index_objects::{stored_positions, stored_segment};

fn directory_store(path: &Path) -> Arc<DirectoryObjectStore> {
    std::fs::create_dir_all(path).unwrap();
    Arc::new(DirectoryObjectStore::open(path, ObjectStoreLimits::default()).unwrap())
}

/// Two devices of one vault that never connect to each other.
fn strangers(root: &Path) -> (Vault, Vault) {
    let a = Vault::create(root.join("a"), "password").unwrap();
    let b = {
        let pending = cipherfs::core::vault::PendingDevice::new("test-device").unwrap();
        pending
            .request()
            .and_then(|request| (&a).enroll_device(&request))
            .and_then(|bundle| {
                pending.complete(
                    root.join("b"),
                    "password",
                    &bundle,
                    cipherfs::core::LogicalArtifactLimits::default(),
                )
            })
    }
    .unwrap();
    (a, b)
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

fn sync(vault: &Vault, store: &dyn ObjectStore) -> cipherfs::sync::SyncReport {
    // These explicit exchanges wait for signed metadata and catalogue publication.
    let options = vault.write_options().unwrap();
    let mut publishing = options.clone();
    publishing.publisher.publish_window_ms = 0;
    vault.set_write_options(publishing).unwrap();
    vault.flush_pending_records().unwrap();
    configure_test_store(&vault, store, false).expect("configure store");
    let report = VaultSyncEngine::new(vault, store).synchronize().unwrap();
    vault.set_write_options(options).unwrap();
    report
}

fn packs(store: &dyn ObjectStore) -> Vec<(String, u64)> {
    store
        .list(PACK_PREFIX, None, 1000)
        .unwrap()
        .entries
        .into_iter()
        .map(|entry| (entry.name, entry.size_bytes))
        .collect()
}

/// Counts reads and can hide range support.
struct Counting {
    inner: Arc<DirectoryObjectStore>,
    ranges: bool,
    pack_gets: AtomicU64,
    range_gets: AtomicU64,
    range_bytes: AtomicU64,
}

impl Counting {
    fn new(inner: Arc<DirectoryObjectStore>, ranges: bool) -> Self {
        Self {
            inner,
            ranges,
            pack_gets: AtomicU64::new(0),
            range_gets: AtomicU64::new(0),
            range_bytes: AtomicU64::new(0),
        }
    }
}

impl ObjectStore for Counting {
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
        self.inner.put(name, payload)
    }
    fn get(&self, name: &ObjectName) -> ObjectStoreResult<Fetch> {
        if matches!(name, ObjectName::Pack { .. }) {
            self.pack_gets.fetch_add(1, Ordering::SeqCst);
        }
        self.inner.get(name)
    }
    fn get_to_writer(
        &self,
        name: &ObjectName,
        output: &mut (dyn Write + Send),
    ) -> ObjectStoreResult<bool> {
        if matches!(name, ObjectName::Pack { .. }) {
            self.pack_gets.fetch_add(1, Ordering::SeqCst);
        }
        self.inner.get_to_writer(name, output)
    }
    fn get_range(&self, name: &ObjectName, offset: u64, len: u64) -> ObjectStoreResult<Fetch> {
        assert!(
            self.ranges,
            "a store without range support got a range read"
        );
        self.range_gets.fetch_add(1, Ordering::SeqCst);
        self.range_bytes.fetch_add(len, Ordering::SeqCst);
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
        self.ranges
    }
}

#[test]
fn devices_that_never_meet_read_each_others_content_through_one_store() {
    let root = tempfile::tempdir().unwrap();
    let (a, b) = strangers(root.path());
    let store = directory_store(&root.path().join("store"));
    register_store_content_source(&a, store.clone()).unwrap();
    register_store_content_source(&b, store.clone()).unwrap();
    let large_a = noise(1, 11 * 1024 * 1024);
    let large_b = noise(2, 9 * 1024 * 1024);
    a.write_file("from-a/small", b"tiny").unwrap();
    a.write_file("from-a/large", &large_a).unwrap();
    b.write_file("from-b/small", b"also tiny").unwrap();
    b.write_file("from-b/large", &large_b).unwrap();
    assert!(a.content_units("from-a/large").unwrap().len() > 1);
    for _ in 0..2 {
        for vault in [&a, &b] {
            let report = sync(vault, store.as_ref());
            assert_eq!(report.waiting_for_content_segments, 0);
        }
    }
    assert!(!packs(store.as_ref()).is_empty());
    assert!(!b.is_content_cached("from-a/large").unwrap());
    assert_eq!(b.read_file("from-a/small").unwrap(), b"tiny");
    assert_eq!(b.read_file("from-a/large").unwrap(), large_a);
    assert_eq!(a.read_file("from-b/small").unwrap(), b"also tiny");
    assert_eq!(a.read_file("from-b/large").unwrap(), large_b);
    // Every pack binds its actual owner's slot, hash and length.
    for (name, size) in packs(store.as_ref()) {
        let parsed = ObjectName::parse(&name).unwrap();
        let identity = parsed.pack_id().unwrap();
        assert!([a.device_id().unwrap(), b.device_id().unwrap()].contains(&identity.owner()));
        assert_eq!(parsed.expected_content().unwrap().1, size);
        let Fetch::Found(bytes) = store.get(&parsed).unwrap() else {
            panic!("pack missing");
        };
        assert_eq!(
            ObjectName::pack(identity.owner(), identity.slot(), &bytes).unwrap(),
            parsed
        );
    }
}

#[test]
fn a_truncated_pack_is_not_arrived_until_the_whole_object_appears() {
    let root = tempfile::tempdir().unwrap();
    let (a, b) = strangers(root.path());
    let store_path = root.path().join("store");
    let store = directory_store(&store_path);
    register_store_content_source(&b, store.clone()).unwrap();
    a.write_file("doc", b"synced by a cloud folder").unwrap();
    sync(&a, store.as_ref());
    let (name, _) = packs(store.as_ref()).pop().unwrap();
    let path = store_path.join(&name);
    let complete = std::fs::read(&path).unwrap();
    // A cloud client still downloading the object.
    std::fs::write(&path, &complete[..complete.len() / 2]).unwrap();
    sync(&b, store.as_ref());
    assert!(matches!(
        b.read_file("doc"),
        Err(cipherfs::core::Error::ContentUnavailable)
    ));
    std::fs::write(&path, &complete).unwrap();
    assert_eq!(b.read_file("doc").unwrap(), b"synced by a cloud folder");
}

#[test]
fn range_reads_fetch_only_needed_ranges_and_rangeless_stores_fetch_whole_packs() {
    let root = tempfile::tempdir().unwrap();
    let a = Vault::create(root.path().join("a"), "password").unwrap();
    let store = directory_store(&root.path().join("store"));
    let large = noise(3, 14 * 1024 * 1024);
    a.write_file("large", &large).unwrap();
    a.write_file("small", b"small file").unwrap();
    sync(&a, store.as_ref());
    let pack_count = packs(store.as_ref()).len() as u64;
    assert!(pack_count >= 2);

    let ranged = Arc::new(Counting::new(store.clone(), true));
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
    sync(&b, ranged.as_ref());
    register_store_content_source(&b, ranged.clone()).unwrap();
    // 1000 bytes inside the first unit: one range read of that unit only.
    assert_eq!(b.read_range("large", 100, 1000).unwrap(), &large[100..1100]);
    assert_eq!(ranged.range_gets.load(Ordering::SeqCst), 1);
    assert!(
        ranged.range_bytes.load(Ordering::SeqCst)
            <= 8 * 1024 * 1024 + u64::from(cipherfs::core::index::PACKED_UNIT_OVERHEAD_BYTES)
    );
    assert_eq!(ranged.pack_gets.load(Ordering::SeqCst), 0);
    assert_eq!(b.read_file("small").unwrap(), b"small file");
    assert_eq!(b.read_file("large").unwrap(), large);
    assert_eq!(ranged.pack_gets.load(Ordering::SeqCst), 0);
    // Units already held are never fetched again.
    let total = ranged.range_bytes.load(Ordering::SeqCst);
    assert!(total < large.len() as u64 + 4096);

    let whole = Arc::new(Counting::new(store.clone(), false));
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
    sync(&c, whole.as_ref());
    register_store_content_source(&c, whole.clone()).unwrap();
    assert_eq!(c.read_file("large").unwrap(), large);
    assert_eq!(c.read_file("small").unwrap(), b"small file");
    // Each pack is fetched once and serves all of its units.
    let gets = whole.pack_gets.load(Ordering::SeqCst);
    assert!(gets >= 1 && gets <= pack_count, "{gets} whole-pack reads");
    assert_eq!(whole.range_gets.load(Ordering::SeqCst), 0);
}

const MIB: usize = 1024 * 1024;

fn fixed_pack_units(vault: &Vault, size: usize) {
    let mut options = vault.write_options().unwrap();
    options.storage.mutation_unit_size_bytes = size;
    options.chunking = ChunkingStrategy::Fixed {
        chunk_size_bytes: size,
    };
    options.publisher.publish_window_ms = 0;
    vault.set_write_options(options).unwrap();
}

#[test]
fn packs_stay_within_bounds_over_a_mixed_workload() {
    let root = tempfile::tempdir().unwrap();
    let a = Vault::create(root.path().join("a"), "password").unwrap();
    let store = directory_store(&root.path().join("store"));
    for index in 0..12 {
        a.write_file(&format!("small/{index}"), &noise(10 + index, MIB / 2))
            .unwrap();
    }
    fixed_pack_units(&a, 8 * MIB);
    for index in 0..2 {
        a.write_file(&format!("large/{index}"), &noise(101 + index, 9 * MIB))
            .unwrap();
    }
    fixed_pack_units(&a, 2 * MIB);
    a.write_file("many", &noise(200, 15 * MIB)).unwrap();

    let report = sync(&a, store.as_ref());
    let locators = a.known_pack_locators().unwrap();
    assert_eq!(packs(store.as_ref()).len(), locators.len());
    assert_eq!(report.uploaded_packs as usize, locators.len());
    let mut shared = locators.iter().collect::<Vec<_>>();
    for (path, expected_count) in [("large/0", 1), ("large/1", 1), ("many", 2)] {
        let file = a.get_file_info(path).unwrap().file;
        let units = a.volume_file_units(file).unwrap();
        let mut matching = Vec::new();
        shared.retain(|locator| {
            let belongs = locator
                .units()
                .iter()
                .any(|(hash, _, _)| units.iter().any(|(unit, _)| unit == hash));
            if belongs {
                matching.push(*locator);
            }
            !belongs
        });
        assert_eq!(matching.len(), expected_count, "{path}");
        assert_eq!(
            matching
                .iter()
                .map(|pack| pack.units().len())
                .sum::<usize>(),
            units.len()
        );
        for pack in matching {
            assert!(
                pack.units()
                    .iter()
                    .all(|(hash, _, _)| units.iter().any(|(unit, _)| unit == hash))
            );
            assert!(pack.pack.pack_id().unwrap().length_bytes() >= PACK_MIN_BYTES);
        }
    }
    assert!(!shared.is_empty());
    assert!(
        shared
            .iter()
            .filter(|pack| pack.pack.pack_id().unwrap().length_bytes() < PACK_MIN_BYTES)
            .count()
            <= 1
    );
    assert_eq!(sync(&a, store.as_ref()).uploaded_packs, 0);
}

/// Background sync seals the open packs content confirmation waits for, all
/// in one round, instead of leaving each to its idle bound.
#[test]
fn background_sync_seals_the_open_packs_confirmation_waits_for() {
    let root = tempfile::tempdir().unwrap();
    let a = Vault::create(root.path().join("a"), "password").unwrap();
    let store = directory_store(&root.path().join("store"));
    fixed_pack_units(&a, MIB);
    a.write_file("large", &noise(1, 7 * MIB)).unwrap();
    sync(&a, store.as_ref());
    // A small change keeps its own open pack; a small file opens the shared tail.
    a.write_range("large", 0, b"changed").unwrap();
    a.write_file("small", b"a small file waits in the shared tail")
        .unwrap();
    a.flush_pending_records().unwrap();
    assert!(a.remote_pack_flush_delay_ms().unwrap().is_some());
    let background = || {
        VaultSyncEngine::new(&a, store.as_ref())
            .with_remote_pack_barrier(false)
            .synchronize()
            .unwrap()
    };
    assert!(background().content_blocker.is_some());
    assert_eq!(a.remote_pack_flush_delay_ms().unwrap(), None);
    let mut rounds = 1;
    while background().content_blocker.is_some() {
        rounds += 1;
        assert!(rounds < 4, "content confirmation stays blocked");
    }
    assert_eq!(
        a.read_file("small").unwrap(),
        b"a small file waits in the shared tail"
    );
}

/// A file that repeats a unit names it once per pack: the store accepts the
/// catalogue, whether the write streamed or went through a handle's ranges.
#[test]
fn a_repeated_unit_is_packed_once() {
    let root = tempfile::tempdir().unwrap();
    let a = Vault::create(root.path().join("a"), "password").unwrap();
    let store = directory_store(&root.path().join("store"));
    fixed_pack_units(&a, MIB);
    let repeated = noise(1, MIB);
    let mut data = Vec::new();
    for index in 0..9 {
        data.extend_from_slice(&if index % 2 == 0 {
            repeated.clone()
        } else {
            noise(10 + index, MIB)
        });
    }
    a.write_file("streamed", &data).unwrap();
    a.write_file("ranges", b"").unwrap();
    let file = a.open_file_handle("ranges").unwrap();
    for (index, part) in data.chunks(MIB).enumerate().rev() {
        file.write_range((index * MIB) as u64, part).unwrap();
    }
    file.release().unwrap();

    sync(&a, store.as_ref());
    for locator in a.known_pack_locators().unwrap() {
        assert!(locator.is_well_formed());
        let mut units = locator
            .units()
            .into_iter()
            .map(|(hash, _, _)| hash)
            .collect::<Vec<_>>();
        let count = units.len();
        units.sort_unstable();
        units.dedup();
        assert_eq!(units.len(), count);
    }
    assert_eq!(a.read_file("ranges").unwrap(), data);
    assert_eq!(a.read_file("streamed").unwrap(), data);
}

#[test]
fn pack_writer_keeps_a_small_change_in_its_own_pack() {
    let root = tempfile::tempdir().unwrap();
    let a = Vault::create(root.path().join("a"), "password").unwrap();
    let store = directory_store(&root.path().join("store"));
    fixed_pack_units(&a, MIB);
    a.write_file("large", &noise(1, 7 * MIB)).unwrap();
    sync(&a, store.as_ref());
    let file = a.get_file_info("large").unwrap().file;
    let previous = a.volume_file_units(file).unwrap();
    a.write_range("large", 0, b"changed").unwrap();
    a.write_file("small", &noise(2, MIB / 2)).unwrap();
    sync(&a, store.as_ref());
    let added = a
        .volume_file_units(file)
        .unwrap()
        .into_iter()
        .filter(|unit| !previous.contains(unit))
        .collect::<Vec<_>>();
    assert_eq!(added.len(), 1);
    let pack = a
        .known_pack_locators()
        .unwrap()
        .into_iter()
        .find(|locator| {
            locator
                .units()
                .iter()
                .any(|(hash, _, _)| *hash == added[0].0)
        })
        .unwrap();
    // The changed unit does not compress: it is stored as plaintext + 40.
    assert_eq!(
        pack.units(),
        vec![(
            added[0].0,
            0,
            u64::from(added[0].1) + u64::from(cipherfs::core::index::PACKED_UNIT_OVERHEAD_BYTES)
        )]
    );
}

#[test]
fn pack_writer_reports_a_lowered_store_limit() {
    let root = tempfile::tempdir().unwrap();
    let a = Vault::create(root.path().join("a"), "password").unwrap();
    fixed_pack_units(&a, 8 * MIB);
    a.write_file("large", &noise(1, 9 * MIB)).unwrap();
    let path = root.path().join("store");
    std::fs::create_dir(&path).unwrap();
    let store = DirectoryObjectStore::open(
        &path,
        ObjectStoreLimits {
            max_object_size_bytes: (8 * MIB) as u64,
            ..ObjectStoreLimits::default()
        },
    )
    .unwrap();
    configure_test_store(&a, &store, false).expect("configure store");
    assert!(matches!(
        VaultSyncEngine::new(&a, &store).synchronize(),
        Err(SyncEngineError::Transport(
            ObjectStoreError::ObjectTooLarge { .. }
        ))
    ));
    assert!(packs(&store).is_empty());
    drop(store);
    let store = directory_store(&path);
    sync(&a, store.as_ref());
    assert_eq!(
        packs(store.as_ref())
            .iter()
            .map(|(_, size)| *size)
            .collect::<Vec<_>>(),
        vec![(9 * MIB) as u64 + 2 * u64::from(cipherfs::core::index::PACKED_UNIT_OVERHEAD_BYTES)]
    );
}

#[test]
fn pack_writer_recovers_and_uploads_a_maximum_unit_with_its_tail() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("a");
    let a = Vault::create(&path, "password").unwrap();
    // The store is configured first, so the pack waits for it.
    let store = directory_store(&root.path().join("store"));
    configure_test_store(&a, store.as_ref(), false).unwrap();
    fixed_pack_units(&a, 16 * MIB);
    a.write_file("large", &noise(1, 17 * MIB)).unwrap();
    let device = a.device_id().unwrap();
    a.flush_pending_records().unwrap();
    a.flush_remote_pack(true).unwrap();
    let prepared = a.pending_remote_packs(1).unwrap();
    assert_eq!(prepared.len(), 1);
    assert_eq!(prepared[0].prepared.pack_id.owner(), device);
    assert_eq!(
        prepared[0].prepared.pack_id.length_bytes(),
        (17 * MIB) as u64 + 2 * u64::from(cipherfs::core::index::PACKED_UNIT_OVERHEAD_BYTES)
    );
    drop(a);

    let a = Vault::open(&path, "password").unwrap();
    assert_eq!(a.pending_remote_packs(1).unwrap(), prepared);
    sync(&a, store.as_ref());
    assert_eq!(
        packs(store.as_ref()),
        vec![(
            prepared[0].locator.pack.to_string(),
            (17 * MIB) as u64 + 2 * u64::from(cipherfs::core::index::PACKED_UNIT_OVERHEAD_BYTES)
        )]
    );
}

#[test]
fn metadata_offer_keeps_content_confirmation_pending_until_upload() {
    let root = tempfile::tempdir().unwrap();
    let (a, b) = strangers(root.path());
    a.write_file("only-on-a", b"content b cannot get yet")
        .unwrap();
    let (write_name, write_bytes) = a.export_segments_since(&[]).unwrap().pop().unwrap();
    // B learns A's index without any route to A's content.
    for (_, bytes) in a.export_segments_since(&[]).unwrap() {
        b.import_segment(&bytes).unwrap();
    }
    assert!(b.exists("only-on-a").unwrap());
    let store = directory_store(&root.path().join("store"));
    let report = sync(&b, store.as_ref());
    assert!(report.waiting_for_content_segments >= 1);
    // The exact metadata is offered without granting a content-holder claim.
    let ObjectName::Segment {
        device: write_device,
        seq: write_seq,
        ..
    } = write_name
    else {
        panic!("the exported write must be a segment");
    };
    assert_eq!(
        stored_segment(store.as_ref(), &write_device, write_seq),
        Some(write_bytes)
    );
    let store_id = VaultSyncEngine::new(&b, store.as_ref()).store_id().unwrap();
    let author = a.device_id().unwrap();
    let seq = a
        .local_frontier()
        .unwrap()
        .iter()
        .find(|entry| entry.device == author)
        .unwrap()
        .seq;
    assert!(
        b.store_marks(&store_id)
            .unwrap()
            .get(&author)
            .copied()
            .unwrap_or(0)
            >= seq
    );
    assert!(
        b.store_content_marks(&store_id)
            .unwrap()
            .get(&author)
            .copied()
            .unwrap_or(0)
            < seq
    );
    assert!(packs(store.as_ref()).is_empty());

    b.add_content_source(a.cached_ciphertext_source().unwrap())
        .unwrap();
    assert_eq!(
        b.read_file("only-on-a").unwrap(),
        b"content b cannot get yet"
    );
    let pending = sync(&b, store.as_ref());
    assert!(pending.waiting_for_content_segments >= 1);
    assert_eq!(pending.uploaded_packs, 0);
    assert!(sync(&a, store.as_ref()).uploaded_packs >= 1);
    let report = sync(&b, store.as_ref());
    assert_eq!(report.waiting_for_content_segments, 0);
    assert!(
        b.store_content_marks(&store_id)
            .unwrap()
            .get(&author)
            .copied()
            .unwrap_or(0)
            >= seq
    );
    assert_eq!(report.uploaded_packs, 0);
    assert!(stored_segment(store.as_ref(), &write_device, write_seq).is_some());
    // Every published Version must have all of its referenced ciphertext in
    // the store, regardless of extra membership/authorization/position records.
    use cipherfs::core::storage::CiphertextSource;
    let source = cipherfs::sync::StoreContentSource::new(
        store.clone(),
        Arc::new(b.pack_locator_index().unwrap()),
        "test-store".into(),
    );
    let mut verified_units = 0;
    for (device, seq) in stored_positions(store.as_ref()) {
        for (hash, plain_len) in b.segment_units(&device, seq).unwrap() {
            let bytes = source.fetch_ciphertext(&hash).unwrap().unwrap();
            // A copy is never longer than its plaintext plus nonce and tag;
            // opening it checks the rest.
            assert!(
                bytes.len() as u64
                    <= u64::from(plain_len)
                        + u64::from(cipherfs::core::index::PACKED_UNIT_OVERHEAD_BYTES)
            );
            assert!(b.unit_opens_for_test(&hash, &bytes).unwrap());
            verified_units += 1;
        }
    }
    assert!(verified_units > 0);
    // A third device that only knows the store reads the content.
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
    register_store_content_source(&c, store.clone()).unwrap();
    sync(&c, store.as_ref());
    assert_eq!(
        c.read_file("only-on-a").unwrap(),
        b"content b cannot get yet"
    );
}

#[cfg(feature = "iroh-p2p")]
#[tokio::test(flavor = "multi_thread")]
async fn synced_vault_reads_content_from_a_shared_store() {
    use cipherfs::sync::SyncedVault;
    let root = tempfile::tempdir().unwrap();
    let (a, b) = strangers(root.path());
    let store = directory_store(&root.path().join("store"));
    configure_test_store(&a, store.as_ref(), false).unwrap();
    let writer = SyncedVault::new(a);
    let reader = SyncedVault::new(b);
    let large = noise(7, 6 * 1024 * 1024);
    writer
        .put("docs/large", &large, cipherfs::core::ContentType::Detect)
        .await
        .unwrap();
    writer
        .put("docs/small", b"hello", cipherfs::core::ContentType::Detect)
        .await
        .unwrap();
    writer.synchronize_store(store.clone()).await.unwrap();
    reader.synchronize_store(store.clone()).await.unwrap();
    assert_eq!(reader.get("docs/small").await.unwrap(), b"hello");
    assert_eq!(reader.get("docs/large").await.unwrap(), large);
}
