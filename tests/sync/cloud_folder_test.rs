//! Provider observations are controlled independently of local file existence.
#![allow(clippy::unwrap_used)]
#[path = "support/configured_store.rs"]
mod configured_store;
use configured_store::configure_test_store;

use cipherfs::core::{
    Role, Vault,
    format::StoreDescriptor,
    storage::LocalContentPolicy,
    vault::{Holder, PendingDevice},
};
use cipherfs::sync::{
    DirectoryObjectStore, Fetch, ObjectName, ObjectPage, ObjectStore, ObjectStoreLimits,
    ObjectStoreResult, PutResult, VaultSyncEngine,
    object_store::{UploadState, UploadTarget},
    uploads_confirmed,
};
use std::{
    collections::BTreeSet,
    io::{Read, Write},
    sync::Mutex,
    time::Duration,
};

struct Provider {
    directory: DirectoryObjectStore,
    state: Mutex<(UploadState, BTreeSet<String>, bool)>,
    // Never reported uploaded until re-created, like a file a sync client missed.
    stuck: Mutex<BTreeSet<String>>,
    recreated: Mutex<Vec<String>>,
    // Listings of the whole store, as a whole-store upload barrier makes.
    whole_listings: std::sync::atomic::AtomicUsize,
}
impl Provider {
    fn new(path: &std::path::Path) -> Self {
        std::fs::create_dir_all(path).unwrap();
        Self {
            directory: DirectoryObjectStore::open(path, ObjectStoreLimits::default()).unwrap(),
            state: Mutex::new((UploadState::Uploading, BTreeSet::new(), false)),
            stuck: Mutex::default(),
            recreated: Mutex::default(),
            whole_listings: Default::default(),
        }
    }
    fn stick(&self, names: BTreeSet<String>) {
        *self.stuck.lock().unwrap() = names;
    }
    fn recreated(&self) -> Vec<String> {
        self.recreated.lock().unwrap().clone()
    }
    fn observe(&self, state: UploadState, pending: BTreeSet<String>, descriptor_pending: bool) {
        *self.state.lock().unwrap() = (state, pending, descriptor_pending);
    }
}
impl ObjectStore for Provider {
    fn index_container_target_bytes(&self) -> u64 {
        self.directory.index_container_target_bytes()
    }
    fn limits(&self) -> ObjectStoreLimits {
        self.directory.limits()
    }
    fn requires_upload_confirmation(&self) -> bool {
        true
    }
    fn upload_state(&self, target: UploadTarget<'_>) -> ObjectStoreResult<UploadState> {
        let state = self.state.lock().unwrap();
        let pending = match target {
            UploadTarget::Descriptor => state.2,
            UploadTarget::Object(name) => {
                state.1.contains(&name.to_string())
                    || self.stuck.lock().unwrap().contains(&name.to_string())
            }
        };
        Ok(if pending {
            UploadState::Uploading
        } else {
            state.0
        })
    }
    fn put(&self, name: &ObjectName, bytes: &mut dyn Read) -> ObjectStoreResult<PutResult> {
        self.directory.put(name, bytes)
    }
    fn recreate_object(&self, name: &ObjectName) -> ObjectStoreResult<bool> {
        let recreated = self.directory.recreate_object(name)?;
        if recreated {
            self.stuck.lock().unwrap().remove(&name.to_string());
            self.recreated.lock().unwrap().push(name.to_string());
        }
        Ok(recreated)
    }
    fn get(&self, name: &ObjectName) -> ObjectStoreResult<Fetch> {
        self.directory.get(name)
    }
    fn get_to_writer(
        &self,
        name: &ObjectName,
        output: &mut (dyn Write + Send),
    ) -> ObjectStoreResult<bool> {
        self.directory.get_to_writer(name, output)
    }
    fn get_range(&self, name: &ObjectName, offset: u64, length: u64) -> ObjectStoreResult<Fetch> {
        self.directory.get_range(name, offset, length)
    }
    fn list(
        &self,
        prefix: &str,
        after: Option<&str>,
        size: usize,
    ) -> ObjectStoreResult<ObjectPage> {
        if prefix.is_empty() {
            self.whole_listings
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        self.directory.list(prefix, after, size)
    }
    fn delete(&self, name: &ObjectName) -> ObjectStoreResult<()> {
        self.directory.delete(name)
    }
    fn read_descriptor(&self) -> ObjectStoreResult<Option<Vec<u8>>> {
        self.directory.read_descriptor()
    }
    fn create_descriptor(&self, bytes: &[u8]) -> ObjectStoreResult<PutResult> {
        self.directory.create_descriptor(bytes)
    }
}

/// A cloud folder takes only complete containers and, at a barrier, the small
/// remainder; these fixtures wait for each round to reach the provider.
fn folder_engine<'a>(vault: &'a Vault, store: &'a dyn ObjectStore) -> VaultSyncEngine<'a> {
    configure_test_store(vault, store, false).unwrap();
    VaultSyncEngine::new(vault, store).with_publication_barrier(true)
}

#[test]
fn pending_uploads_preserve_partial_content_safety_and_advertised_progress_after_restart() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("writer");
    let a = Vault::create(&path, "pw").unwrap();
    let pending = PendingDevice::new("reader").unwrap();
    let bundle = a.enroll_device(&pending.request().unwrap()).unwrap();
    let b = pending
        .complete(
            root.path().join("reader"),
            "pw",
            &bundle,
            cipherfs::core::LogicalArtifactLimits::default(),
        )
        .unwrap();
    a.set_role(Role::Partial).unwrap();
    a.set_local_content_policy(&LocalContentPolicy {
        read_cache_max_bytes: 0,
        ..Default::default()
    })
    .unwrap();
    a.write_file("document", b"only copy until provider confirms upload")
        .unwrap();
    let version = a.only_local_versions().unwrap()[0];
    let shared = Provider::new(&root.path().join("cloud"));
    let store_id = folder_engine(&a, &shared).store_id().unwrap();
    for state in [
        UploadState::Uploading,
        UploadState::Unknown,
        UploadState::Unsupported,
    ] {
        shared.observe(state, BTreeSet::new(), false);
        folder_engine(&a, &shared).synchronize().unwrap();
        assert!(
            a.store_marks(&store_id)
                .unwrap()
                .values()
                .all(|mark| *mark == 0)
        );
        assert_eq!(a.evict_read_cache().unwrap().evicted_units, 0);
        assert!(a.cached_content_bytes().unwrap() > 0);
        assert_eq!(a.only_local_versions().unwrap(), vec![version]);
    }
    drop(a);
    let a = Vault::open(&path, "pw").unwrap();
    // Confirmation is exact: each object the version depends on blocks it,
    // and an index object blocks the index mark only from its own position.
    let own = a.device_id().unwrap();
    let own_mark = |a: &Vault| {
        a.store_marks(&store_id)
            .unwrap()
            .get(&own)
            .copied()
            .unwrap_or(0)
    };
    let listed = shared.list("", None, 1000).unwrap();
    assert!(
        listed
            .entries
            .iter()
            .any(|entry| entry.name.starts_with("p/"))
    );
    assert!(
        listed
            .entries
            .iter()
            .all(|entry| !entry.name.starts_with("u/"))
    );
    let packs = shared.list("p/", None, 1000).unwrap();
    let mut published = 0;
    for entry in &packs.entries {
        let name = ObjectName::parse_checked(&entry.name).unwrap();
        let identity = name.pack_id().unwrap();
        let publication = a.pack_slot_publication(identity).unwrap().unwrap();
        assert_eq!(publication.device, own);
        published = published.max(publication.seq);
        assert!(
            covering(
                listed.entries.iter().map(|entry| &entry.name),
                &publication.device,
                publication.seq
            )
            .is_some()
        );
    }
    let first_of = |name: &str| match ObjectName::parse(name) {
        Some(ObjectName::SegmentContainer { first, .. }) => Some(first),
        _ => None,
    };
    let (later, mut dependencies): (Vec<_>, Vec<_>) = listed
        .entries
        .into_iter()
        .map(|entry| entry.name)
        .partition(|name| first_of(name).is_some_and(|first| first > published));
    assert!(!later.is_empty());
    // Marks only rise: check the identity objects before any index object.
    dependencies.sort_by_key(|name| !(name.starts_with("v/") || name.starts_with("s/")));
    for name in dependencies {
        let blocked_from = first_of(&name);
        let identity = name.starts_with("v/") || name.starts_with("s/");
        shared.observe(UploadState::Uploaded, BTreeSet::from([name.clone()]), false);
        folder_engine(&a, &shared).synchronize().unwrap();
        if identity {
            assert!(
                a.store_marks(&store_id)
                    .unwrap()
                    .values()
                    .all(|mark| *mark == 0),
                "{name}"
            );
        }
        if let Some(first) = blocked_from {
            assert!(own_mark(&a) < first, "{name}");
        }
        assert!(
            a.store_content_marks(&store_id)
                .unwrap()
                .get(&own)
                .copied()
                .unwrap_or(0)
                < published,
            "{name}"
        );
        assert_eq!(a.evict_read_cache().unwrap().evicted_units, 0, "{name}");
        assert_eq!(a.only_local_versions().unwrap(), vec![version], "{name}");
    }
    shared.observe(UploadState::Uploaded, BTreeSet::new(), true);
    folder_engine(&a, &shared).synchronize().unwrap();
    assert!(!uploads_confirmed(&shared).unwrap());
    for (_, bytes) in a.export_segments_since(&[]).unwrap() {
        b.import_segment(&bytes).unwrap();
    }
    assert!(
        !b.version_availability(&version)
            .unwrap()
            .contains(&Holder::Store(store_id))
    );
    assert_eq!(a.only_local_versions().unwrap(), vec![version]);
    // Objects published after the version do not hold it back.
    shared.observe(
        UploadState::Uploaded,
        later.iter().cloned().collect(),
        false,
    );
    folder_engine(&a, &shared).synchronize().unwrap();
    assert!(!uploads_confirmed(&shared).unwrap());
    assert!(own_mark(&a) >= published);
    assert!(a.only_local_versions().unwrap().is_empty());
    for (_, bytes) in a.export_segments_since(&[]).unwrap() {
        b.import_segment(&bytes).unwrap();
    }
    assert!(
        b.version_availability(&version)
            .unwrap()
            .contains(&Holder::Store(store_id))
    );
    assert!(a.evict_read_cache().unwrap().evicted_units > 0);
    assert_eq!(a.cached_content_bytes().unwrap(), 0);
    let confirmed_marks = a.store_marks(&store_id).unwrap();
    a.write_file(
        "new-after-confirmation",
        b"a new pending version cannot borrow old confirmation",
    )
    .unwrap();
    let new_version = a.only_local_versions().unwrap()[0];
    shared.observe(UploadState::Uploading, BTreeSet::new(), false);
    let report = folder_engine(&a, &shared).synchronize().unwrap();
    assert!(report.gc.deferred);
    assert_eq!(a.store_marks(&store_id).unwrap(), confirmed_marks);
    assert_eq!(a.only_local_versions().unwrap(), vec![new_version]);
    assert_eq!(a.evict_read_cache().unwrap().evicted_units, 0);
    for (_, bytes) in a.export_segments_since(&[]).unwrap() {
        b.import_segment(&bytes).unwrap();
    }
    assert!(
        !b.version_availability(&new_version)
            .unwrap()
            .contains(&Holder::Store(store_id))
    );
}

#[test]
fn partial_rounds_confirm_uploads_without_walking_the_whole_store() {
    let root = tempfile::tempdir().unwrap();
    let (a, _b) = enrolled_pair(root.path());
    a.set_role(Role::Partial).unwrap();
    a.set_local_content_policy(&LocalContentPolicy {
        read_cache_max_bytes: 0,
        ..Default::default()
    })
    .unwrap();
    let shared = Provider::new(&root.path().join("cloud"));
    shared.observe(UploadState::Uploaded, BTreeSet::new(), false);
    let store_id = folder_engine(&a, &shared).store_id().unwrap();
    for index in 0..8 {
        a.write_file(&format!("file-{index}"), &noise(index, 64 * 1024))
            .unwrap();
        folder_engine(&a, &shared).synchronize().unwrap();
    }
    folder_engine(&a, &shared).synchronize().unwrap();
    assert!(a.only_local_versions().unwrap().is_empty());
    assert!(a.store_content_marks(&store_id).unwrap()[&a.device_id().unwrap()] >= own_seq(&a) - 1);
    // Per-object confirmation costs grow with what a round uploads, not with
    // the store; only an otherwise ready deletion plan may walk all of it.
    assert_eq!(
        shared
            .whole_listings
            .load(std::sync::atomic::Ordering::Relaxed),
        0
    );
}

#[test]
fn unrecognized_objects_are_ignored_but_recovery_and_descriptor_block_confirmation() {
    let root = tempfile::tempdir().unwrap();
    let shared = Provider::new(root.path());
    shared
        .create_descriptor(
            &StoreDescriptor::new(cipherfs::core::index::VaultId::random(), Default::default())
                .to_bytes(),
        )
        .unwrap();
    let bytes = b"physical object";
    let hash = *blake3::hash(bytes).as_bytes();
    let len = bytes.len() as u64;
    let name = ObjectName::Recovery { hash, len };
    shared.put(&name, &mut &bytes[..]).unwrap();
    for unknown in ["m/obsolete", "f/obsolete"] {
        let path = root.path().join(unknown);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, bytes).unwrap();
        shared.observe(
            UploadState::Uploaded,
            BTreeSet::from([unknown.to_owned()]),
            false,
        );
        assert!(uploads_confirmed(&shared).unwrap());
    }
    shared.observe(
        UploadState::Uploaded,
        BTreeSet::from([name.to_string()]),
        false,
    );
    assert!(!uploads_confirmed(&shared).unwrap());
    shared.observe(UploadState::Uploaded, BTreeSet::new(), true);
    assert!(!uploads_confirmed(&shared).unwrap());
    shared.observe(UploadState::Uploaded, BTreeSet::new(), false);
    assert!(uploads_confirmed(&shared).unwrap());
}

#[test]
fn audit_cloud_uploads_use_their_own_barrier_without_blocking_content_positions() {
    use cipherfs::core::audit::{AuditConfig, AuditEntryPoint, AuditMode};
    use cipherfs::core::storage::{StoreConfig, StoreLocation};
    let tmp = tempfile::tempdir().unwrap();
    let vault = Vault::create(tmp.path().join("v"), "pw").unwrap();
    let store_path = tmp.path().join("store");
    let shared = Provider::new(&store_path);
    let id = folder_engine(&vault, &shared).store_id().unwrap();
    vault
        .add_store(StoreConfig::new(
            id,
            StoreLocation::Directory {
                path: store_path,
                cloud_folder: false,
            },
        ))
        .unwrap();
    let mut config = AuditConfig::default();
    config
        .mode_overrides
        .insert(AuditEntryPoint::Core, AuditMode::Required);
    vault.set_audit_config(config).unwrap();
    vault.write_file("f", b"body").unwrap();
    // Exercise provider acknowledgments with an explicitly exported snapshot.
    vault.flush_audit().unwrap();
    let pending = vault.pending_audit_objects(128).unwrap();
    assert!(!pending.is_empty());
    shared.observe(
        UploadState::Uploaded,
        pending.iter().map(|(name, _)| name.to_string()).collect(),
        false,
    );
    let first = cipherfs::sync::audit::publish_audit_objects(&vault, &shared, id).unwrap();
    assert!(first.deferred);
    assert_eq!(first.acknowledged_segments_count, 0);
    assert!(uploads_confirmed(&shared).unwrap());
    assert_eq!(
        vault
            .audit_status()
            .unwrap()
            .last_published_segment_sequence,
        0
    );
    shared.observe(UploadState::Uploaded, BTreeSet::new(), false);
    let second = cipherfs::sync::audit::publish_audit_objects(&vault, &shared, id).unwrap();
    assert!(second.acknowledged_segments_count > 0);
    assert!(!second.deferred);
    assert!(vault.pending_audit_objects(128).unwrap().is_empty());
    vault.close().unwrap();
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

#[test]
fn one_round_uploads_all_sealed_pack_publications() {
    let root = tempfile::tempdir().unwrap();
    let a = Vault::create(root.path().join("writer"), "pw").unwrap();
    let pending = PendingDevice::new("reader").unwrap();
    let bundle = a.enroll_device(&pending.request().unwrap()).unwrap();
    let b = pending
        .complete(
            root.path().join("reader"),
            "pw",
            &bundle,
            cipherfs::core::LogicalArtifactLimits::default(),
        )
        .unwrap();
    let files: Vec<(String, Vec<u8>)> = (0..3)
        .map(|index| (format!("f{index}"), noise(index + 1, 7 * 1024 * 1024)))
        .collect();
    for (path, data) in &files {
        a.write_file(path, data).unwrap();
    }
    let shared = std::sync::Arc::new(Provider::new(&root.path().join("cloud")));
    shared.observe(UploadState::Uploaded, BTreeSet::new(), false);
    let own = a.device_id().unwrap();
    let own_segments = |vault: &Vault| {
        vault
            .export_segments_since(&[])
            .unwrap()
            .into_iter()
            .filter(|(name, _)| name.to_string().contains(&own.to_string()))
            .count()
    };
    while a.flush_remote_pack(true).unwrap().is_some() {}
    let before_count = own_segments(&a);
    let report = folder_engine(&a, shared.as_ref()).synchronize().unwrap();
    assert!(report.uploaded_packs >= 3, "{report:?}");
    let packs = shared.list("p/", None, 1000).unwrap().entries;
    assert!(packs.len() >= 3);
    let publications: BTreeSet<_> = packs
        .iter()
        .map(|entry| {
            let name = ObjectName::parse_checked(&entry.name).unwrap();
            a.pack_slot_publication(name.pack_id().unwrap())
                .unwrap()
                .unwrap()
        })
        .collect();
    assert!(!publications.is_empty());
    assert!(
        publications
            .iter()
            .all(|publication| publication.seq <= before_count as u64)
    );
    let listed: BTreeSet<_> = shared
        .list("i/", None, 1000)
        .unwrap()
        .entries
        .into_iter()
        .map(|entry| entry.name)
        .collect();
    for publication in publications {
        assert!(covering(&listed, &publication.device, publication.seq).is_some());
    }
    assert!(own_segments(&a) - before_count <= 1);
    // Every segment is in a container; none is stored twice.
    let stored_count: u64 = listed
        .iter()
        .map(|name| match ObjectName::parse(name) {
            Some(ObjectName::SegmentContainer { first, last, .. }) => last - first + 1,
            _ => 0,
        })
        .sum();
    assert_eq!(stored_count, own_segments(&a) as u64);

    folder_engine(&b, shared.as_ref()).synchronize().unwrap();
    cipherfs::sync::register_store_content_source(&b, shared.clone()).unwrap();
    for (path, data) in &files {
        assert_eq!(&b.read_file(path).unwrap(), data);
    }
}

/// Mac law-source, 2026-12-20: a copy sealed about 8 GB of packs ahead of the
/// provider and then waited for content confirmation. Each background round
/// put a fixed 128 MiB batch and then walked the whole store for provider
/// barriers, so the walk set the drain rate and every pause lasted 40 to 75
/// minutes. A round now drains sealed packs up to the upload backlog bound.
#[test]
fn a_background_round_drains_sealed_packs_up_to_the_upload_backlog() {
    let root = tempfile::tempdir().unwrap();
    let a = Vault::create(root.path().join("writer"), "pw").unwrap();
    a.set_role(Role::Partial).unwrap();
    let file_size_bytes = 7 * 1024 * 1024;
    let file_count = 24;
    for index in 0..file_count {
        a.write_file(&format!("bulk-{index}"), &noise(index + 1, file_size_bytes))
            .unwrap();
    }
    while a.flush_remote_pack(true).unwrap().is_some() {}
    let shared = Provider::new(&root.path().join("cloud"));
    shared.observe(UploadState::Uploaded, BTreeSet::new(), false);
    configure_test_store(&a, &shared, false).unwrap();
    let engine = VaultSyncEngine::new(&a, &shared).with_remote_pack_barrier(false);
    let store_id = engine.store_id().unwrap();
    let report = engine.synchronize().unwrap();
    assert!(!report.content_budget_exhausted, "{report:?}");
    assert!(
        a.pending_remote_packs_for_store(store_id, 8)
            .unwrap()
            .is_empty()
    );
    assert!(
        pack_size_bytes(&listed(&shared, "p/")) >= u64::from(file_count) * file_size_bytes as u64
    );
}

fn enrolled_pair(root: &std::path::Path) -> (Vault, Vault) {
    let a = Vault::create(root.join("writer"), "pw").unwrap();
    let pending = PendingDevice::new("reader").unwrap();
    let bundle = a.enroll_device(&pending.request().unwrap()).unwrap();
    let b = pending
        .complete(
            root.join("reader"),
            "pw",
            &bundle,
            cipherfs::core::LogicalArtifactLimits::default(),
        )
        .unwrap();
    (a, b)
}

fn own_seq(vault: &Vault) -> u64 {
    let own = vault.device_id().unwrap();
    vault
        .local_frontier()
        .unwrap()
        .into_iter()
        .find(|segment| segment.device == own)
        .map_or(0, |segment| segment.seq)
}

/// The listed container that holds segment `seq` of `device`, if any.
fn covering<'a>(
    names: impl IntoIterator<Item = &'a String>,
    device: &cipherfs::core::index::DeviceId,
    seq: u64,
) -> Option<String> {
    names
        .into_iter()
        .find_map(|name| match ObjectName::parse(name)? {
            ObjectName::SegmentContainer {
                device: found,
                first,
                last,
                ..
            } if found == *device && first <= seq && seq <= last => Some(name.clone()),
            _ => None,
        })
}

fn listed(store: &Provider, prefix: &str) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    let mut after = None;
    loop {
        let page = store.list(prefix, after.as_deref(), 1000).unwrap();
        names.extend(page.entries.into_iter().map(|entry| entry.name));
        match page.next_after {
            Some(next) => after = Some(next),
            None => return names,
        }
    }
}

fn pack_size_bytes(names: &BTreeSet<String>) -> u64 {
    names
        .iter()
        .filter_map(|name| ObjectName::parse_checked(name).ok()?.expected_content())
        .map(|(_, len)| len)
        .sum()
}

#[test]
fn an_unconfirmed_early_object_does_not_hold_back_later_uploads_within_the_budget() {
    uploads_pass_an_unconfirmed_early_object_within_the_budget(Role::Full);
}

#[test]
fn partial_uploads_drain_past_an_early_gap_without_borrowing_confirmation() {
    uploads_pass_an_unconfirmed_early_object_within_the_budget(Role::Partial);
}

fn uploads_pass_an_unconfirmed_early_object_within_the_budget(role: Role) {
    let root = tempfile::tempdir().unwrap();
    let (a, b) = enrolled_pair(root.path());
    a.set_role(role).unwrap();
    // One segment per write.
    let mut options = a.write_options().unwrap();
    options.publisher.publish_window_ms = 0;
    // Model small objects already sealed at the producer before sync.
    options.remote_packs.pack_small_unit_max_bytes = 64 * 1024;
    options.remote_packs.pack_target_bytes = 256 * 1024;
    a.set_write_options(options).unwrap();
    let shared = std::sync::Arc::new(Provider::new(&root.path().join("cloud")));
    let own = a.device_id().unwrap();
    let no_retry = cipherfs::sync::UploadBacklogPolicy {
        stuck_after: Duration::MAX,
        ..Default::default()
    };
    let sync = |vault: &Vault, policy| {
        folder_engine(vault, shared.as_ref())
            .with_upload_backlog_policy(policy)
            .synchronize()
            .unwrap()
    };
    a.write_file("first", &noise(1, 64 * 1024)).unwrap();
    let first_seq = own_seq(&a);
    shared.observe(UploadState::Uploading, BTreeSet::new(), false);
    sync(&a, no_retry);
    let store_id = folder_engine(&a, shared.as_ref()).store_id().unwrap();
    // The first file's index segment and pack never reach the provider.
    let first_container = covering(&listed(&shared, "i/"), &own, first_seq).unwrap();
    let mut stuck = listed(&shared, "p/");
    assert!(!stuck.is_empty());
    stuck.insert(first_container);
    shared.stick(stuck);
    shared.observe(UploadState::Uploaded, BTreeSet::new(), false);

    // Far more segments than one round's offer window.
    let later_count = 400;
    for index in 0..later_count {
        a.write_file(
            &format!("later-{index}"),
            format!("body {index}").as_bytes(),
        )
        .unwrap();
    }
    let top = own_seq(&a);
    assert!(top - first_seq > 3 * 128, "{}", top - first_seq);
    let mut report = sync(&a, no_retry);
    for _ in 0..32 {
        if report.uploaded_packs == 0 && report.uploaded_segments == 0 {
            break;
        }
        report = sync(&a, no_retry);
    }
    // Confirmation still stops at the gap.
    assert!(
        a.store_marks(&store_id)
            .unwrap()
            .get(&own)
            .copied()
            .unwrap_or(0)
            < first_seq
    );
    assert!(
        a.store_content_marks(&store_id)
            .unwrap()
            .get(&own)
            .copied()
            .unwrap_or(0)
            < first_seq
    );
    assert!(report.upload_backlog.unconfirmed_count >= 2, "{report:?}");
    assert!(report.upload_backlog.unconfirmed_size_bytes >= 64 * 1024);
    assert!(report.upload_backlog.oldest_unconfirmed_age_ms.is_some());
    // Yet everything later was written: every own segment is in the store.
    let segments = listed(&shared, "i/");
    for seq in first_seq..=top {
        assert!(
            covering(&segments, &own, seq).is_some(),
            "segment {seq} missing"
        );
    }
    folder_engine(&b, shared.as_ref()).synchronize().unwrap();
    cipherfs::sync::register_store_content_source(&b, shared.clone()).unwrap();
    let last = later_count - 1;
    assert_eq!(
        b.read_file(&format!("later-{last}")).unwrap(),
        format!("body {last}").as_bytes()
    );

    // New uploads stop at the local budget while nothing is confirmed.
    let budget_size_bytes = 1024 * 1024;
    let budget = cipherfs::sync::UploadBacklogPolicy {
        unconfirmed_max_size_bytes: budget_size_bytes,
        ..no_retry
    };
    let file_size_bytes = 256 * 1024;
    let batch_count = 40;
    for index in 0..batch_count {
        a.write_file(
            &format!("batch-{index}"),
            &noise(100 + index, file_size_bytes),
        )
        .unwrap();
    }
    shared.observe(UploadState::Uploading, BTreeSet::new(), false);
    let before = listed(&shared, "p/");
    for _ in 0..3 {
        let report = sync(&a, budget);
        assert!(report.upload_backlog.unconfirmed_size_bytes >= budget_size_bytes);
    }
    let written = pack_size_bytes(&listed(&shared, "p/")) - pack_size_bytes(&before);
    assert!(written > 0);
    assert!(
        written <= budget_size_bytes + 2 * file_size_bytes as u64,
        "{written} bytes written over a {budget_size_bytes}-byte budget"
    );
    // Confirmation drains the backlog and the rest follows, gap or not.
    shared.observe(UploadState::Uploaded, BTreeSet::new(), false);
    for _ in 0..64 {
        let report = sync(&a, budget);
        if report.uploaded_packs == 0 && report.uploaded_segments == 0 {
            break;
        }
    }
    let written = pack_size_bytes(&listed(&shared, "p/")) - pack_size_bytes(&before);
    assert!(written >= batch_count as u64 * file_size_bytes as u64);
    assert!(
        a.store_content_marks(&store_id)
            .unwrap()
            .get(&own)
            .copied()
            .unwrap_or(0)
            < first_seq
    );
    folder_engine(&b, shared.as_ref()).synchronize().unwrap();
    let _reader = cipherfs::sync::register_store_content_source(&b, shared.clone()).unwrap();
    let last = batch_count - 1;
    assert_eq!(
        b.read_file(&format!("batch-{last}")).unwrap(),
        noise(100 + last, file_size_bytes)
    );

    // Removing the final provider gap must release the conservative Partial
    // frontier too, even after offers ran far beyond one bounded page.
    shared.stick(BTreeSet::new());
    for _ in 0..64 {
        sync(&a, budget);
        if a.store_content_marks(&store_id)
            .unwrap()
            .get(&own)
            .copied()
            .unwrap_or(0)
            >= top
        {
            break;
        }
    }
    assert!(a.store_content_marks(&store_id).unwrap()[&own] >= top);
    assert!(a.only_local_versions().unwrap().is_empty());
}

#[test]
fn a_stuck_object_is_recreated_once_newer_objects_are_confirmed() {
    let root = tempfile::tempdir().unwrap();
    let (a, _b) = enrolled_pair(root.path());
    let mut options = a.write_options().unwrap();
    options.publisher.publish_window_ms = 0;
    a.set_write_options(options).unwrap();
    let shared = Provider::new(&root.path().join("cloud"));
    let own = a.device_id().unwrap();
    let policy = cipherfs::sync::UploadBacklogPolicy {
        stuck_after: Duration::ZERO,
        recreate_max_count: 3,
        ..Default::default()
    };
    let sync = || {
        folder_engine(&a, &shared)
            .with_upload_backlog_policy(policy)
            .synchronize()
            .unwrap()
    };
    a.write_file("document", &noise(7, 96 * 1024)).unwrap();
    let document_seq = own_seq(&a);
    shared.observe(UploadState::Uploading, BTreeSet::new(), false);
    sync();
    let store_id = folder_engine(&a, &shared).store_id().unwrap();
    let packs = listed(&shared, "p/");
    assert!(!packs.is_empty());
    let original: Vec<_> = packs
        .iter()
        .map(|name| {
            let name = ObjectName::parse_checked(name).unwrap();
            (
                name,
                std::fs::metadata(root.path().join("cloud").join(name.to_string())).unwrap(),
            )
        })
        .collect();
    shared.stick(packs.clone());

    // A provider that confirms nothing gives no evidence: nothing is rewritten.
    let report = sync();
    assert!(shared.recreated().is_empty());
    assert!(report.upload_backlog.unconfirmed_count > 0);

    // Newer objects confirm while the packs stay stuck: they are re-created.
    shared.observe(UploadState::Uploaded, BTreeSet::new(), false);
    let mut report = sync();
    for _ in 0..4 {
        if a.store_content_marks(&store_id)
            .unwrap()
            .get(&own)
            .copied()
            .unwrap_or(0)
            >= document_seq
        {
            break;
        }
        report = sync();
    }
    let recreated: BTreeSet<_> = shared.recreated().into_iter().collect();
    assert_eq!(recreated, packs);
    assert_eq!(shared.recreated().len(), packs.len(), "each pack once");
    for (name, before) in original {
        // Same name, identical bytes, new file.
        let Fetch::Found(bytes) = shared.get(&name).unwrap() else {
            panic!("re-created pack missing");
        };
        assert!(name.matches_payload(&bytes));
        let after = std::fs::metadata(root.path().join("cloud").join(name.to_string())).unwrap();
        assert_eq!(after.len(), before.len());
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            assert_ne!(after.ino(), before.ino());
        }
    }
    assert!(
        a.store_content_marks(&store_id).unwrap()[&own] >= document_seq,
        "{report:?}"
    );
    // Only objects of the latest round may still wait for their first probe.
    assert!(
        report.upload_backlog.unconfirmed_size_bytes < pack_size_bytes(&packs),
        "{report:?}"
    );
    assert!(listed(&shared, "tmp/").is_empty());
    assert_eq!(
        std::fs::read_dir(root.path().join("cloud/tmp"))
            .unwrap()
            .count(),
        0
    );
}
