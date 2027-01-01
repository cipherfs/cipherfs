//! Store synchronization: anti-rollback, forged and truncated segments,
//! metadata round trips and mixed writer policies.
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "support/configured_store.rs"]
mod configured_store;
use configured_store::configure_test_store;

use cipherfs::core::crypto::EncryptionAlgorithm;
use cipherfs::core::index::{ObjectName, Segment, segment};
use cipherfs::core::{Vault, VaultWriteOptions};
use cipherfs::sync::{
    DirectoryObjectStore, Fetch, ObjectPage, ObjectStore, ObjectStoreLimits, ObjectStoreResult,
    PutResult, SyncEngineError, VaultSyncEngine,
};
use std::io::Read;
use std::path::Path;
use std::sync::{Arc, Mutex};

#[path = "support/index_objects.rs"]
mod index_objects;
use index_objects::{container_of, put_container, stored_segment};

fn store(path: &Path) -> DirectoryObjectStore {
    std::fs::create_dir_all(path).unwrap();
    DirectoryObjectStore::open(path, ObjectStoreLimits::default()).unwrap()
}

fn exchange_engine<'a>(vault: &'a Vault, store: &'a dyn ObjectStore) -> VaultSyncEngine<'a> {
    // These protocol fixtures explicitly wait for a signed exchange boundary.
    let mut options = vault.write_options().unwrap();
    options.publisher.publish_window_ms = 0;
    vault.set_write_options(options).unwrap();
    vault.flush_pending_records().unwrap();
    // A refused store stays unconfigured; the round itself reports why.
    let _ = configure_test_store(vault, store, false);
    VaultSyncEngine::new(vault, store)
}

fn pair(root: &Path) -> (Vault, Vault) {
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
    a.add_content_source(b.cached_ciphertext_source().unwrap())
        .unwrap();
    b.add_content_source(a.cached_ciphertext_source().unwrap())
        .unwrap();
    (a, b)
}

/// Replays a frozen listing taken earlier, as a lagging replica would.
struct FrozenListing<'a> {
    inner: &'a dyn ObjectStore,
    frozen: Mutex<Option<Vec<ObjectPage>>>,
}

impl ObjectStore for FrozenListing<'_> {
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
        self.inner.get(name)
    }
    fn list(
        &self,
        prefix: &str,
        after: Option<&str>,
        page: usize,
    ) -> ObjectStoreResult<ObjectPage> {
        if prefix == "i/" {
            if let Some(pages) = self.frozen.lock().unwrap().as_ref() {
                let mut entries: Vec<_> = pages
                    .iter()
                    .flat_map(|page| page.entries.clone())
                    .filter(|entry| after.is_none_or(|after| entry.name.as_str() > after))
                    .collect();
                entries.truncate(page);
                return Ok(ObjectPage {
                    entries,
                    next_after: None,
                });
            }
        }
        self.inner.list(prefix, after, page)
    }
    fn delete(&self, name: &ObjectName) -> ObjectStoreResult<()> {
        self.inner.delete(name)
    }
}

#[test]
fn replaying_an_older_listing_never_regresses_a_device() {
    let root = tempfile::tempdir().unwrap();
    let (a, b) = pair(root.path());
    let shared = store(&root.path().join("store"));
    a.write_file("doc", b"v1").unwrap();
    exchange_engine(&a, &shared).synchronize().unwrap();
    let old_listing = shared.list("i/", None, 1000).unwrap();
    a.write_file("doc", b"v2").unwrap();
    exchange_engine(&a, &shared).synchronize().unwrap();
    exchange_engine(&b, &shared).synchronize().unwrap();
    assert_eq!(b.read_file("doc").unwrap(), b"v2");
    let frontier = b.local_frontier().unwrap();
    let replay = FrozenListing {
        inner: &shared,
        frozen: Mutex::new(Some(vec![old_listing])),
    };
    let report = exchange_engine(&b, &replay).synchronize().unwrap();
    assert_eq!(report.applied_segments, 0);
    assert_eq!(b.read_file("doc").unwrap(), b"v2");
    assert_eq!(b.local_frontier().unwrap(), frontier);
    // Re-offering an old segment directly is a duplicate, not a rollback.
    let (_, old) = a.export_segments_since(&[]).unwrap().remove(1);
    assert_eq!(
        b.import_segment(&old).unwrap(),
        cipherfs::core::ImportOutcome::Duplicate
    );
}

#[test]
fn a_different_object_at_an_accepted_position_cannot_acknowledge_content() {
    use cipherfs::core::storage::CiphertextSource;
    use cipherfs::core::vault::Holder;

    let root = tempfile::tempdir().unwrap();
    let a = Vault::create(root.path().join("a"), "password").unwrap();
    let pending = cipherfs::core::vault::PendingDevice::new("reader").unwrap();
    let bundle = a.enroll_device(&pending.request().unwrap()).unwrap();
    let b = pending
        .complete(
            root.path().join("b"),
            "password",
            &bundle,
            cipherfs::core::LogicalArtifactLimits::default(),
        )
        .unwrap();
    a.write_file("doc", b"content not yet held by the store")
        .unwrap();
    for (_, bytes) in a.export_segments_since(&[]).unwrap() {
        b.import_segment(&bytes).unwrap();
    }
    let version = b.head("doc").unwrap().version;
    let (original_name, original_bytes) = a.export_segments_since(&[]).unwrap().pop().unwrap();
    let (device, seq) = match original_name {
        ObjectName::Segment { device, seq, .. } => Some((device, seq)),
        _ => None,
    }
    .expect("the exported write must be a segment");

    let shared = Arc::new(store(&root.path().join("store")));
    // The store belongs to this vault before the test places an object directly.
    shared
        .create_descriptor(
            &cipherfs::core::format::StoreDescriptor::new(
                b.vault_id().unwrap(),
                Default::default(),
            )
            .to_bytes(),
        )
        .unwrap();
    let different_bytes = b"a different object at the accepted position";
    let different_name = ObjectName::segment_container(device, seq, seq, different_bytes).unwrap();
    shared
        .put(&different_name, &mut different_bytes.as_slice())
        .unwrap();
    let engine = exchange_engine(&b, shared.as_ref());
    let store_id = engine.store_id().unwrap();
    let report = engine.synchronize().unwrap();
    assert!(report.waiting_for_content_segments > 0);
    // Index replication is independent of content confirmation. Require the
    // exact accepted original, while the content frontier below must stay back.
    assert_eq!(
        stored_segment(shared.as_ref(), &device, seq),
        Some(original_bytes.clone())
    );
    assert!(
        b.store_marks(&store_id)
            .unwrap()
            .get(&device)
            .copied()
            .unwrap_or(0)
            >= seq
    );
    assert!(
        b.store_content_marks(&store_id)
            .unwrap()
            .get(&device)
            .copied()
            .unwrap_or(0)
            < seq
    );
    assert!(
        !b.version_availability(&version)
            .unwrap()
            .contains(&Holder::Store(store_id))
    );

    // The author supplies the sealed pack. The receiver never assembles a
    // replacement from fetched units, and the unrelated object stays put.
    let upload = exchange_engine(&a, shared.as_ref()).synchronize().unwrap();
    assert!(upload.uploaded_packs > 0);
    let report = engine.synchronize().unwrap();
    assert_eq!(report.waiting_for_content_segments, 0);
    assert_eq!(
        stored_segment(shared.as_ref(), &device, seq),
        Some(original_bytes)
    );
    assert_eq!(
        shared.get(&different_name).unwrap(),
        Fetch::Found(different_bytes.to_vec())
    );
    assert!(
        b.store_content_marks(&store_id)
            .unwrap()
            .get(&device)
            .copied()
            .unwrap_or(0)
            >= seq
    );
    assert!(
        b.version_availability(&version)
            .unwrap()
            .contains(&Holder::Store(store_id))
    );
    let source = cipherfs::sync::StoreContentSource::new(
        shared,
        Arc::new(b.pack_locator_index().unwrap()),
        "repaired-store".into(),
    );
    let units = b.segment_units(&device, seq).unwrap();
    assert!(!units.is_empty());
    for (hash, plain_len) in units {
        let bytes = source.fetch_ciphertext(&hash).unwrap().unwrap();
        assert!(
            bytes.len() as u64
                <= u64::from(plain_len)
                    + u64::from(cipherfs::core::index::PACKED_UNIT_OVERHEAD_BYTES)
        );
        assert!(b.unit_opens_for_test(&hash, &bytes).unwrap());
    }
}

fn put_forged(store: &DirectoryObjectStore, vault: &Vault, seq: u64) -> ObjectName {
    // A key that is no member, sealing with a key that is not the vault's.
    let forger = cipherfs::core::crypto::DeviceKey::generate().unwrap();
    let forged = Segment {
        causality: cipherfs::core::index::SegmentCausality {
            base: cipherfs::core::index::SourceBase::Anchor(
                vault.init_info().unwrap().trust_anchor.genesis_hash,
            ),
            ..Default::default()
        },
        format: cipherfs::core::wire::LOCAL_MAX_FORMAT,
        vault_id: vault.vault_id().unwrap(),
        device: forger.device_id(),
        seq,
        prev: (seq > 1).then_some([1; 32]),
        epoch: vault.current_epoch().unwrap(),
        time_ms: 1,
        batch: None,
        records: vec![],
        record_commits: Vec::new(),
        record_bodies: vec![],
    };
    let bytes = segment::encode(&forged, &segment::index_key(&[9; 32]), &forger).unwrap();
    put_container(store, &[bytes])
}

#[test]
fn gaps_and_truncated_segments_wait_and_forged_ones_fail_explicitly() {
    let root = tempfile::tempdir().unwrap();
    let (a, b) = pair(root.path());
    let shared = store(&root.path().join("store"));
    a.write_file("one", b"1").unwrap();
    exchange_engine(&a, &shared).synchronize().unwrap();
    // A chain that starts at a gap is never fetched.
    put_forged(&shared, &a, 2);
    // A truncated copy of a real segment is not-arrived.
    a.write_file("two", b"2").unwrap();
    let (_, real) = a.export_segments_since(&[]).unwrap().pop().unwrap();
    let (real_container, real) = container_of(&[real]);
    let mut path = root.path().join("store");
    for component in real_container.to_string().split('/') {
        path.push(component);
    }
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, &real[..real.len() / 2]).unwrap();
    let report = exchange_engine(&b, &shared).synchronize().unwrap();
    assert_eq!(report.pending_segments, 2);
    assert!(b.exists("one").unwrap());
    assert!(!b.exists("two").unwrap());
    // Once the object arrives completely the reader catches up.
    std::fs::write(&path, &real).unwrap();
    exchange_engine(&b, &shared).synchronize().unwrap();
    assert_eq!(b.read_file("two").unwrap(), b"2");
    // A complete forged chain fails authentication explicitly and changes nothing.
    put_forged(&shared, &a, 1);
    let before = b.local_frontier().unwrap();
    assert!(matches!(
        exchange_engine(&b, &shared).synchronize(),
        Err(SyncEngineError::Core(cipherfs::core::Error::Corrupted(_)))
    ));
    assert_eq!(b.local_frontier().unwrap(), before);
    assert_eq!(b.members().unwrap().len(), 2);
}

#[test]
fn a_store_of_another_vault_is_refused() {
    let root = tempfile::tempdir().unwrap();
    let (a, _) = pair(root.path());
    let other = Vault::create(root.path().join("other"), "password").unwrap();
    let shared = store(&root.path().join("store"));
    exchange_engine(&other, &shared).synchronize().unwrap();
    assert!(matches!(
        exchange_engine(&a, &shared).synchronize(),
        Err(SyncEngineError::ForeignStore)
    ));
}

#[test]
fn mtime_executable_and_writer_policy_round_trip_through_a_store() {
    let root = tempfile::tempdir().unwrap();
    let (a, b) = pair(root.path());
    let shared = store(&root.path().join("store"));
    for (index, algorithm) in [EncryptionAlgorithm::XChaCha20Poly1305]
        .into_iter()
        .enumerate()
    {
        a.set_write_options(VaultWriteOptions {
            encryption_algorithm: algorithm,
            ..VaultWriteOptions::default()
        })
        .unwrap();
        let path = format!("file-{index}");
        a.write_file(&path, &vec![index as u8; 200_000]).unwrap();
        a.set_mtime(&path, 1_700_000_000_000_000_000 + index as i64)
            .unwrap();
    }
    a.set_executable("file-0", true).unwrap();
    exchange_engine(&a, &shared).synchronize().unwrap();
    exchange_engine(&b, &shared).synchronize().unwrap();
    for index in 0..1u8 {
        let path = format!("file-{index}");
        let info = b.get_file_info(&path).unwrap();
        assert_eq!(info.mtime_ns, 1_700_000_000_000_000_000 + i64::from(index));
        assert!(info.executable);
        assert_eq!(b.read_file(&path).unwrap(), vec![index; 200_000]);
    }
    // Range edits by the other device keep authenticating original units.
    b.write_range("file-0", 7, b"patched").unwrap();
    exchange_engine(&b, &shared).synchronize().unwrap();
    exchange_engine(&a, &shared).synchronize().unwrap();
    let mut expected = vec![0u8; 200_000];
    expected[7..14].copy_from_slice(b"patched");
    assert_eq!(a.read_file("file-0").unwrap(), expected);
    assert!(a.get_file_info("file-0").unwrap().executable);
}

#[test]
fn recovery_join_receives_independent_ratification_through_ordinary_store_sync() {
    let root = tempfile::tempdir().unwrap();
    let (a, recovery) = Vault::create_with_recovery_key(root.path().join("a"), "pw").unwrap();
    let shared = store(&root.path().join("store"));
    a.write_file("before", b"original content").unwrap();
    exchange_engine(&a, &shared).synchronize().unwrap();
    let b = Vault::join_with_recovery_key(
        root.path().join("b"),
        "pw",
        "recovered",
        &a.init_info().unwrap(),
        &recovery,
        &a.recovery_join_objects(cipherfs::core::LogicalArtifactLimits::default())
            .unwrap(),
        cipherfs::core::LogicalArtifactLimits::default(),
    )
    .unwrap();
    let identity = b.device_id().unwrap();
    assert!(
        b.list_devices()
            .unwrap()
            .iter()
            .any(|device| device.is_self && device.recovery_pending)
    );
    assert!(
        b.rotate_recovery_key()
            .unwrap_err()
            .to_string()
            .contains("provisional")
    );
    assert!(
        b.enroll_device(
            &cipherfs::core::vault::PendingDevice::new("blocked")
                .unwrap()
                .request()
                .unwrap()
        )
        .is_err()
    );
    b.write_file("recovered", b"works before ratification")
        .unwrap();
    b.set_role(cipherfs::core::Role::Partial).unwrap();
    exchange_engine(&b, &shared).synchronize().unwrap();
    assert!(b.rotate_recovery_key().is_err());
    exchange_engine(&a, &shared).synchronize().unwrap();
    exchange_engine(&b, &shared).synchronize().unwrap();
    b.add_content_source(a.cached_ciphertext_source().unwrap())
        .unwrap();
    assert!(
        !b.list_devices()
            .unwrap()
            .iter()
            .any(|device| device.is_self && device.recovery_pending)
    );
    assert_eq!(b.read_file("before").unwrap(), b"original content");
    b.rotate_recovery_key().unwrap();
    assert_eq!(b.device_id().unwrap(), identity);
    exchange_engine(&b, &shared).synchronize().unwrap();
    exchange_engine(&a, &shared).synchronize().unwrap();
    assert_eq!(a.current_epoch().unwrap(), b.current_epoch().unwrap());
    drop(b);
    let b = Vault::open(root.path().join("b"), "pw").unwrap();
    let pending = cipherfs::core::vault::PendingDevice::new("after-ratification").unwrap();
    b.enroll_device(&pending.request().unwrap()).unwrap();
    assert_eq!(b.device_id().unwrap(), identity);
}

#[test]
fn fresh_recovery_device_reads_a_nondefault_directory_store() {
    use cipherfs::core::index::store_layout::StoreLayout;
    for (digits, chars) in [(12, 0), (14, 2), (15, 1)] {
        let root = tempfile::tempdir().unwrap();
        let (writer, recovery) =
            Vault::create_with_recovery_key(root.path().join("writer"), "pw").unwrap();
        let path = root.path().join("store");
        let shared = store(&path);
        let layout = StoreLayout::new(digits, chars).unwrap();
        shared
            .create_descriptor(
                &cipherfs::core::format::StoreDescriptor::new(writer.vault_id().unwrap(), layout)
                    .to_bytes(),
            )
            .unwrap();
        writer
            .write_file("restored.txt", b"declared layout")
            .unwrap();
        exchange_engine(&writer, &shared).synchronize().unwrap();
        let id = exchange_engine(&writer, &shared).store_id().unwrap();
        writer
            .add_store(cipherfs::core::storage::StoreConfig {
                creation_layout: Some(layout),
                name_encoding: cipherfs::core::ObjectNameEncoding::CURRENT,
                credential_ref: None,
                id,
                location: cipherfs::core::storage::StoreLocation::Directory {
                    cloud_folder: false,
                    path,
                },
            })
            .unwrap();
        let reader =
            cipherfs::sync::stores::join_with_recovery_key_with_credential_context_and_maintenance(
                root.path().join("reader"),
                "pw",
                "reader",
                &writer.init_info().unwrap(),
                &recovery,
                cipherfs::sync::CredentialContext::environment_default(),
                cipherfs::core::LogicalArtifactLimits::default(),
                cipherfs::sync::StoreMaintenanceOptions::default(),
            )
            .unwrap();
        assert_eq!(
            reader.read_file("restored.txt").unwrap(),
            b"declared layout"
        );
    }
}

#[test]
fn oversized_recovery_proof_fails_before_normal_pack_sync() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("a");
    let (a, _recovery) = Vault::create_with_recovery_key(&path, "pw").unwrap();
    let objects = root.path().join("store");
    let shared = store(&objects);
    exchange_engine(&a, &shared).synchronize().unwrap();
    a.write_file("new", b"normal pack still uploads").unwrap();
    let (_, proof) = a
        .recovery_envelope(cipherfs::core::LogicalArtifactLimits::default())
        .unwrap()
        .unwrap();
    let max_object_size_bytes = proof.len() as u64 - 1;
    drop(shared);
    let limited = DirectoryObjectStore::open(
        &objects,
        ObjectStoreLimits {
            max_object_size_bytes,
        },
    )
    .unwrap();
    let before = limited.list("p/", None, 1000).unwrap();
    assert!(matches!(
        exchange_engine(&a, &limited).synchronize(),
        Err(SyncEngineError::Transport(
            cipherfs::sync::ObjectStoreError::ObjectTooLarge {
                max_object_size_bytes: maximum
            }
        )) if maximum == max_object_size_bytes
    ));
    assert_eq!(limited.list("p/", None, 1000).unwrap(), before);
    assert!(!objects.join("m").exists());
    let normal = store(&objects);
    let report = exchange_engine(&a, &normal).synchronize().unwrap();
    assert_eq!(report.uploaded_packs, 1);
    assert!(report.uploaded_segments > 0);
    let after = normal.list("p/", None, 1000).unwrap();
    assert_eq!(after.entries.len(), before.entries.len() + 1);
    assert!(
        after
            .entries
            .iter()
            .all(|entry| entry.size_bytes <= max_object_size_bytes),
        "the regular pack must fit the store limit that rejected the recovery envelope"
    );
}
