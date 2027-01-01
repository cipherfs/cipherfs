//! Reference fixture for the independent decryptor's store replay: two
//! members and one directory store, a third member revoked after a concurrent
//! publication, an epoch change, an overwrite, a deletion and an explicit
//! empty directory. `CIPHERFS_STORE_EXPORT_FIXTURE_PATH` keeps the result for
//! `recover.py export-store`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "support/configured_store.rs"]
mod configured_store;
use configured_store::configure_test_store;

use cipherfs::core::chunking::ChunkingStrategy;
use cipherfs::core::index::KeyEpoch;
use cipherfs::core::vault::{ExportOptions, PendingDevice};
use cipherfs::core::{
    LogicalArtifactLimits, RetentionPolicy, Role, Vault, VaultPolicy, VaultWriteOptions,
};
use cipherfs::sync::{
    DirectoryObjectStore, ObjectStore, ObjectStoreLimits, StoreMaintenanceOptions, VaultSyncEngine,
    register_store_content_source,
};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

struct FixedClock(u64);
impl cipherfs::core::Clock for FixedClock {
    fn now_ms(&self) -> u64 {
        self.0
    }
}

fn noise(seed: u32, len: usize) -> Vec<u8> {
    let mut state = seed.wrapping_mul(2_654_435_761).wrapping_add(1);
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            (state & 0xff) as u8
        })
        .collect()
}

fn sync(vault: &Vault, store: &DirectoryObjectStore) {
    // This fixture requires a complete store snapshot after each step.
    vault.flush_pending_records().unwrap();
    let layout = std::env::var_os("CIPHERFS_STORE_EXPORT_WIDE")
        .map(|_| cipherfs::core::index::store_layout::StoreLayout::new(12, 2).unwrap());
    // Identifying the store creates its descriptor: do it with the fixture's
    // layout before configuring it, or the wide store gets default widths.
    VaultSyncEngine::new(vault, store)
        .with_creation_layout(layout)
        .store_id()
        .unwrap();
    configure_test_store(&vault, store, false).expect("configure store");
    let no_checkpoint = StoreMaintenanceOptions {
        checkpoint_publication_enabled: false,
        ..Default::default()
    };
    VaultSyncEngine::new(vault, store)
        .with_creation_layout(layout)
        .with_maintenance_options(no_checkpoint)
        .synchronize()
        .unwrap();
    // Content upload queues publication records in the same pending log.
    vault.flush_pending_records().unwrap();
    configure_test_store(&vault, store, false).expect("configure store");
    VaultSyncEngine::new(vault, store)
        .with_maintenance_options(no_checkpoint)
        .synchronize()
        .unwrap();
}

fn enroll(sponsor: &Vault, path: &Path, name: &str) -> Vault {
    let pending = PendingDevice::new(name).unwrap();
    let request = pending.request().unwrap();
    let bundle = sponsor.enroll_device(&request).unwrap();
    pending
        .complete(path, "pw", &bundle, LogicalArtifactLimits::default())
        .unwrap()
}

#[test]
fn native_cold_join_reads_directory_log_before_creating_destination() {
    use cipherfs::core::storage::{StoreConfig, StoreLocation};

    let root = tempfile::tempdir().unwrap();
    let store_path = root.path().join("store");
    std::fs::create_dir(&store_path).unwrap();
    let store = DirectoryObjectStore::open(&store_path, ObjectStoreLimits::default()).unwrap();
    let (owner, recovery) =
        Vault::create_with_recovery_key(root.path().join("owner"), "pw").unwrap();
    owner
        .write_file("original.txt", b"from the directory log")
        .unwrap();
    owner
        .set_write_options(VaultWriteOptions {
            chunking: ChunkingStrategy::Fixed {
                chunk_size_bytes: 4,
            },
            ..VaultWriteOptions::default()
        })
        .unwrap();
    let paged = (0..8u32).flat_map(u32::to_be_bytes).collect::<Vec<_>>();
    owner.write_file("paged.bin", &paged).unwrap();
    owner.flush_pending_records().unwrap();
    owner.copy_file("paged.bin", "paged-copy.bin").unwrap();
    sync(&owner, &store);
    let mut init = owner.init_info().unwrap();
    init.stores = vec![StoreConfig::new(
        VaultSyncEngine::new(&owner, &store).store_id().unwrap(),
        StoreLocation::Directory {
            path: store_path,
            cloud_folder: false,
        },
    )];

    let mut wrong_init = init.clone();
    wrong_init.trust_anchor.genesis_hash[0] ^= 1;
    let parent = root.path().join("absent");
    assert!(
        cipherfs::sync::stores::join_with_recovery_key(
            parent.join("vault"),
            "pw",
            "rejected",
            &wrong_init,
            &recovery,
        )
        .is_err()
    );
    assert!(!parent.exists());

    let joined = cipherfs::sync::stores::join_with_recovery_key(
        root.path().join("joined"),
        "pw",
        "joined",
        &init,
        &recovery,
    )
    .unwrap();
    assert_eq!(
        joined.read_file("original.txt").unwrap(),
        b"from the directory log"
    );
    assert_eq!(joined.read_file("paged-copy.bin").unwrap(), paged);

    let mut with_unavailable = init.clone();
    with_unavailable.stores.insert(
        0,
        StoreConfig::new(
            cipherfs::core::StoreId([3; 16]),
            StoreLocation::Directory {
                path: root.path().join("missing-store"),
                cloud_folder: false,
            },
        ),
    );
    let joined = cipherfs::sync::stores::join_with_recovery_key(
        root.path().join("joined-with-unavailable"),
        "pw",
        "joined with unavailable store",
        &with_unavailable,
        &recovery,
    )
    .unwrap();
    assert_eq!(
        joined.read_file("original.txt").unwrap(),
        b"from the directory log"
    );
    assert_eq!(joined.stores().unwrap().len(), 2);
}

#[test]
fn native_cold_join_requires_epoch_opening_at_an_envelope_origin() {
    use cipherfs::core::storage::{StoreConfig, StoreLocation};
    use cipherfs::sync::object_store::Fetch;

    let root = tempfile::tempdir().unwrap();
    let (owner, recovery) =
        Vault::create_with_recovery_key(root.path().join("owner"), "pw").unwrap();
    let mut init = owner.init_info().unwrap();
    let mut stores = Vec::new();
    for directory in ["log", "envelope-only"] {
        let path = root.path().join(directory);
        std::fs::create_dir(&path).unwrap();
        let store = DirectoryObjectStore::open(&path, ObjectStoreLimits::default()).unwrap();
        let id = VaultSyncEngine::new(&owner, &store).store_id().unwrap();
        init.stores.push(StoreConfig::new(
            id,
            StoreLocation::Directory {
                path,
                cloud_folder: false,
            },
        ));
        stores.push(store);
    }
    let authority = &stores[0];
    let orphan = &stores[1];
    owner
        .write_file("original.txt", b"store authority")
        .unwrap();
    sync(&owner, authority);
    let page = authority.list("r/", None, 256).unwrap();
    assert!(!page.entries.is_empty());
    for entry in page.entries {
        let name = cipherfs::core::ObjectName::parse(&entry.name).unwrap();
        let Fetch::Found(bytes) = authority.get(&name).unwrap() else {
            panic!("published recovery object is absent");
        };
        orphan.put(&name, &mut bytes.as_slice()).unwrap();
        authority.delete(&name).unwrap();
    }

    let destination = root.path().join("blocked").join("vault");
    assert!(
        cipherfs::sync::stores::join_with_recovery_key(
            &destination,
            "pw",
            "blocked",
            &init,
            &recovery,
        )
        .is_err()
    );
    assert!(!destination.parent().unwrap().exists());

    sync(&owner, authority);
    let joined = cipherfs::sync::stores::join_with_recovery_key(
        root.path().join("joined"),
        "pw",
        "joined",
        &init,
        &recovery,
    )
    .unwrap();
    assert_eq!(
        joined.read_file("original.txt").unwrap(),
        b"store authority"
    );
}

#[test]
fn bounded_independent_export_fixture() {
    use std::io::Read;

    let Some(path) = std::env::var_os("CIPHERFS_LARGE_EXPORT_FIXTURE_PATH") else {
        return;
    };
    let root = PathBuf::from(path);
    std::fs::create_dir(&root).unwrap();
    std::fs::create_dir(root.join("store")).unwrap();
    let store =
        DirectoryObjectStore::open(root.join("store"), ObjectStoreLimits::default()).unwrap();
    let (vault, recovery) = Vault::create_with_recovery_key(root.join("vault"), "pw").unwrap();
    let options = VaultWriteOptions {
        chunking: ChunkingStrategy::Fixed {
            chunk_size_bytes: 1024 * 1024,
        },
        ..VaultWriteOptions::default()
    };
    vault.set_write_options(options).unwrap();
    vault
        .write_from_reader("large.bin", std::io::repeat(0x91).take(384 * 1024 * 1024))
        .unwrap();
    sync(&vault, &store);
    cipherfs::core::format::refresh_store_description(&root.join("store")).unwrap();
    std::fs::write(
        root.join("recovery-key.txt"),
        recovery.to_text().expose_secret(),
    )
    .unwrap();
    std::fs::write(
        root.join("init-info.json"),
        serde_json::to_vec(&serde_json::json!({
            "format": "cipherfs-init-info",
            "version": 1,
            "trust_anchor": vault.init_info().unwrap().trust_anchor,
            "stores": [],
        }))
        .unwrap(),
    )
    .unwrap();
    vault.close().unwrap();
}

/// Relative file paths with their bytes, and explicit empty directories.
fn tree(root: &Path) -> BTreeMap<String, Option<Vec<u8>>> {
    fn walk(root: &Path, directory: &Path, out: &mut BTreeMap<String, Option<Vec<u8>>>) {
        let mut entries: Vec<_> = std::fs::read_dir(directory)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        entries.sort();
        if entries.is_empty() && directory != root {
            let relative = directory.strip_prefix(root).unwrap();
            out.insert(relative.to_string_lossy().replace('\\', "/"), None);
        }
        for path in entries {
            if path.is_dir() {
                walk(root, &path, out);
            } else {
                let relative = path.strip_prefix(root).unwrap();
                out.insert(
                    relative.to_string_lossy().replace('\\', "/"),
                    Some(std::fs::read(&path).unwrap()),
                );
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(root, root, &mut out);
    out
}

#[test]
fn store_export_reference_fixture() {
    let temporary = tempfile::tempdir().unwrap();
    let directory = std::env::var_os("CIPHERFS_STORE_EXPORT_FIXTURE_PATH")
        .map(PathBuf::from)
        .unwrap_or_else(|| temporary.path().join("fixture"));
    assert!(
        !directory.exists(),
        "fixture writer requires an absent staging directory"
    );
    std::fs::create_dir_all(directory.join("store")).unwrap();
    // The export API requires an anchored parent without symlink components;
    // callers may select /tmp, which is an alias on Apple platforms.
    let directory = directory.canonicalize().unwrap();
    let devices = temporary.path().join("devices");
    let store = Arc::new(
        DirectoryObjectStore::open(directory.join("store"), ObjectStoreLimits::default())
            .unwrap()
            .with_index_container_target_bytes(65_536)
            .unwrap(),
    );

    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let start_clock = Arc::new(FixedClock(now_ms.saturating_sub(45 * 86_400_000)));
    let a = Vault::create_with_clock(devices.join("a"), "pw", start_clock.clone()).unwrap();
    let initial_recovery = a.set_up_recovery_key().unwrap();
    a.set_write_options(VaultWriteOptions {
        chunking: ChunkingStrategy::Fixed {
            chunk_size_bytes: 64 * 1024,
        },
        ..VaultWriteOptions::default()
    })
    .unwrap();
    a.write_file("docs/readme.txt", b"store export fixture\n")
        .unwrap();
    a.write_file("data/big.bin", &noise(7, 200_000)).unwrap();
    const UNIT_BYTES: usize = 64 * 1024;
    let mut mixed_epoch = noise(69, 3 * UNIT_BYTES);
    a.write_file("data/before-move.bin", &mixed_epoch).unwrap();
    a.write_file("to-delete.txt", b"deleted before the end")
        .unwrap();
    a.write_file("overwrite.txt", b"first version, from a")
        .unwrap();
    a.write_file("retirement-example.txt", b"first version")
        .unwrap();
    a.write_file("outcome-example.txt", b"original version")
        .unwrap();
    a.create_directory("empty-dir").unwrap();
    a.write_file("objects/path.txt", b"PATH remains a path")
        .unwrap();
    a.create_directory("objects-1").unwrap();
    a.put_object(b"raw\0/key", b"first object body").unwrap();
    a.put_object(&[0xff; 160], &noise(91, 80_000)).unwrap();
    a.put_object(&[0xa5; 1024], b"maximum key").unwrap();
    a.put_object(b"empty\0object", b"").unwrap();
    a.set_retention_policy(RetentionPolicy::default()).unwrap();
    a.set_vault_policy(VaultPolicy::default()).unwrap();
    sync(&a, &store);
    a.write_file("retirement-example.txt", b"second version")
        .unwrap();
    sync(&a, &store);
    let retirement = a.purge_history("retirement-example.txt").unwrap().unwrap();
    a.cancel_retirement(&retirement).unwrap();
    let abandoned = a.reserve_pack_slot().unwrap();
    a.abandon_pack_slot(abandoned).unwrap();
    sync(&a, &store);

    let b = enroll(&a, &devices.join("b"), "b");
    b.set_clock(start_clock).unwrap();
    b.set_role(Role::Partial).unwrap();
    sync(&b, &store);
    a.write_file("outcome-example.txt", b"new version from a")
        .unwrap();
    sync(&a, &store);
    a.purge_history("outcome-example.txt").unwrap().unwrap();
    sync(&a, &store);
    b.write_file("outcome-example.txt", b"unpublished child from b")
        .unwrap();
    b.flush_pending_records().unwrap();
    let frontier: Vec<_> = b
        .local_frontier()
        .unwrap()
        .into_iter()
        .map(|reference| (reference.device, reference.seq))
        .collect();
    for (_, bytes) in a.export_segments_since(&frontier).unwrap() {
        assert!(!matches!(
            b.import_segment(&bytes).unwrap(),
            cipherfs::core::ImportOutcome::Deferred { .. }
        ));
    }
    let later = b.clock_now_ms().unwrap() + 32 * 86_400_000;
    let shared_later = Arc::new(FixedClock(later));
    b.set_clock(shared_later.clone()).unwrap();
    a.set_clock(shared_later).unwrap();
    b.maintain_retirements().unwrap();
    // Format 1 retired RetireOutcome records: instead, the targeted parent version
    // remains protected and unretired because b's concurrent child depends on it.
    assert!(b.head("outcome-example.txt").unwrap().heads.len() >= 2);
    sync(&b, &store);
    sync(&a, &store);
    // B intentionally has not received this PATH root. The diagnostic codec
    // only reads the signed source; no checkpoint object or mechanism is used.
    a.write_file("namespace-conflict.txt", b"earlier PATH creation wins\n")
        .unwrap();
    a.flush_pending_records().unwrap();
    let mut conflict = None;
    for (name, bytes) in a.export_segments_since(&[]).unwrap() {
        let source = a
            .inspect_checkpoint_source_envelope(name, &bytes)
            .unwrap()
            .unwrap();
        for (ordinal, record) in source.records.iter().enumerate() {
            if let cipherfs::core::index::IndexRecord::Version(version) = record {
                if version.path == "namespace-conflict.txt" && version.parents.is_empty() {
                    conflict = Some((
                        version.identity.object_key.clone(),
                        source.record_commit(ordinal).unwrap().commit_time_ms,
                    ));
                }
            }
        }
    }
    let (conflict_key, root_time_ms) = conflict.unwrap();
    b.close().unwrap();
    let after_conflict = Arc::new(FixedClock(root_time_ms.max(later) + 100));
    a.set_clock(after_conflict.clone()).unwrap();
    let b = Vault::open_with_clock(devices.join("b"), "pw", after_conflict.clone()).unwrap();
    b.put_object(&conflict_key, b"later OBJECT root is rejected")
        .unwrap();
    b.put_object(&conflict_key, b"its descendant is rejected too")
        .unwrap();
    b.write_file("from-b/note.txt", b"written by the second member\n")
        .unwrap();
    b.write_file("overwrite.txt", b"second version, from b")
        .unwrap();
    b.put_object(b"raw\0/key", b"object body from the second member")
        .unwrap();
    sync(&b, &store);
    sync(&a, &store);

    let recovered = Vault::join_with_recovery_key_with_clock(
        devices.join("recovered"),
        "pw",
        "independently ratified recovery member",
        &a.init_info().unwrap(),
        &initial_recovery,
        &a.recovery_join_objects(LogicalArtifactLimits::default())
            .unwrap(),
        LogicalArtifactLimits::default(),
        after_conflict.clone(),
    )
    .unwrap();
    sync(&recovered, &store);
    sync(&a, &store);
    sync(&recovered, &store);
    recovered
        .put_object(
            b"ratified\0object",
            b"recovery member bytes before revocation",
        )
        .unwrap();
    sync(&recovered, &store);
    sync(&a, &store);
    a.revoke_device(recovered.device_id().unwrap()).unwrap();
    sync(&a, &store);
    sync(&b, &store);

    recovered.close().unwrap();

    let c = enroll(&a, &devices.join("c"), "c");
    c.set_clock(after_conflict.clone()).unwrap();
    sync(&c, &store);
    c.write_file(
        "from-c/before-revocation.txt",
        b"accepted: published before the cutoff\n",
    )
    .unwrap();
    sync(&c, &store);
    sync(&a, &store);
    // Published to the store before the revocation, but beyond the sequence
    // the revoker had accepted: every reader must ignore it.
    c.write_file("from-c/beyond-cutoff.txt", b"must not be exported\n")
        .unwrap();
    sync(&c, &store);
    a.move_file("data/before-move.bin", "data/mixed-epoch.bin")
        .unwrap();
    let epoch = a.revoke_device(c.device_id().unwrap()).unwrap();
    assert_ne!(epoch, KeyEpoch([0; 32]));
    let offset = UNIT_BYTES + 17;
    let patch = b"range patch under the new epoch";
    a.write_range("data/mixed-epoch.bin", offset as u64, patch)
        .unwrap();
    mixed_epoch[offset..offset + patch.len()].copy_from_slice(patch);
    a.write_file("after-revocation.txt", b"written under the new epoch\n")
        .unwrap();
    a.put_object(b"epoch\0object", b"object in the new epoch")
        .unwrap();
    a.put_object(b"deleted-object", b"deleted object body")
        .unwrap();
    a.delete_object(b"deleted-object").unwrap();
    a.delete_file("to-delete.txt").unwrap();
    sync(&a, &store);
    sync(&b, &store);

    // Preserve the pre-rotation inputs for the independent EpochKeys-wrap
    // regression. The permanent fixture copies only the final store.
    copy_directory(
        &directory.join("store"),
        &directory.join("pre-rotation-store"),
    );
    std::fs::write(
        directory.join("initial-recovery-key.txt"),
        format!("{}\n", initial_recovery.to_text().expose_secret()),
    )
    .unwrap();
    let recovery = a.rotate_recovery_key().unwrap();
    a.put_object(b"after\0recovery-rotation", b"current recovery key bytes")
        .unwrap();
    sync(&a, &store);
    sync(&b, &store);

    // Two provisional members exercise both notice outcomes. Existing members
    // sign the objection; a separate claim reaches its notice deadline.
    let current_recovery_objects = a
        .recovery_join_objects(LogicalArtifactLimits::default())
        .unwrap();
    let objected = Vault::join_with_recovery_key_with_clock(
        devices.join("objected"),
        "pw",
        "objected recovery member",
        &a.init_info().unwrap(),
        &recovery,
        &current_recovery_objects,
        LogicalArtifactLimits::default(),
        after_conflict.clone(),
    )
    .unwrap();
    let claim = objected.recovery_claim().unwrap();
    sync(&objected, &store);
    sync(&a, &store);
    a.object_recovery_claim(&claim).unwrap();
    sync(&a, &store);
    sync(&objected, &store);
    objected.close().unwrap();

    let activated = Vault::join_with_recovery_key_with_clock(
        devices.join("activated"),
        "pw",
        "activated recovery member",
        &a.init_info().unwrap(),
        &recovery,
        &current_recovery_objects,
        LogicalArtifactLimits::default(),
        after_conflict.clone(),
    )
    .unwrap();
    let active_claim = activated.recovery_claim().unwrap();
    sync(&activated, &store);
    sync(&a, &store);
    sync(&b, &store);
    a.accept_recovery_claim(&active_claim).unwrap();
    b.accept_recovery_claim(&active_claim).unwrap();
    let after_notice = Arc::new(FixedClock(
        activated.clock_now_ms().unwrap() + 8 * 86_400_000,
    ));
    activated.set_clock(after_notice.clone()).unwrap();
    a.set_clock(after_notice.clone()).unwrap();
    b.set_clock(after_notice).unwrap();
    assert!(activated.activate_recovery_claim().unwrap());
    sync(&activated, &store);
    sync(&a, &store);
    sync(&b, &store);
    activated.close().unwrap();

    // Exercise the native writer's sealing threshold so the frozen export
    // contains a real sealed index container as well as open tails.
    for index in 0..64 {
        a.write_file(
            &format!("sealed-container/{index:03}"),
            &noise(index + 200, 256),
        )
        .unwrap();
    }
    sync(&a, &store);
    sync(&b, &store);

    // The Full device publishes one checkpoint over the complete history, so
    // the store holds a `c/` manifest and the exact `k/` objects it reaches
    // (without proposing a finality anchor, which has its own fixture).
    a.flush_pending_records().unwrap();
    configure_test_store(&a, store.as_ref(), false).expect("configure store");
    let reservation = a.reserve_checkpoint_publication().unwrap();
    let mut session = a
        .start_checkpoint_input_build(reservation, Default::default())
        .unwrap();
    while !session.step().unwrap().complete {}
    while session
        .build_shards_step(Default::default(), Default::default())
        .unwrap()
        .root
        .is_none()
    {}
    session.prepare_manifest(Default::default()).unwrap();
    let publisher_engine = VaultSyncEngine::new(&a, store.as_ref());
    while !publisher_engine
        .publish_checkpoint_step(reservation)
        .unwrap()
        .progress
        .complete
    {}
    let manifest = a.prepared_checkpoint_manifest(reservation).unwrap().name();
    sync(&a, &store);
    sync(&b, &store);
    assert!(
        store
            .list("c/", None, 1000)
            .unwrap()
            .entries
            .iter()
            .any(|entry| entry.name == manifest.to_string())
    );
    assert!(!store.list("k/", None, 1000).unwrap().entries.is_empty());
    let manifest_bytes = match store.get(&manifest).unwrap() {
        cipherfs::sync::Fetch::Found(bytes) => bytes,
        cipherfs::sync::Fetch::NotArrived => panic!("published checkpoint is missing"),
    };
    b.start_checkpoint_attestation(manifest, &manifest_bytes)
        .unwrap();
    for _ in 0..1024 {
        let progress = b
            .checkpoint_attestation_step(manifest, &mut |name| match store
                .get(name)
                .map_err(|error| cipherfs::core::Error::Other(error.to_string()))?
            {
                cipherfs::sync::Fetch::Found(bytes) => Ok(Some(bytes)),
                cipherfs::sync::Fetch::NotArrived => Ok(None),
            })
            .unwrap();
        if progress.verified {
            break;
        }
    }
    b.publish_checkpoint_attestation(manifest).unwrap();
    sync(&b, &store);
    sync(&a, &store);
    // A publication barrier seals the native writer's remaining index tail.
    configure_test_store(&a, store.as_ref(), false).expect("configure store");
    VaultSyncEngine::new(&a, store.as_ref())
        .with_maintenance_options(StoreMaintenanceOptions {
            checkpoint_publication_enabled: false,
            ..Default::default()
        })
        .with_publication_barrier(true)
        .synchronize()
        .unwrap();
    assert!(
        tree(&directory.join("store").join("i"))
            .keys()
            .any(|name| !name.rsplit('/').next().unwrap().starts_with(".open-"))
    );

    // Both remaining members pull every missing unit from the store, then
    // export their complete views; the views must agree.
    for vault in [&a, &b] {
        let source: Arc<dyn ObjectStore> = store.clone();
        register_store_content_source(vault, source).unwrap();
        let report = vault.fetch_missing_content().unwrap();
        assert!(report.is_complete(), "{report:?}");
    }
    let expected = directory.join("plaintext");
    let report = a
        .export_plaintext(&expected, ExportOptions::default())
        .unwrap();
    assert!(report.missing_content.is_empty(), "{report:?}");
    assert_eq!(report.objects_directory.as_deref(), Some("objects-2"));
    let from_b = directory.join("b-plaintext");
    let report = b
        .export_plaintext(&from_b, ExportOptions::default())
        .unwrap();
    assert!(report.missing_content.is_empty(), "{report:?}");
    let files = tree(&expected);
    assert_eq!(files, tree(&from_b));
    std::fs::remove_dir_all(&from_b).unwrap();
    assert_eq!(
        files.get("overwrite.txt").cloned().flatten().as_deref(),
        Some(b"second version, from b".as_slice())
    );
    assert!(files.contains_key("from-c/before-revocation.txt"));
    assert!(!files.contains_key("from-c/beyond-cutoff.txt"));
    assert!(!files.contains_key("to-delete.txt"));
    assert!(files.contains_key("after-revocation.txt"));
    assert!(!files.contains_key("data/before-move.bin"));
    assert_eq!(files.get("data/mixed-epoch.bin"), Some(&Some(mixed_epoch)));
    assert_eq!(
        files
            .get("namespace-conflict.txt")
            .cloned()
            .flatten()
            .as_deref(),
        Some(b"earlier PATH creation wins\n".as_slice())
    );
    assert_eq!(files.get("empty-dir"), Some(&None));

    std::fs::write(
        directory.join("recovery-key.txt"),
        format!("{}\n", recovery.to_text().expose_secret()),
    )
    .unwrap();
    std::fs::write(
        directory.join("init-info.json"),
        serde_json::to_vec_pretty(&serde_json::json!({
            "format": "cipherfs-init-info",
            "version": 1,
            "trust_anchor": a.init_info().unwrap().trust_anchor, "stores": [],
        }))
        .unwrap(),
    )
    .unwrap();
    let empty: Vec<&str> = files
        .iter()
        .filter(|(_, bytes)| bytes.is_none())
        .map(|(path, _)| path.as_str())
        .collect();
    std::fs::write(
        directory.join("empty-directories.txt"),
        format!("{}\n", empty.join("\n")),
    )
    .unwrap();
    let mut core_kinds = std::collections::BTreeSet::new();
    let mut extension_kinds = std::collections::BTreeSet::new();
    for (name, bytes) in a.export_segments_since(&[]).unwrap() {
        let source = a
            .inspect_checkpoint_source_envelope(name, &bytes)
            .unwrap()
            .unwrap();
        for record in &source.records {
            use cipherfs::core::index::IndexRecord;
            match record {
                IndexRecord::Genesis { .. } => {
                    core_kinds.insert(16);
                }
                IndexRecord::Version(_) => {
                    core_kinds.insert(1);
                }
                IndexRecord::Member(_) => {
                    core_kinds.insert(17);
                }
                IndexRecord::RecoveryRatification { .. } => {
                    core_kinds.insert(48);
                }
                IndexRecord::MemberUpdate { .. } => {
                    core_kinds.insert(18);
                }
                IndexRecord::Revoke { .. } => {
                    core_kinds.insert(34);
                }
                IndexRecord::EpochKeys { .. } => {
                    core_kinds.insert(32);
                }
                IndexRecord::EpochWrap { .. } => {
                    core_kinds.insert(33);
                }
                IndexRecord::PackLocator(_) => {
                    core_kinds.insert(2);
                }
                IndexRecord::Manifest(page) => {
                    core_kinds.insert(if page.is_root() { 4 } else { 3 });
                }
                IndexRecord::VaultPolicy(_) => {
                    core_kinds.insert(64);
                }
                IndexRecord::RetentionPolicy(_) => {
                    core_kinds.insert(65);
                }
                IndexRecord::RecoveryClaim => {
                    core_kinds.insert(49);
                }
                IndexRecord::RecoveryObjection { .. } => {
                    core_kinds.insert(50);
                }
                IndexRecord::RecoveryClaimActivation { .. } => {
                    core_kinds.insert(51);
                }
                IndexRecord::SyncPosition(_) => {
                    extension_kinds.insert(96);
                }
                IndexRecord::Retire { .. } => {
                    extension_kinds.insert(80);
                }
                IndexRecord::CancelRetire { .. } => {
                    extension_kinds.insert(81);
                }
                IndexRecord::CheckpointAttestation(_) => {
                    extension_kinds.insert(97);
                }
                other => panic!("Production fixture contains unexpected record: {other:?}"),
            }
        }
    }
    // Finality has its own store fixture; dormancy records are not yet emitted.
    assert_eq!(
        core_kinds.into_iter().collect::<Vec<_>>(),
        vec![1, 2, 3, 16, 17, 18, 32, 34, 48, 49, 50, 51, 64, 65]
    );
    assert_eq!(
        extension_kinds.into_iter().collect::<Vec<_>>(),
        vec![80, 81, 96, 97]
    );
    // Keep a separate local-vault copy for the full independent reader. Store-only
    // tests copy only store/, so its presence cannot supply missing remote data.
    a.close().unwrap();
    fn copy_directory(source: &Path, target: &Path) {
        std::fs::create_dir_all(target).unwrap();
        for entry in std::fs::read_dir(source).unwrap() {
            let entry = entry.unwrap();
            if entry.file_type().unwrap().is_dir() {
                copy_directory(&entry.path(), &target.join(entry.file_name()));
            } else {
                std::fs::copy(entry.path(), target.join(entry.file_name())).unwrap();
            }
        }
    }
    copy_directory(&devices.join("a"), &directory.join("local-vault"));
}

#[test]
fn fragmented_default_growth_round_trips_through_store() {
    let temporary = tempfile::tempdir().unwrap();
    let root = std::env::var_os("CIPHERFS_COMPACTION_STORE_FIXTURE_PATH")
        .map(PathBuf::from)
        .unwrap_or_else(|| temporary.path().join("compaction"));
    assert!(!root.exists());
    std::fs::create_dir_all(root.join("store")).unwrap();
    let root = root.canonicalize().unwrap();
    let store = Arc::new(
        DirectoryObjectStore::open(root.join("store"), ObjectStoreLimits::default()).unwrap(),
    );
    let (vault, recovery) = Vault::create_with_recovery_key(root.join("vault"), "pw").unwrap();
    register_store_content_source(&vault, store.clone()).unwrap();
    vault
        .set_write_options(VaultWriteOptions {
            chunking: ChunkingStrategy::Fixed {
                chunk_size_bytes: 1024,
            },
            ..VaultWriteOptions::default()
        })
        .unwrap();
    let mut expected = vec![0x57; 128 * 1024];
    vault.write_file("fragmented.bin", &expected).unwrap();
    sync(&vault, &store);
    assert!(vault.content_units("fragmented.bin").unwrap().len() >= 100);
    let mut options = VaultWriteOptions {
        content_max_units: 95,
        ..VaultWriteOptions::default()
    };
    options.publisher.publish_window_ms = 0;
    vault.set_write_options(options).unwrap();
    vault
        .truncate_file("fragmented.bin", expected.len() as u64 + 1)
        .unwrap();
    expected.push(0);
    assert_eq!(vault.content_units("fragmented.bin").unwrap().len(), 1);
    sync(&vault, &store);
    vault
        .export_plaintext(root.join("plaintext"), ExportOptions::default())
        .unwrap();
    std::fs::write(
        root.join("recovery-key.txt"),
        recovery.to_text().expose_secret(),
    )
    .unwrap();
    std::fs::write(
        root.join("init-info.json"),
        serde_json::to_vec_pretty(&serde_json::json!({
            "format": "cipherfs-init-info",
            "version": 1,
            "trust_anchor": vault.init_info().unwrap().trust_anchor, "stores": [],
        }))
        .unwrap(),
    )
    .unwrap();
    vault.close().unwrap();
    let reopened = Vault::open(root.join("vault"), "pw").unwrap();
    assert_eq!(reopened.read_file("fragmented.bin").unwrap(), expected);
    reopened.close().unwrap();
}
