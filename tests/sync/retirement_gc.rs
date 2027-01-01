//! General retirement and concurrent-writer GC baselines, requiring anchored execution.
#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]
use cipherfs::core::index::RetentionPolicy;
use cipherfs::core::index::retirement::DAY_MS;
use cipherfs::core::storage::{StoreConfig, StoreLocation};
use cipherfs::core::vault::StoreReclaimer;
use cipherfs::core::{Clock, Vault, VersionId};
use cipherfs::sync::{
    DirectoryObjectStore, Fetch, ObjectName, ObjectStore, ObjectStoreLimits, VaultSyncEngine,
    register_store_content_source,
};
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicU64, Ordering},
};
const HOUR_MS: u64 = DAY_MS / 24;

struct FakeClock(AtomicU64);
impl Clock for FakeClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}
impl FakeClock {
    fn advance(&self, elapsed_ms: u64) {
        self.0.fetch_add(elapsed_ms, Ordering::SeqCst);
    }
}
fn setup() -> (
    tempfile::TempDir,
    Arc<FakeClock>,
    Vault,
    Arc<DirectoryObjectStore>,
) {
    let dir = tempfile::tempdir().unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let clock = Arc::new(FakeClock(AtomicU64::new(now)));
    let v = Vault::create_with_clock(dir.path().join("v"), "pw", clock.clone()).unwrap();
    v.set_retention_policy(RetentionPolicy {
        grace_ms: HOUR_MS,
        local_drop_margin_ms: HOUR_MS,
        store_gc_delay_ms: DAY_MS,
        ..Default::default()
    })
    .unwrap();
    std::fs::create_dir(dir.path().join("store")).unwrap();
    let store = Arc::new(
        DirectoryObjectStore::open(dir.path().join("store"), ObjectStoreLimits::default()).unwrap(),
    );
    // The store belongs to this vault before tests place objects in it directly.
    store
        .create_descriptor(
            &cipherfs::core::format::StoreDescriptor::new(
                v.vault_id().unwrap(),
                Default::default(),
            )
            .to_bytes(),
        )
        .unwrap();
    register_store_content_source(&v, store.clone()).unwrap();
    (dir, clock, v, store)
}
fn packs(store: &dyn ObjectStore) -> Vec<ObjectName> {
    store
        .list("p/", None, 1000)
        .unwrap()
        .entries
        .iter()
        .map(|e| ObjectName::parse(&e.name).unwrap())
        .collect()
}

struct MutationDuringPackRead {
    store: Arc<DirectoryObjectStore>,
    vault: Vault,
    original: Option<ObjectName>,
    mutated: AtomicBool,
    defer_packs: AtomicBool,
    deferred_pack_writes: AtomicU64,
    original_range_reads: AtomicU64,
}
impl ObjectStore for MutationDuringPackRead {
    fn limits(&self) -> ObjectStoreLimits {
        self.store.limits()
    }
    fn put(
        &self,
        n: &ObjectName,
        p: &mut dyn std::io::Read,
    ) -> cipherfs::sync::ObjectStoreResult<cipherfs::sync::PutResult> {
        if n.pack_id().is_some() && self.defer_packs.load(Ordering::SeqCst) {
            self.deferred_pack_writes.fetch_add(1, Ordering::SeqCst);
            return Ok(cipherfs::sync::PutResult::Deferred);
        }
        self.store.put(n, p)
    }
    fn get(&self, name: &ObjectName) -> cipherfs::sync::ObjectStoreResult<Fetch> {
        self.store.get(name)
    }
    fn get_to_writer(
        &self,
        name: &ObjectName,
        output: &mut (dyn std::io::Write + Send),
    ) -> cipherfs::sync::ObjectStoreResult<bool> {
        self.store.get_to_writer(name, output)
    }
    fn get_range(
        &self,
        name: &ObjectName,
        offset: u64,
        length: u64,
    ) -> cipherfs::sync::ObjectStoreResult<Fetch> {
        if Some(*name) == self.original {
            self.original_range_reads.fetch_add(1, Ordering::SeqCst);
            if !self.mutated.swap(true, Ordering::SeqCst) {
                self.vault.copy_file("small", "copy").map_err(|_| {
                    cipherfs::sync::ObjectStoreError::Transport("local mutation failed")
                })?;
            }
        }
        self.store.get_range(name, offset, length)
    }
    fn read_descriptor(&self) -> cipherfs::sync::ObjectStoreResult<Option<Vec<u8>>> {
        self.store.read_descriptor()
    }
    fn list(
        &self,
        prefix: &str,
        after: Option<&str>,
        page: usize,
    ) -> cipherfs::sync::ObjectStoreResult<cipherfs::sync::ObjectPage> {
        self.store.list(prefix, after, page)
    }
    fn delete(&self, n: &ObjectName) -> cipherfs::sync::ObjectStoreResult<()> {
        self.store.delete(n)
    }
}

fn bytes(state: &mut u64, length: usize) -> Vec<u8> {
    (0..length)
        .map(|_| {
            *state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            (*state >> 56) as u8
        })
        .collect()
}

fn retire(vault: &Vault, version: &VersionId, mut round: impl FnMut()) {
    for _ in 0..32 {
        round();
        match vault.purge_version(version) {
            Ok(Some(_)) => return,
            Err(cipherfs::core::Error::InvalidConfig(_)) => {}
            result => panic!("retirement failed: {result:?}"),
        }
    }
    panic!("retirement was never published");
}

fn setup_partly_dead_pack() -> (
    tempfile::TempDir,
    Arc<FakeClock>,
    Vault,
    Arc<DirectoryObjectStore>,
    ObjectName,
) {
    let (dir, clock, vault, store) = setup();
    let engine = VaultSyncEngine::new(&vault, store.as_ref());
    let store_id = engine.store_id().unwrap();
    vault
        .add_store(StoreConfig::new(
            store_id,
            StoreLocation::Directory {
                path: dir.path().join("store"),
                cloud_folder: false,
            },
        ))
        .unwrap();
    vault
        .set_store_reclaimer(&store_id, Some(StoreReclaimer::SameAccess))
        .unwrap();

    vault
        .write_file("large", &bytes(&mut 7, 128 * 1024))
        .unwrap();
    let old = vault.head("large").unwrap().version;
    vault.write_file("small", b"live").unwrap();
    let old_units = vault.content_units("large").unwrap();
    let live_units = vault.content_units("small").unwrap();
    let pack = (0..32)
        .find_map(|_| {
            engine.synchronize().unwrap();
            clock.advance(2 * HOUR_MS);
            vault
                .known_pack_locators()
                .unwrap()
                .into_iter()
                .find(|locator| {
                    locator
                        .units()
                        .iter()
                        .any(|unit| old_units.contains(&unit.0))
                        && locator
                            .units()
                            .iter()
                            .any(|unit| live_units.contains(&unit.0))
                        && packs(store.as_ref()).contains(&locator.pack)
                })
                .map(|locator| locator.pack)
        })
        .expect("the original pack holds live and soon-to-be-retired units");

    vault.write_file("large", b"replacement").unwrap();
    retire(&vault, &old, || {
        engine.synchronize().unwrap();
        clock.advance(2 * HOUR_MS);
    });
    clock.advance(DAY_MS + HOUR_MS);
    (dir, clock, vault, store, pack)
}

#[test]
fn anchored_repack_leaves_a_preexisting_tail_open_without_barrier() {
    let (_dir, clock, vault, store, pack) = setup_partly_dead_pack();
    let source = MutationDuringPackRead {
        store,
        vault: vault.clone(),
        original: Some(pack),
        mutated: AtomicBool::new(false),
        defer_packs: AtomicBool::new(false),
        deferred_pack_writes: AtomicU64::new(0),
        original_range_reads: AtomicU64::new(0),
    };
    let engine = VaultSyncEngine::new(&vault, &source).with_remote_pack_barrier(false);
    for round in 0..64u8 {
        let (hash, tail) = vault.seal_unit_for_test(&[round; 24]).unwrap();
        vault.append_remote_pack_unit(hash, &tail).unwrap();
        engine.synchronize().unwrap();
        let open = vault.flush_repair_pack().unwrap();
        if source.mutated.load(Ordering::SeqCst) {
            let open = open.expect("the planner closed the producer's tail");
            assert!(open.locator.units().iter().any(|unit| unit.0 == hash));
            return;
        }
        vault
            .cancel_remote_pack_upload(&open.expect("the tail should stay open"))
            .unwrap();
        clock.advance(2 * HOUR_MS);
    }
    panic!("the planner never read a survivor");
}

#[test]
fn anchored_repack_preserves_a_copy_made_during_the_range_read() {
    let (_dir, clock, vault, store, pack) = setup_partly_dead_pack();
    let engine = VaultSyncEngine::new(&vault, store.as_ref());
    let mutating = MutationDuringPackRead {
        store: store.clone(),
        vault: vault.clone(),
        original: Some(pack),
        mutated: AtomicBool::new(false),
        defer_packs: AtomicBool::new(false),
        deferred_pack_writes: AtomicU64::new(0),
        original_range_reads: AtomicU64::new(0),
    };
    let mutation_engine = VaultSyncEngine::new(&vault, &mutating);
    for _ in 0..64 {
        mutation_engine.synchronize().unwrap();
        clock.advance(2 * HOUR_MS);
        if mutating.mutated.load(Ordering::SeqCst) {
            break;
        }
    }
    assert!(mutating.mutated.load(Ordering::SeqCst));
    let mut repacked = 0;
    let gone = (0..128).any(|_| {
        repacked += engine.synchronize().unwrap().gc.repacked_packs;
        clock.advance(2 * HOUR_MS);
        store.get(&pack).unwrap() == Fetch::NotArrived
    });
    assert!(
        gone,
        "the original pack must leave the store: {:?}",
        vault.reclamation_status()
    );
    assert_eq!(repacked, 1);
    assert_eq!(vault.read_file("small").unwrap(), b"live");
    assert_eq!(vault.read_file("copy").unwrap(), b"live");
}

#[test]
fn staging_recovers_after_deferred_write_then_missing_file() {
    recover_staging_after_deferred_write(false);
}

#[test]
fn staging_recovers_after_deferred_write_then_truncated_file() {
    recover_staging_after_deferred_write(true);
}

fn recover_staging_after_deferred_write(truncated: bool) {
    let (dir, clock, vault, store) = setup();
    vault.set_role(cipherfs::core::Role::Partial).unwrap();
    let mut options = vault.write_options().unwrap();
    options.publisher.publish_window_ms = 0;
    options.remote_packs.index_stub_quiet_ms = 0;
    vault.set_write_options(options).unwrap();
    let pending = cipherfs::core::vault::PendingDevice::new("reader").unwrap();
    let enrollment = vault.enroll_device(&pending.request().unwrap()).unwrap();
    let peer = pending
        .complete(
            dir.path().join("peer"),
            "pw",
            &enrollment,
            Default::default(),
        )
        .unwrap();
    peer.set_clock(clock.clone()).unwrap();
    register_store_content_source(&peer, store.clone()).unwrap();
    let source = MutationDuringPackRead {
        store: store.clone(),
        vault: vault.clone(),
        original: None,
        mutated: AtomicBool::new(false),
        defer_packs: AtomicBool::new(true),
        deferred_pack_writes: AtomicU64::new(0),
        original_range_reads: AtomicU64::new(0),
    };
    let engine = VaultSyncEngine::new(&vault, &source);
    let body = b"content pending in the upload spool";
    vault.write_file("pending", body).unwrap();
    engine.synchronize().unwrap();
    assert!(source.deferred_pack_writes.load(Ordering::SeqCst) > 0);
    let prepared = vault.pending_remote_packs(8).unwrap().pop().unwrap();
    let replica_path = dir.path().join("replica");
    std::fs::create_dir(&replica_path).unwrap();
    let replica =
        Arc::new(DirectoryObjectStore::open(&replica_path, ObjectStoreLimits::default()).unwrap());
    replica
        .create_descriptor(
            &cipherfs::core::format::StoreDescriptor::new(
                vault.vault_id().unwrap(),
                Default::default(),
            )
            .to_bytes(),
        )
        .unwrap();
    let original_bytes = vault.prepared_remote_pack_bytes(&prepared).unwrap();
    replica
        .put(&prepared.locator.pack, &mut original_bytes.as_slice())
        .unwrap();
    register_store_content_source(&vault, replica).unwrap();
    let slot = prepared.prepared.pack_id.slot();
    let path = dir
        .path()
        .join("v/staging")
        .join(format!("{slot:016x}.pack"));
    if truncated {
        std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_len(1)
            .unwrap();
    } else {
        std::fs::remove_file(&path).unwrap();
    }
    source.defer_packs.store(false, Ordering::SeqCst);
    assert!(engine.synchronize().unwrap().uploaded_packs > 0);
    assert!(!path.exists());
    assert!(vault.pending_remote_packs(8).unwrap().is_empty());
    assert!(
        vault
            .pack_slot_publication(prepared.prepared.pack_id)
            .unwrap()
            .is_some()
    );
    assert!(
        vault
            .store_has_pack(&engine.store_id().unwrap(), &prepared.locator.pack)
            .unwrap()
    );
    let peer_engine = VaultSyncEngine::new(&peer, store.as_ref());
    for _ in 0..8 {
        clock.advance(2 * HOUR_MS);
        engine.synchronize().unwrap();
        peer_engine.synchronize().unwrap();
        if let Ok(read) = peer.read_file("pending") {
            assert_eq!(read, body);
            return;
        }
    }
    panic!("the peer never read the rebuilt file");
}

#[test]
fn anchored_repack_rebuilds_a_missing_unpublished_survivor() {
    let (dir, clock, vault, store, pack) = setup_partly_dead_pack();
    let source = MutationDuringPackRead {
        store: store.clone(),
        vault: vault.clone(),
        original: Some(pack),
        mutated: AtomicBool::new(true),
        defer_packs: AtomicBool::new(true),
        deferred_pack_writes: AtomicU64::new(0),
        original_range_reads: AtomicU64::new(0),
    };
    let engine = VaultSyncEngine::new(&vault, &source);
    let live = vault.content_units("small").unwrap();
    let preparation = (0..64)
        .find_map(|_| {
            engine.synchronize().unwrap();
            clock.advance(2 * HOUR_MS);
            vault
                .pending_remote_packs(64)
                .unwrap()
                .into_iter()
                .find(|prep| {
                    prep.locator
                        .units()
                        .iter()
                        .any(|(hash, _, _)| live.contains(hash))
                })
        })
        .expect("the survivor was never prepared");
    let original = preparation.prepared.pack_id;
    assert!(vault.pack_slot_publication(original).unwrap().is_none());
    assert!(!packs(store.as_ref()).contains(&preparation.locator.pack));
    assert!(source.deferred_pack_writes.load(Ordering::SeqCst) > 0);
    assert!(source.original_range_reads.load(Ordering::SeqCst) > 0);
    std::fs::remove_file(
        dir.path()
            .join("v/staging")
            .join(format!("{:016x}.pack", preparation.prepared.pack_id.slot())),
    )
    .unwrap();
    // The fault transport only defers staging uploads. Resume through the
    // directory transport so finality proof reads use its normal index layout.
    let engine = VaultSyncEngine::new(&vault, store.as_ref());
    let gone = (0..128).any(|_| {
        engine.synchronize().unwrap();
        clock.advance(2 * HOUR_MS);
        !packs(store.as_ref()).contains(&pack)
    });
    assert!(
        gone,
        "the source pack was never reclaimed: {:?}",
        vault.reclamation_status()
    );
    assert!(
        vault
            .pending_remote_packs(64)
            .unwrap()
            .iter()
            .all(|pending| pending.prepared.pack_id != original)
    );
    assert!(vault.pack_slot_publication(original).unwrap().is_none());
    let stored = packs(store.as_ref());
    assert!(!stored.contains(&preparation.locator.pack));
    let replacement = vault
        .known_pack_locators()
        .unwrap()
        .into_iter()
        .find(|locator| {
            stored.contains(&locator.pack)
                && live
                    .iter()
                    .all(|hash| locator.units().iter().any(|unit| &unit.0 == hash))
        })
        .expect("the store must hold a replacement for the lost survivor");
    let replacement_id = replacement.pack.pack_id().unwrap();
    assert_ne!(replacement_id.slot(), original.slot());
    assert!(
        vault
            .pack_slot_publication(replacement_id)
            .unwrap()
            .is_some()
    );
    let Fetch::Found(rebuilt) = store.get(&replacement.pack).unwrap() else {
        panic!("the published replacement pack was not stored");
    };
    assert!(replacement.pack.matches_payload(&rebuilt));
    assert_eq!(vault.read_file("small").unwrap(), b"live");
}

#[test]
fn anchored_repack_shrinks_a_library_of_small_files_on_two_devices() {
    use cipherfs::core::vault::{PendingDevice, RemotePackOptions, VaultWriteOptions};
    use std::collections::BTreeSet;

    let (dir, clock, a, store) = setup();
    a.set_write_options(VaultWriteOptions {
        remote_packs: RemotePackOptions {
            pack_target_bytes: 64 * 1024,
            pack_small_unit_max_bytes: 64 * 1024,
            ..Default::default()
        },
        ..Default::default()
    })
    .unwrap();
    let pending = PendingDevice::new("second signer").unwrap();
    let enrollment = a.enroll_device(&pending.request().unwrap()).unwrap();
    let b = pending
        .complete(dir.path().join("b"), "pw", &enrollment, Default::default())
        .unwrap();
    b.set_clock(clock.clone()).unwrap();
    register_store_content_source(&b, store.clone()).unwrap();
    let first = VaultSyncEngine::new(&a, store.as_ref());
    let second = VaultSyncEngine::new(&b, store.as_ref());
    let store_id = first.store_id().unwrap();
    let config = StoreConfig::new(
        store_id,
        StoreLocation::Directory {
            path: dir.path().join("store"),
            cloud_folder: false,
        },
    );
    a.add_store(config.clone()).unwrap();
    b.add_store(config).unwrap();
    a.set_store_reclaimer(&store_id, Some(StoreReclaimer::SameAccess))
        .unwrap();
    a.create_directory("discard").unwrap();

    let mut random = 17;
    let mut kept = Vec::new();
    let mut discarded = Vec::new();
    let mut discarded_units = BTreeSet::new();
    let mut all_units = BTreeSet::new();
    for i in 0..240 {
        let body = bytes(&mut random, 2048);
        let path = if i % 5 == 2 {
            format!("kept-{i:03}")
        } else {
            format!("discard/{i:03}")
        };
        a.write_file(&path, &body).unwrap();
        let units = a.content_units(&path).unwrap();
        all_units.extend(units.iter().copied());
        if i % 5 == 2 {
            kept.push((path, body));
        } else {
            discarded_units.extend(units);
            discarded.push(path);
        }
    }

    let round = || {
        let report = first.synchronize().unwrap();
        second.synchronize().unwrap();
        clock.advance(2 * HOUR_MS);
        report
    };
    let listed_bytes = || {
        let page = store.list("p/", None, 1000).unwrap();
        assert!(page.next_after.is_none());
        page.entries
            .iter()
            .map(|entry| entry.size_bytes)
            .sum::<u64>()
    };
    let mut original = Vec::new();
    for _ in 0..32 {
        round();
        let locators = a.known_pack_locators().unwrap();
        let present = packs(store.as_ref());
        let covered = locators
            .iter()
            .filter(|locator| present.contains(&locator.pack))
            .flat_map(|locator| locator.unit_ranges().map(|unit| unit.0))
            .collect::<BTreeSet<_>>();
        if covered == all_units {
            original = locators;
            break;
        }
    }
    assert!(original.len() > 2, "the workload must span several packs");
    for locator in &original {
        let total = locator.pack.pack_id().unwrap().length_bytes();
        let retiring = locator
            .units()
            .iter()
            .filter(|unit| discarded_units.contains(&unit.0))
            .map(|unit| unit.2)
            .sum::<u64>();
        assert!(retiring < total && retiring * 2 > total);
    }
    let before = listed_bytes();
    a.delete_files_batch(&discarded.iter().map(String::as_str).collect::<Vec<_>>())
        .unwrap();
    let retirement = (0..32).find_map(|_| {
        round();
        a.purge_trash("discard").unwrap()
    });
    assert!(retirement.is_some(), "the old small files must be retired");
    clock.advance(DAY_MS + HOUR_MS);

    let mut repacked = 0;
    for _ in 0..256 {
        repacked += round().gc.repacked_packs;
        let present = packs(store.as_ref());
        if original
            .iter()
            .all(|locator| !present.contains(&locator.pack))
        {
            break;
        }
    }
    assert_eq!(repacked, original.len() as u64);
    let after = listed_bytes();
    assert!(
        after * 100 < before * 60,
        "{after} of {before} bytes remain"
    );
    for (path, body) in kept {
        for vault in [&a, &b] {
            assert_eq!(vault.read_file(&path).unwrap(), body, "{path}");
        }
    }
}
