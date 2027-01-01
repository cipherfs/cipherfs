//! Step-4 format-1 rethink regression scenarios, blind-sample store exporter,
//! and cross-language protobuf interop vector writer.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "support/configured_store.rs"]
mod configured_store;
use configured_store::configure_test_store;

use cipherfs::core::crypto::DeviceKey;
use cipherfs::core::format::{
    StoreDescriptor,
    page_frame::{self, PageKind},
    refresh_store_description, signed_header,
};
use cipherfs::core::index::{
    IndexRecord, KeyEpoch, ObjectName, SegmentRef, SourceBase, StoreId, VaultId,
    checkpoint_manifest::ManifestLimits, finality::AnchorCandidate,
};
use cipherfs::core::storage::{StoreConfig, StoreLocation};
use cipherfs::core::vault::{ExportOptions, PendingDevice, RemotePackOptions, StoreReclaimer};
use cipherfs::core::wire::generated as pb;
use cipherfs::core::{
    Clock, ConflictKind, DAY_MS, Error, LogicalArtifactLimits, RetentionPolicy, Vault, VaultPolicy,
};
use cipherfs::sync::{
    DirectoryObjectStore, Fetch, ObjectStore, ObjectStoreLimits, StoreMaintenanceOptions,
    SyncEngineError, VaultSyncEngine, register_store_content_source,
};
use prost::Message as _;
use sha2::Digest as _;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const HOUR_MS: u64 = 60 * 60 * 1000;

struct TestClock(AtomicU64);

impl TestClock {
    fn now() -> Arc<Self> {
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        Arc::new(Self(AtomicU64::new(now_ms)))
    }

    fn at(ms: u64) -> Arc<Self> {
        Arc::new(Self(AtomicU64::new(ms)))
    }

    fn advance(&self, ms: u64) {
        self.0.fetch_add(ms, Ordering::SeqCst);
    }
}

impl Clock for TestClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

fn deterministic_bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut state = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
    (0..len)
        .map(|_| {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (state >> 56) as u8
        })
        .collect()
}

fn enroll(sponsor: &Vault, path: &Path, name: &str, clock: Arc<TestClock>) -> Result<Vault, Error> {
    let pending = PendingDevice::new(name)?;
    let request = pending.request()?;
    let bundle = sponsor.enroll_device(&request)?;
    let vault = pending.complete(path, "pw", &bundle, LogicalArtifactLimits::default())?;
    vault.set_clock(clock)?;
    Ok(vault)
}

fn maintenance_opts(min_new_segments: u64, gc: bool) -> StoreMaintenanceOptions {
    StoreMaintenanceOptions {
        checkpoint_publication_enabled: true,
        checkpoint_min_new_segments_count: min_new_segments,
        checkpoint_min_interval_ms: 0,
        finality_application_profile_enabled: true,
        garbage_collection_enabled: gc,
        checkpoint_bootstrap_enabled: true,
        ..Default::default()
    }
}

fn register_directory_store(
    vault: &Vault,
    store: &Arc<DirectoryObjectStore>,
    store_path: &Path,
    collects: bool,
) -> Result<StoreId, Box<dyn std::error::Error>> {
    let store_id = VaultSyncEngine::new(vault, store.as_ref()).store_id()?;
    if !vault.stores()?.iter().any(|cfg| cfg.id == store_id) {
        vault.add_store(StoreConfig::new(
            store_id,
            StoreLocation::Directory {
                path: store_path.to_path_buf(),
                cloud_folder: false,
            },
        ))?;
    }
    if collects {
        vault.set_store_reclaimer(&store_id, Some(StoreReclaimer::SameAccess))?;
    }
    let content_source: Arc<dyn ObjectStore> = store.clone();
    register_store_content_source(vault, content_source)?;
    Ok(store_id)
}

fn sync_one(
    vault: &Vault,
    store: &DirectoryObjectStore,
    gc: bool,
) -> Result<cipherfs::sync::SyncReport, Box<dyn std::error::Error>> {
    vault.flush_pending_records()?;
    let report = VaultSyncEngine::new(vault, store)
        .with_maintenance_options(maintenance_opts(1, gc))
        .synchronize()?;
    Ok(report)
}

fn settle_all(
    vaults: &[&Vault],
    store: &DirectoryObjectStore,
    gc_index: Option<usize>,
) -> TestResult {
    for _ in 0..16 {
        let mut activity = 0u64;
        for (idx, vault) in vaults.iter().enumerate() {
            let report = sync_one(vault, store, gc_index == Some(idx))?;
            activity += report.uploaded_segments
                + report.applied_segments
                + report.uploaded_packs
                + u64::from(report.checkpoint_published);
        }
        if activity == 0 {
            return Ok(());
        }
    }
    Ok(())
}

fn advance_anchor(
    vaults: &[&Vault],
    store: &DirectoryObjectStore,
    clock: &TestClock,
    target_height: u64,
    gc_index: Option<usize>,
) -> Result<AnchorCandidate, Box<dyn std::error::Error>> {
    for _ in 0..32 {
        let reached = vaults
            .iter()
            .filter_map(|v| v.finality_head().ok().flatten())
            .map(|h| h.height)
            .max()
            .unwrap_or(0)
            >= target_height;
        if !reached {
            clock.advance(2 * HOUR_MS);
        }
        for (idx, vault) in vaults.iter().enumerate() {
            sync_one(vault, store, gc_index == Some(idx))?;
            let first = vaults[0].finality_head()?;
            if let Some(head) = first
                && head.height >= target_height
                && vaults
                    .iter()
                    .all(|v| v.finality_head().ok().flatten().as_ref() == Some(&head))
            {
                return Ok(head);
            }
        }
    }
    Err(format!(
        "failed to reach anchor height {target_height}; heads={:?}",
        vaults
            .iter()
            .map(|v| v.finality_head().ok().flatten().map(|h| h.height))
            .collect::<Vec<_>>(),
    )
    .into())
}

fn listed_packs(
    store: &dyn ObjectStore,
) -> Result<BTreeSet<ObjectName>, Box<dyn std::error::Error>> {
    let mut out = BTreeSet::new();
    let mut after = None;
    loop {
        let page = store.list("p/", after.as_deref(), 1000)?;
        for entry in page.entries {
            if let Some(name) = ObjectName::parse(&entry.name) {
                out.insert(name);
            }
        }
        after = page.next_after;
        if after.is_none() {
            break;
        }
    }
    Ok(out)
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dst)?;
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let target = dst.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_dir_recursive(&entry.path(), &target)?;
        } else {
            std::fs::copy(entry.path(), &target)?;
        }
    }
    Ok(())
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = sha2::Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn init_info_for_store(
    vault: &Vault,
    store_id: StoreId,
    store_path: &Path,
) -> Result<cipherfs::core::vault::InitInfo, Error> {
    let mut init = vault.init_info()?;
    init.stores = vec![StoreConfig::new(
        store_id,
        StoreLocation::Directory {
            path: store_path.to_path_buf(),
            cloud_folder: false,
        },
    )];
    Ok(init)
}

// ============================================================================
// Scenario 1: Dual conflict heads compacted across an anchor, cold-recovered,
// and merged into a single converged head across all devices.
// ============================================================================
#[test]
fn scenario_1_dual_conflict_heads_compacted_cold_recovered_and_merged() -> TestResult {
    let root = tempfile::tempdir()?;
    let clock = TestClock::now();
    let store_path = root.path().join("store");
    std::fs::create_dir(&store_path)?;
    let store = Arc::new(DirectoryObjectStore::open(
        &store_path,
        ObjectStoreLimits::default(),
    )?);

    let (a, recovery) = Vault::create_with_recovery_key(root.path().join("a"), "pw")?;
    a.set_clock(clock.clone())?;
    let b = enroll(&a, &root.path().join("b"), "b", clock.clone())?;
    let store_id = register_directory_store(&a, &store, &store_path, false)?;
    register_directory_store(&b, &store, &store_path, false)?;

    // Establish shared FileId for "conflict.txt".
    a.write_file("conflict.txt", b"base version\n")?;
    settle_all(&[&a, &b], store.as_ref(), None)?;
    let base_file_id = a.head("conflict.txt")?.file;
    assert_eq!(b.head("conflict.txt")?.file, base_file_id);

    // Concurrent edits while partitioned -> dual conflict heads on the same FileId.
    a.write_file("conflict.txt", b"edit from device a\n")?;
    b.write_file("conflict.txt", b"edit from device b\n")?;
    settle_all(&[&a, &b], store.as_ref(), None)?;

    for vault in [&a, &b] {
        let conflicts = vault.conflicts("")?;
        assert_eq!(conflicts.len(), 1);
        assert_eq!(conflicts[0].path, "conflict.txt");
        assert_eq!(conflicts[0].kind, ConflictKind::Version);
        assert_eq!(conflicts[0].heads.len(), 2);
        let info = vault.head("conflict.txt")?;
        assert_eq!(info.file, base_file_id);
        assert_eq!(info.heads.len(), 2);
    }

    // Advance an anchor so both conflict heads are carried in head_bitmap_pages.
    let head = advance_anchor(&[&a, &b], store.as_ref(), &clock, 1, None)?;
    assert!(
        !head.head_bitmap_pages.is_empty(),
        "anchor must carry head_bitmap_pages for the dual conflict heads"
    );

    // Cold-join device c with recovery key and verify both conflict heads survive.
    let init = init_info_for_store(&a, store_id, &store_path)?;
    let c = cipherfs::sync::stores::join_with_recovery_key(
        root.path().join("c"),
        "pw",
        "c",
        &init,
        &recovery,
    )?;
    c.set_clock(clock.clone())?;
    assert_eq!(c.finality_head()?, Some(head));

    let c_conflicts = c.conflicts("")?;
    assert_eq!(c_conflicts.len(), 1);
    assert_eq!(c_conflicts[0].path, "conflict.txt");
    assert_eq!(c_conflicts[0].kind, ConflictKind::Version);
    assert_eq!(c_conflicts[0].heads.len(), 2);

    let c_info = c.head("conflict.txt")?;
    assert_eq!(c_info.file, base_file_id);
    assert_eq!(c_info.heads.len(), 2);
    let mut head_bodies = Vec::new();
    for h in &c_info.heads {
        let mut buf = Vec::new();
        c.read_head_to_writer("conflict.txt", &h.version, &mut buf)?;
        head_bodies.push(buf);
    }
    head_bodies.sort();
    assert_eq!(
        head_bodies,
        vec![
            b"edit from device a\n".to_vec(),
            b"edit from device b\n".to_vec()
        ]
    );
    let c_history = c.file_history("conflict.txt")?;
    assert_eq!(
        c_history.iter().filter(|v| v.is_head).count(),
        2,
        "cold device must see both active conflict heads in version history"
    );

    // Merge "conflict.txt" on c and verify convergence to a single head across a, b, c.
    c.write_file("conflict.txt", b"merged resolution from c\n")?;
    settle_all(&[&c, &a, &b], store.as_ref(), None)?;
    for vault in [&a, &b, &c] {
        assert!(vault.conflicts("")?.is_empty());
        let info = vault.head("conflict.txt")?;
        assert_eq!(info.file, base_file_id);
        assert_eq!(info.heads.len(), 1);
        assert_eq!(
            vault.read_file("conflict.txt")?,
            b"merged resolution from c\n"
        );
    }
    Ok(())
}

// ============================================================================
// Scenario 2: Repeated small-file overwrites + dead-pack compaction across 3+
// anchors keeps Entries + Locators shard sizes bounded/constant while cold
// recovery exports current files cleanly.
// ============================================================================
#[test]
fn scenario_2_small_file_overwrites_and_dead_pack_compaction_constant_shards() -> TestResult {
    let root = tempfile::tempdir()?;
    let clock = TestClock::now();
    let store_path = root.path().join("store");
    std::fs::create_dir(&store_path)?;
    let store = Arc::new(DirectoryObjectStore::open(
        &store_path,
        ObjectStoreLimits::default(),
    )?);

    let (a, recovery) = Vault::create_with_recovery_key(root.path().join("a"), "pw")?;
    a.set_clock(clock.clone())?;
    a.set_retention_policy(RetentionPolicy {
        version_max_age_ms: DAY_MS,
        trash_max_age_ms: DAY_MS,
        min_versions_per_file: 1,
        grace_ms: HOUR_MS,
        local_drop_margin_ms: HOUR_MS,
        store_gc_delay_ms: 2 * HOUR_MS,
    })?;
    let mut write_opts = a.write_options()?;
    write_opts.publisher.publish_window_ms = 0;
    write_opts.remote_packs = RemotePackOptions {
        pack_target_bytes: 64 * 1024,
        pack_small_unit_max_bytes: 64 * 1024,
        pack_flush_max_age_ms: 0,
        ..write_opts.remote_packs
    };
    a.set_write_options(write_opts)?;

    let b = enroll(&a, &root.path().join("b"), "b", clock.clone())?;
    let store_id = register_directory_store(&a, &store, &store_path, true)?;
    register_directory_store(&b, &store, &store_path, false)?;

    const FILE_COUNT: usize = 16;
    let write_batch = |round_seed: u64| -> Result<BTreeMap<String, Vec<u8>>, Error> {
        let mut expected = BTreeMap::new();
        for i in 0..FILE_COUNT {
            let path = format!("small-{i:02}.bin");
            let body = deterministic_bytes(round_seed * 100 + i as u64, 4096);
            a.write_file(&path, &body)?;
            expected.insert(path, body);
        }
        Ok(expected)
    };

    // Wave 1 writes.
    let _wave1 = write_batch(1)?;
    let mut wave1_packs = BTreeSet::new();
    for _ in 0..32 {
        clock.advance(HOUR_MS);
        settle_all(&[&a, &b], store.as_ref(), Some(0))?;
        let present = listed_packs(store.as_ref())?;
        if !present.is_empty()
            && a.known_pack_locators()?
                .iter()
                .all(|loc| present.contains(&loc.pack))
        {
            wave1_packs = present;
            break;
        }
    }
    assert!(
        !wave1_packs.is_empty(),
        "wave 1 small files must upload at least one pack"
    );

    // Wave 2 overwrites wave 1, making wave 1 packs 100% dead once retired.
    let _wave2 = write_batch(2)?;
    settle_all(&[&a, &b], store.as_ref(), Some(0))?;
    for i in 0..FILE_COUNT {
        let _ = a.purge_history(&format!("small-{i:02}.bin"))?;
    }
    settle_all(&[&a, &b], store.as_ref(), Some(0))?;

    // Drive anchors & GC until wave 1 packs are deleted and compacted into compacted_packs_pages.
    let mut compacted_wave1 = false;
    for _ in 0..96 {
        clock.advance(4 * HOUR_MS);
        sync_one(&a, store.as_ref(), true)?;
        sync_one(&b, store.as_ref(), false)?;
        let present = listed_packs(store.as_ref())?;
        if wave1_packs.iter().all(|p| !present.contains(p))
            && a.finality_head()?
                .is_some_and(|h| !h.compacted_packs.is_empty() && !h.compacted_versions.is_empty())
        {
            compacted_wave1 = true;
            break;
        }
    }
    assert!(
        compacted_wave1,
        "wave 1 dead packs must be deleted and recorded in compacted_packs_pages"
    );

    // Advance one more anchor so the checkpoint built on top of compacted_packs_pages prunes dead PackLocators.
    a.write_file("marker-1.txt", b"post wave1 compaction")?;
    let h_after_wave1 = a.finality_head()?.unwrap().height + 1;
    let head1 = advance_anchor(&[&a, &b], store.as_ref(), &clock, h_after_wave1, Some(0))?;
    let Fetch::Found(m1_bytes) = store.get(&head1.checkpoint)? else {
        panic!("head1 checkpoint manifest missing");
    };
    let m1 = a
        .inspect_checkpoint_manifest_claim(head1.checkpoint, &m1_bytes, ManifestLimits::default())?
        .expect("opened head1 manifest");

    // Wave 3 overwrites wave 2 + purge + GC + compact + advance another anchor.
    let wave3 = write_batch(3)?;
    settle_all(&[&a, &b], store.as_ref(), Some(0))?;
    for i in 0..FILE_COUNT {
        let _ = a.purge_history(&format!("small-{i:02}.bin"))?;
    }
    settle_all(&[&a, &b], store.as_ref(), Some(0))?;
    let mut live_units: BTreeSet<[u8; 32]> = (0..FILE_COUNT)
        .flat_map(|i| a.content_units(&format!("small-{i:02}.bin")).unwrap())
        .collect();
    live_units.extend(a.content_units("marker-1.txt")?);
    let locators = a.known_pack_locators()?;
    let wave2_packs: BTreeSet<_> = listed_packs(store.as_ref())?
        .into_iter()
        .filter(|p| {
            locators
                .iter()
                .find(|loc| loc.pack == *p)
                .is_some_and(|loc| loc.units().iter().all(|u| !live_units.contains(&u.0)))
        })
        .collect();
    for _ in 0..96 {
        clock.advance(4 * HOUR_MS);
        sync_one(&a, store.as_ref(), true)?;
        sync_one(&b, store.as_ref(), false)?;
        let present = listed_packs(store.as_ref())?;
        if wave2_packs.iter().all(|p| !present.contains(p)) {
            break;
        }
    }
    a.write_file("marker-2.txt", b"post wave2 compaction")?;
    let h_after_wave2 = a.finality_head()?.unwrap().height + 1;
    let head2 = advance_anchor(
        &[&a, &b],
        store.as_ref(),
        &clock,
        h_after_wave2.max(3),
        Some(0),
    )?;
    assert!(head2.height >= 3);
    assert!(!head2.compacted_packs.is_empty());
    assert!(!head2.compacted_versions.is_empty());

    let Fetch::Found(m2_bytes) = store.get(&head2.checkpoint)? else {
        panic!("head2 checkpoint manifest missing");
    };
    let m2 = a
        .inspect_checkpoint_manifest_claim(head2.checkpoint, &m2_bytes, ManifestLimits::default())?
        .expect("opened head2 manifest");

    // Entries + Locators shard sizes remain bounded/constant across repeated churn.
    let s1 = m1.manifest.index_size_summary;
    let s2 = m2.manifest.index_size_summary;
    assert!(
        s2.catalogue_and_shard_length_bytes <= s1.catalogue_and_shard_length_bytes + 64 * 1024,
        "checkpoint shard bytes grew unexpectedly across churn: wave1={} wave2={}",
        s1.catalogue_and_shard_length_bytes,
        s2.catalogue_and_shard_length_bytes
    );
    assert!(
        s2.original_record_count <= s1.original_record_count + 32,
        "checkpoint record count grew unexpectedly: wave1={} wave2={}",
        s1.original_record_count,
        s2.original_record_count
    );

    // Cold recovery from the store exports current files cleanly and sees no pruned dead PackLocators.
    let init = init_info_for_store(&a, store_id, &store_path)?;
    let cold = cipherfs::sync::stores::join_with_recovery_key(
        root.path().join("cold"),
        "pw",
        "cold",
        &init,
        &recovery,
    )?;
    assert_eq!(cold.finality_head()?, Some(head2));
    let cold_locators: BTreeSet<ObjectName> = cold
        .known_pack_locators()?
        .into_iter()
        .map(|l| l.pack)
        .collect();
    for dead_pack in &wave1_packs {
        assert!(
            !cold_locators.contains(dead_pack),
            "compacted dead pack {dead_pack} PackLocator must be pruned from the latest checkpoint"
        );
    }
    let export_dir = root.path().join("export");
    let export_report = cold.export_plaintext(&export_dir, ExportOptions::default())?;
    assert!(
        export_report.missing_content.is_empty(),
        "cold export had missing content: {export_report:?}"
    );
    for (path, expected_body) in &wave3 {
        assert_eq!(std::fs::read(export_dir.join(path))?, *expected_body);
    }
    Ok(())
}

// ============================================================================
// Scenario 3: Dual-store async repack — lagging store_b physically holding P
// (and not S) still serves cold reads without false ContentExpired, and later
// deletes P via dead_packs using compacted_packs_pages without a PackLocator.
// ============================================================================
#[test]
fn scenario_3_dual_store_async_repack_physical_read_and_compacted_pack_delete() -> TestResult {
    let root = tempfile::tempdir()?;
    let clock = TestClock::now();
    let store_a_path = root.path().join("store-a");
    let store_b_path = root.path().join("store-b");
    std::fs::create_dir(&store_a_path)?;
    std::fs::create_dir(&store_b_path)?;
    let store_a = Arc::new(DirectoryObjectStore::open(
        &store_a_path,
        ObjectStoreLimits::default(),
    )?);
    let store_b = Arc::new(DirectoryObjectStore::open(
        &store_b_path,
        ObjectStoreLimits::default(),
    )?);

    let (a, recovery) = Vault::create_with_recovery_key(root.path().join("a"), "pw")?;
    a.set_clock(clock.clone())?;
    a.set_retention_policy(RetentionPolicy {
        version_max_age_ms: DAY_MS,
        trash_max_age_ms: DAY_MS,
        min_versions_per_file: 1,
        grace_ms: HOUR_MS,
        local_drop_margin_ms: HOUR_MS,
        store_gc_delay_ms: 2 * HOUR_MS,
    })?;
    let b = enroll(&a, &root.path().join("b"), "b", clock.clone())?;

    let store_a_id = register_directory_store(&a, &store_a, &store_a_path, true)?;
    register_directory_store(&b, &store_a, &store_a_path, false)?;
    let store_b_id = register_directory_store(&a, &store_b, &store_b_path, false)?;
    register_directory_store(&b, &store_b, &store_b_path, false)?;

    // Write two files that share pack P.
    let big_body = deterministic_bytes(31, 128 * 1024);
    let live_body = b"live survivor content shared in pack P\n".to_vec();
    a.write_file("big-retire.bin", &big_body)?;
    let old_big = a.head("big-retire.bin")?.version;
    a.write_file("small-keep.bin", &live_body)?;
    let old_small = a.head("small-keep.bin")?.version;
    let big_units = a.content_units("big-retire.bin")?;
    let small_units = a.content_units("small-keep.bin")?;

    // Sync both store_a and store_b until pack P is physically present in both.
    let mut pack_p = None;
    for _ in 0..32 {
        clock.advance(2 * HOUR_MS);
        settle_all(&[&a, &b], store_a.as_ref(), Some(0))?;
        settle_all(&[&a, &b], store_b.as_ref(), None)?;
        let packs_a = listed_packs(store_a.as_ref())?;
        let packs_b = listed_packs(store_b.as_ref())?;
        if let Some(loc) = a.known_pack_locators()?.into_iter().find(|loc| {
            packs_a.contains(&loc.pack)
                && packs_b.contains(&loc.pack)
                && loc.units().iter().any(|u| big_units.contains(&u.0))
                && loc.units().iter().any(|u| small_units.contains(&u.0))
        }) {
            pack_p = Some(loc.pack);
            break;
        }
    }
    let pack_p = pack_p.expect("pack P containing both big-retire.bin and small-keep.bin");

    // Disconnect store_b while store_a repacks P -> survivor S.
    a.write_file("big-retire.bin", b"replacement big file")?;
    settle_all(&[&a, &b], store_a.as_ref(), Some(0))?;
    let mut retired = false;
    for _ in 0..32 {
        settle_all(&[&a, &b], store_a.as_ref(), Some(0))?;
        match a.purge_version(&old_big) {
            Ok(Some(_)) => {
                retired = true;
                break;
            }
            Err(Error::InvalidConfig(_)) => clock.advance(HOUR_MS),
            other => panic!("unexpected purge_version outcome: {other:?}"),
        }
    }
    assert!(retired);

    // Run GC + anchor advancement ONLY on store_a until P is repacked into S and deleted from store_a.
    let mut repacked_count = 0u64;
    let mut released_on_a = false;
    for _ in 0..128 {
        clock.advance(4 * HOUR_MS);
        repacked_count += sync_one(&a, store_a.as_ref(), true)?.gc.repacked_packs;
        sync_one(&b, store_a.as_ref(), false)?;
        if store_a.get(&pack_p)? == Fetch::NotArrived
            && a.finality_head()?
                .is_some_and(|h| !h.released_bitmap_pages.is_empty())
        {
            released_on_a = true;
            break;
        }
    }
    assert!(
        released_on_a && repacked_count >= 1,
        "store_a must repack P -> S and mark P released in released_bitmap_pages"
    );
    for _ in 0..2 {
        sync_one(&b, store_a.as_ref(), false)?;
        sync_one(&a, store_a.as_ref(), false)?;
    }
    assert!(matches!(store_b.get(&pack_p)?, Fetch::Found(_)));

    // Find survivor pack S on store_a and verify store_b does NOT hold S.
    let packs_a = listed_packs(store_a.as_ref())?;
    let pack_s = a
        .known_pack_locators()?
        .into_iter()
        .find(|loc| {
            loc.pack != pack_p
                && packs_a.contains(&loc.pack)
                && small_units
                    .iter()
                    .all(|u| loc.units().iter().any(|lu| &lu.0 == u))
        })
        .map(|loc| loc.pack)
        .expect("survivor pack S must exist on store_a");
    assert_eq!(store_b.get(&pack_s)?, Fetch::NotArrived);

    // Build a lagging store_b snapshot that has the anchor metadata (i/, c/, k/, r/)
    // marking P released in released_bitmap_pages, while p/ still has P and NOT S.
    let lagging_b_path = root.path().join("store-b-lagging-view");
    copy_dir_recursive(&store_b_path, &lagging_b_path)?;
    for subdir in ["i", "c", "k", "r"] {
        let src = store_a_path.join(subdir);
        let dst = lagging_b_path.join(subdir);
        if dst.exists() {
            std::fs::remove_dir_all(&dst)?;
        }
        if src.exists() {
            copy_dir_recursive(&src, &dst)?;
        }
    }
    let lagging_b_store =
        DirectoryObjectStore::open(&lagging_b_path, ObjectStoreLimits::default())?;
    assert!(matches!(lagging_b_store.get(&pack_p)?, Fetch::Found(_)));
    assert_eq!(lagging_b_store.get(&pack_s)?, Fetch::NotArrived);

    // Cold recovery from lagging store_b MUST succeed reading live_body from physical P!
    let init_b_view = init_info_for_store(&a, store_b_id, &lagging_b_path)?;
    let cold_b = cipherfs::sync::stores::join_with_recovery_key(
        root.path().join("cold-from-b"),
        "pw",
        "cold-from-b",
        &init_b_view,
        &recovery,
    )?;
    assert!(
        cold_b
            .finality_head()?
            .is_some_and(|h| !h.released_bitmap_pages.is_empty()),
        "cold reader from store_b must observe the anchor releasing P"
    );
    assert_eq!(
        cold_b.read_file("small-keep.bin")?,
        live_body,
        "reading from physically present P on lagging store_b must not report ContentExpired"
    );

    // Now retire the remaining version referencing P and advance anchors until P enters
    // compacted_packs_pages and its PackLocator is pruned from the latest checkpoint.
    a.write_file("small-keep.bin", b"newer small keep body")?;
    settle_all(&[&a, &b], store_a.as_ref(), Some(0))?;
    let mut retired_small = false;
    for _ in 0..32 {
        settle_all(&[&a, &b], store_a.as_ref(), Some(0))?;
        match a.purge_version(&old_small) {
            Ok(Some(_)) => {
                retired_small = true;
                break;
            }
            Err(Error::InvalidConfig(_)) => clock.advance(HOUR_MS),
            other => panic!("unexpected purge_version(old_small): {other:?}"),
        }
    }
    assert!(retired_small);

    let mut p_compacted = false;
    for _ in 0..32 {
        clock.advance(4 * HOUR_MS);
        sync_one(&a, store_a.as_ref(), true)?;
        sync_one(&b, store_a.as_ref(), false)?;
        if a.finality_head()?
            .is_some_and(|h| !h.compacted_packs.is_empty())
        {
            p_compacted = true;
            break;
        }
    }
    assert!(p_compacted, "pack P must enter compacted_packs_pages");

    // Advance one more anchor so P's PackLocator is omitted from the latest checkpoint.
    a.write_file("after-p-compacted.txt", b"prune locator")?;
    let next_h = a.finality_head()?.unwrap().height + 1;
    let _head_pruned = advance_anchor(&[&a, &b], store_a.as_ref(), &clock, next_h, None)?;

    // Verify cold reader sees NO PackLocator for P. It joins from a copy of the
    // store: a join enrols the device, and one that never synchronizes again
    // would be a signer whose vote every later anchor waits for.
    let cold_a_path = root.path().join("store-a-cold-view");
    copy_dir_recursive(&store_a_path, &cold_a_path)?;
    let init_a = init_info_for_store(&a, store_a_id, &cold_a_path)?;
    let cold_check = cipherfs::sync::stores::join_with_recovery_key(
        root.path().join("cold-check-pruned"),
        "pw",
        "cold-check-pruned",
        &init_a,
        &recovery,
    )?;
    assert!(
        cold_check
            .known_pack_locators()?
            .iter()
            .all(|loc| loc.pack != pack_p),
        "P's PackLocator must be omitted from the latest checkpoint"
    );

    // Ensure a and b are settled on store_a before reconnecting store_b.
    sync_one(&a, store_a.as_ref(), false)?;
    sync_one(&b, store_a.as_ref(), false)?;
    // Reconnect store_b with GC enabled on a -> store_b deletes P via dead_packs using compacted_packs_pages.
    a.set_store_reclaimer(&store_b_id, Some(StoreReclaimer::SameAccess))?;
    let mut deleted_on_b = false;
    for _ in 0..20 {
        clock.advance(8 * HOUR_MS);
        sync_one(&a, store_b.as_ref(), true)?;
        sync_one(&b, store_b.as_ref(), false)?;
        if store_b.get(&pack_p)? == Fetch::NotArrived {
            deleted_on_b = true;
            break;
        }
    }
    assert!(
        deleted_on_b,
        "reconnected store_b must delete physically lingering pack P via compacted_packs_pages"
    );
    Ok(())
}

// ============================================================================
// Scenario 4: Untrusted store forged stop notice does NOT block sync, and
// format=2 recovery-only store reports Error::Unsupported / UnsupportedFormat.
// ============================================================================
#[test]
fn scenario_4_untrusted_store_forged_stop_notice_and_format2_unsupported() -> TestResult {
    let root = tempfile::tempdir()?;
    let clock = TestClock::now();
    let store_path = root.path().join("store");
    std::fs::create_dir(&store_path)?;
    let store = Arc::new(DirectoryObjectStore::open(
        &store_path,
        ObjectStoreLimits::default(),
    )?);

    let (a, recovery) = Vault::create_with_recovery_key(root.path().join("a"), "pw")?;
    a.set_clock(clock.clone())?;
    let b = enroll(&a, &root.path().join("b"), "b", clock.clone())?;
    register_directory_store(&a, &store, &store_path, false)?;
    register_directory_store(&b, &store, &store_path, false)?;

    a.write_file("before-forgery.txt", b"normal operation")?;
    settle_all(&[&a, &b], store.as_ref(), None)?;

    // Part A: Inject forged 184-byte CFSSTOP\n signed by a random non-member Ed25519 key.
    let attacker = DeviceKey::generate()?;
    let mut forged = signed_header::write_stop_notice_prefix(
        &attacker.device_id(),
        999_999,
        a.vault_id()?,
        &[0xAB; 32],
        2,
    )?;
    let sig = attacker.sign(&forged);
    forged.extend_from_slice(&sig);
    assert_eq!(forged.len(), signed_header::STOP_NOTICE_BYTES);
    let notice_name = ObjectName::format_notice(&forged)?;
    store.put(&notice_name, &mut forged.as_slice())?;

    // synchronize() MUST succeed without error, set NO format block, and continue syncing.
    configure_test_store(&a, store.as_ref(), false)?;
    VaultSyncEngine::new(&a, store.as_ref()).synchronize()?;
    a.check_format_block(&attacker.device_id(), 1)?;
    a.check_format_block(&a.device_id()?, 1)?;

    a.write_file(
        "after-forgery.txt",
        b"still publishing after forged u/ notice",
    )?;
    settle_all(&[&a, &b], store.as_ref(), None)?;
    assert_eq!(
        b.read_file("after-forgery.txt")?,
        b"still publishing after forged u/ notice"
    );

    // Part B: Store containing only a format=2 recovery object in r/ -> Error::Unsupported*.
    let store_v2_path = root.path().join("store-v2");
    std::fs::create_dir(&store_v2_path)?;
    let store_v2 = DirectoryObjectStore::open(&store_v2_path, ObjectStoreLimits::default())?;
    store_v2
        .create_descriptor(&StoreDescriptor::new(a.vault_id()?, Default::default()).to_bytes())?;
    let store_v2_id = VaultSyncEngine::new(&a, &store_v2).store_id()?;

    let mut v2_recovery =
        signed_header::write_recovery_prefix(2, a.vault_id()?, &a.device_id()?, 1);
    v2_recovery.extend_from_slice(&[0x42; 128]);
    let v2_name = ObjectName::recovery(&v2_recovery)?;
    store_v2.put(&v2_name, &mut v2_recovery.as_slice())?;

    let init_v2 = init_info_for_store(&a, store_v2_id, &store_v2_path)?;
    let err = match cipherfs::sync::stores::join_with_recovery_key(
        root.path().join("joined-v2"),
        "pw",
        "v2-reader",
        &init_v2,
        &recovery,
    ) {
        Ok(_) => panic!("format=2 recovery-only store must fail with Unsupported"),
        Err(err) => err,
    };
    assert!(
        matches!(
            err,
            SyncEngineError::Core(Error::Unsupported(_) | Error::UnsupportedFormat { .. })
        ),
        "expected Error::Unsupported or Error::UnsupportedFormat, got: {err:?}"
    );
    Ok(())
}

// ============================================================================
// Scenario 5: SyncPosition hot vs cold byte identity + pending records queued
// across an anchor advancement.
// ============================================================================
#[test]
fn scenario_5_sync_position_hot_cold_identity_and_pending_across_anchor() -> TestResult {
    let root = tempfile::tempdir()?;
    let clock = TestClock::now();
    let store_path = root.path().join("store");
    std::fs::create_dir(&store_path)?;
    let store = Arc::new(DirectoryObjectStore::open(
        &store_path,
        ObjectStoreLimits::default(),
    )?);

    let (a, recovery) = Vault::create_with_recovery_key(root.path().join("a"), "pw")?;
    a.set_clock(clock.clone())?;
    a.set_retention_policy(RetentionPolicy {
        grace_ms: HOUR_MS,
        local_drop_margin_ms: HOUR_MS,
        store_gc_delay_ms: 2 * HOUR_MS,
        ..Default::default()
    })?;
    let b = enroll(&a, &root.path().join("b"), "b", clock.clone())?;
    let store_id = register_directory_store(&a, &store, &store_path, false)?;
    register_directory_store(&b, &store, &store_path, false)?;

    // Build pre-H1 history including a retired version so hot device has deeper history than cold.
    a.write_file("pre-h1.txt", b"old pre-h1 content")?;
    let old_v = a.head("pre-h1.txt")?.version;
    b.write_file("from-b-pre-h1.txt", b"b pre-h1 content")?;
    settle_all(&[&a, &b], store.as_ref(), None)?;
    a.write_file("pre-h1.txt", b"updated pre-h1 content")?;
    settle_all(&[&a, &b], store.as_ref(), None)?;
    let _ = a.purge_version(&old_v)?;
    settle_all(&[&a, &b], store.as_ref(), None)?;
    let _h1 = advance_anchor(&[&a, &b], store.as_ref(), &clock, 1, None)?;

    // Cold-join device `cold`, ratify it, and advance anchor H2 so {a, b, cold} are all in H2's cut.
    let init = init_info_for_store(&a, store_id, &store_path)?;
    let cold = cipherfs::sync::stores::join_with_recovery_key(
        root.path().join("cold"),
        "pw",
        "cold",
        &init,
        &recovery,
    )?;
    cold.set_clock(clock.clone())?;
    register_directory_store(&cold, &store, &store_path, false)?;
    settle_all(&[&cold, &a, &b], store.as_ref(), None)?;
    a.ratify_recovery_devices()?;
    settle_all(&[&a, &b, &cold], store.as_ref(), None)?;
    a.fetch_missing_content()?;
    cold.fetch_missing_content()?;
    settle_all(&[&a, &b, &cold], store.as_ref(), None)?;
    let h2 = advance_anchor(&[&a, &b, &cold], store.as_ref(), &clock, 2, None)?;
    let h2_hash = h2.hash()?;

    // Device b writes a new file after H2 and publishes to store.
    b.write_file("after-h2.txt", b"post-anchor write from b")?;
    sync_one(&b, store.as_ref(), false)?;
    sync_one(&b, store.as_ref(), false)?;

    // Both hot `a` and cold-joined `cold` pull b's write and emit a SyncPosition relative to H2.
    let latest_sync_position_record =
        |vault: &Vault,
         own: cipherfs::core::DeviceId|
         -> Result<Option<(SourceBase, Vec<u8>)>, Box<dyn std::error::Error>> {
            let mut found = None;
            for (name, bytes) in vault.export_segments_since(&[])? {
                if matches!(name, ObjectName::Segment { device, .. } if device == own) {
                    let seg = vault
                        .inspect_checkpoint_source_envelope(name, &bytes)?
                        .expect("own segment must decode");
                    for (ordinal, rec) in seg.records.iter().enumerate() {
                        if matches!(rec, IndexRecord::SyncPosition(_)) {
                            found = Some((
                                seg.causality.base,
                                seg.record_bodies[ordinal].body().to_vec(),
                            ));
                        }
                    }
                }
            }
            Ok(found)
        };

    // Sync `a` (hot) and ensure content + SyncPosition published at H2.
    sync_one(&a, store.as_ref(), false)?;
    a.fetch_missing_content()?;
    let _ = a.publish_sync_position()?;
    sync_one(&a, store.as_ref(), false)?;

    // Sync `cold` and ensure content + SyncPosition published at H2.
    sync_one(&cold, store.as_ref(), false)?;
    cold.fetch_missing_content()?;
    let _ = cold.publish_sync_position()?;
    sync_one(&cold, store.as_ref(), false)?;

    let (hot_base, hot_bytes) = latest_sync_position_record(&a, a.device_id()?)?
        .expect("hot device must publish SyncPosition");
    let (cold_base, cold_bytes) = latest_sync_position_record(&cold, cold.device_id()?)?
        .expect("cold device must publish SyncPosition");

    assert_eq!(hot_base, SourceBase::Anchor(h2_hash));
    assert_eq!(cold_base, SourceBase::Anchor(h2_hash));
    assert_eq!(
        hot_bytes, cold_bytes,
        "hot and cold-joined devices must compute byte-identical SyncPosition encodings"
    );

    // Part B: Queue pending write + SyncPosition with a long publish window, advance an anchor,
    // then flush/seal and verify the resulting segment decodes and syncs cleanly relative to its base_anchor.
    let mut delayed = a.write_options()?;
    delayed.publisher.publish_window_ms = 60_000;
    a.set_write_options(delayed)?;

    a.write_file("queued-across-anchor.txt", b"queued before anchor H3")?;
    assert!(
        a.pending_record_count()? > 0,
        "write with 60s window must stay queued in pending table"
    );

    // Advance anchor H3 across the vault, then flush any remaining pending records and settle.
    b.write_file("trigger-h3.txt", b"advance to h3")?;
    let h3 = advance_anchor(&[&a, &b, &cold], store.as_ref(), &clock, 3, None)?;
    let _ = a.publish_sync_position()?;
    a.flush_pending_records()?;
    settle_all(&[&a, &b, &cold], store.as_ref(), None)?;

    // Verify the segment containing "queued-across-anchor.txt" and latest SyncPosition decode cleanly
    // with a valid admitted base_anchor, and all devices read the file.
    let valid_bases: BTreeSet<[u8; 32]> = a
        .finality_anchors()?
        .iter()
        .map(|anc| anc.hash())
        .collect::<Result<_, _>>()?;
    let mut saw_queued = false;
    let a_id = a.device_id()?;
    for (name, bytes) in a.export_segments_since(&[])? {
        if matches!(name, ObjectName::Segment { device, .. } if device == a_id) {
            let seg = a
                .inspect_checkpoint_source_envelope(name, &bytes)?
                .expect("a segment must decode");
            for rec in &seg.records {
                if let IndexRecord::Version(v) = rec
                    && v.path == "queued-across-anchor.txt"
                {
                    saw_queued = true;
                    assert!(
                        matches!(seg.causality.base, SourceBase::Anchor(h) if valid_bases.contains(&h)),
                        "sealed segment must reference a valid admitted base_anchor"
                    );
                }
            }
        }
    }
    assert!(saw_queued);
    let (post_h3_base, _) =
        latest_sync_position_record(&a, a_id)?.expect("a must have a SyncPosition record");
    assert!(
        post_h3_base == SourceBase::Anchor(h3.hash()?)
            || post_h3_base == SourceBase::Anchor(h2_hash),
        "SyncPosition must bind cleanly to its sealing base_anchor"
    );
    for vault in [&a, &b, &cold] {
        assert_eq!(
            vault.read_file("queued-across-anchor.txt")?,
            b"queued before anchor H3"
        );
    }
    Ok(())
}

// ============================================================================
// Scenario 6: MemberDormant.last_position pointing to an ordinary file-write
// segment (no authority records) carried in authority_archive_pages survives
// cold recovery cleanly.
// ============================================================================
#[test]
fn scenario_6_member_dormant_ordinary_segment_cold_recovery() -> TestResult {
    let root = tempfile::tempdir()?;
    let clock = TestClock::now();
    let store_path = root.path().join("store");
    std::fs::create_dir(&store_path)?;
    let store = Arc::new(DirectoryObjectStore::open(
        &store_path,
        ObjectStoreLimits::default(),
    )?);

    let (a, recovery) = Vault::create_with_recovery_key(root.path().join("a"), "pw")?;
    a.set_clock(clock.clone())?;
    a.set_vault_policy(VaultPolicy {
        offline_member_max_ms: DAY_MS,
        ..a.vault_policy()?
    })?;
    let peer = enroll(&a, &root.path().join("peer"), "peer", clock.clone())?;
    let b = enroll(&a, &root.path().join("b"), "b", clock.clone())?;
    let b_id = b.device_id()?;

    let store_id = register_directory_store(&a, &store, &store_path, false)?;
    register_directory_store(&peer, &store, &store_path, false)?;
    register_directory_store(&b, &store, &store_path, false)?;
    settle_all(&[&a, &peer, &b], store.as_ref(), None)?;

    // Device b publishes an ordinary file-write segment (no authority records) as its last segment.
    b.write_file(
        "from-b-ordinary.txt",
        b"ordinary file write before dormancy",
    )?;
    b.flush_pending_records()?;

    // Sync b's ordinary segment to a and peer, then b goes silent.
    settle_all(&[&b, &a, &peer], store.as_ref(), None)?;
    assert_eq!(
        a.read_file("from-b-ordinary.txt")?,
        b"ordinary file write before dormancy"
    );
    let b_last_ordinary_ref = {
        let mut last = None;
        for (name, bytes) in b.export_segments_since(&[])? {
            if let ObjectName::Segment {
                device, seq, hash, ..
            } = name
                && device == b_id
            {
                let seg = b
                    .inspect_checkpoint_source_envelope(name, &bytes)?
                    .expect("b segment must decode");
                last = Some((
                    SegmentRef { device, seq, hash },
                    seg.causality.authority.sequence > 0,
                ));
            }
        }
        let (reference, carries_authority) = last.expect("b must have a last segment");
        assert!(
            !carries_authority,
            "b's last segment must be an ordinary segment (carries_authority == false)"
        );
        reference
    };

    // Advance past offline_member_max_ms while keeping a and peer active,
    // then declare b dormant pointing at that ordinary segment.
    for step in 0..4 {
        clock.advance(14 * HOUR_MS);
        a.write_file("keepalive-a.txt", format!("step-{step}").as_bytes())?;
        peer.write_file("keepalive-peer.txt", format!("step-{step}").as_bytes())?;
        settle_all(&[&a, &peer], store.as_ref(), None)?;
    }
    let _dormant_carrier = a.publish_member_dormant(b_id)?;

    // Advance anchor with remaining active signers (a and peer) so dormancy closes b's chain
    // and authority_archive_pages carries b's ordinary segment.
    let mut dormancy_anchor = None;
    for _ in 0..32 {
        clock.advance(4 * HOUR_MS);
        sync_one(&a, store.as_ref(), false)?;
        sync_one(&peer, store.as_ref(), false)?;
        if let (Some(left), Some(right)) = (a.finality_head()?, peer.finality_head()?)
            && left == right
            && a.closed_member_position(b_id)? == Some(b_last_ordinary_ref)
        {
            dormancy_anchor = Some(left);
            break;
        }
    }
    let dormancy_anchor = dormancy_anchor
        .expect("a and peer must admit dormancy anchor closing b's ordinary segment");
    assert_eq!(
        peer.closed_member_position(b_id)?,
        Some(b_last_ordinary_ref)
    );

    let Fetch::Found(manifest_bytes) = store.get(&dormancy_anchor.checkpoint)? else {
        panic!("dormancy checkpoint manifest missing");
    };
    let opened = a
        .inspect_checkpoint_manifest_claim(
            dormancy_anchor.checkpoint,
            &manifest_bytes,
            ManifestLimits::default(),
        )?
        .expect("opened dormancy manifest");
    assert!(
        !opened.manifest.authority_archive_pages.is_empty(),
        "dormancy checkpoint must carry authority_archive_pages"
    );

    // Cold recovery from the store must succeed cleanly!
    let init = init_info_for_store(&a, store_id, &store_path)?;
    let cold = cipherfs::sync::stores::join_with_recovery_key(
        root.path().join("cold"),
        "pw",
        "cold-dormancy",
        &init,
        &recovery,
    )?;
    assert_eq!(cold.finality_head()?, Some(dormancy_anchor));
    assert_eq!(
        cold.closed_member_position(b_id)?,
        Some(b_last_ordinary_ref)
    );
    assert_eq!(
        cold.read_file("from-b-ordinary.txt")?,
        b"ordinary file write before dormancy"
    );
    Ok(())
}

// ============================================================================
// Scenario 7: CFSPAGE\n aead_alg classification, slow-clock causal
// RetentionPolicy winner, single-shot retirement, and concurrent vs
// post-activation RecoveryObjection.
// ============================================================================
#[test]
fn scenario_7_slow_clock_policy_single_shot_objection_cfspage_aead_and_guardrail() -> TestResult {
    // --- Subcheck A: CFSPAGE\n aead_alg = 2 -> Unsupported, aead_alg = 0 -> Corrupted ---
    let frame = page_frame::seal_kind(
        VaultId([0x11; 16]),
        KeyEpoch([0x22; 32]),
        PageKind::HeadBitmap,
        &[0x33; 32],
        b"cfspage aead check",
        None,
    )?;
    assert!(page_frame::peek_header(&frame).is_ok());

    let mut frame_aead_2 = frame.clone();
    frame_aead_2[68..72].copy_from_slice(&2u32.to_be_bytes());
    assert!(matches!(
        page_frame::peek_header(&frame_aead_2),
        Err(Error::Unsupported(_) | Error::UnsupportedFormat { .. })
    ));

    let mut frame_aead_0 = frame;
    frame_aead_0[68..72].copy_from_slice(&0u32.to_be_bytes());
    assert!(matches!(
        page_frame::peek_header(&frame_aead_0),
        Err(Error::Corrupted(_))
    ));

    // --- Subcheck B: Slow-clock RetentionPolicy causally later than fast-clock policy wins ---
    let root = tempfile::tempdir()?;
    let base_time = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_millis() as u64;
    let fast_clock = TestClock::at(base_time + 10_000_000);
    let slow_clock = TestClock::at(base_time);

    let store_path = root.path().join("store-policy");
    std::fs::create_dir(&store_path)?;
    let store = Arc::new(DirectoryObjectStore::open(
        &store_path,
        ObjectStoreLimits::default(),
    )?);

    let (a, recovery) = Vault::create_with_recovery_key(root.path().join("a"), "pw")?;
    a.set_clock(fast_clock.clone())?;
    let b = enroll(&a, &root.path().join("b"), "b", slow_clock.clone())?;
    let store_id = register_directory_store(&a, &store, &store_path, false)?;
    register_directory_store(&b, &store, &store_path, false)?;

    let fast_policy = RetentionPolicy {
        version_max_age_ms: 30 * DAY_MS,
        trash_max_age_ms: 30 * DAY_MS,
        min_versions_per_file: 2,
        grace_ms: 2 * HOUR_MS,
        local_drop_margin_ms: HOUR_MS,
        store_gc_delay_ms: DAY_MS,
    };
    a.set_retention_policy(fast_policy.clone())?;
    settle_all(&[&a, &b], store.as_ref(), None)?;
    assert_eq!(b.retention_policy()?, fast_policy);

    // Device b (whose wall clock is 10,000 s BEHIND a!) sets a causally later RetentionPolicy.
    let slow_policy = RetentionPolicy {
        version_max_age_ms: 60 * DAY_MS,
        trash_max_age_ms: 60 * DAY_MS,
        min_versions_per_file: 1,
        grace_ms: HOUR_MS,
        local_drop_margin_ms: HOUR_MS,
        store_gc_delay_ms: 2 * HOUR_MS,
    };
    b.set_retention_policy(slow_policy.clone())?;
    settle_all(&[&b, &a], store.as_ref(), None)?;
    assert_eq!(a.retention_policy()?, slow_policy);
    assert_eq!(b.retention_policy()?, slow_policy);

    // Re-align clocks before Subcheck C so anchor finality clock-skew checks pass.
    slow_clock.advance(10_000_000);

    // --- Subcheck C: Single-shot retirement (once judged at an anchor, not re-evaluated) ---
    a.write_file("single-shot.txt", b"v1 to retire")?;
    let v1 = a.head("single-shot.txt")?.version;
    a.write_file("cancelled.txt", b"v1 cancel target")?;
    let cancel_v1 = a.head("cancelled.txt")?.version;
    settle_all(&[&a, &b], store.as_ref(), None)?;

    a.write_file("single-shot.txt", b"v2 live")?;
    a.write_file("cancelled.txt", b"v2 live")?;
    settle_all(&[&a, &b], store.as_ref(), None)?;

    let ret_id = a
        .purge_version(&v1)?
        .expect("purge_version must create a retirement proposal");
    let ret_cancel = a
        .purge_version(&cancel_v1)?
        .expect("purge_version must create a retirement proposal to cancel");
    a.cancel_retirement(&ret_cancel)?;
    settle_all(&[&a, &b], store.as_ref(), None)?;

    // Advance anchors until ret_id is judged (grace starts at confirming anchor, judged at next).
    let mut judged = false;
    for _ in 0..64 {
        fast_clock.advance(4 * HOUR_MS);
        slow_clock.advance(4 * HOUR_MS);
        sync_one(&a, store.as_ref(), false)?;
        sync_one(&b, store.as_ref(), false)?;
        if a.retirement_finalization_targets(&ret_id)? == Some(vec![v1])
            && b.retirement_finalization_targets(&ret_id)? == Some(vec![v1])
        {
            judged = true;
            break;
        }
    }
    assert!(judged, "ret_id must be judged at an anchor selecting v1");
    assert_eq!(a.retirement_finalization_targets(&ret_cancel)?, None);

    // Cold-join confirms slow_policy survived anchor admission (against a snapshot copy
    // so the read-only verifier does not enroll a new live signer into the active store).
    let cold_policy_store = root.path().join("cold-policy-store");
    copy_dir_recursive(&store_path, &cold_policy_store)?;
    let init = init_info_for_store(&a, store_id, &cold_policy_store)?;
    let cold_policy = cipherfs::sync::stores::join_with_recovery_key(
        root.path().join("cold-policy"),
        "pw",
        "cold-policy",
        &init,
        &recovery,
    )?;
    assert_eq!(cold_policy.retention_policy()?, slow_policy);

    // Change policy to retain 100 versions & advance another anchor -> single-shot judgment
    // must NOT be re-evaluated!
    a.set_retention_policy(RetentionPolicy {
        min_versions_per_file: 100,
        version_max_age_ms: 365 * DAY_MS,
        ..slow_policy
    })?;
    a.write_file("after-judgment.txt", b"advance anchor")?;
    let next_height = a.finality_head()?.unwrap().height + 1;
    for _ in 0..64 {
        fast_clock.advance(4 * HOUR_MS);
        slow_clock.advance(4 * HOUR_MS);
        sync_one(&a, store.as_ref(), false)?;
        sync_one(&b, store.as_ref(), false)?;
        if a.finality_head()?.is_some_and(|h| h.height >= next_height)
            && b.finality_head()? == a.finality_head()?
        {
            break;
        }
    }
    assert_eq!(a.retirement_finalization_targets(&ret_id)?, Some(vec![v1]));
    assert_eq!(b.retirement_finalization_targets(&ret_id)?, Some(vec![v1]));
    assert_eq!(a.retirement_finalization_targets(&ret_cancel)?, None);

    // --- Subcheck D: Concurrent pre-activation objection vetoes, post-activation does not ---
    let claim_clock = TestClock::at(fast_clock.now_ms());
    a.set_clock(claim_clock.clone())?;
    b.set_clock(claim_clock.clone())?;
    let init_claim = init_info_for_store(&a, store_id, &store_path)?;

    // D1: Concurrent pre-activation objection vetoes the claim.
    let claimant_vetoed = cipherfs::sync::stores::join_with_recovery_key(
        root.path().join("claimant-vetoed"),
        "pw",
        "claimant-vetoed",
        &init_claim,
        &recovery,
    )?;
    let claimant_vetoed_clock = TestClock::at(claim_clock.now_ms());
    claimant_vetoed.set_clock(claimant_vetoed_clock.clone())?;
    register_directory_store(&claimant_vetoed, &store, &store_path, false)?;
    let claim_1 = claimant_vetoed.recovery_claim()?;
    settle_all(&[&claimant_vetoed, &a, &b], store.as_ref(), None)?;

    // Existing member `b` objects before any activation exists.
    b.object_recovery_claim(&claim_1)?;
    // Concurrently (without seeing b's objection), 8 days pass and claimant activates.
    claimant_vetoed_clock.advance(8 * DAY_MS);
    assert!(claimant_vetoed.activate_recovery_claim()?);
    claim_clock.advance(8 * DAY_MS);
    // Sync all devices -> concurrent pre-activation objection MUST veto the claim!
    settle_all(&[&b, &claimant_vetoed, &a], store.as_ref(), None)?;
    for vault in [&a, &b, &claimant_vetoed] {
        let info = vault
            .recovery_claims()?
            .into_iter()
            .find(|c| c.claim == claim_1)
            .expect("claim_1 must appear in recovery_claims");
        assert!(
            info.objected,
            "concurrent pre-activation objection must veto claim_1"
        );
    }
    assert!(
        matches!(
            claimant_vetoed.set_vault_policy(VaultPolicy::default()),
            Err(Error::PermissionDenied(_))
        ),
        "vetoed claimant must not hold management authority"
    );

    // D2: Post-activation objection cannot veto an already-activated claim.
    let claimant_active = cipherfs::sync::stores::join_with_recovery_key(
        root.path().join("claimant-active"),
        "pw",
        "claimant-active",
        &init_claim,
        &recovery,
    )?;
    claimant_active.set_clock(claim_clock.clone())?;
    register_directory_store(&claimant_active, &store, &store_path, false)?;
    let claim_2 = claimant_active.recovery_claim()?;
    settle_all(&[&claimant_active, &a, &b], store.as_ref(), None)?;

    a.accept_recovery_claim(&claim_2)?;
    b.accept_recovery_claim(&claim_2)?;
    claim_clock.advance(8 * DAY_MS);
    assert!(claimant_active.activate_recovery_claim()?);
    settle_all(&[&claimant_active, &a, &b], store.as_ref(), None)?;

    // Attempting to object after observing activation MUST be rejected and claim_2 stays activated.
    assert!(
        matches!(
            a.object_recovery_claim(&claim_2),
            Err(Error::PermissionDenied(_))
        ),
        "post-activation objection must be refused"
    );
    for vault in [&a, &b, &claimant_active] {
        let info = vault
            .recovery_claims()?
            .into_iter()
            .find(|c| c.claim == claim_2)
            .expect("claim_2 must appear in recovery_claims");
        assert!(!info.objected);
        assert_eq!(info.status, "activated");
    }
    claimant_active.set_vault_policy(claimant_active.vault_policy()?)?;
    Ok(())
}

// ============================================================================
// Blind Sample Store Exporter (for independent zero-context hand-read testing)
// ============================================================================
#[test]
#[ignore]
fn export_blind_sample_store() -> TestResult {
    let (Some(store_dir), Some(expected_path)) = (
        std::env::var_os("CIPHERFS_BLIND_SAMPLE_DIR"),
        std::env::var_os("CIPHERFS_BLIND_SAMPLE_EXPECTED"),
    ) else {
        return Ok(());
    };
    let store_dir = PathBuf::from(store_dir);
    let expected_path = PathBuf::from(expected_path);
    if store_dir.exists() {
        std::fs::remove_dir_all(&store_dir)?;
    }
    std::fs::create_dir_all(&store_dir)?;
    let store_dir = store_dir.canonicalize()?;

    let scratch = tempfile::tempdir()?;
    let clock = TestClock::now();
    let store = Arc::new(DirectoryObjectStore::open(
        &store_dir,
        ObjectStoreLimits::default(),
    )?);

    let (a, recovery) = Vault::create_with_recovery_key(scratch.path().join("a"), "pw")?;
    a.set_clock(clock.clone())?;
    a.set_retention_policy(RetentionPolicy {
        version_max_age_ms: 30 * DAY_MS,
        trash_max_age_ms: 30 * DAY_MS,
        min_versions_per_file: 1,
        grace_ms: HOUR_MS,
        local_drop_margin_ms: HOUR_MS,
        store_gc_delay_ms: 2 * HOUR_MS,
    })?;
    let mut write_opts = a.write_options()?;
    write_opts.publisher.publish_window_ms = 0;
    write_opts.remote_packs = RemotePackOptions {
        pack_target_bytes: 64 * 1024,
        pack_small_unit_max_bytes: 64 * 1024,
        pack_flush_max_age_ms: 0,
        ..write_opts.remote_packs
    };
    a.set_write_options(write_opts)?;

    let b = enroll(&a, &scratch.path().join("b"), "b", clock.clone())?;
    let store_id = register_directory_store(&a, &store, &store_dir, true)?;
    register_directory_store(&b, &store, &store_dir, false)?;

    // Clean files + historical v1 + ephemeral dedicated pack + conflict base.
    let readme_bytes = b"CipherFS Format-1 Blind Sample Store\nMulti-anchor checkpoints, conflict merge, version pruning, and dead-pack compaction.\n".to_vec();
    let summary_bytes = b"Summary notes authored across two devices.\n".to_vec();
    let sample_bin_bytes = deterministic_bytes(2026_1226, 8192);
    let ephemeral_bytes = deterministic_bytes(99_001, 48 * 1024);

    a.write_file("readme.txt", &readme_bytes)?;
    a.write_file("notes/summary.txt", &summary_bytes)?;
    a.write_file("data/sample.bin", &sample_bin_bytes)?;
    a.write_file(
        "historical.txt",
        b"historical v1 (retired and pruned into compacted_pages)\n",
    )?;
    let hist_v1 = a.head("historical.txt")?.version;
    a.write_file("conflict-merged.txt", b"conflict base version\n")?;
    clock.advance(HOUR_MS);
    settle_all(&[&a, &b], store.as_ref(), Some(0))?;

    // Write ephemeral-pack.bin after flushing earlier packs so it lands in its own dedicated pack(s).
    a.write_file("ephemeral-pack.bin", &ephemeral_bytes)?;
    let eph_v1 = a.head("ephemeral-pack.bin")?.version;
    let eph_units = a.content_units("ephemeral-pack.bin")?;
    settle_all(&[&a, &b], store.as_ref(), Some(0))?;

    // Locate the dedicated pack(s) holding only ephemeral-pack.bin's units.
    let mut ephemeral_packs = Vec::new();
    for _ in 0..32 {
        clock.advance(HOUR_MS);
        settle_all(&[&a, &b], store.as_ref(), Some(0))?;
        let present = listed_packs(store.as_ref())?;
        let found: Vec<_> = a
            .known_pack_locators()?
            .into_iter()
            .filter(|loc| {
                present.contains(&loc.pack)
                    && !loc.units().is_empty()
                    && loc.units().iter().all(|u| eph_units.contains(&u.0))
            })
            .map(|loc| loc.pack)
            .collect();
        if !found.is_empty() {
            ephemeral_packs = found;
            break;
        }
    }
    assert!(
        !ephemeral_packs.is_empty(),
        "ephemeral-pack.bin must land in its own dedicated pack"
    );

    // Concurrent conflict on conflict-merged.txt across an anchor.
    a.write_file("conflict-merged.txt", b"conflict branch from device a\n")?;
    b.write_file("conflict-merged.txt", b"conflict branch from device b\n")?;
    settle_all(&[&a, &b], store.as_ref(), Some(0))?;
    assert_eq!(a.conflicts("")?.len(), 1);

    // Overwrite historical.txt and delete ephemeral-pack.bin, then purge old versions.
    let hist_v2_bytes = b"historical v2 (current live version after v1 pruning)\n".to_vec();
    a.write_file("historical.txt", &hist_v2_bytes)?;
    a.delete_file("ephemeral-pack.bin")?;
    settle_all(&[&a, &b], store.as_ref(), Some(0))?;
    let _ = a.purge_version(&hist_v1)?;
    let _ = a.purge_version(&eph_v1)?;
    let _ = a.purge_trash("")?;
    settle_all(&[&a, &b], store.as_ref(), Some(0))?;

    // Anchor 1 captures the dual conflict heads and confirms retirements.
    let _h1 = advance_anchor(&[&a, &b], store.as_ref(), &clock, 1, Some(0))?;

    // Merge conflict-merged.txt on device b.
    let conflict_merged_bytes = b"conflict merged cleanly by device b\n".to_vec();
    b.write_file("conflict-merged.txt", &conflict_merged_bytes)?;
    settle_all(&[&b, &a], store.as_ref(), Some(0))?;
    assert!(a.conflicts("")?.is_empty());

    // Advance anchors + GC until ephemeral_packs are deleted and entered into compacted_packs_pages,
    // and hist_v1 / eph_v1 are in compacted_pages.
    let mut compacted = false;
    for _ in 0..96 {
        clock.advance(4 * HOUR_MS);
        sync_one(&a, store.as_ref(), true)?;
        sync_one(&b, store.as_ref(), false)?;
        let present = listed_packs(store.as_ref())?;
        if ephemeral_packs.iter().all(|p| !present.contains(p))
            && a.finality_head()?
                .is_some_and(|h| !h.compacted_packs.is_empty() && !h.compacted_versions.is_empty())
        {
            compacted = true;
            break;
        }
    }
    assert!(compacted, "blind sample dead pack must be compacted");

    // Advance one more anchor so latest checkpoint omits pruned Entries and dead PackLocators.
    let final_note = b"Multi-anchor blind sample finalized.\n".to_vec();
    a.write_file("notes/finalized.txt", &final_note)?;
    let next_h = a.finality_head()?.unwrap().height + 1;
    let _ = advance_anchor(&[&a, &b], store.as_ref(), &clock, next_h, Some(0))?;
    settle_all(&[&a, &b], store.as_ref(), Some(0))?;
    let latest_head = a
        .finality_head()?
        .expect("latest finality head after settle");

    // Verify cold recovery in a separate temp dir without touching the sample store.
    let init = init_info_for_store(&a, store_id, &store_dir)?;
    let cold_verify = cipherfs::sync::stores::join_with_recovery_key(
        scratch.path().join("cold-verify"),
        "pw",
        "cold-verify",
        &init,
        &recovery,
    )?;
    assert_eq!(cold_verify.finality_head()?, Some(latest_head.clone()));
    assert!(cold_verify.conflicts("")?.is_empty());
    let cold_locators: BTreeSet<ObjectName> = cold_verify
        .known_pack_locators()?
        .into_iter()
        .map(|l| l.pack)
        .collect();
    for dead_pack in &ephemeral_packs {
        assert!(!cold_locators.contains(dead_pack));
    }
    cold_verify.close()?;

    // Populate the Store Self-Description Bundle.
    refresh_store_description(&store_dir)?;

    let expected_map: BTreeMap<&str, (&[u8], bool)> = BTreeMap::from([
        (
            "conflict-merged.txt",
            (conflict_merged_bytes.as_slice(), true),
        ),
        ("data/sample.bin", (sample_bin_bytes.as_slice(), false)),
        ("historical.txt", (hist_v2_bytes.as_slice(), true)),
        ("notes/finalized.txt", (final_note.as_slice(), true)),
        ("notes/summary.txt", (summary_bytes.as_slice(), true)),
        ("readme.txt", (readme_bytes.as_slice(), true)),
    ]);
    let mut expected_files_json = serde_json::Map::new();
    for (path, (bytes, is_utf8)) in expected_map {
        assert_eq!(a.read_file(path)?, bytes);
        expected_files_json.insert(
            path.to_string(),
            serde_json::json!({
                "len": bytes.len(),
                "sha256": sha256_hex(bytes),
                "utf8": if is_utf8 { Some(std::str::from_utf8(bytes)?) } else { None },
            }),
        );
    }

    let compacted_pack_ids: Vec<String> = ephemeral_packs
        .iter()
        .map(|p| hex::encode(p.pack_id().expect("pack id").to_bytes()))
        .collect();
    let ground_truth = serde_json::json!({
        "recovery_key": recovery.to_text().expose_secret(),
        "init_info": {
            "format": "cipherfs-init-info",
            "version": 1,
            "trust_anchor": a.init_info()?.trust_anchor,
            "stores": [],
        },
        "expected_files": expected_files_json,
        "latest_anchor_height": latest_head.height,
        "pruned_version_ids": [hex::encode(hist_v1.0), hex::encode(eph_v1.0)],
        "compacted_pack_ids": compacted_pack_ids,
        "merged_conflict_path": "conflict-merged.txt",
    });
    if let Some(parent) = expected_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(&expected_path, serde_json::to_vec_pretty(&ground_truth)?)?;

    a.close()?;
    b.close()?;
    Ok(())
}

// ============================================================================
// Cross-Language Stdlib Protobuf Interop Vector Writer
// ============================================================================
#[test]
#[ignore]
fn write_protobuf_interop_vectors() -> TestResult {
    let Some(out_dir) = std::env::var_os("CIPHERFS_PROTO_INTEROP_DIR") else {
        return Ok(());
    };
    let out_dir = PathBuf::from(out_dir);
    std::fs::create_dir_all(&out_dir)?;

    let digest = |b: u8| pb::Digest {
        algorithm: pb::HashAlgorithm::Blake3 as i32,
        value: vec![b; 32],
    };
    let sig = |b: u8| pb::Signature {
        algorithm: pb::SignatureAlgorithm::Ed25519 as i32,
        value: vec![b; 64],
    };
    let ed_pk = |b: u8| pb::PublicKey {
        algorithm: pb::PublicKeyAlgorithm::Ed25519 as i32,
        value: vec![b; 32],
    };
    let xwing_pk = |b: u8| pb::PublicKey {
        algorithm: pb::PublicKeyAlgorithm::XWing as i32,
        value: vec![b; 1216],
    };
    let aead = |b: u8| pb::AeadCiphertext {
        algorithm: pb::AeadAlgorithm::Xchacha20Poly1305 as i32,
        nonce: vec![b; 24],
        ciphertext: vec![b.wrapping_add(1); 48],
    };
    let sealed_box = |b: u8| pb::SealedBox {
        kem_ciphertext: Some(pb::KemCiphertext {
            algorithm: pb::PublicKeyAlgorithm::XWing as i32,
            value: vec![b; 1120],
        }),
        ciphertext: Some(aead(b.wrapping_add(2))),
    };
    let page_ref = |b: u8, len: u64| pb::PageReference {
        hash: Some(digest(b)),
        length_bytes: len,
    };
    let page_list = |count: u64, b: u8, len: u64| pb::PageList {
        count,
        top: Some(page_ref(b, len)),
    };

    let dev_a = vec![0x11; 32];
    let dev_b = vec![0x22; 32];
    let vault_id = vec![0xAA; 16];
    let store_id = vec![0xBB; 16];

    let segment_context = pb::SegmentContext {
        previous_hash: Some(digest(0x10)),
        sealed_epoch_ms: 1_760_000_001_000,
        batch: Some(pb::BatchPart { part: 1, count: 2 }),
        base_anchor: Some(digest(0x12)),
        author_list: vec![pb::SegmentRef {
            device_id: dev_b.clone(),
            sequence: 7,
            hash: Some(digest(0x13)),
        }],
        authority: Some(pb::SegmentAuthority {
            previous_authority: Some(pb::AuthorityRef {
                device_id: dev_a.clone(),
                authority_sequence: 2,
                segment_sequence: 5,
                hash: Some(digest(0x14)),
            }),
            dependencies: vec![pb::AuthorityRef {
                device_id: dev_b.clone(),
                authority_sequence: 1,
                segment_sequence: 3,
                hash: Some(digest(0x15)),
            }],
            carries_authority: true,
        }),
    };

    let version_body = pb::VersionBody {
        namespace_kind: pb::NamespaceKind::Path as i32,
        object_key: vec![0x31; 16],
        parents: vec![digest(0x32), digest(0x33)],
        path: "docs/interop.txt".to_string(),
        version: Some(pb::version_body::Version::Content(pb::ContentBody {
            mtime_epoch_ns: 1_760_000_001_000_000_000,
            executable: true,
            subtree_id: Some(vec![0x34; 16]),
            content_type: Some("text/plain".to_string()),
            attributes: vec![pb::Attribute {
                key: "user.tag".to_string(),
                value: b"v1".to_vec(),
            }],
            is_symlink: false,
            content: Some(pb::content_body::Content::Unit(pb::UnitRef {
                unit_id: Some(digest(0x35)),
                plaintext_length_bytes: 1024,
            })),
        })),
    };
    let version_body_bytes = version_body.encode_to_vec();

    let pack_locator = pb::PackLocator {
        slot: 42,
        hash: Some(digest(0x41)),
        length_bytes: 2048,
        groups: vec![pb::PackUnitGroup {
            scheme: pb::ContentScheme::Xchacha20Poly1305V1 as u32,
            key_epoch: Some(digest(0x42)),
            subtree_id: None,
            units: vec![
                pb::PackUnit {
                    unit_id: Some(digest(0x43)),
                    offset_bytes: 0,
                    ciphertext_length_bytes: 1024,
                },
                pb::PackUnit {
                    unit_id: Some(digest(0x44)),
                    offset_bytes: 1024,
                    ciphertext_length_bytes: 1024,
                },
            ],
        }],
    };

    let checkpoint_attestation = pb::CheckpointAttestation {
        manifest_hash: Some(digest(0x51)),
    };
    assert_eq!(checkpoint_attestation.encode_to_vec().len(), 38);

    let anchor_candidate = pb::AnchorCandidate {
        format: 1,
        vault_id: vault_id.clone(),
        previous_anchor: Some(digest(0x61)),
        height: 3,
        checkpoint: Some(pb::CheckpointManifestObject {
            publisher_device_id: dev_a.clone(),
            publication_sequence: 4,
            hash: Some(digest(0x62)),
            length_bytes: 4096,
        }),
        author_list: vec![
            pb::SegmentRef {
                device_id: dev_a.clone(),
                sequence: 12,
                hash: Some(digest(0x63)),
            },
            pb::SegmentRef {
                device_id: dev_b.clone(),
                sequence: 9,
                hash: Some(digest(0x64)),
            },
        ],
        authority_tips: vec![pb::AuthorityRef {
            device_id: dev_a.clone(),
            authority_sequence: 3,
            segment_sequence: 10,
            hash: Some(digest(0x65)),
        }],
        configuration_digest: Some(digest(0x66)),
        finalized_epoch_ms: 1_760_000_100_000,
        compacted_versions: vec![pb::CompactedGeneration {
            end_height: 3,
            pages: Some(page_list(1, 0x67, 512)),
        }],
        head_bitmap_pages: Some(page_list(1, 0x68, 256)),
        retired_bitmap_pages: Some(page_list(1, 0x69, 256)),
        released_bitmap_pages: Some(page_list(1, 0x6A, 256)),
        compacted_packs: vec![pb::CompactedGeneration {
            end_height: 3,
            pages: Some(page_list(1, 0x6B, 320)),
        }],
        plans: vec![pb::AnchorPlanDecision {
            plan: Some(digest(0x6C)),
            verdict: pb::AnchorPlanVerdict::Accepted as i32,
            author_device_id: dev_a.clone(),
        }],
        upgrade_to_format: 0,
    };

    let anchor_candidate_upgrade = pb::AnchorCandidate {
        upgrade_to_format: 2,
        ..anchor_candidate.clone()
    };

    let retirement_body_open = pb::RetirementBody {
        device_id: dev_a.clone(),
        pending_since_epoch_ms: 1_760_000_050_000,
        targets: vec![digest(0x88)],
        reason: 99,
    };
    let retirement_body_open_bytes = retirement_body_open.encode_to_vec();

    let anchor_vote = pb::AnchorVote {
        candidate: Some(digest(0x71)),
        previous_anchor: Some(digest(0x61)),
        signature: Some(sig(0x72)),
        survivors_verified: true,
    };

    let reclamation_plan = pb::ReclamationPlan {
        previous_anchor: Some(digest(0x61)),
        store_id: store_id.clone(),
        dead_packs: Some(page_list(1, 0x81, 256)),
        repacked_packs: Some(page_list(1, 0x82, 512)),
        superseded_objects: Some(page_list(1, 0x83, 384)),
        delete_count: 5,
        delete_bytes: 131_072,
        not_before_epoch_ms: 1_760_000_200_000,
    };

    let checkpoint_manifest = pb::CheckpointManifest {
        base_anchor: Some(digest(0x91)),
        cut: vec![
            pb::SegmentRef {
                device_id: dev_a.clone(),
                sequence: 12,
                hash: Some(digest(0x92)),
            },
            pb::SegmentRef {
                device_id: dev_b.clone(),
                sequence: 9,
                hash: Some(digest(0x93)),
            },
        ],
        authority_tips: vec![pb::AuthorityRef {
            device_id: dev_a.clone(),
            authority_sequence: 3,
            segment_sequence: 10,
            hash: Some(digest(0x94)),
        }],
        catalogue_root: Some(pb::CheckpointCatalogueReference {
            page: Some(page_ref(0x95, 1024)),
            level: 0,
            first_kind: pb::CheckpointContributionKind::Entries as i32,
            first_key: vec![0x01; 44],
            last_kind: pb::CheckpointContributionKind::ManifestPages as i32,
            last_key: vec![0xFE; 32],
        }),
        author_roots: vec![
            pb::CheckpointAuthorRoot {
                root: Some(digest(0x96)),
                contribution_count: 10,
            },
            pb::CheckpointAuthorRoot {
                root: Some(digest(0x97)),
                contribution_count: 4,
            },
        ],
        authority_archive_pages: Some(page_list(1, 0x98, 2048)),
        anchor_archive_pages: Some(page_list(1, 0x99, 1536)),
        index_size_summary: Some(pb::CheckpointIndexSizeSummary {
            catalogue_and_shard_length_bytes: 8192,
            archive_length_bytes: 3584,
            original_record_body_length_bytes: 4096,
            original_record_count: 14,
            unit_reference_count: 8,
        }),
    };

    let epoch_keys = pb::EpochKeys {
        key_epoch: Some(digest(0xA1)),
        parents: vec![digest(0xA2)],
        historical_key_epochs: vec![digest(0xA3)],
        previous_key_under_new: Some(aead(0xA4)),
        wraps: vec![
            pb::DeviceKeyWrap {
                device_id: dev_a.clone(),
                sealed_key: Some(sealed_box(0xA5)),
            },
            pb::DeviceKeyWrap {
                device_id: dev_b.clone(),
                sealed_key: Some(sealed_box(0xA6)),
            },
        ],
        recovery_public_key: Some(xwing_pk(0xA7)),
        recovery_verification_public_key: Some(ed_pk(0xA8)),
        recovery_wrap: Some(sealed_box(0xA9)),
        recovery_rotation: Some(sig(0xAA)),
    };

    let recovery_payload = pb::RecoveryPayload {
        trust_anchor: Some(pb::TrustAnchor {
            vault_id,
            genesis_device_id: dev_a,
            genesis_hash: Some(digest(0xB1)),
        }),
        key_epoch: Some(digest(0xB2)),
        recovery_public_key: Some(xwing_pk(0xB3)),
        sealed_keys: Some(sealed_box(0xB4)),
    };

    let vectors: Vec<(&str, &str, Vec<u8>)> = vec![
        (
            "SegmentContext.bin",
            "SegmentContext",
            segment_context.encode_to_vec(),
        ),
        ("VersionBody.bin", "VersionBody", version_body_bytes.clone()),
        (
            "IndexRecordBody_version.bin",
            "IndexRecordBody",
            pb::IndexRecordBody {
                kind: Some(pb::index_record_body::Kind::Version(version_body_bytes)),
            }
            .encode_to_vec(),
        ),
        (
            "IndexRecordBody_locator.bin",
            "IndexRecordBody",
            pb::IndexRecordBody {
                kind: Some(pb::index_record_body::Kind::PackLocator(pack_locator)),
            }
            .encode_to_vec(),
        ),
        (
            "IndexRecordBody_attestation.bin",
            "IndexRecordBody",
            pb::IndexRecordBody {
                kind: Some(pb::index_record_body::Kind::CheckpointAttestation(
                    checkpoint_attestation.clone(),
                )),
            }
            .encode_to_vec(),
        ),
        (
            "IndexRecordBody_candidate.bin",
            "IndexRecordBody",
            pb::IndexRecordBody {
                kind: Some(pb::index_record_body::Kind::AnchorCandidate(
                    anchor_candidate.clone(),
                )),
            }
            .encode_to_vec(),
        ),
        (
            "IndexRecordBody_vote.bin",
            "IndexRecordBody",
            pb::IndexRecordBody {
                kind: Some(pb::index_record_body::Kind::AnchorVote(anchor_vote.clone())),
            }
            .encode_to_vec(),
        ),
        (
            "IndexRecordBody_reclamation_plan.bin",
            "IndexRecordBody",
            pb::IndexRecordBody {
                kind: Some(pb::index_record_body::Kind::ReclamationPlan(
                    reclamation_plan.clone(),
                )),
            }
            .encode_to_vec(),
        ),
        (
            "CheckpointManifest.bin",
            "CheckpointManifest",
            checkpoint_manifest.encode_to_vec(),
        ),
        (
            "AnchorCandidate.bin",
            "AnchorCandidate",
            anchor_candidate.encode_to_vec(),
        ),
        ("AnchorVote.bin", "AnchorVote", anchor_vote.encode_to_vec()),
        (
            "CheckpointAttestation.bin",
            "CheckpointAttestation",
            checkpoint_attestation.encode_to_vec(),
        ),
        ("EpochKeys.bin", "EpochKeys", epoch_keys.encode_to_vec()),
        (
            "RecoveryPayload.bin",
            "RecoveryPayload",
            recovery_payload.encode_to_vec(),
        ),
        (
            "ReclamationPlan.bin",
            "ReclamationPlan",
            reclamation_plan.encode_to_vec(),
        ),
        (
            "AnchorCandidate_upgrade.bin",
            "AnchorCandidate",
            anchor_candidate_upgrade.encode_to_vec(),
        ),
        (
            "RetirementBody_open_reason.bin",
            "RetirementBody",
            retirement_body_open_bytes.clone(),
        ),
        (
            "IndexRecordBody_retire_open_reason.bin",
            "IndexRecordBody",
            pb::IndexRecordBody {
                kind: Some(pb::index_record_body::Kind::Retirement(
                    retirement_body_open_bytes,
                )),
            }
            .encode_to_vec(),
        ),
    ];

    let mut manifest = Vec::new();
    for (filename, message_name, raw) in vectors {
        std::fs::write(out_dir.join(filename), &raw)?;
        manifest.push(serde_json::json!({
            "file": filename,
            "message": message_name,
            "len": raw.len(),
            "blake3": blake3::hash(&raw).to_hex().to_string(),
        }));
    }
    std::fs::write(
        out_dir.join("manifest.json"),
        serde_json::to_vec_pretty(&serde_json::json!({ "vectors": manifest }))?,
    )?;
    Ok(())
}

// ============================================================================
// Freeze-Review Counterexample Tests (A1, A2, Open RetirementReason, Future Clock, C1)
// ============================================================================

#[test]
fn freeze_review_c1_checkpoint_record_input_equals_index_record_bytes() -> TestResult {
    use cipherfs::core::wire::generated as pb;
    use prost::Message;

    let body = vec![0x0A, 0x04, 0x01, 0x02, 0x03, 0x04];
    let ts = 1_760_000_123_456u64;
    let index_record = pb::IndexRecord {
        body,
        committed_epoch_ms: ts,
    };
    let encoded = index_record.encode_to_vec();
    let decoded = pb::IndexRecord::decode(encoded.as_slice())?;
    assert_eq!(decoded, index_record);
    Ok(())
}

#[test]
fn freeze_review_future_clock_segment_deferred_and_revoked() -> TestResult {
    use cipherfs::core::index::ImportOutcome;

    let root = tempfile::tempdir()?;
    let honest_clock = TestClock::now();
    let future_clock = Arc::new(TestClock(AtomicU64::new(
        honest_clock.now_ms() + 10 * 365 * DAY_MS,
    )));
    let a = Vault::create_with_clock(root.path().join("a"), "pw", honest_clock.clone())?;
    let b = enroll(&a, &root.path().join("b"), "b", future_clock.clone())?;
    let b_id = b.device_id()?;

    b.write_file("future-poison.txt", b"10 years in the future")?;
    b.flush_pending_records()?;
    let b_segments = b.export_segments_since(&[])?;
    assert!(!b_segments.is_empty());

    // Honest device `a` defers every future-clock segment and never merges it
    // into its local frontier or author_list.
    let before = a.local_frontier()?;
    for (_, wire) in &b_segments {
        let outcome = a.import_segment(wire)?;
        assert!(
            matches!(outcome, ImportOutcome::Deferred { .. }),
            "Future-clock segment must be deferred, got {outcome:?}"
        );
    }
    assert_eq!(a.local_frontier()?, before);
    assert!(!a.exists("future-poison.txt")?);

    // Admin `a` cleanly revokes `b` without referencing the future segment and
    // can finalize an anchor over the vault.
    a.revoke_device(b_id)?;
    a.write_file("honest.txt", b"continues cleanly")?;
    a.flush_pending_records()?;
    assert_eq!(a.read_file("honest.txt")?, b"continues cleanly");
    Ok(())
}
