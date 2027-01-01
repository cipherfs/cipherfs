//! Exact identity routing, cache pins, heat bounds and application retirement.
#![allow(clippy::unwrap_used)]
use cipherfs::core::{
    Clock, ContentType, ImportOutcome, Publish, RetentionPolicy, Role, ServerCachePolicy, Vault,
};
#[cfg(feature = "sync")]
#[path = "../sync/support/configured_store.rs"]
mod configured_store;
#[cfg(feature = "sync")]
#[path = "../sync/support/retirement_anchors.rs"]
mod retirement_anchors;
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};
struct FakeClock(AtomicU64);
impl Clock for FakeClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}
struct Source(Vault);
impl cipherfs::core::storage::CiphertextSource for Source {
    fn fetch_ciphertext(&self, hash: &[u8]) -> cipherfs::core::Result<Option<Vec<u8>>> {
        let hash = hash
            .try_into()
            .map_err(|_| cipherfs::core::Error::Corrupted("Invalid ciphertext identity".into()))?;
        self.0.get_cached_ciphertext(hash)
    }
}
fn import(a: &Vault, b: &Vault) {
    let frontier: Vec<_> = b
        .local_frontier()
        .unwrap()
        .iter()
        .map(|f| (f.device, f.seq))
        .collect();
    let mut pending = a.export_segments_since(&frontier).unwrap();
    while !pending.is_empty() {
        let before = pending.len();
        pending.retain(|(_, bytes)| {
            matches!(
                b.import_segment(bytes).unwrap(),
                ImportOutcome::Deferred { .. }
            )
        });
        assert!(pending.len() < before);
    }
}
fn pair(a: &Vault, path: &std::path::Path) -> Vault {
    let pending = cipherfs::core::vault::PendingDevice::new("partial").unwrap();
    let bundle = a.enroll_device(&pending.request().unwrap()).unwrap();
    let b = pending
        .complete(
            path,
            "pw",
            &bundle,
            cipherfs::core::LogicalArtifactLimits::default(),
        )
        .unwrap();
    b.set_role(Role::Partial).unwrap();
    b.add_content_source(Arc::new(Source(a.clone()))).unwrap();
    b
}
fn acknowledge(a: &Vault) {
    a.flush_pending_records().unwrap();
    let own = a.device_id().unwrap();
    let seq = a
        .local_frontier()
        .unwrap()
        .iter()
        .find(|f| f.device == own)
        .unwrap()
        .seq;
    a.mark_published(seq).unwrap();
}
#[test]
fn file_identity_pins_follow_moves_without_aliasing_reused_paths() {
    let root = tempfile::tempdir().unwrap();
    let a = Vault::create(root.path().join("a"), "pw").unwrap();
    a.write_file("old", b"selected identity").unwrap();
    let file = a.head("old").unwrap().file;
    let bpath = root.path().join("b");
    let b = pair(&a, &bpath);
    a.publish_sync_position().unwrap();
    import(&a, &b);
    let mut policy = b.local_content_policy().unwrap();
    policy.read_cache_max_bytes = 0;
    b.set_local_content_policy(&policy).unwrap();
    assert!(!b.is_content_cached("old").unwrap());
    b.pin_file(&file).unwrap();
    assert_eq!(b.fetch_missing_content().unwrap().queued_versions, 1);
    assert!(b.is_content_cached("old").unwrap());
    a.move_file_id(&file, "moved").unwrap();
    a.write_file("old", b"different identity").unwrap();
    a.publish_sync_position().unwrap();
    import(&a, &b);
    b.fetch_missing_content().unwrap();
    b.evict_read_cache().unwrap();
    assert!(b.is_content_cached("moved").unwrap());
    assert!(!b.is_content_cached("old").unwrap());
    let mut output = Vec::new();
    b.open_file_id_handle(&file)
        .unwrap()
        .read_to_writer(&mut output)
        .unwrap();
    assert_eq!(output, b"selected identity");
    let stage = b
        .prepare_write_file_id(&file, ContentType::Detect)
        .unwrap()
        .read_from_reader(b"replacement".as_slice())
        .unwrap();
    let version = b.commit_write_version(stage).unwrap();
    assert_eq!(b.head("moved").unwrap().version, version);
    assert_ne!(b.head("old").unwrap().file, file);
    b.close().unwrap();
    let reopened = Vault::open(&bpath, "pw").unwrap();
    assert_eq!(
        reopened.server_cache_policy().unwrap().pinned_files,
        vec![file]
    );
    assert!(reopened.unpin_file(&file).unwrap());
    assert!(!reopened.unpin_file(&file).unwrap());
}
#[test]
fn hot_reads_prefetch_new_heads_with_file_byte_and_expiry_bounds() {
    let root = tempfile::tempdir().unwrap();
    let clock = Arc::new(FakeClock(AtomicU64::new(100_000)));
    let a = Vault::create_with_clock(root.path().join("a"), "pw", clock.clone()).unwrap();
    a.write_file("hot", b"read this first").unwrap();
    a.write_file("cold", b"never read this").unwrap();
    let b = pair(&a, &root.path().join("b"));
    b.set_clock(clock.clone()).unwrap();
    b.set_server_cache_policy(&ServerCachePolicy {
        prefetch_max_files: 1,
        prefetch_max_bytes: 65536,
        heat_ttl_ms: 1000,
        ..Default::default()
    })
    .unwrap();
    a.publish_sync_position().unwrap();
    import(&a, &b);
    assert_eq!(b.fetch_missing_content().unwrap().queued_versions, 0);
    assert_eq!(b.read_file("hot").unwrap(), b"read this first");
    a.write_file("hot", b"new hot head").unwrap();
    a.write_file("cold", b"new cold head").unwrap();
    a.publish_sync_position().unwrap();
    import(&a, &b);
    assert_eq!(b.fetch_missing_content().unwrap().queued_versions, 1);
    assert!(b.is_content_cached("hot").unwrap());
    assert!(!b.is_content_cached("cold").unwrap());
    let mut policy = b.server_cache_policy().unwrap();
    policy.prefetch_max_bytes = 1;
    b.set_server_cache_policy(&policy).unwrap();
    a.write_file("hot", b"too large for one byte").unwrap();
    a.publish_sync_position().unwrap();
    import(&a, &b);
    assert_eq!(b.fetch_missing_content().unwrap().queued_versions, 0);
    policy.prefetch_max_bytes = 65536;
    b.set_server_cache_policy(&policy).unwrap();
    clock.0.fetch_add(1001, Ordering::SeqCst);
    assert_eq!(b.fetch_missing_content().unwrap().queued_versions, 0);
    let mut bad = ServerCachePolicy::default();
    bad.prefetch_max_files = 1;
    assert!(b.set_server_cache_policy(&bad).is_err());
}
#[test]
fn short_retirement_deadlines_are_causal_persistent_and_keep_current_content() {
    retirement_with_replica(true);
}

#[cfg(feature = "sync")]
#[test]
fn stale_first_anchor_recovers_without_initial_exchange() {
    retirement_with_replica(false);
}

fn retirement_with_replica(_exchange: bool) {
    let root = tempfile::tempdir().unwrap();
    let clock = Arc::new(FakeClock(AtomicU64::new(1_000_000)));
    let path = root.path().join("vault");
    let vault = Vault::create_with_clock(&path, "pw", clock.clone()).unwrap();
    let replica = pair(&vault, &root.path().join("replica"));
    replica.set_clock(clock.clone()).unwrap();
    let short = RetentionPolicy {
        version_max_age_ms: 10,
        trash_max_age_ms: 10,
        grace_ms: 20,
        local_drop_margin_ms: 30,
        store_gc_delay_ms: 40,
        ..Default::default()
    };
    vault.set_retention_policy(short.clone()).unwrap();
    let old = vault
        .write_from_reader_version(
            "key",
            b"old".as_slice(),
            ContentType::Detect,
            Publish::Rules,
        )
        .unwrap();
    acknowledge(&vault);
    clock.0.fetch_add(11, Ordering::SeqCst);
    vault.write_file("key", b"current").unwrap();
    acknowledge(&vault);
    let retirement = vault.purge_version(&old).unwrap().unwrap();
    let find = |vault: &Vault| {
        vault
            .retirements()
            .unwrap()
            .into_iter()
            .find(|r| r.id == retirement)
            .unwrap()
    };
    // Grace starts at the first anchor that confirms the proposal: until one
    // does, every deadline is open.
    let row = find(&vault);
    for deadline in [
        row.pending_since_epoch_ms,
        row.effect_epoch_ms,
        row.local_drop_epoch_ms,
        row.store_gc_epoch_ms,
    ] {
        assert_eq!(deadline, u64::MAX);
    }
    let mut shorter = short.clone();
    shorter.grace_ms = 1;
    clock.0.fetch_add(1, Ordering::SeqCst);
    vault.set_retention_policy(shorter).unwrap();
    import(&vault, &replica);
    let replicated = find(&replica);
    assert_eq!(replicated.effect_epoch_ms, row.effect_epoch_ms);
    assert_eq!(replicated.store_gc_epoch_ms, row.store_gc_epoch_ms);
    vault
        .set_retention_policy(RetentionPolicy::default())
        .unwrap();
    // The test content source owns an explicit clone of the first vault.
    // Release that peer before asserting a cold database reopen.
    drop(replica);
    vault.close().unwrap();
    let vault = Vault::open_with_clock(&path, "pw", clock.clone()).unwrap();
    assert_eq!(find(&vault).effect_epoch_ms, row.effect_epoch_ms);
    #[cfg(feature = "sync")]
    {
        // Both members sign the anchors.
        let replica =
            Vault::open_with_clock(root.path().join("replica"), "pw", clock.clone()).unwrap();
        if _exchange {
            // Each holds the other's records, so the first anchor cut covers
            // every applied source of both.
            replica.flush_pending_records().unwrap();
            vault.flush_pending_records().unwrap();
            import(&replica, &vault);
            import(&vault, &replica);
        }
        retirement_anchors::admit_confirming_and_selecting_anchors(
            root.path(),
            &[&vault, &replica],
            &|| clock.now_ms(),
            &|time| clock.0.store(time, Ordering::SeqCst),
            short.grace_ms,
        )
        .unwrap();
        // The deadlines come from the policy in the proposal's causal past,
        // not from the shorter or default policies published afterwards.
        let row = find(&vault);
        assert_eq!(row.effect_epoch_ms - row.pending_since_epoch_ms, 20);
        assert!(row.local_drop_epoch_ms >= row.effect_epoch_ms + 30);
        assert_eq!(row.store_gc_epoch_ms - row.local_drop_epoch_ms, 40);
        drop(replica);
        vault.close().unwrap();
        let vault = Vault::open_with_clock(&path, "pw", clock.clone()).unwrap();
        let persisted = find(&vault);
        assert_eq!(
            (
                persisted.pending_since_epoch_ms,
                persisted.effect_epoch_ms,
                persisted.local_drop_epoch_ms,
                persisted.store_gc_epoch_ms,
            ),
            (
                row.pending_since_epoch_ms,
                row.effect_epoch_ms,
                row.local_drop_epoch_ms,
                row.store_gc_epoch_ms,
            )
        );
        clock.0.store(row.local_drop_epoch_ms + 1, Ordering::SeqCst);
        vault.rebuild_content_references().unwrap();
        assert!(vault.read_version_to_writer(&old, std::io::sink()).is_err());
        assert_eq!(vault.read_file("key").unwrap(), b"current");
    }
    #[cfg(not(feature = "sync"))]
    assert_eq!(vault.read_file("key").unwrap(), b"current");
}
