//! Retirement deadlines, cancellation, replay and local content protection.
#![allow(clippy::unwrap_used)]

#[cfg(feature = "sync")]
#[path = "../sync/support/configured_store.rs"]
mod configured_store;
#[cfg(feature = "sync")]
use configured_store::configure_test_store;

use cipherfs::core::index::retirement::DAY_MS;
use cipherfs::core::{Clock, ImportOutcome, RetentionPolicy, RetirementState, Vault};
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
impl FakeClock {
    fn set(&self, days: u64) {
        self.set_ms(days * DAY_MS);
    }
    fn set_ms(&self, now_ms: u64) {
        self.0.store(now_ms, Ordering::SeqCst);
    }
}
fn clock() -> Arc<FakeClock> {
    Arc::new(FakeClock(AtomicU64::new(DAY_MS)))
}
fn acknowledge(v: &Vault) {
    v.flush_pending_records().unwrap();
    let id = v.device_id().unwrap();
    let seq = v
        .local_frontier()
        .unwrap()
        .iter()
        .find(|f| f.device == id)
        .unwrap()
        .seq;
    v.mark_published(seq).unwrap();
}
fn import(source: &Vault, target: &Vault) {
    let frontier: Vec<_> = target
        .local_frontier()
        .unwrap()
        .iter()
        .map(|r| (r.device, r.seq))
        .collect();
    let mut segments = source.export_segments_since(&frontier).unwrap();
    while !segments.is_empty() {
        let before = segments.len();
        segments.retain(|(_, bytes)| {
            matches!(
                target.import_segment(bytes).unwrap(),
                ImportOutcome::Deferred { .. }
            )
        });
        assert!(segments.len() < before);
    }
}

/// Admit, through directory synchronization on every signer, the anchor that
/// confirms retirement `id` at the current time and then, after the default
/// 30-day grace, the successor that selects it. Returns the retirement as
/// the first signer then reports it.
#[cfg(feature = "sync")]
fn admit_retirement_anchors(
    root: &tempfile::TempDir,
    signers: &[&Vault],
    clock: &FakeClock,
    id: cipherfs::core::RetirementId,
) -> Result<cipherfs::core::RetirementInfo, String> {
    use cipherfs::sync::{DirectoryObjectStore, VaultSyncEngine};

    let info = |vault: &Vault| {
        vault
            .retirements()
            .unwrap()
            .into_iter()
            .find(|item| item.id == id)
            .unwrap()
    };
    // Grace has not started before an anchor confirms the proposal.
    let pending = info(signers[0]);
    assert_eq!(pending.state, RetirementState::Pending);
    assert_eq!(pending.pending_since_epoch_ms, u64::MAX);
    assert_eq!(pending.effect_epoch_ms, u64::MAX);
    let path = root.path().join("retirement-anchor-store");
    std::fs::create_dir_all(&path).unwrap();
    let store = DirectoryObjectStore::open(&path, Default::default()).unwrap();
    let heads = || {
        signers
            .iter()
            .map(|vault| {
                vault
                    .finality_head()
                    .unwrap()
                    .map(|head| head.hash().unwrap())
            })
            .collect::<Vec<_>>()
    };
    let before = heads();
    let mut confirming = None;
    for _ in 0..256 {
        for vault in signers {
            configure_test_store(&vault, &store, false).unwrap();
            VaultSyncEngine::new(vault, &store)
                .with_publication_barrier(true)
                .synchronize()
                .unwrap();
        }
        let now = heads();
        if now == before || now.iter().any(|head| head.is_none() || *head != now[0]) {
            continue;
        }
        match confirming {
            None => {
                // The confirming anchor starts grace and selects nothing.
                let start = clock.0.load(Ordering::SeqCst);
                for vault in signers {
                    let confirmed = info(vault);
                    assert_eq!(confirmed.state, RetirementState::Pending);
                    assert!(confirmed.pending_since_epoch_ms <= start);
                    assert_eq!(
                        confirmed.effect_epoch_ms,
                        confirmed.pending_since_epoch_ms + 30 * DAY_MS
                    );
                }
                confirming = now[0];
                clock.set_ms(start + 30 * DAY_MS);
            }
            Some(confirmed) if now[0] != Some(confirmed) => {
                for vault in signers {
                    vault.maintain_retirements().unwrap();
                    assert_eq!(info(vault).state, RetirementState::Effective);
                }
                return Ok(info(signers[0]));
            }
            Some(_) => {}
        }
    }
    Err(format!(
        "retirement anchors were not admitted: confirming {}",
        confirming.is_some()
    ))
}

#[test]
fn retirement_publication_keeps_its_id_and_state_with_an_advancing_clock() {
    struct AdvancingClock(AtomicU64);
    impl Clock for AdvancingClock {
        fn now_ms(&self) -> u64 {
            self.0.fetch_add(1, Ordering::SeqCst)
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("v");
    let clock = Arc::new(AdvancingClock(AtomicU64::new(DAY_MS)));
    let v = Vault::create_with_clock(&path, "pw", clock.clone()).unwrap();
    v.write_file("a", b"old").unwrap();
    let old = v.head("a").unwrap().version;
    v.write_file("a", b"new").unwrap();
    acknowledge(&v);

    let id = v.purge_history("a").unwrap().unwrap();
    let proposals = v.retirements().unwrap();
    assert_eq!(proposals.len(), 1);
    assert_eq!(proposals[0].id, id);
    assert_eq!(proposals[0].targets, vec![old]);
    assert_eq!(proposals[0].state, RetirementState::Pending);
    v.close().unwrap();

    let v = Vault::open_with_clock(&path, "pw", clock.clone()).unwrap();
    let proposals = v.retirements().unwrap();
    assert_eq!(proposals.len(), 1);
    assert_eq!(proposals[0].id, id);
    assert_eq!(proposals[0].targets, vec![old]);
    assert_eq!(proposals[0].state, RetirementState::Pending);
    v.cancel_retirement(&id).unwrap();
    v.close().unwrap();

    let v = Vault::open_with_clock(&path, "pw", clock).unwrap();
    let proposals = v.retirements().unwrap();
    assert_eq!(proposals.len(), 1);
    assert_eq!(proposals[0].id, id);
    assert_eq!(proposals[0].targets, vec![old]);
    assert_eq!(proposals[0].state, RetirementState::Cancelled);
    assert_eq!(v.read_file("a").unwrap(), b"new");
    assert_eq!(v.file_history("a").unwrap().len(), 2);
}

#[test]
fn policy_pending_cancelled_inside_grace_keeps_content_after_reopen_and_replay() {
    let dir = tempfile::tempdir().unwrap();
    let c = clock();
    let v = Vault::create_with_clock(dir.path().join("v"), "pw", c.clone()).unwrap();
    v.write_file("a", b"old").unwrap();
    let hash = v.content_units("a").unwrap()[0];
    acknowledge(&v);
    c.set(2);
    v.write_file("a", b"new").unwrap();
    acknowledge(&v);
    c.set(400);
    let id = v.maintain_retirements().unwrap().policy_retirement.unwrap();
    assert_eq!(v.retirements().unwrap()[0].state, RetirementState::Pending);
    assert_eq!(v.file_history("a").unwrap().len(), 2);
    c.set(429);
    v.cancel_retirement(&id).unwrap();
    c.set(440);
    v.maintain_retirements().unwrap();
    assert!(v.get_cached_ciphertext(&hash).unwrap().is_some());
    assert_eq!(v.file_history("a").unwrap().len(), 2);
    let joined = {
        let pending = cipherfs::core::vault::PendingDevice::new("test-device").unwrap();
        pending
            .request()
            .and_then(|request| (&v).enroll_device(&request))
            .and_then(|bundle| {
                pending.complete(
                    dir.path().join("joined"),
                    "pw",
                    &bundle,
                    cipherfs::core::LogicalArtifactLimits::default(),
                )
            })
    }
    .unwrap();
    import(&v, &joined);
    assert!(
        joined
            .retirements()
            .unwrap()
            .iter()
            .any(|r| r.id == id && r.state == RetirementState::Cancelled)
    );
    drop(v);
    let v = Vault::open_with_clock(dir.path().join("v"), "pw", c).unwrap();
    assert!(v.get_cached_ciphertext(&hash).unwrap().is_some());
}

#[cfg(feature = "sync")]
#[test]
fn local_drop_waits_grace_plus_one_day_and_retired_content_is_not_refetched() {
    let dir = tempfile::tempdir().unwrap();
    let c = clock();
    let v = Vault::create_with_clock(dir.path().join("v"), "pw", c.clone()).unwrap();
    v.write_file("a", b"old").unwrap();
    let old = v.head("a").unwrap().version;
    let hash = v.content_units("a").unwrap()[0];
    acknowledge(&v);
    c.set(2);
    v.write_file("a", b"new").unwrap();
    acknowledge(&v);
    let id = v.purge_version(&old).unwrap().unwrap();
    let proposal = admit_retirement_anchors(&dir, &[&v], &c, id).unwrap();
    // Local drop waits at least one day beyond the end of grace.
    assert!(proposal.local_drop_epoch_ms >= proposal.effect_epoch_ms + DAY_MS);
    v.rebuild_content_references().unwrap();
    assert_eq!(v.file_history("a").unwrap().len(), 1);
    assert!(v.get_cached_ciphertext(&hash).unwrap().is_some());
    assert!(v.cancel_retirement(&id).is_err());
    c.set_ms(proposal.local_drop_epoch_ms - 1);
    v.rebuild_content_references().unwrap();
    assert!(v.get_cached_ciphertext(&hash).unwrap().is_some());
    c.set_ms(proposal.local_drop_epoch_ms + DAY_MS);
    v.rebuild_content_references().unwrap();
    assert!(v.get_cached_ciphertext(&hash).unwrap().is_none());
    assert!(v.restore_version(&old).is_err());
    assert_eq!(v.fetch_missing_content().unwrap().queued_versions, 0);
    assert_eq!(v.read_file("a").unwrap(), b"new");
    drop(v);
    let v = Vault::open_with_clock(dir.path().join("v"), "pw", c).unwrap();
    assert!(v.get_cached_ciphertext(&hash).unwrap().is_none());
    assert_eq!(v.file_history("a").unwrap().len(), 1);
}

#[test]
fn current_conflict_heads_and_unpublished_parents_are_not_candidates() {
    let dir = tempfile::tempdir().unwrap();
    let c = clock();
    let a = Vault::create_with_clock(dir.path().join("a"), "pw", c.clone()).unwrap();
    let b = {
        let pending = cipherfs::core::vault::PendingDevice::new("test-device").unwrap();
        pending
            .request()
            .and_then(|request| (&a).enroll_device(&request))
            .and_then(|bundle| {
                pending.complete(
                    dir.path().join("b"),
                    "pw",
                    &bundle,
                    cipherfs::core::LogicalArtifactLimits::default(),
                )
            })
    }
    .unwrap();
    a.write_file("f", b"base").unwrap();
    import(&a, &b);
    import(&b, &a);
    acknowledge(&a);
    let base = a.head("f").unwrap().version;
    c.set(2);
    a.write_file("f", b"left").unwrap();
    assert!(a.purge_version(&base).is_err());
    b.write_file("f", b"right").unwrap();
    import(&a, &b);
    import(&b, &a);
    acknowledge(&a);
    let heads = a.head("f").unwrap().heads;
    a.set_retention_policy(RetentionPolicy {
        version_max_age_ms: (1 as u64) * cipherfs::core::index::retirement::DAY_MS,
        trash_max_age_ms: (1 as u64) * cipherfs::core::index::retirement::DAY_MS,
        min_versions_per_file: 0,
        grace_ms: (30 as u64) * cipherfs::core::index::retirement::DAY_MS,
        local_drop_margin_ms: cipherfs::core::index::retirement::LOCAL_DROP_MARGIN_MS,
        store_gc_delay_ms: cipherfs::core::index::retirement::STORE_GC_DELAY_MS,
    })
    .unwrap();
    c.set(100);
    a.maintain_retirements().unwrap();
    let targets: Vec<_> = a
        .retirements()
        .unwrap()
        .into_iter()
        .flat_map(|r| r.targets)
        .collect();
    for head in heads {
        assert!(!targets.contains(&head.version));
        assert!(a.purge_version(&head.version).is_err());
    }
}

#[cfg(feature = "sync")]
#[test]
fn trash_purge_preserves_current_tombstone_and_open_unlinked_content() {
    let dir = tempfile::tempdir().unwrap();
    let c = clock();
    let v = Vault::create_with_clock(dir.path().join("v"), "pw", c.clone()).unwrap();
    v.write_file("trash/a", b"old").unwrap();
    let hash = v.content_units("trash/a").unwrap()[0];
    acknowledge(&v);
    let handle = v.open_file_handle("trash/a").unwrap();
    c.set(2);
    v.delete_file("trash/a").unwrap();
    acknowledge(&v);
    let tombstone = v
        .file_history("trash/a")
        .unwrap()
        .into_iter()
        .find(|v| v.is_current)
        .unwrap()
        .version;
    assert!(v.purge_version(&tombstone).is_err());
    let id = v.purge_trash("trash").unwrap().unwrap();
    let proposal = admit_retirement_anchors(&dir, &[&v], &c, id).unwrap();
    c.set_ms(proposal.local_drop_epoch_ms + 1);
    v.rebuild_content_references().unwrap();
    let mut bytes = Vec::new();
    handle.read_to_writer(&mut bytes).unwrap();
    assert_eq!(bytes, b"old");
    assert!(v.get_cached_ciphertext(&hash).unwrap().is_some());
    drop(handle);
    v.rebuild_content_references().unwrap();
    assert!(v.get_cached_ciphertext(&hash).unwrap().is_none());
    assert!(
        v.file_history("trash/a")
            .unwrap()
            .iter()
            .any(|v| v.version == tombstone)
    );
}

#[test]
fn cancelled_retirement_replayed_after_deadline_does_not_drop_existing_ciphertext() {
    let dir = tempfile::tempdir().unwrap();
    let c = clock();
    let a = Vault::create_with_clock(dir.path().join("a"), "pw", c.clone()).unwrap();
    let b = {
        let pending = cipherfs::core::vault::PendingDevice::new("test-device").unwrap();
        pending
            .request()
            .and_then(|request| (&a).enroll_device(&request))
            .and_then(|bundle| {
                pending.complete(
                    dir.path().join("b"),
                    "pw",
                    &bundle,
                    cipherfs::core::LogicalArtifactLimits::default(),
                )
            })
    }
    .unwrap();
    a.write_file("f", b"old").unwrap();
    let old = a.head("f").unwrap().version;
    let hash = a.content_units("f").unwrap()[0];
    acknowledge(&a);
    c.set(2);
    a.write_file("f", b"new").unwrap();
    acknowledge(&a);
    import(&a, &b);
    b.set_content_source(a.cached_ciphertext_source().unwrap())
        .unwrap();
    b.fetch_missing_content().unwrap();
    let id = a.purge_version(&old).unwrap().unwrap();
    c.set(20);
    a.cancel_retirement(&id).unwrap();
    c.set(100);
    import(&a, &b);
    b.rebuild_content_references().unwrap();
    assert!(b.get_cached_ciphertext(&hash).unwrap().is_some());
    assert_eq!(b.file_history("f").unwrap().len(), 2);
}

#[test]
fn min_versions_is_kept_and_duplicate_proposals_do_not_double_drop_shared_units() {
    let dir = tempfile::tempdir().unwrap();
    let c = clock();
    let v = Vault::create_with_clock(dir.path().join("v"), "pw", c.clone()).unwrap();
    for day in 1..=4 {
        c.set(day);
        v.write_file("a", &[day as u8]).unwrap();
        acknowledge(&v);
    }
    v.set_retention_policy(RetentionPolicy {
        version_max_age_ms: (1 as u64) * cipherfs::core::index::retirement::DAY_MS,
        min_versions_per_file: 2,
        ..Default::default()
    })
    .unwrap();
    c.set(10);
    let id = v.maintain_retirements().unwrap().policy_retirement.unwrap();
    assert_eq!(
        v.retirements()
            .unwrap()
            .iter()
            .find(|r| r.id == id)
            .unwrap()
            .targets
            .len(),
        2
    );
    assert!(
        v.maintain_retirements()
            .unwrap()
            .policy_retirement
            .is_none()
    );
    c.set(41);
    v.rebuild_content_references().unwrap();
    assert_eq!(v.file_history("a").unwrap().len(), 2);
    assert_eq!(v.read_file("a").unwrap(), &[4]);
}

#[cfg(feature = "sync")]
struct FetchDuringRetirement {
    vault: Vault,
    clock: Arc<FakeClock>,
    bodies: Vec<([u8; 32], Vec<u8>)>,
}
#[cfg(feature = "sync")]
impl cipherfs::core::storage::CiphertextSource for FetchDuringRetirement {
    fn fetch_ciphertext(&self, hash: &[u8]) -> cipherfs::core::Result<Option<Vec<u8>>> {
        self.clock.set(34);
        self.vault.rebuild_content_references()?;
        Ok(self
            .bodies
            .iter()
            .find(|(h, _)| h.as_slice() == hash)
            .map(|(_, b)| b.clone()))
    }
    fn fetch_units(
        &self,
        _hashes: &[[u8; 32]],
    ) -> cipherfs::core::Result<Vec<([u8; 32], Vec<u8>)>> {
        self.clock.set(34);
        self.vault.rebuild_content_references()?;
        Ok(self.bodies.clone())
    }
}

#[cfg(feature = "sync")]
#[test]
fn in_flight_content_fetch_cannot_recache_retired_units_after_local_drop() {
    let dir = tempfile::tempdir().unwrap();
    let c = clock();
    let a = Vault::create_with_clock(dir.path().join("a"), "pw", c.clone()).unwrap();
    let b = {
        let pending = cipherfs::core::vault::PendingDevice::new("test-device").unwrap();
        pending
            .request()
            .and_then(|request| (&a).enroll_device(&request))
            .and_then(|bundle| {
                pending.complete(
                    dir.path().join("b"),
                    "pw",
                    &bundle,
                    cipherfs::core::LogicalArtifactLimits::default(),
                )
            })
    }
    .unwrap();
    a.write_file("f", b"old").unwrap();
    b.set_clock(c.clone()).unwrap();
    let old = a.head("f").unwrap().version;
    let old_hash = a.content_units("f").unwrap()[0];
    let old_bytes = a.get_cached_ciphertext(&old_hash).unwrap().unwrap();
    acknowledge(&a);
    c.set(2);
    a.write_file("f", b"new").unwrap();
    let new_hash = a.content_units("f").unwrap()[0];
    let new_bytes = a.get_cached_ciphertext(&new_hash).unwrap().unwrap();
    acknowledge(&a);
    let id = a.purge_version(&old).unwrap().unwrap();
    admit_retirement_anchors(&dir, &[&a, &b], &c, id).unwrap();
    assert!(b.get_cached_ciphertext(&old_hash).unwrap().is_none());
    b.set_content_source(Arc::new(FetchDuringRetirement {
        vault: b.clone(),
        clock: c,
        bodies: vec![(old_hash, old_bytes), (new_hash, new_bytes)],
    }))
    .unwrap();
    b.fetch_missing_content().unwrap();
    assert!(b.get_cached_ciphertext(&old_hash).unwrap().is_none());
    assert_eq!(b.read_file("f").unwrap(), b"new");
}

#[cfg(feature = "sync")]
#[test]
fn a_local_only_copy_restored_after_retirement_is_written_again() {
    let dir = tempfile::tempdir().unwrap();
    let c = clock();
    let a = Vault::create_with_clock(dir.path().join("a"), "pw", c.clone()).unwrap();
    let b = {
        let pending = cipherfs::core::vault::PendingDevice::new("test-device").unwrap();
        pending
            .request()
            .and_then(|request| (&a).enroll_device(&request))
            .and_then(|bundle| {
                pending.complete(
                    dir.path().join("b"),
                    "pw",
                    &bundle,
                    cipherfs::core::LogicalArtifactLimits::default(),
                )
            })
    }
    .unwrap();
    b.set_clock(c.clone()).unwrap();
    a.write_file("f", b"old").unwrap();
    let old = a.head("f").unwrap().version;
    let hash = a.content_units("f").unwrap()[0];
    acknowledge(&a);
    import(&a, &b);
    b.set_content_source(a.cached_ciphertext_source().unwrap())
        .unwrap();
    b.fetch_missing_content().unwrap();
    b.set_local_only_patterns(&[".retained".into()]).unwrap();
    // Preserve the old body in a private copy while both devices admit the
    // anchor. The copy crosses the local-only boundary, so it is written
    // again and shares no unit with the shared file.
    b.copy_file("f", ".retained").unwrap();
    c.set(2);
    a.write_file("f", b"new").unwrap();
    acknowledge(&a);
    assert!(!b.content_units(".retained").unwrap().contains(&hash));
    let id = a.purge_version(&old).unwrap().unwrap();
    let proposal = admit_retirement_anchors(&dir, &[&a, &b], &c, id).unwrap();
    c.set_ms(proposal.local_drop_epoch_ms + 1);
    a.rebuild_content_references().unwrap();
    assert!(a.get_cached_ciphertext(&hash).unwrap().is_none());
    // Copying it back writes the old bytes again as a shared unit. A unit is
    // named by its plaintext, so it is the retired unit, sealed afresh and
    // readable on the other device without any maintenance.
    b.copy_file_contents(".retained", "f").unwrap();
    let restored = b.content_units("f").unwrap();
    assert_eq!(restored, [hash]);
    import(&b, &a);
    a.set_content_source(b.cached_ciphertext_source().unwrap())
        .unwrap();
    assert_eq!(a.read_file("f").unwrap(), b"old");
    assert!(a.get_cached_ciphertext(&restored[0]).unwrap().is_some());
}

#[test]
fn effective_trash_purge_hides_unrecoverable_rows_and_preserves_empty_content_files() {
    let dir = tempfile::tempdir().unwrap();
    let c = clock();
    let v = Vault::create_with_clock(dir.path(), "pw", c.clone()).unwrap();
    v.write_file("empty", b"").unwrap();
    v.write_file("full", b"content").unwrap();
    acknowledge(&v);
    v.delete_file("empty").unwrap();
    v.delete_file("full").unwrap();
    acknowledge(&v);
    let trash = v.list_trash("").unwrap();
    assert_eq!(trash.len(), 2);
    assert!(trash.iter().any(|e| e.path == "empty" && e.size_bytes == 0));
    v.purge_trash("full").unwrap();
    c.set(31);
    v.rebuild_content_references().unwrap();
    let trash = v.list_trash("").unwrap();
    assert_eq!(trash.len(), 1);
    assert_eq!(trash[0].path, "empty");
    assert_eq!(v.restore_trash_prefix("empty").unwrap().restored, 1);
    assert_eq!(v.read_file("empty").unwrap(), b"");
    assert!(
        v.file_history("full")
            .unwrap()
            .iter()
            .any(|v| v.is_current && v.is_tombstone)
    );
}
