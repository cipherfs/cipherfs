use super::*;
use crate::core::index::membership::{
    AuthorityEvent, MembershipView, finality::FrozenMembershipCache,
};
use crate::core::index::{ImportOutcome, SegmentRef};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};

const DAY: u64 = 86_400_000;
struct TestClock(AtomicU64);
impl Clock for TestClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}
fn exchange(from: &Vault, to: &Vault) -> usize {
    let mut pending = from
        .export_segments_since(&[])
        .unwrap()
        .into_iter()
        .map(|(_, bytes)| bytes)
        .collect::<Vec<_>>();
    for _ in 0..30 {
        let before = pending.len();
        pending.retain(|bytes| {
            matches!(
                to.import_segment(bytes).unwrap(),
                ImportOutcome::Deferred { .. }
            )
        });
        if pending.len() == before {
            break;
        }
    }
    pending.len()
}
fn enroll(root: &std::path::Path, name: &str, a: &Vault) -> Vault {
    let pending = crate::core::vault::PendingDevice::new(name).unwrap();
    let bundle = a.enroll_device(&pending.request().unwrap()).unwrap();
    let vault = pending
        .complete(
            root.join(name),
            "pw",
            &bundle,
            crate::core::LogicalArtifactLimits::default(),
        )
        .unwrap();
    let clock = a.lock_inner().unwrap().clock.clone();
    vault.set_clock(clock).unwrap();
    vault
}
fn fixture(root: &std::path::Path) -> (Vault, Vault, Vault, Arc<TestClock>) {
    let start_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(1_700_000_000_000, |d| d.as_millis() as u64)
        .saturating_sub(365 * crate::core::DAY_MS);
    let clock = Arc::new(TestClock(AtomicU64::new(start_ms)));
    let a = Vault::create_with_clock(root.join("a"), "pw", clock.clone()).unwrap();
    let b = enroll(root, "b", &a);
    let key = a.set_up_recovery_key().unwrap();
    std::fs::write(root.join("recovery-key.txt"), key.to_text().expose_secret()).unwrap();
    exchange(&a, &b);
    let r = Vault::join_with_recovery_key_with_clock(
        root.join("r"),
        "pw",
        "r",
        &a.init_info().unwrap(),
        &key,
        &a.recovery_join_objects(crate::core::LogicalArtifactLimits::default())
            .unwrap(),
        crate::core::LogicalArtifactLimits::default(),
        clock.clone(),
    )
    .unwrap();
    (a, b, r, clock)
}
fn activate(r: &Vault, clock: &TestClock) -> SegmentRef {
    let claim = r.recovery_claim().unwrap();
    clock.0.fetch_add(7 * crate::core::DAY_MS, Ordering::SeqCst);
    assert!(r.activate_recovery_claim().unwrap());
    claim
}

fn authority_cut(events: &[AuthorityEvent]) -> Vec<SegmentRef> {
    let mut frontier = BTreeMap::<_, SegmentRef>::new();
    for event in events {
        let reference = event.reference();
        let tip = frontier.entry(reference.device).or_insert(reference);
        if tip.seq < reference.seq {
            *tip = reference;
        }
    }
    frontier.into_values().collect()
}

#[test]
fn finalized_concurrent_revocations_cross_recovery_activation() -> Result<()> {
    let root = tempfile::tempdir()?;
    let (owner, _, claimant, clock) = fixture(root.path());
    let claim = claimant.recovery_claim()?;
    assert_eq!(exchange(&claimant, &owner), 0);
    let (anchor, originals) = {
        let inner = owner.lock_inner()?;
        (inner.trust_anchor, inner.authority_events()?)
    };
    let boundaries = [authority_cut(&originals)];

    owner.revoke_device(claimant.device_id()?)?;
    clock.0.fetch_add(7 * crate::core::DAY_MS, Ordering::SeqCst);
    assert!(claimant.activate_recovery_claim()?);
    claimant.revoke_device(owner.device_id()?)?;
    let owner_events = owner.lock_inner()?.authority_events()?;
    let claimant_events = claimant.lock_inner()?.authority_events()?;
    let revoke_by = |events: &[AuthorityEvent], author| {
        events
            .iter()
            .find(|event| {
                event.device == author && matches!(event.record, IndexRecord::Revoke { .. })
            })
            .cloned()
            .ok_or(Error::Aborted)
    };
    let owner_revoke = revoke_by(&owner_events, owner.device_id()?)?;
    let claimant_revoke = revoke_by(&claimant_events, claimant.device_id()?)?;
    assert!(!owner_revoke.precedes(&claimant_revoke));
    assert!(!claimant_revoke.precedes(&owner_revoke));

    let mut converged = None;
    for (first, second) in [
        (&owner_events, &claimant_events),
        (&claimant_events, &owner_events),
    ] {
        let mut cache = FrozenMembershipCache::default();
        let frozen = MembershipView::rebuild_finalized_cached(
            &anchor,
            &originals,
            &boundaries,
            Some(&mut cache),
        )?;
        assert!(frozen.claims[&claim].activation.is_none());
        let mut events = originals.clone();
        for (index, branch) in [first, second].into_iter().enumerate() {
            for event in branch {
                if !events.contains(event) {
                    events.push(event.clone());
                }
            }
            let start = std::time::Instant::now();
            let warm = MembershipView::rebuild_finalized_cached(
                &anchor,
                &events,
                &boundaries,
                Some(&mut cache),
            )?;
            let warm_elapsed = start.elapsed();
            let start = std::time::Instant::now();
            let cold = MembershipView::rebuild_finalized(&anchor, &events, &boundaries)?;
            eprintln!(
                "concurrent revocation and recovery activation: frozen_records={} total_records={} warm={warm_elapsed:?} cold={:?}",
                originals.len(),
                events.len(),
                start.elapsed(),
            );
            assert_eq!(warm, cold);
            if index == 1 {
                if let Some(expected) = &converged {
                    assert_eq!(&warm, expected);
                }
                converged = Some(warm);
            }
        }
    }
    Ok(())
}

#[test]
fn recovery_claim_frozen_view_matches_replay_after_rotation() -> Result<()> {
    let root = tempfile::tempdir()?;
    let (_a, _b, r, clock) = fixture(root.path());
    let claim = activate(&r, &clock);
    let (anchor, originals) = {
        let inner = r.lock_inner()?;
        (inner.trust_anchor, inner.authority_events()?)
    };
    let boundaries = [authority_cut(&originals)];
    let mut cache = FrozenMembershipCache::default();
    let frozen = MembershipView::rebuild_finalized_cached(
        &anchor,
        &originals,
        &boundaries,
        Some(&mut cache),
    )?;
    assert!(frozen.claims[&claim].activation.is_some());

    r.rotate_recovery_key()?;
    let events = r.lock_inner()?.authority_events()?;
    assert!(events.iter().any(|event| {
        matches!(
            event.record,
            IndexRecord::EpochKeys {
                recovery_rotation: Some(_),
                ..
            }
        ) && !originals.contains(event)
    }));
    let start = std::time::Instant::now();
    let warm =
        MembershipView::rebuild_finalized_cached(&anchor, &events, &boundaries, Some(&mut cache))?;
    eprintln!(
        "recovery key rotation with a frozen claim: frozen_records={} total_records={} elapsed={:?}",
        originals.len(),
        events.len(),
        start.elapsed(),
    );
    assert_eq!(
        warm,
        MembershipView::rebuild_finalized(&anchor, &events, &boundaries)?
    );
    Ok(())
}

#[test]
fn recovery_decision_zero_is_invalid_and_pending_is_explicit() -> Result<()> {
    let pending = LocalClaim::default();
    let wire = pending.encode_wire()?;
    let raw: crate::core::wire::metadata_generated::LocalRecoveryClaim =
        crate::core::wire::decode_message(&wire)?;
    assert_eq!(raw.decision, 1);
    assert!(LocalClaim::decode_wire(&[]).is_err());
    assert!(LocalClaim::decode_wire(&[0x10, 0]).is_err());
    Ok(())
}

#[test]
fn all_three_old_devices_lost_claim_grants_revoke_pair_and_rotate() {
    let root = tempfile::tempdir().unwrap();
    let (a, b, r, clock) = fixture(root.path());
    let c = enroll(root.path(), "c", &a);
    exchange(&a, &r);
    let old = [
        a.device_id().unwrap(),
        b.device_id().unwrap(),
        c.device_id().unwrap(),
    ];
    drop((a, b, c));
    let claim = activate(&r, &clock);
    assert!(
        r.recovery_claims()
            .unwrap()
            .iter()
            .find(|info| info.claim == claim)
            .unwrap()
            .activated
    );
    for device in old {
        r.revoke_device(device).unwrap();
    }
    let new = enroll(root.path(), "new", &r);
    r.rotate_recovery_key().unwrap();
    assert!(
        r.list_devices()
            .unwrap()
            .iter()
            .filter(|device| old.contains(&device.device))
            .all(|device| device.revoked)
    );
    assert!(r.is_member(&new.device_id().unwrap()).unwrap());
    drop(r);
    let r = Vault::open(root.path().join("r"), "pw").unwrap();
    let id = r.device_id().unwrap();
    assert!(r.lock_inner().unwrap().membership.can_manage_devices(&id));
}

#[test]
fn timely_objection_permanently_invalidates_activation_and_management() {
    let root = tempfile::tempdir().unwrap();
    let (a, _b, r, clock) = fixture(root.path());
    let claim = r.recovery_claim().unwrap();
    assert_eq!(exchange(&r, &a), 0);
    a.object_recovery_claim(&claim).unwrap();
    exchange(&a, &r);
    clock.0.fetch_add(7 * crate::core::DAY_MS, Ordering::SeqCst);
    assert!(!r.activate_recovery_claim().unwrap());
    // A malicious claimant can still sign an activation; replay gives it no authority.
    r.lock_inner()
        .unwrap()
        .commit(vec![IndexRecord::RecoveryClaimActivation {
            claim: claim.clone(),
        }])
        .unwrap();
    assert!(r.revoke_device(a.device_id().unwrap()).is_err());
    assert!(
        r.enroll_device(
            &crate::core::vault::PendingDevice::new("illegal")
                .unwrap()
                .request()
                .unwrap()
        )
        .is_err()
    );
    a.revoke_device(r.device_id().unwrap()).unwrap();
    let invalidated = a
        .recovery_claims()
        .unwrap()
        .into_iter()
        .find(|info| info.claim == claim)
        .unwrap();
    assert!(invalidated.revoked);
    assert!(!invalidated.activated);
    a.rotate_recovery_key().unwrap();
    assert!(
        a.recovery_claims()
            .unwrap()
            .iter()
            .any(|info| info.claim == claim && info.objected)
    );
}

#[test]
fn late_member_pauses_at_activation_objects_and_reverts_claimants_management() {
    use crate::core::index::membership::finality::FrozenMembershipCache;

    let root = tempfile::tempdir().unwrap();
    let (a, b, r, clock) = fixture(root.path());
    let claim = activate(&r, &clock);
    r.write_file("survives-objection", b"file versions are not management")
        .unwrap();
    r.set_vault_policy(crate::core::VaultPolicy {
        key_epoch_rotation_ms: crate::core::DAY_MS,
        recovery_notice_ms: 2 * crate::core::DAY_MS,
        ..Default::default()
    })
    .unwrap();
    r.revoke_device(a.device_id().unwrap()).unwrap();
    assert!(exchange(&r, &a) > 0);
    assert!(
        !a.list_devices()
            .unwrap()
            .iter()
            .find(|device| device.is_self)
            .unwrap()
            .revoked
    );
    let pending = a.recovery_claims().unwrap();
    assert!(pending.iter().any(|info| info.claim == claim
        && info.paused_at.is_some()
        && info.decision == RecoveryDecision::Pending));
    let anchor = a.lock_inner().unwrap().trust_anchor;
    let boundaries = [vec![SegmentRef {
        device: anchor.genesis_device,
        seq: 1,
        hash: anchor.genesis_hash,
    }]];
    let mut cache = FrozenMembershipCache::default();
    let events = r.lock_inner().unwrap().authority_events().unwrap();
    let cold = MembershipView::rebuild_finalized(&anchor, &events, &boundaries).unwrap();
    for _ in 0..2 {
        let cached = MembershipView::rebuild_finalized_cached(
            &anchor,
            &events,
            &boundaries,
            Some(&mut cache),
        )
        .unwrap();
        assert_eq!(cached, cold);
        let barriers = a.lock_inner().unwrap().recovery_barriers(&cached).unwrap();
        assert_eq!(barriers.len(), 1);
    }
    a.object_recovery_claim(&claim).unwrap();
    assert_eq!(exchange(&r, &a), 0);
    exchange(&a, &r);
    assert!(
        !r.list_devices()
            .unwrap()
            .iter()
            .find(|device| device.device == a.device_id().unwrap())
            .unwrap()
            .revoked
    );
    assert_eq!(
        r.vault_policy().unwrap(),
        crate::core::VaultPolicy::default()
    );
    assert!(r.exists("survives-objection").unwrap());
    assert!(r.rotate_recovery_key().is_err());
    let events = r.lock_inner().unwrap().authority_events().unwrap();
    let updated =
        MembershipView::rebuild_finalized_cached(&anchor, &events, &boundaries, Some(&mut cache))
            .unwrap();
    assert_eq!(
        updated,
        MembershipView::rebuild_finalized(&anchor, &events, &boundaries).unwrap(),
    );
    assert!(updated.claims[&claim].objected);
    assert!(
        a.lock_inner()
            .unwrap()
            .recovery_barriers(&updated)
            .unwrap()
            .is_empty()
    );
    a.revoke_device(r.device_id().unwrap()).unwrap();
    let fresh = enroll(root.path(), "fresh-after-veto", &a);
    exchange(&a, &fresh);
    assert_eq!(
        a.list_devices()
            .unwrap()
            .iter()
            .map(|device| (device.device, device.revoked))
            .collect::<Vec<_>>(),
        fresh
            .list_devices()
            .unwrap()
            .iter()
            .map(|device| (device.device, device.revoked))
            .collect::<Vec<_>>()
    );
    // B has not adopted activation either; it learns the veto first and converges.
    exchange(&a, &b);
    exchange(&r, &b);
    exchange(&a, &b);
    assert_eq!(
        a.list_devices()
            .unwrap()
            .iter()
            .map(|device| (device.device, device.revoked))
            .collect::<Vec<_>>(),
        b.list_devices()
            .unwrap()
            .iter()
            .map(|device| (device.device, device.revoked))
            .collect::<Vec<_>>()
    );
}

#[test]
fn provisional_admins_cannot_publish_signed_policy_changes() -> Result<()> {
    use crate::core::index::{AccessRole, RetentionPolicy, VaultPolicy};

    let root = tempfile::tempdir()?;
    let (admin, _, provisional, _) = fixture(root.path());
    let device = provisional.device_id()?;
    let member = provisional
        .members()?
        .into_iter()
        .find(|member| member.device == device)
        .unwrap();
    assert_eq!(member.access_role, AccessRole::Admin);
    let prior_retention = admin.retention_policy()?;
    let prior_policy = admin.vault_policy()?;

    provisional.lock_inner()?.commit(vec![
        IndexRecord::RetentionPolicy(RetentionPolicy {
            grace_ms: 1,
            ..prior_retention.clone()
        }),
        IndexRecord::VaultPolicy(VaultPolicy {
            recovery_notice_ms: crate::core::DAY_MS,
            ..prior_policy.clone()
        }),
    ])?;
    assert_eq!(exchange(&provisional, &admin), 0);
    assert!(admin.is_member(&device)?);
    assert_eq!(admin.retention_policy()?, prior_retention);
    assert_eq!(admin.vault_policy()?, prior_policy);
    Ok(())
}

#[test]
#[cfg(feature = "sync")]
fn admitted_anchor_preserves_recovery_barrier_during_ordinary_import()
-> std::result::Result<(), Box<dyn std::error::Error>> {
    use crate::sync::{DirectoryObjectStore, StoreMaintenanceOptions, VaultSyncEngine};

    let root = tempfile::tempdir()?;
    let (a, b, r, clock) = fixture(root.path());
    let path = root.path().join("anchor-store");
    std::fs::create_dir(&path)?;
    let store = DirectoryObjectStore::open(path, Default::default())?;
    for vault in [&a, &b] {
        crate::sync::engine::configure_any_test_store(vault, &store, false)?;
    }
    a.write_file("before-anchor", b"base")?;
    a.flush_pending_records()?;
    clock.0.fetch_add(2 * 60 * 60 * 1000, Ordering::SeqCst);
    let options = StoreMaintenanceOptions {
        checkpoint_min_new_segments_count: 1,
        checkpoint_min_interval_ms: 0,
        finality_application_profile_enabled: true,
        ..Default::default()
    };
    let source = VaultSyncEngine::new(&a, &store).with_maintenance_options(options);
    let peer = VaultSyncEngine::new(&b, &store).with_maintenance_options(options);
    for _ in 0..128 {
        source.synchronize()?;
        peer.synchronize()?;
        if a.finality_head()?.is_some() && a.finality_head()? == b.finality_head()? {
            break;
        }
    }
    let head = a.finality_head()?.expect("accepted anchor");
    assert_eq!(b.finality_head()?.as_ref(), Some(&head));

    let claim = activate(&r, &clock);
    r.write_file("after-activation", b"tail")?;
    assert!(exchange(&r, &a) > 0);
    assert!(exchange(&r, &a) > 0);
    assert!(!a.exists("after-activation")?);
    assert!(a.recovery_claims()?.iter().any(|info| info.claim == claim
        && info.paused_at.is_some()
        && info.decision == RecoveryDecision::Pending));
    a.object_recovery_claim(&claim)?;
    assert_eq!(exchange(&r, &a), 0);
    assert!(a.exists("after-activation")?);
    assert_eq!(a.finality_head()?.as_ref(), Some(&head));
    Ok(())
}

#[test]
fn early_activation_and_ineligible_or_causally_late_objections_have_no_effect() {
    let root = tempfile::tempdir().unwrap();
    let (a, b, r, _clock) = fixture(root.path());
    let claim = r.recovery_claim().unwrap();
    assert!(r.activate_recovery_claim().is_err());
    r.lock_inner()
        .unwrap()
        .commit_with_time(
            vec![IndexRecord::RecoveryClaimActivation {
                claim: claim.clone(),
            }],
            Some(1001),
        )
        .unwrap();
    assert!(r.rotate_recovery_key().is_err());
    exchange(&r, &a);
    let later = enroll(root.path(), "later", &a);
    assert!(later.object_recovery_claim(&claim).is_err());
    let key = a.rotate_recovery_key().unwrap();
    let provisional = Vault::join_with_recovery_key(
        root.path().join("provisional"),
        "pw",
        "provisional",
        &a.init_info().unwrap(),
        &key,
        &a.recovery_join_objects(crate::core::LogicalArtifactLimits::default())
            .unwrap(),
        crate::core::LogicalArtifactLimits::default(),
    )
    .unwrap();
    assert!(provisional.object_recovery_claim(&claim).is_err());
    // A recovery rotation would stale R, so test late deps on the independent fixture.
    let other = tempfile::tempdir().unwrap();
    let (a, _, r, clock) = fixture(other.path());
    let claim = activate(&r, &clock);
    exchange(&r, &a);
    a.accept_recovery_claim(&claim).unwrap();
    assert_eq!(exchange(&r, &a), 0);
    assert!(a.object_recovery_claim(&claim).is_err());
    a.lock_inner()
        .unwrap()
        .commit(vec![IndexRecord::RecoveryObjection {
            claim: claim.clone(),
        }])
        .unwrap();
    exchange(&a, &r);
    assert!(
        !r.recovery_claims()
            .unwrap()
            .iter()
            .find(|info| info.claim == claim)
            .unwrap()
            .objected
    );
    assert!(r.rotate_recovery_key().is_ok());
    drop((b, clock));
}

#[test]
fn later_member_signed_objection_does_not_veto_activated_claim() {
    let temporary = tempfile::tempdir().unwrap();
    let root = std::env::var_os("CIPHERFS_INELIGIBLE_CLAIM_FIXTURE_PATH")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| temporary.path().to_path_buf());
    std::fs::create_dir_all(&root).unwrap();
    let root = root.canonicalize().unwrap();
    let (a, b, r, clock) = fixture(&root);
    let claim = r.recovery_claim().unwrap();
    exchange(&r, &a);
    let later = enroll(&root, "later-ineligible", &a);
    exchange(&a, &r);
    clock.0.fetch_add(7 * crate::core::DAY_MS, Ordering::SeqCst);
    assert!(r.activate_recovery_claim().unwrap());
    let child = enroll(&root, "claim-child", &r);
    child
        .write_file("claim-child-file", b"survives ineligible objection")
        .unwrap();
    exchange(&child, &r);
    r.add_content_source(child.cached_ciphertext_source().unwrap())
        .unwrap();
    let forged = later
        .lock_inner()
        .unwrap()
        .commit(vec![IndexRecord::RecoveryObjection { claim }]);
    if let Err(error) = forged {
        panic!("{error}");
    }
    exchange(&later, &r);
    assert!(r.is_member(&child.device_id().unwrap()).unwrap());
    assert_eq!(
        r.read_file("claim-child-file").unwrap(),
        b"survives ineligible objection"
    );
    let recovery = crate::core::RecoveryKey::parse(
        std::fs::read_to_string(root.join("recovery-key.txt"))
            .unwrap()
            .trim(),
    )
    .unwrap();
    let recovery_objects = a
        .recovery_join_objects(crate::core::LogicalArtifactLimits::default())
        .unwrap();
    let replay = Vault::join_with_recovery_key(
        root.join("reordered"),
        "pw",
        "reordered claim replay",
        &a.init_info().unwrap(),
        &recovery,
        &recovery_objects,
        crate::core::LogicalArtifactLimits::default(),
    )
    .unwrap();
    replay
        .add_content_source(child.cached_ciphertext_source().unwrap())
        .unwrap();
    let mut originals = std::collections::BTreeMap::new();
    for vault in [&a, &b, &r, &later, &child] {
        for (_, wire) in vault.export_segments_since(&[]).unwrap() {
            let header = crate::core::index::segment::peek_header(&wire).unwrap();
            originals.entry((header.device, header.seq)).or_insert(wire);
        }
    }
    let mut pending = originals.into_iter().collect::<Vec<_>>();
    pending.sort_by(|a, b| b.0.cmp(&a.0));
    let later_id = later.device_id().unwrap();
    let objection_index = pending
        .iter()
        .enumerate()
        .filter(|(_, ((device, _), _))| *device == later_id)
        .max_by_key(|(_, ((_, sequence), _))| *sequence)
        .map(|(index, _)| index)
        .unwrap();
    pending.swap(0, objection_index);
    for _ in 0..pending.len() + 1 {
        if pending.is_empty() {
            break;
        }
        let before = pending.len();
        pending.retain(|(_, wire)| {
            matches!(
                replay.import_segment(wire).unwrap(),
                ImportOutcome::Deferred { .. }
            )
        });
        if pending.len() == before {
            break;
        }
    }
    assert!(
        pending.is_empty(),
        "reverse-ordered signed originals remained deferred"
    );
    assert!(replay.is_member(&child.device_id().unwrap()).unwrap());
    assert_eq!(
        replay.read_file("claim-child-file").unwrap(),
        b"survives ineligible objection"
    );
    #[cfg(feature = "sync")]
    if std::env::var_os("CIPHERFS_INELIGIBLE_CLAIM_FIXTURE_PATH").is_some() {
        use crate::sync::{
            DirectoryObjectStore, ObjectStoreLimits, VaultSyncEngine, register_store_content_source,
        };
        use std::sync::Arc;
        std::fs::create_dir(root.join("store")).unwrap();
        let store = Arc::new(
            DirectoryObjectStore::open(root.join("store"), ObjectStoreLimits::default()).unwrap(),
        );
        for vault in [&a, &b, &r, &later, &child] {
            register_store_content_source(vault, store.clone()).unwrap();
            crate::sync::engine::configure_any_test_store(vault, store.as_ref(), false).unwrap();
        }
        for _ in 0..4 {
            for vault in [&a, &b, &r, &later, &child] {
                vault.flush_pending_records().unwrap();
                VaultSyncEngine::new(vault, store.as_ref())
                    .synchronize()
                    .unwrap();
            }
        }
        r.export_plaintext(root.join("plaintext"), ExportOptions::default())
            .unwrap();
        let init_info = a.init_info().unwrap();
        std::fs::write(
            root.join("init-info.json"),
            serde_json::to_vec_pretty(&serde_json::json!({
                "format": "cipherfs-init-info",
                "version": 1,
                "trust_anchor": init_info.trust_anchor, "stores": [],
            }))
            .unwrap(),
        )
        .unwrap();
    }
}

#[test]
fn proof_and_snapshot_cannot_bypass_pause_and_decisions_survive_reopen() {
    let root = tempfile::tempdir().unwrap();
    let (a, _b, r, clock) = fixture(root.path());
    let claim = activate(&r, &clock);
    let mut proof = r
        .export_authority_proof(crate::core::LogicalArtifactLimits::default())
        .unwrap();
    let duplicated_claim = proof
        .iter()
        .find(|bytes| {
            crate::core::index::segment::peek_header(bytes)
                .is_ok_and(|header| header.device == claim.device && header.seq == claim.seq)
        })
        .unwrap()
        .clone();
    proof.push(duplicated_claim);
    assert!(
        a.admit_authority_proof(
            r.device_id().unwrap(),
            &proof,
            crate::core::LogicalArtifactLimits::default()
        )
        .is_err()
    );
    assert!(
        a.recovery_claims()
            .unwrap()
            .iter()
            .any(|info| info.claim == claim && info.paused_at.is_some())
    );
    drop(a);
    let a = Vault::open_with_clock(root.path().join("a"), "pw", clock.clone()).unwrap();
    assert!(
        a.recovery_claims()
            .unwrap()
            .iter()
            .any(|info| info.claim == claim && info.paused_at.is_some())
    );
    a.object_recovery_claim(&claim).unwrap();
    exchange(&a, &r);
    let id = r.device_id().unwrap();
    assert!(!r.lock_inner().unwrap().membership.can_manage_devices(&id));
}

#[test]
fn unattended_acceptance_waits_from_first_observation_and_warn_only_never_objects() {
    let root = tempfile::tempdir().unwrap();
    let (a, b, r, clock) = fixture(root.path());
    let claim = activate(&r, &clock);
    exchange(&r, &a);
    exchange(&r, &b);
    b.set_recovery_auto_accept(false).unwrap();
    assert!(!a.maintain_recovery_claims().unwrap());
    clock
        .0
        .fetch_add(7 * crate::core::DAY_MS - 1, Ordering::SeqCst);
    assert!(!a.maintain_recovery_claims().unwrap());
    clock.0.fetch_add(1, Ordering::SeqCst);
    assert!(a.maintain_recovery_claims().unwrap());
    assert!(!b.maintain_recovery_claims().unwrap());
    assert_eq!(exchange(&r, &a), 0);
    assert!(exchange(&r, &b) > 0);
    assert!(
        a.recovery_claims()
            .unwrap()
            .iter()
            .any(|info| info.claim == claim
                && info.decision == RecoveryDecision::Accepted
                && !info.objected)
    );
}

#[test]
fn revoked_before_claim_and_other_provisional_members_cannot_object() {
    let root = tempfile::tempdir().unwrap();
    let (a, b, r, _) = fixture(root.path());
    exchange(&r, &a);
    a.revoke_device(b.device_id().unwrap()).unwrap();
    exchange(&a, &r);
    // A separate fixture avoids altering R's recovery authority for this identity.
    let (manager, recovery_key) =
        Vault::create_with_recovery_key(root.path().join("other"), "pw").unwrap();
    let make = |name: &str| {
        Vault::join_with_recovery_key(
            root.path().join(name),
            "pw",
            name,
            &manager.init_info().unwrap(),
            &recovery_key,
            &manager
                .recovery_join_objects(crate::core::LogicalArtifactLimits::default())
                .unwrap(),
            crate::core::LogicalArtifactLimits::default(),
        )
        .unwrap()
    };
    let first = make("first");
    let second = make("second");
    exchange(&second, &first);
    let claim = first.recovery_claim().unwrap();
    exchange(&first, &second);
    assert!(second.object_recovery_claim(&claim).is_err());
    assert!(
        !second
            .recovery_claims()
            .unwrap()
            .iter()
            .find(|info| info.claim == claim)
            .unwrap()
            .can_object
    );
    let claim = r.recovery_claim().unwrap();
    exchange(&r, &b);
    assert!(b.object_recovery_claim(&claim).is_err());
    assert!(
        !r.lock_inner().unwrap().membership.claims[&claim]
            .electorate
            .contains(&b.device_id().unwrap())
    );
}

#[test]
fn local_notice_blocks_automatic_ratification_and_policy_duration_is_fixed_at_claim() {
    let root = tempfile::tempdir().unwrap();
    let (a, _, r, clock) = fixture(root.path());
    a.set_vault_policy(crate::core::VaultPolicy {
        recovery_notice_ms: 2 * crate::core::DAY_MS,
        ..Default::default()
    })
    .unwrap();
    exchange(&a, &r);
    let claim = r.recovery_claim().unwrap();
    exchange(&r, &a);
    assert_eq!(a.ratify_recovery_devices_after_sync().unwrap(), 0);
    a.set_vault_policy(crate::core::VaultPolicy {
        recovery_notice_ms: crate::core::DAY_MS,
        ..Default::default()
    })
    .unwrap();
    exchange(&a, &r);
    clock.0.fetch_add(DAY, Ordering::SeqCst);
    assert!(r.activate_recovery_claim().is_err());
    clock.0.fetch_add(DAY, Ordering::SeqCst);
    assert!(r.activate_recovery_claim().unwrap());
    assert_eq!(
        r.recovery_claims()
            .unwrap()
            .iter()
            .find(|info| info.claim == claim)
            .unwrap()
            .notice_ms,
        2 * DAY
    );
}

#[test]
fn objection_replays_paired_admissions_recovery_rotation_epochs_and_ratifications() {
    let root = tempfile::tempdir().unwrap();
    let (a, _, r, clock) = fixture(root.path());
    let claim = activate(&r, &clock);
    let child = enroll(root.path(), "claimant-child", &r);
    let original = r.lock_inner().unwrap().membership.recovery_pk;
    r.rotate_recovery_key().unwrap();
    assert_ne!(r.lock_inner().unwrap().membership.recovery_pk, original);
    assert!(exchange(&r, &a) > 0);
    a.object_recovery_claim(&claim).unwrap();
    exchange(&a, &r);
    assert_eq!(r.lock_inner().unwrap().membership.recovery_pk, original);
    assert!(!r.is_member(&child.device_id().unwrap()).unwrap());
    assert!(r.rotate_recovery_key().is_err());
    assert_eq!(r.current_epoch().unwrap(), a.current_epoch().unwrap());
}

#[test]
fn recovery_notice_reference_fixture() {
    let temporary = tempfile::tempdir().unwrap();
    let directory = std::env::var_os("CIPHERFS_RECOVERY_NOTICE_FIXTURE_PATH")
        .map(PathBuf::from)
        .unwrap_or_else(|| temporary.path().join("fixture"));
    std::fs::create_dir_all(&directory).unwrap();
    let (a, _, r, clock) = fixture(&directory);
    let claim = activate(&r, &clock);
    r.write_file("before-objection", b"notice fixture plaintext")
        .unwrap();
    exchange(&r, &a);
    a.object_recovery_claim(&claim).unwrap();
    exchange(&a, &r);
    r.write_file("after-objection", b"file versions survive management veto")
        .unwrap();
    std::fs::write(directory.join("password.txt"), "pw").unwrap();
    std::fs::create_dir(directory.join("plaintext")).unwrap();
    std::fs::write(
        directory.join("plaintext/before-objection"),
        b"notice fixture plaintext",
    )
    .unwrap();
    std::fs::write(
        directory.join("plaintext/after-objection"),
        b"file versions survive management veto",
    )
    .unwrap();
}

#[test]
fn concurrent_notice_policy_converges_and_claims_can_restart_only_after_objection() {
    let root = tempfile::tempdir().unwrap();
    let (a, b, r, clock) = fixture(root.path());
    assert_eq!(
        a.vault_policy().unwrap().recovery_notice_ms,
        7 * crate::core::DAY_MS
    );
    a.set_vault_policy(crate::core::VaultPolicy {
        recovery_notice_ms: 2 * crate::core::DAY_MS,
        ..Default::default()
    })
    .unwrap();
    clock.0.fetch_add(1, Ordering::SeqCst);
    b.set_vault_policy(crate::core::VaultPolicy {
        recovery_notice_ms: 14 * crate::core::DAY_MS,
        ..Default::default()
    })
    .unwrap();
    exchange(&a, &b);
    exchange(&b, &a);
    assert_eq!(a.vault_policy().unwrap(), b.vault_policy().unwrap());
    assert_eq!(
        a.vault_policy().unwrap().recovery_notice_ms,
        14 * crate::core::DAY_MS
    );
    exchange(&a, &r);
    let first = r.recovery_claim().unwrap();
    assert!(r.recovery_claim().is_err());
    exchange(&r, &a);
    a.object_recovery_claim(&first).unwrap();
    exchange(&a, &r);
    let second = r.recovery_claim().unwrap();
    assert!(second.seq > first.seq);
    assert_ne!(first, second);
    assert!(r.activate_recovery_claim().is_err());
}

#[test]
fn late_objection_leaves_a_concurrent_frozen_claim_unchanged() {
    let root = tempfile::tempdir().unwrap();
    let (a, _, r, clock) = fixture(root.path());
    let key = crate::core::RecoveryKey::parse(
        &std::fs::read_to_string(root.path().join("recovery-key.txt")).unwrap(),
    )
    .unwrap();
    let limits = crate::core::LogicalArtifactLimits::default();
    let s = Vault::join_with_recovery_key_with_clock(
        root.path().join("s"),
        "pw",
        "s",
        &a.init_info().unwrap(),
        &key,
        &a.recovery_join_objects(limits).unwrap(),
        limits,
        clock.clone(),
    )
    .unwrap();
    let first = r.recovery_claim().unwrap();
    clock.0.fetch_add(1, Ordering::SeqCst);
    let second = s.recovery_claim().unwrap();
    assert_eq!(exchange(&r, &a), 0);
    assert_eq!(exchange(&s, &a), 0);
    let (anchor, originals) = {
        let inner = a.lock_inner().unwrap();
        (inner.trust_anchor, inner.authority_events().unwrap())
    };
    let boundaries = [authority_cut(&originals)];
    let mut cache = FrozenMembershipCache::default();
    let frozen = MembershipView::rebuild_finalized_cached(
        &anchor,
        &originals,
        &boundaries,
        Some(&mut cache),
    )
    .unwrap();
    assert!(
        !frozen.claims[&first]
            .event
            .precedes(&frozen.claims[&second].event)
    );
    assert!(
        !frozen.claims[&second]
            .event
            .precedes(&frozen.claims[&first].event)
    );
    a.object_recovery_claim(&first).unwrap();
    let events = a.lock_inner().unwrap().authority_events().unwrap();
    let start = std::time::Instant::now();
    let warm =
        MembershipView::rebuild_finalized_cached(&anchor, &events, &boundaries, Some(&mut cache))
            .unwrap();
    eprintln!(
        "late objection with concurrent frozen claims: frozen_records={} total_records={} elapsed={:?}",
        originals.len(),
        events.len(),
        start.elapsed(),
    );
    assert!(warm.claims[&first].objected);
    assert_eq!(warm.claims[&second], frozen.claims[&second]);
    assert_eq!(
        warm,
        MembershipView::rebuild_finalized(&anchor, &events, &boundaries).unwrap()
    );
}

#[test]
fn veto_removes_claimants_eligibility_to_object_to_later_claims() {
    let root = tempfile::tempdir().unwrap();
    let (a, _, r, clock) = fixture(root.path());
    let key = crate::core::RecoveryKey::parse(
        &std::fs::read_to_string(root.path().join("recovery-key.txt")).unwrap(),
    )
    .unwrap();
    let s = Vault::join_with_recovery_key_with_clock(
        root.path().join("s"),
        "pw",
        "s",
        &a.init_info().unwrap(),
        &key,
        &a.recovery_join_objects(crate::core::LogicalArtifactLimits::default())
            .unwrap(),
        crate::core::LogicalArtifactLimits::default(),
        clock.clone(),
    )
    .unwrap();
    exchange(&s, &r);
    let first = activate(&r, &clock);
    assert!(exchange(&r, &a) > 0);
    assert_eq!(exchange(&r, &s), 0);
    let (anchor, originals) = {
        let inner = s.lock_inner().unwrap();
        (inner.trust_anchor, inner.authority_events().unwrap())
    };
    let boundaries = [authority_cut(&originals)];
    let mut cache = FrozenMembershipCache::default();
    let frozen = MembershipView::rebuild_finalized_cached(
        &anchor,
        &originals,
        &boundaries,
        Some(&mut cache),
    )
    .unwrap();
    assert!(frozen.claims[&first].activation.is_some());
    s.lock_inner()
        .unwrap()
        .commit(vec![IndexRecord::MemberUpdate {
            name: Some("claimant profile".into()),
            role: None,
            max_format: None,
            readable_content_schemes: None,
        }])
        .unwrap();
    let second = s.recovery_claim().unwrap();
    let events = s.lock_inner().unwrap().authority_events().unwrap();
    let declaration = events
        .iter()
        .find(|event| {
            event.reference() == second && matches!(event.record, IndexRecord::RecoveryClaim { .. })
        })
        .unwrap();
    let historical = events.iter().filter(|event| event.precedes(declaration));
    assert!(historical.clone().any(|event| !originals.contains(event)
        && matches!(event.record, IndexRecord::MemberUpdate { .. })));
    assert!(
        historical
            .filter(|event| originals.contains(event)
                || !matches!(event.record, IndexRecord::MemberUpdate { .. }))
            .eq(&originals)
    );
    let warm =
        MembershipView::rebuild_finalized_cached(&anchor, &events, &boundaries, Some(&mut cache))
            .unwrap();
    assert!(warm.claims.contains_key(&second));
    assert_eq!(
        warm,
        MembershipView::rebuild_finalized(&anchor, &events, &boundaries).unwrap()
    );
    let both_boundaries = [boundaries[0].clone(), authority_cut(&events)];
    let mut both_cache = FrozenMembershipCache::default();
    let both_frozen = MembershipView::rebuild_finalized_cached(
        &anchor,
        &events,
        &both_boundaries,
        Some(&mut both_cache),
    )
    .unwrap();
    assert!(both_frozen.claims.contains_key(&second));
    exchange(&s, &r);
    r.object_recovery_claim(&second).unwrap();
    exchange(&r, &s);
    let objection_events = s.lock_inner().unwrap().authority_events().unwrap();
    let with_objection = MembershipView::rebuild_finalized_cached(
        &anchor,
        &objection_events,
        &both_boundaries,
        Some(&mut both_cache),
    )
    .unwrap();
    assert_eq!(with_objection.claims[&first], both_frozen.claims[&first]);
    assert!(with_objection.claims[&second].objected);
    assert_eq!(
        with_objection,
        MembershipView::rebuild_finalized(&anchor, &objection_events, &both_boundaries).unwrap()
    );
    assert!(
        s.recovery_claims()
            .unwrap()
            .iter()
            .find(|claim| claim.claim == second)
            .unwrap()
            .objected
    );
    a.object_recovery_claim(&first).unwrap();
    exchange(&a, &s);
    let events = s.lock_inner().unwrap().authority_events().unwrap();
    assert!(events.iter().any(|event| matches!(event.record, IndexRecord::RecoveryObjection { claim, .. } if claim == first)));
    let warm =
        MembershipView::rebuild_finalized_cached(&anchor, &events, &boundaries, Some(&mut cache))
            .unwrap();
    assert_eq!(
        warm,
        MembershipView::rebuild_finalized(&anchor, &events, &boundaries).unwrap()
    );
    assert!(
        !s.recovery_claims()
            .unwrap()
            .iter()
            .find(|claim| claim.claim == second)
            .unwrap()
            .objected
    );
    exchange(&s, &r);
    assert!(
        !r.recovery_claims()
            .unwrap()
            .iter()
            .find(|claim| claim.claim == second)
            .unwrap()
            .objected
    );
}

#[test]
fn held_proof_retains_only_authorized_prefix_keys_and_allows_immediate_objection() {
    let root = tempfile::tempdir().unwrap();
    let (a, b, _, clock) = fixture(root.path());
    // B misses a legitimate epoch change before the recovery admission.
    let discarded = enroll(root.path(), "discarded", &a);
    exchange(&a, &b);
    discarded
        .write_file("beyond-cutoff", b"must disappear after safe prefix replay")
        .unwrap();
    exchange(&discarded, &b);
    assert!(b.exists("beyond-cutoff").unwrap());
    a.revoke_device(discarded.device_id().unwrap()).unwrap();
    let epoch = a.current_epoch().unwrap();
    assert!(!b.has_epoch_key(epoch).unwrap());
    let key = crate::core::RecoveryKey::parse(
        &std::fs::read_to_string(root.path().join("recovery-key.txt")).unwrap(),
    )
    .unwrap();
    let r = Vault::join_with_recovery_key(
        root.path().join("late-proof-r"),
        "pw",
        "r",
        &a.init_info().unwrap(),
        &key,
        &a.recovery_join_objects(crate::core::LogicalArtifactLimits::default())
            .unwrap(),
        crate::core::LogicalArtifactLimits::default(),
    )
    .unwrap();
    r.set_clock(clock.clone()).unwrap();
    let claim = activate(&r, &clock);
    assert!(
        b.admit_authority_proof(
            r.device_id().unwrap(),
            &r.export_authority_proof(crate::core::LogicalArtifactLimits::default())
                .unwrap(),
            crate::core::LogicalArtifactLimits::default()
        )
        .is_err()
    );
    // Listing loads authorized prefix keys retained atomically with that prefix.
    assert!(
        b.recovery_claims()
            .unwrap()
            .iter()
            .any(|info| info.claim == claim && info.paused_at.is_some())
    );
    assert!(b.has_epoch_key(epoch).unwrap());
    assert!(!b.exists("beyond-cutoff").unwrap());
    b.object_recovery_claim(&claim).unwrap();
    exchange(&b, &r);
    assert!(
        r.recovery_claims()
            .unwrap()
            .iter()
            .find(|info| info.claim == claim)
            .unwrap()
            .objected
    );
}

#[test]
fn revoked_claimant_is_invalidated_and_never_reported_as_an_active_manager() {
    let root = tempfile::tempdir().unwrap();
    let (a, _, r, clock) = fixture(root.path());
    let claim = activate(&r, &clock);
    exchange(&r, &a);
    a.accept_recovery_claim(&claim).unwrap();
    assert_eq!(exchange(&r, &a), 0);
    a.revoke_device(r.device_id().unwrap()).unwrap();
    exchange(&a, &r);
    let info = r
        .recovery_claims()
        .unwrap()
        .into_iter()
        .find(|info| info.claim == claim)
        .unwrap();
    assert!(info.revoked);
    assert!(!info.activated);
    assert_eq!(info.status, "invalidated");
    assert!(!r.activate_recovery_claim().unwrap());
}
