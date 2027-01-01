//! Retirement controls use their signed causal past, independent of delivery order.

use super::*;
use crate::core::index::ImportOutcome;
use std::sync::atomic::{AtomicU64, Ordering};

const BASE_EPOCH_MS: u64 = 1_800_000_000_000;

struct TestClock(AtomicU64);
impl Clock for TestClock {
    fn now_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}
impl TestClock {
    fn new() -> Arc<Self> {
        Arc::new(Self(AtomicU64::new(BASE_EPOCH_MS)))
    }
    fn set(&self, offset_ms: u64) {
        self.0.store(BASE_EPOCH_MS + offset_ms, Ordering::SeqCst);
    }
}

fn enroll(source: &Vault, path: &std::path::Path, clock: Arc<TestClock>) -> Result<Vault> {
    let pending = PendingDevice::new("retirement-cut-reader")?.with_role(Role::Partial);
    let bundle = source.enroll_device(&pending.request()?)?;
    let peer = pending.complete(path, "pw", &bundle, Default::default())?;
    peer.set_clock(clock)?;
    peer.add_content_source(source.cached_ciphertext_source()?)?;
    Ok(peer)
}

fn import_all(from: &Vault, to: &Vault) -> Result<()> {
    let known = to
        .local_frontier()?
        .into_iter()
        .map(|p| (p.device, p.seq))
        .collect::<Vec<_>>();
    let mut remaining = from.export_segments_since(&known)?;
    for _ in 0..16 {
        let mut deferred = Vec::new();
        for (name, bytes) in remaining {
            match to.import_segment(&bytes)? {
                ImportOutcome::Imported | ImportOutcome::Duplicate => {}
                ImportOutcome::Deferred { .. } => deferred.push((name, bytes)),
                ImportOutcome::Rejected(reason) => return Err(Error::Corrupted(reason)),
                ImportOutcome::Ignored | ImportOutcome::Held => {
                    return Err(Error::Corrupted("Unexpected ignored segment".into()));
                }
            }
        }
        if deferred.is_empty() {
            return Ok(());
        }
        remaining = deferred;
    }
    Err(Error::Corrupted(
        "Retirement contract replay did not converge".into(),
    ))
}

fn latest(vault: &Vault) -> Result<(crate::core::index::Segment, Vec<u8>)> {
    let own = vault.device_id()?;
    let tip = vault
        .local_frontier()?
        .into_iter()
        .find(|p| p.device == own)
        .ok_or_else(|| Error::Corrupted("Missing contract source tip".into()))?;
    let (_, bytes) = vault
        .segment(&own, tip.seq)?
        .ok_or_else(|| Error::Corrupted("Missing contract source".into()))?;
    let inner = vault.lock_inner()?;
    let header = segment::peek_header(&bytes)?;
    let key = inner
        .index_keys
        .get(&header.epoch)
        .ok_or_else(|| Error::Corrupted("Missing contract index key".into()))?;
    Ok((inner.decode_index_segment(&bytes, key)?, bytes))
}

fn set_policy(vault: &Vault) -> Result<()> {
    vault.set_retention_policy(RetentionPolicy {
        version_max_age_ms: 1_000_000,
        trash_max_age_ms: 1_000_000,
        grace_ms: 100,
        local_drop_margin_ms: 1_000,
        store_gc_delay_ms: 1_000,
        ..Default::default()
    })
}

fn proposal(vault: &Vault, target: VersionId) -> Result<RetirementId> {
    vault
        .lock_inner()?
        .publish_retirement(vec![target], RetireReason::Explicit)?
        .ok_or_else(|| Error::Corrupted("Missing contract proposal".into()))
}

fn shared_controls(vault: &Vault, id: RetirementId) -> Result<(bool, BTreeSet<VersionId>)> {
    let inner = vault.lock_inner()?;
    let tx = inner.db.read()?;
    let retirement = tx
        .get_sealed::<r::Retirement>(Table::Retirements, &id.0)?
        .ok_or_else(|| Error::Corrupted("Missing contract proposal state".into()))?;
    Ok((r::cancelled(&tx, &retirement)?, r::rejected(&tx, &id)?))
}

#[test]
fn cancellation_survives_only_inside_the_revocation_cut() -> Result<()> {
    for covered in [false, true] {
        let root = tempfile::tempdir()?;
        let clock = TestClock::new();
        let owner = Vault::create_with_clock(root.path().join("owner"), "pw", clock.clone())?;
        let writer = enroll(&owner, &root.path().join("writer"), clock.clone())?;
        let revoker = enroll(&owner, &root.path().join("admin"), clock.clone())?;
        set_policy(&owner)?;
        owner.write_file("current", b"historical version")?;
        let target = owner.head("current")?.version;
        owner.write_file("current", b"protected head")?;
        owner.flush_pending_records()?;
        owner.mark_published(latest(&owner)?.0.seq)?;
        let id = proposal(&owner, target)?;
        owner.flush_pending_records()?;
        for reader in [&writer, &revoker] {
            import_all(&owner, reader)?;
        }
        clock.set(50);
        writer.cancel_retirement(&id)?;
        writer.flush_pending_records()?;
        let (cancel, _) = latest(&writer)?;
        import_all(&writer, &owner)?;
        assert!(shared_controls(&owner, id)?.0);
        if covered {
            import_all(&writer, &revoker)?;
        }
        clock.set(51);
        revoker.revoke_device(writer.device_id()?)?;
        revoker.flush_pending_records()?;
        import_all(&revoker, &owner)?;
        let cutoff = owner
            .lock_inner()?
            .membership
            .accepted_through(&cancel.device)
            .ok_or(Error::Aborted)?;
        assert_eq!(cancel.seq <= cutoff, covered);
        assert_eq!(shared_controls(&owner, id)?.0, covered);
        owner.lock_inner()?.refresh_authority(true)?;
        assert_eq!(shared_controls(&owner, id)?.0, covered);
        assert_eq!(owner.read_file("current")?, b"protected head");
        let frontier = owner.local_frontier()?;
        let base = clock.now_ms();
        let anchor = confirm_in_archive(&owner, &frontier, base)?;
        let inner = owner.lock_inner()?;
        let tx = inner.db.read()?;
        let selected = crate::core::index::retirement_finalization::selections_at_anchor(
            &tx,
            &frontier,
            base + 100,
            anchor,
        )?;
        let expected = if covered {
            Vec::new()
        } else {
            vec![(id, vec![target])]
        };
        assert_eq!(selected, expected);
    }
    Ok(())
}

#[test]
fn retirement_controls_require_proposal_in_authenticated_past() -> Result<()> {
    let root = tempfile::tempdir()?;
    let clock = TestClock::new();
    let source = Vault::create_with_clock(root.path().join("source"), "pw", clock.clone())?;
    let peer_clock = TestClock::new();
    let peer = enroll(&source, &root.path().join("peer"), peer_clock.clone())?;
    let first = enroll(&source, &root.path().join("first"), TestClock::new())?;
    let second = enroll(&source, &root.path().join("second"), TestClock::new())?;
    source.write_file("current", b"protected current content")?;
    set_policy(&source)?;
    for reader in [&peer, &first, &second] {
        import_all(&source, reader)?;
    }
    let target = source.head("current")?.version;
    clock.set(100);
    let id = proposal(&source, target)?;
    let (p, proposal_bytes) = latest(&source)?;
    peer_clock.set(150);
    // An authorized signer can name an identity learned outside its declared past.
    // This carrier is authenticated, but it must not acquire the proposal's effects.
    peer.lock_inner()?
        .commit(vec![IndexRecord::CancelRetire { id }])?;
    let (control, control_bytes) = latest(&peer)?;
    assert!(
        control
            .causality
            .listed
            .iter()
            .all(|r| r.device != p.device || r.seq < p.seq)
    );
    assert_eq!(
        first.import_segment(&proposal_bytes)?,
        ImportOutcome::Imported
    );
    assert_eq!(
        first.import_segment(&control_bytes)?,
        ImportOutcome::Imported
    );
    assert_eq!(
        second.import_segment(&control_bytes)?,
        ImportOutcome::Imported
    );
    assert_eq!(
        second.import_segment(&proposal_bytes)?,
        ImportOutcome::Imported
    );
    for reader in [&first, &second] {
        assert_eq!(shared_controls(reader, id)?, (false, BTreeSet::new()));
        reader.lock_inner()?.refresh_authority(true)?;
        assert_eq!(shared_controls(reader, id)?, (false, BTreeSet::new()));
        assert_eq!(reader.head("current")?.version, target);
        assert_eq!(reader.read_file("current")?, b"protected current content");
        reader.fsck(true)?;
    }
    assert_eq!(first.local_frontier()?, second.local_frontier()?);
    Ok(())
}

#[test]
fn anchor_retirement_cut_respects_grace_outcomes_and_late_cancellation() -> Result<()> {
    let root = tempfile::tempdir()?;
    let clock = TestClock::new();
    let vault =
        Vault::create_with_clock(root.path().join("anchor-retirement"), "pw", clock.clone())?;
    set_policy(&vault)?;
    vault.write_file("history", b"old")?;
    let old = vault.head("history")?.version;
    vault.write_file("history", b"new")?;
    let current = vault.head("history")?.version;
    vault.flush_pending_records()?;
    let own = vault.device_id()?;
    let seq = vault
        .local_frontier()?
        .into_iter()
        .find(|p| p.device == own)
        .ok_or_else(|| Error::Corrupted("Missing own frontier".into()))?
        .seq;
    vault.mark_published(seq)?;
    let id = proposal(&vault, old)?;
    let protected_id = proposal(&vault, current)?;
    vault.flush_pending_records()?;
    let before_outcome = vault.local_frontier()?;
    let base = clock.now_ms();
    let genesis_hash = vault.lock_inner()?.trust_anchor.genesis_hash;
    // Grace starts at the first anchor that confirms the proposal. Before one
    // exists, no finalization time selects it, however late.
    {
        let inner = vault.lock_inner()?;
        let tx = inner.db.read()?;
        assert_eq!(
            crate::core::index::retirement_finalization::evaluate_anchor(
                &tx,
                &before_outcome,
                id,
                u64::MAX
            )?,
            None
        );
        assert!(
            crate::core::index::retirement_finalization::selections_at_anchor(
                &tx,
                &before_outcome,
                u64::MAX,
                genesis_hash,
            )?
            .is_empty()
        );
    }
    // The confirming anchor, finalized at `base`, selects nothing itself;
    // its successors are decided below against it.
    let confirming = {
        let inner = vault.lock_inner()?;
        let tx = inner.db.write()?;
        let hash = archive_test_anchor(&tx, &before_outcome, base)?;
        tx.commit()?;
        hash
    };
    {
        let inner = vault.lock_inner()?;
        let tx = inner.db.read()?;
        assert_eq!(
            crate::core::index::retirement_finalization::evaluate_anchor(
                &tx,
                &before_outcome,
                id,
                base + 99
            )?,
            None
        );
        assert_eq!(
            crate::core::index::retirement_finalization::evaluate_anchor(
                &tx,
                &before_outcome,
                id,
                base + 100
            )?,
            Some(vec![old])
        );
        assert_eq!(
            crate::core::index::retirement_finalization::evaluate_anchor(
                &tx,
                &before_outcome,
                protected_id,
                base + 100,
            )?,
            Some(Vec::new())
        );
        assert_eq!(
            crate::core::index::retirement_finalization::retained_version_ids_at_anchor(
                &tx,
                &before_outcome,
                base + 99,
                confirming,
            )?,
            BTreeSet::from([old, current])
        );
        assert_eq!(
            crate::core::index::retirement_finalization::retained_version_ids_at_anchor(
                &tx,
                &before_outcome,
                base + 100,
                confirming,
            )?,
            BTreeSet::from([current])
        );
        assert_eq!(
            crate::core::index::retirement_finalization::retained_retired_parent_edges_at_anchor(
                &tx,
                &before_outcome,
                base + 99,
                confirming,
            )?,
            BTreeSet::new()
        );
        assert_eq!(
            crate::core::index::retirement_finalization::retained_retired_parent_edges_at_anchor(
                &tx,
                &before_outcome,
                base + 100,
                confirming,
            )?,
            BTreeSet::from([(current, old)])
        );
        assert!(
            crate::core::index::retirement_finalization::selections_at_anchor(
                &tx,
                &before_outcome,
                base + 99,
                confirming,
            )?
            .is_empty()
        );
        assert_eq!(
            crate::core::index::retirement_finalization::selections_at_anchor(
                &tx,
                &before_outcome,
                base + 100,
                confirming,
            )?,
            vec![(id, vec![old])]
        );
        let finalizations = crate::core::index::retirement_finalization::finalizations_at_anchor(
            &tx,
            &before_outcome,
            base + 100,
            base + 500,
            confirming,
        )?;
        assert_eq!(finalizations.len(), 1);
        assert_eq!(finalizations[0].targets, vec![old]);
        assert!(!finalizations[0].cancelled);
        assert_eq!(finalizations[0].deadlines.local_drop_epoch_ms, base + 1500);
        assert_eq!(
            crate::core::index::retirement_finalization::deadlines_at_anchor(
                &tx,
                &before_outcome,
                id,
                base + 100,
                base + 500,
            )?,
            Some(crate::core::index::retirement::RetiredVersion {
                effect_epoch_ms: base + 100,
                local_drop_epoch_ms: base + 1500,
                store_gc_epoch_ms: base + 2500,
            })
        );
    }
    clock.set(1000);
    vault
        .lock_inner()?
        .commit(vec![IndexRecord::CancelRetire { id }])?;
    let with_cancel = vault.local_frontier()?;
    let inner = vault.lock_inner()?;
    let tx = inner.db.read()?;
    assert_eq!(
        crate::core::index::retirement_finalization::evaluate_anchor(
            &tx,
            &before_outcome,
            id,
            base + 1000
        )?,
        Some(vec![old])
    );
    assert_eq!(
        crate::core::index::retirement_finalization::evaluate_anchor(
            &tx,
            &with_cancel,
            id,
            base + 1000
        )?,
        Some(Vec::new())
    );
    assert!(
        crate::core::index::retirement_finalization::selections_at_anchor(
            &tx,
            &with_cancel,
            base + 1000,
            confirming,
        )?
        .is_empty()
    );
    assert_eq!(
        crate::core::index::retirement_finalization::decision_at_anchor(
            &tx,
            &with_cancel,
            id,
            base + 1000,
        )?,
        Some((Vec::new(), true))
    );
    assert_eq!(
        crate::core::index::retirement_finalization::retained_version_ids_at_anchor(
            &tx,
            &with_cancel,
            base + 1000,
            confirming,
        )?,
        BTreeSet::from([old, current])
    );
    let finalizations = crate::core::index::retirement_finalization::finalizations_at_anchor(
        &tx,
        &with_cancel,
        base + 1000,
        base + 2000,
        confirming,
    )?;
    assert!(finalizations.is_empty());
    drop(tx);
    let tx = inner.db.write()?;
    assert_eq!(
        crate::core::index::retirement_finalization::finalizations_at_anchor(
            &tx,
            &with_cancel,
            base + 1000,
            base + 2000,
            confirming,
        )?,
        finalizations
    );
    let identity = tx.identity()?;
    // The successor of the confirming anchor.
    let hash = archive_test_anchor(&tx, &with_cancel, base + 1000)?;
    // Exercise an earlier sealed selection independently of the cancelled
    // proposal above; insertion here stands in for verified admission.
    let prior = crate::core::index::retirement_finalization::FinalizedRetirement {
        proposal: RetirementId([98; 32]),
        cancelled: false,
        deadlines: crate::core::index::retirement::RetiredVersion {
            effect_epoch_ms: base + 100,
            local_drop_epoch_ms: base + 3000,
            store_gc_epoch_ms: base + 4000,
        },
        targets: vec![old],
    };
    crate::core::storage::anchor_retirements::insert_verified(&tx, hash, &prior)?;
    let regressed = vec![SegmentRef {
        device: identity.trust_anchor.genesis_device,
        seq: 1,
        hash: genesis_hash,
    }];
    assert!(matches!(
        crate::core::index::retirement_finalization::selections_at_anchor(
            &tx,
            &regressed,
            base + 1000,
            hash,
        ),
        Err(Error::Corrupted(_))
    ));
    assert_eq!(
        crate::core::index::retirement_finalization::retained_version_ids_at_anchor(
            &tx,
            &with_cancel,
            base + 1000,
            confirming,
        )?,
        BTreeSet::from([old, current])
    );
    assert_eq!(
        crate::core::index::retirement_finalization::retained_version_ids_at_anchor(
            &tx,
            &with_cancel,
            base + 1000,
            hash,
        )?,
        BTreeSet::from([current])
    );
    assert_eq!(
        crate::core::index::retirement_finalization::retained_retired_parent_edges_at_anchor(
            &tx,
            &with_cancel,
            base + 1000,
            hash,
        )?,
        BTreeSet::from([(current, old)])
    );
    assert!(
        crate::core::index::retirement_finalization::selections_at_anchor(
            &tx,
            &with_cancel,
            base + 1000,
            confirming,
        )?
        .is_empty()
    );
    assert!(
        crate::core::index::retirement_finalization::selections_at_anchor(
            &tx,
            &with_cancel,
            base + 1000,
            [99; 32],
        )
        .is_err()
    );
    assert!(
        crate::core::index::retirement_finalization::selections_at_anchor(
            &tx,
            &with_cancel,
            base + 1000,
            hash,
        )?
        .is_empty()
    );
    assert!(
        crate::core::index::retirement_finalization::finalizations_at_anchor(
            &tx,
            &with_cancel,
            base + 1000,
            base + 3000,
            hash,
        )?
        .is_empty()
    );
    crate::core::index::retirement_finalization::check_cut_source_completeness(&tx, &with_cancel)?;
    let tip = with_cancel
        .iter()
        .find(|tip| tip.device == own)
        .ok_or_else(|| Error::Corrupted("Missing test frontier".into()))?;
    let position = crate::core::storage::metadata_store::segment_key(&tip.device, tip.seq);
    tx.remove_raw(
        crate::core::storage::metadata_store::Table::Segments,
        &position,
    )?;
    tx.remove_raw(
        crate::core::storage::metadata_store::Table::SegmentMeta,
        &position,
    )?;
    assert!(matches!(
        crate::core::index::retirement_finalization::check_cut_source_completeness(&tx, &with_cancel),
        Err(Error::Corrupted(message)) if message == "Cut source order does not reach its frontier"
    ));
    Ok(())
}

#[test]
fn mixed_retirement_finalizes_targets_at_their_first_eligible_anchors() -> Result<()> {
    let root = tempfile::tempdir()?;
    let clock = TestClock::new();
    let vault =
        Vault::create_with_clock(root.path().join("mixed-retirement"), "pw", clock.clone())?;
    set_policy(&vault)?;
    vault.write_file("a", b"old")?;
    let old_a = vault.head("a")?.version;
    vault.write_file("a", b"current")?;
    vault.write_file("b", b"current")?;
    let first_b = vault.head("b")?.version;
    vault.flush_pending_records()?;
    let own = vault.device_id()?;
    let tip = vault
        .local_frontier()?
        .into_iter()
        .find(|tip| tip.device == own)
        .ok_or_else(|| Error::Corrupted("Missing test frontier".into()))?;
    vault.mark_published(tip.seq)?;
    let id = vault
        .lock_inner()?
        .publish_retirement(vec![old_a, first_b], RetireReason::Explicit)?
        .ok_or_else(|| Error::Corrupted("Missing mixed retirement".into()))?;
    vault.flush_pending_records()?;
    clock.set(100);
    let first_cut = vault.local_frontier()?;
    let base = BASE_EPOCH_MS;
    let first_hash;
    {
        let inner = vault.lock_inner()?;
        let tx = inner.db.write()?;
        let identity = tx.identity()?;
        // Before any anchor confirms the proposal nothing is selected.
        assert!(
            crate::core::index::retirement_finalization::finalizations_at_anchor(
                &tx,
                &first_cut,
                u64::MAX,
                base + 100,
                identity.trust_anchor.genesis_hash,
            )?
            .is_empty()
        );
        // The confirming anchor, finalized at `base`, starts grace.
        let confirming = archive_test_anchor(&tx, &first_cut, base)?;
        assert!(
            crate::core::index::retirement_finalization::finalizations_at_anchor(
                &tx,
                &first_cut,
                base + 99,
                base + 100,
                confirming,
            )?
            .is_empty()
        );
        let selected = crate::core::index::retirement_finalization::finalizations_at_anchor(
            &tx,
            &first_cut,
            base + 100,
            base + 100,
            confirming,
        )?;
        assert_eq!(selected.len(), 1);
        assert_eq!(selected[0].proposal, id);
        assert_eq!(selected[0].targets, vec![old_a]);
        first_hash = archive_test_anchor(&tx, &first_cut, base + 100)?;
        crate::core::storage::anchor_retirements::insert_verified(&tx, first_hash, &selected[0])?;
        tx.commit()?;
    }
    vault.write_file("b", b"new current")?;
    vault.flush_pending_records()?;
    let second_cut = vault.local_frontier()?;
    let inner = vault.lock_inner()?;
    let tx = inner.db.read()?;
    // Format 1 single-shot retirement: `id` was already evaluated once at
    // `first_hash`, so `first_b` (which was a head there) is never reconsidered
    // under `id` even after a new current version supersedes it.
    assert!(
        crate::core::index::retirement_finalization::selections_at_anchor(
            &tx,
            &second_cut,
            base + 100,
            first_hash,
        )?
        .is_empty()
    );
    assert!(
        crate::core::index::retirement_finalization::finalizations_at_anchor(
            &tx,
            &second_cut,
            base + 100,
            base + 2000,
            first_hash,
        )?
        .is_empty()
    );
    drop(tx);
    drop(inner);
    let _ = old_a;
    Ok(())
}

fn install_test_anchor(vault: &Vault, frontier: &[SegmentRef], time_ms: u64) -> Result<()> {
    install_test_anchor_letting_go(vault, frontier, time_ms, Vec::new())
}

/// A synthetic verified anchor over `frontier` that extends the archived
/// chain: the first anchor follows genesis, a later one follows the head.
fn test_anchor_row(
    tx: &impl TxRead,
    frontier: &[SegmentRef],
    time_ms: u64,
) -> Result<crate::core::storage::anchor_archive::ArchiveRow> {
    let identity = tx.identity()?;
    let (previous_anchor, height) = next_anchor_position(tx)?;
    let key = crate::core::crypto::DeviceKey::from_seed(&[91; 32])?;
    let signer = key.device_id();
    // A checkpoint names each author's last permission segment inside its cut, and
    // admission refuses a candidate that differs; writers build on these tips.
    let mut authority_tips = Vec::new();
    for tip in frontier {
        let known = crate::core::storage::source_clocks::authority_frontier(tx, *tip)?;
        authority_tips.extend(known.into_iter().filter(|known| known.device == tip.device));
    }
    let candidate = crate::core::index::finality::AnchorCandidate {
        vault_id: identity.vault_id,
        previous_anchor,
        height,
        checkpoint: crate::core::index::ObjectName::Checkpoint {
            publisher: signer,
            publication_seq: height,
            hash: [3; 32],
            len: 4,
        },
        frontier: frontier.to_vec(),
        authority_tips,
        configuration_digest: crate::core::index::finality::format_anchor::configuration_digest(
            identity.vault_id,
            &[signer],
        )?,
        finalized_epoch_ms: time_ms,
        compacted_versions: Vec::new(),
        head_bitmap_pages: Default::default(),
        retired_bitmap_pages: Default::default(),
        released_bitmap_pages: Default::default(),
        compacted_packs: Vec::new(),
        plans: Vec::new(),
        upgrade_to_format: 0,
        listed: Default::default(),
    }
    .relative_to(&crate::core::storage::anchor_archive::cut_for_anchor(
        tx,
        previous_anchor,
    )?)?;
    let vote = crate::core::index::finality::format_vote::FormatVote::sign(
        &key,
        identity.vault_id,
        candidate.previous_anchor,
        candidate.hash()?,
        false,
    )?;
    Ok(crate::core::storage::anchor_archive::ArchiveRow {
        proof: crate::core::index::finality::format_anchor::FormatAnchor {
            candidate,
            votes: vec![(signer, vote)],
        },
        configuration: vec![signer],
    })
}

/// Append a synthetic verified anchor to the archive alone, without
/// installing its selections, and return its hash.
fn archive_test_anchor(
    tx: &crate::core::storage::metadata_store::WriteTx<'_>,
    frontier: &[SegmentRef],
    time_ms: u64,
) -> Result<[u8; 32]> {
    let row = test_anchor_row(tx, frontier, time_ms)?;
    crate::core::storage::anchor_archive::insert_verified(
        tx,
        &row,
        &row.configuration.clone(),
        time_ms,
    )?;
    row.proof.candidate.hash()
}

/// The predecessor and height of the next anchor of the archived chain.
fn next_anchor_position(tx: &impl TxRead) -> Result<([u8; 32], u64)> {
    Ok(match crate::core::storage::anchor_archive::head(tx)? {
        Some(head) => (
            head.proof.candidate.hash()?,
            head.proof.candidate.height + 1,
        ),
        None => (tx.identity()?.trust_anchor.genesis_hash, 1),
    })
}

/// Archive an anchor over `frontier` that confirms the proposals in it,
/// starting their grace at `time_ms`.
fn confirm_in_archive(vault: &Vault, frontier: &[SegmentRef], time_ms: u64) -> Result<[u8; 32]> {
    let inner = vault.lock_inner()?;
    let tx = inner.db.write()?;
    let hash = archive_test_anchor(&tx, frontier, time_ms)?;
    tx.commit()?;
    Ok(hash)
}

/// Install a synthetic admitted anchor through the admission transaction,
/// extending the archived chain, and return its hash.
#[cfg(feature = "work-metrics")]
pub(super) fn install_test_anchor_hash(
    vault: &Vault,
    frontier: &[SegmentRef],
    time_ms: u64,
) -> Result<[u8; 32]> {
    install_test_anchor_letting_go(vault, frontier, time_ms, Vec::new())?;
    let inner = vault.lock_inner()?;
    let tx = inner.db.read()?;
    crate::core::storage::anchor_archive::head(&tx)?
        .ok_or_else(|| Error::Corrupted("Missing installed test anchor".into()))?
        .proof
        .candidate
        .hash()
}

/// A synthetic admitted anchor whose accepted plans let `packs` go.
fn install_test_anchor_letting_go(
    vault: &Vault,
    frontier: &[SegmentRef],
    time_ms: u64,
    packs: Vec<crate::core::index::ObjectName>,
) -> Result<()> {
    let mut inner = vault.lock_inner()?;
    let events = inner.authority_events()?;
    let (row, mut boundaries) = {
        let tx = inner.db.read()?;
        let row = test_anchor_row(&tx, frontier, time_ms)?;
        let mut boundaries = Vec::new();
        for height in 1..row.proof.candidate.height {
            boundaries.push(
                crate::core::storage::anchor_archive::at_height(&tx, height)?
                    .ok_or_else(|| Error::Corrupted("Missing archived test anchor".into()))?
                    .proof
                    .candidate
                    .frontier,
            );
        }
        (row, boundaries)
    };
    boundaries.push(frontier.to_vec());
    let membership = crate::core::index::MembershipView::rebuild_finalized(
        &inner.trust_anchor,
        &events,
        &boundaries,
    )?;
    let signers = row.configuration.clone();
    // This exercises the admission transaction with a synthetic verified
    // proof; portable retained-root verification remains a separate gate.
    let selections = crate::core::index::retirement_finalization::selections_at_anchor(
        &inner.db.read()?,
        frontier,
        time_ms,
        row.proof.candidate.previous_anchor,
    )?;
    inner.install_format_finality(
        &row,
        &signers,
        events,
        membership,
        &crate::core::vault::checkpoint_publication::finality_plans::Fences {
            packs,
            pending: Vec::new(),
        },
        false,
        crate::core::storage::anchor_archive::VerifiedCompaction {
            selections,
            ..Default::default()
        },
    )
}

#[test]
fn anchor_and_outside_cut_outcome_replay_to_same_retirement() -> Result<()> {
    let root = tempfile::tempdir()?;
    let a_clock = TestClock::new();
    let b_clock = TestClock::new();
    let a = Vault::create_with_clock(root.path().join("a"), "pw", a_clock.clone())?;
    let b = enroll(&a, &root.path().join("b"), b_clock.clone())?;
    set_policy(&a)?;
    a.write_file("history", b"old")?;
    let old = a.head("history")?.version;
    a.write_file("history", b"new")?;
    a.flush_pending_records()?;
    let own = a.device_id()?;
    let tip = a
        .local_frontier()?
        .into_iter()
        .find(|tip| tip.device == own)
        .ok_or_else(|| Error::Corrupted("Missing test frontier".into()))?;
    a.mark_published(tip.seq)?;
    let id = proposal(&a, old)?;
    a.flush_pending_records()?;
    let cut = a.local_frontier()?;
    import_all(&a, &b)?;
    // Both devices admit the anchor that confirms the proposal and starts
    // its grace; it selects nothing, and its successor decides.
    for vault in [&a, &b] {
        install_test_anchor(vault, &cut, BASE_EPOCH_MS)?;
        assert_eq!(vault.retirement_finalization_targets(&id)?, None);
    }
    a_clock.set(100);
    b_clock.set(100);
    install_test_anchor(&b, &cut, BASE_EPOCH_MS + 100)?;
    install_test_anchor(&a, &cut, BASE_EPOCH_MS + 100)?;
    import_all(&a, &b)?;
    for vault in [&a, &b] {
        let inner = vault.lock_inner()?;
        let tx = inner.db.read()?;
        assert!(!r::rejected(&tx, &id)?.contains(&old));
        assert_eq!(
            crate::core::index::finality::retention::retired(&tx, &old)?
                .map(|d| d.local_drop_epoch_ms),
            Some(BASE_EPOCH_MS + 1100),
        );
        assert_eq!(
            tx.retired(&old)?.map(|d| d.local_drop_epoch_ms),
            Some(BASE_EPOCH_MS + 1100)
        );
    }
    Ok(())
}

#[test]
fn anchored_retirement_keeps_early_cancellation_and_shared_live_units() -> Result<()> {
    use crate::core::index::{ObjectIdentity, VersionRecord};

    let root = tempfile::tempdir()?;
    let a_clock = TestClock::new();
    let b_clock = TestClock::new();
    let a_path = root.path().join("a");
    let a = Vault::create_with_clock(&a_path, "pw", a_clock.clone())?;
    let b_path = root.path().join("b");
    let b = enroll(&a, &b_path, b_clock.clone())?;
    let cancel_clock = TestClock::new();
    let canceller = enroll(&a, &root.path().join("canceller"), cancel_clock.clone())?;
    set_policy(&a)?;
    let mut versions = Vec::new();
    let mut units = Vec::new();
    let mut retired_pack = None;
    for (path, body) in [
        ("cancelled", b"old cancelled".as_slice()),
        ("retired", b"old retired".as_slice()),
        ("shared", b"old shared".as_slice()),
    ] {
        if path == "retired" {
            while a.flush_remote_pack(true)?.is_some() {}
        }
        a.write_file(path, body)?;
        versions.push(a.head(path)?.version);
        units.push(a.content_units(path)?[0]);
        if path == "retired" {
            retired_pack = a.flush_remote_pack(true)?;
        }
        a.write_file(path, b"replacement")?;
    }
    let retired_pack = retired_pack.ok_or(Error::ContentUnavailable)?;
    assert_eq!(retired_pack.locator.units().len(), 1);
    assert_eq!(retired_pack.locator.units()[0].0, units[1]);
    a.flush_full_storage()?;
    a.flush_pending_records()?;
    if !a.known_pack_locators()?.contains(&retired_pack.locator) {
        a.publish_pack_slot(
            retired_pack.prepared.clone(),
            vec![retired_pack.locator.clone()],
        )?;
        a.flush_pending_records()?;
    }
    a.mark_published(latest(&a)?.0.seq)?;
    let early = proposal(&a, versions[0])?;
    let late = proposal(&a, versions[1])?;
    proposal(&a, versions[2])?;
    a.flush_pending_records()?;
    import_all(&a, &canceller)?;

    cancel_clock.set(50);
    canceller.cancel_retirement(&early)?;
    import_all(&canceller, &a)?;
    import_all(&a, &b)?;
    b_clock.set(50);
    {
        let mut inner = b.lock_inner()?;
        let body = inner
            .db
            .read()?
            .version(&versions[2])?
            .ok_or(Error::Aborted)?
            .record
            .body;
        let identity = ObjectIdentity::new_path(crate::core::index::EntryKind::File)?;
        let file = inner.object_file_id(&identity)?;
        let head = VersionRecord::new_with_identity(
            file,
            Vec::new(),
            "live-shared".into(),
            body,
            identity,
        )?;
        inner.commit(vec![IndexRecord::Version(head)])?;
    }
    import_all(&b, &a)?;
    let cut = a.local_frontier()?;

    let pack_name = retired_pack.locator.pack.to_string();
    let full_pack = a.path.join("storage").join(&pack_name);
    let retired_bytes = std::fs::read(&full_pack)?;
    for vault in [&a, &b] {
        assert!(vault.known_pack_locators()?.contains(&retired_pack.locator));
        vault
            .lock_inner()?
            .cas
            .cache_confirmed_pack(&retired_pack.locator, &retired_bytes)?;
        assert!(vault.path.join("cache").join(&pack_name).exists());
        let mut body = Vec::new();
        vault.read_version_to_writer(&versions[1], &mut body)?;
        assert_eq!(body, b"old retired");
        assert!(vault.get_cached_ciphertext(&units[1])?.is_some());
    }

    // The later cancellation is signed inside grace but withheld from the
    // cut. Both caches must collect the retired pack before either sees it.
    canceller.cancel_retirement(&late)?;
    let (_, outside_cut_cancel) = latest(&canceller)?;
    // The confirming anchor starts grace and selects nothing.
    a_clock.set(50);
    for vault in [&a, &b] {
        install_test_anchor(vault, &cut, BASE_EPOCH_MS + 50)?;
        assert_eq!(vault.retirement_finalization_targets(&late)?, None);
    }
    a_clock.set(200);
    b_clock.set(200);
    install_test_anchor(&a, &cut, BASE_EPOCH_MS + 200)?;
    install_test_anchor(&b, &cut, BASE_EPOCH_MS + 200)?;
    let admitted = a.finality_head()?.ok_or(Error::Aborted)?;
    for vault in [&a, &b] {
        let proposal = vault
            .retirements()?
            .into_iter()
            .find(|proposal| proposal.id == late)
            .ok_or(Error::Aborted)?;
        assert!(proposal.local_drop_epoch_ms > BASE_EPOCH_MS + 200);
        vault.maintain_retirements()?;
        assert!(vault.path.join("cache").join(&pack_name).exists());
        assert!(vault.get_cached_ciphertext(&units[1])?.is_some());
    }
    // Exercise physical reclamation on the two independently seeded caches.
    // The original Full copy is separate from either cache fixture.
    a.set_role(Role::Partial)?;
    import_all(&a, &b)?;
    std::fs::remove_file(full_pack)?;
    a_clock.set(2000);
    b_clock.set(2000);

    let check = |vault: &Vault| -> Result<()> {
        assert_eq!(vault.finality_head()?, Some(admitted.clone()));
        assert_eq!(vault.retirement_finalization_targets(&early)?, None);
        assert_eq!(
            vault.retirement_finalization_targets(&late)?,
            Some(vec![versions[1]])
        );
        let proposals = vault.retirements()?;
        for (id, state) in [
            (early, RetirementState::Cancelled),
            (late, RetirementState::Effective),
        ] {
            let proposal = proposals.iter().find(|proposal| proposal.id == id);
            assert_eq!(proposal.map(|proposal| proposal.state), Some(state));
        }
        let selected = |id| -> Result<bool> {
            let inner = vault.lock_inner()?;
            let tx = inner.db.read()?;
            Ok(crate::core::index::finality::retention::retired(&tx, id)?.is_some())
        };
        assert!(!selected(&versions[0])?);
        assert!(selected(&versions[1])?);
        assert!(selected(&versions[2])?);
        for _ in 0..64 {
            vault.maintain_retirements()?;
            if !vault.path.join("cache").join(&pack_name).exists() {
                break;
            }
        }
        vault.rebuild_content_references()?;
        {
            let inner = vault.lock_inner()?;
            assert!(
                !vault.path.join("cache").join(&pack_name).exists(),
                "retired pack remains in {} with {} references and {} protections",
                vault.path.display(),
                inner.cas.logical_ref_count(&units[1])?,
                inner.cas.local_protection_count(&units[1])?
            );
        }
        let mut body = Vec::new();
        vault.read_version_to_writer(&versions[0], &mut body)?;
        assert_eq!(body, b"old cancelled");
        let retired_read = vault.read_version_to_writer(&versions[1], Vec::new());
        assert!(retired_read.is_err(), "retired body read: {retired_read:?}");
        assert!(
            vault.get_cached_ciphertext(&units[1])?.is_none(),
            "retirement left the retired ciphertext cached: {retired_read:?}"
        );
        assert_eq!(vault.content_units("live-shared")?, vec![units[2]]);
        assert_eq!(vault.read_file("live-shared")?, b"old shared");
        assert!(vault.get_cached_ciphertext(&units[2])?.is_some());
        assert_eq!(vault.read_file("retired")?, b"replacement");
        vault.fsck(true)?;
        Ok(())
    };
    check(&a)?;
    check(&b)?;
    a_clock.set(1);
    b_clock.set(1);
    for vault in [&a, &b] {
        assert_eq!(
            vault.import_segment(&outside_cut_cancel)?,
            ImportOutcome::Imported
        );
        vault.lock_inner()?.refresh_authority(true)?;
        check(vault)?;
    }
    import_all(&a, &b)?;
    import_all(&b, &a)?;
    assert_eq!(a.local_frontier()?, b.local_frontier()?);
    b.close()?;
    let b = Vault::open_with_clock(&b_path, "pw", b_clock)?;
    b.add_content_source(a.cached_ciphertext_source()?)?;
    check(&b)?;
    a.close()?;
    let a = Vault::open_with_clock(&a_path, "pw", a_clock)?;
    assert_eq!(a.local_frontier()?, b.local_frontier()?);
    check(&a)
}

#[test]
fn anchor_admission_keeps_newly_finalized_bodies_until_deadlines_are_refreshed() -> Result<()> {
    struct AdvancingClock(AtomicU64);
    impl Clock for AdvancingClock {
        fn now_ms(&self) -> u64 {
            self.0.fetch_add(25, Ordering::SeqCst)
        }
    }
    for margin in [0, 1] {
        let root = tempfile::tempdir()?;
        let clock = TestClock::new();
        let vault = Vault::create_with_clock(root.path().join("vault"), "pw", clock.clone())?;
        vault.set_retention_policy(RetentionPolicy {
            version_max_age_ms: 1_000_000,
            trash_max_age_ms: 1_000_000,
            grace_ms: 100,
            local_drop_margin_ms: margin,
            store_gc_delay_ms: 10,
            ..Default::default()
        })?;
        vault.write_file("history", b"old")?;
        let old = vault.head("history")?.version;
        vault.write_file("history", b"new")?;
        vault.flush_pending_records()?;
        let own = vault.device_id()?;
        let seq = vault
            .local_frontier()?
            .into_iter()
            .find(|tip| tip.device == own)
            .ok_or_else(|| Error::Corrupted("Missing test frontier".into()))?
            .seq;
        vault.mark_published(seq)?;
        let id = proposal(&vault, old)?;
        vault.flush_pending_records()?;
        let cut = vault.local_frontier()?;
        // The confirming anchor starts grace; its successor selects.
        install_test_anchor(&vault, &cut, BASE_EPOCH_MS)?;
        assert_eq!(vault.retirement_finalization_targets(&id)?, None);
        vault.set_clock(Arc::new(AdvancingClock(AtomicU64::new(
            BASE_EPOCH_MS + 100,
        ))))?;
        install_test_anchor(&vault, &cut, BASE_EPOCH_MS + 100)?;
        let admitted = {
            let inner = vault.lock_inner()?;
            let tx = inner.db.read()?;
            let head = crate::core::storage::anchor_archive::head(&tx)?
                .ok_or_else(|| Error::Corrupted("Missing test anchor".into()))?;
            let admitted = crate::core::storage::anchor_archive::admitted_epoch_ms(
                &tx,
                head.proof.candidate.hash()?,
            )?;
            assert!(admitted > BASE_EPOCH_MS + 100);
            let selected = crate::core::index::finality::retention::retired(&tx, &old)?
                .ok_or_else(|| Error::Corrupted("Missing test retirement".into()))?;
            assert_eq!(selected.local_drop_epoch_ms, admitted + margin);
            assert_eq!(selected.store_gc_epoch_ms, admitted + margin + 10);
            assert_eq!(tx.retired(&old)?, Some(selected));
            let row = crate::core::storage::entry_store::location(&tx, &old)?
                .ok_or_else(|| Error::Corrupted("Missing version location".into()))?;
            assert!(row.shared_references_held);
            assert_eq!(row.shared_release_next_ordinal, None);
            admitted
        };
        vault.close()?;
        let vault = Vault::open_with_clock(root.path().join("vault"), "pw", clock.clone())?;
        {
            let inner = vault.lock_inner()?;
            let tx = inner.db.write()?;
            assert!(crate::core::storage::anchor_events::conflict_check_pending(
                &tx
            )?);
            crate::core::storage::retirement_work::refresh_target(
                &tx,
                inner.device_id,
                old,
                u64::MAX,
            )?;
            let row = crate::core::storage::entry_store::location(&tx, &old)?
                .ok_or_else(|| Error::Corrupted("Missing version location".into()))?;
            assert!(row.shared_references_held);
        }
        // The proof is synthetic; explicitly complete the conflict check before
        // exercising the post-admission deadline in this internal fixture.
        assert!(!vault.check_all_historical_finality_conflicts()?);
        {
            let inner = vault.lock_inner()?;
            let tx = inner.db.write()?;
            crate::core::storage::anchor_events::mark_conflict_check_complete(&tx)?;
            tx.commit()?;
        }
        vault.set_clock(clock.clone())?;
        if margin > 0 {
            clock.set(admitted + margin - 1 - BASE_EPOCH_MS);
            let inner = vault.lock_inner()?;
            let tx = inner.db.write()?;
            inner.stage_retired_versions(&tx)?;
            let row = crate::core::storage::entry_store::location(&tx, &old)?
                .ok_or_else(|| Error::Corrupted("Missing version location".into()))?;
            assert!(row.shared_references_held);
            tx.commit()?;
        }
        clock.set(admitted + margin - BASE_EPOCH_MS);
        let inner = vault.lock_inner()?;
        let tx = inner.db.write()?;
        inner.stage_retired_versions(&tx)?;
        let row = crate::core::storage::entry_store::location(&tx, &old)?
            .ok_or_else(|| Error::Corrupted("Missing version location".into()))?;
        assert!(!row.shared_references_held);
        tx.commit()?;
    }
    Ok(())
}

#[test]
fn anchor_cut_classifies_packs_as_dead_live_or_unclassifiable() -> Result<()> {
    use crate::core::index::PackId;
    use crate::core::index::finality::AnchorCandidate;
    use crate::core::index::retirement_finalization::{PackClass, classify_packs};
    let root = tempfile::tempdir()?;
    let clock = TestClock::new();
    let vault = Vault::create_with_clock(root.path().join("dead-packs"), "pw", clock.clone())?;
    set_policy(&vault)?;
    let pack = |units: &[[u8; 32]]| -> Result<(PreparedRemotePack, PackId)> {
        for hash in units {
            let bytes = vault.get_cached_ciphertext(hash)?.ok_or(Error::Aborted)?;
            vault.append_remote_pack_unit(*hash, &bytes)?;
        }
        let prepared = vault.flush_repair_pack()?.ok_or(Error::Aborted)?;
        let id = prepared.prepared.pack_id;
        Ok((prepared, id))
    };
    let publish = |prepared: &PreparedRemotePack| -> Result<()> {
        vault.publish_pack_slot(prepared.prepared, vec![prepared.locator.clone()])?;
        vault.flush_pending_records()?;
        Ok(())
    };
    vault.write_file("history", b"old body that will be retired")?;
    let old = vault.head("history")?.version;
    let old_unit = vault.content_units("history")?[0];
    vault.write_file("history", b"new body that stays current")?;
    let new_unit = vault.content_units("history")?[0];
    vault.flush_pending_records()?;
    let (dead_pack, dead) = pack(&[old_unit])?;
    publish(&dead_pack)?;
    let (mixed_pack, mixed) = pack(&[old_unit, new_unit])?;
    publish(&mixed_pack)?;
    let (unpublished_pack, unpublished) = pack(&[new_unit])?;
    proposal(&vault, old)?;
    vault.flush_pending_records()?;
    let cut = vault.local_frontier()?;
    let base = clock.now_ms();
    let candidate = |finalized_epoch_ms: u64| -> Result<AnchorCandidate> {
        let inner = vault.lock_inner()?;
        let tx = inner.db.read()?;
        let identity = tx.identity()?;
        let (previous_anchor, height) = next_anchor_position(&tx)?;
        Ok(AnchorCandidate {
            vault_id: identity.vault_id,
            previous_anchor,
            height,
            checkpoint: crate::core::index::ObjectName::Checkpoint {
                publisher: identity.trust_anchor.genesis_device,
                publication_seq: 1,
                hash: [3; 32],
                len: 4,
            },
            frontier: cut.clone(),
            authority_tips: Vec::new(),
            configuration_digest: [7; 32],
            finalized_epoch_ms,
            compacted_versions: Vec::new(),
            head_bitmap_pages: Default::default(),
            retired_bitmap_pages: Default::default(),
            released_bitmap_pages: Default::default(),
            compacted_packs: Vec::new(),
            plans: Vec::new(),
            upgrade_to_format: 0,
            listed: Default::default(),
        }
        .relative_to(&crate::core::storage::anchor_archive::cut_for_anchor(
            &tx,
            previous_anchor,
        )?)?)
    };
    let classify = |finalized_epoch_ms: u64, packs: &[PackId]| -> Result<_> {
        let candidate = candidate(finalized_epoch_ms)?;
        let inner = vault.lock_inner()?;
        classify_packs(&inner.db.read()?, &candidate, packs, None)
    };
    // Before an anchor confirms the proposal, no finalization time selects it.
    assert_eq!(
        classify(u64::MAX, &[dead, mixed])?,
        vec![(dead, PackClass::Live), (mixed, PackClass::Live)]
    );
    confirm_in_archive(&vault, &cut, base)?;
    // Before the grace deadline the retired version is still retained.
    assert_eq!(
        classify(base + 99, &[dead, mixed])?,
        vec![(dead, PackClass::Live), (mixed, PackClass::Live)]
    );
    // A finalized retirement leaves a pack of that version dead; a pack that
    // also holds a unit of the current version stays live.
    assert_eq!(
        classify(base + 100, &[dead, mixed])?,
        vec![(dead, PackClass::Dead), (mixed, PackClass::Live)]
    );
    // A pack without a publication is refused.
    assert!(matches!(
        classify(base + 100, &[unpublished]),
        Err(Error::InvalidConfig(_))
    ));
    // So is one published after the cut.
    publish(&unpublished_pack)?;
    assert!(matches!(
        classify(base + 100, &[unpublished]),
        Err(Error::InvalidConfig(_))
    ));
    // A version outside the cut that references the unit makes it unclassifiable.
    vault.restore_version(&old)?;
    assert_eq!(vault.content_units("history")?, vec![old_unit]);
    assert_eq!(
        classify(base + 100, &[dead, mixed])?,
        vec![(dead, PackClass::Unclassifiable), (mixed, PackClass::Live)]
    );
    Ok(())
}

/// A vault with a retired `history` version whose only pack is published and
/// proposed for retirement, and a candidate whose cut holds all of it.
struct DeadPackFixture {
    dead: crate::core::index::PackId,
    old: VersionId,
    cut: Vec<crate::core::index::SegmentRef>,
}

fn dead_pack_fixture(vault: &Vault) -> Result<DeadPackFixture> {
    set_policy(vault)?;
    vault.write_file("history", b"old body that will be retired")?;
    let old = vault.head("history")?.version;
    let old_unit = vault.content_units("history")?[0];
    vault.write_file("history", b"new body that stays current")?;
    vault.flush_pending_records()?;
    let own = vault.device_id()?;
    let seq = vault
        .local_frontier()?
        .into_iter()
        .find(|tip| tip.device == own)
        .ok_or_else(|| Error::Corrupted("Missing test frontier".into()))?
        .seq;
    vault.mark_published(seq)?;
    let bytes = vault
        .get_cached_ciphertext(&old_unit)?
        .ok_or(Error::Aborted)?;
    vault.append_remote_pack_unit(old_unit, &bytes)?;
    let prepared = vault.flush_repair_pack()?.ok_or(Error::Aborted)?;
    vault.publish_pack_slot(prepared.prepared, vec![prepared.locator.clone()])?;
    vault.flush_pending_records()?;
    proposal(vault, old)?;
    vault.flush_pending_records()?;
    Ok(DeadPackFixture {
        dead: prepared.prepared.pack_id,
        old,
        cut: vault.local_frontier()?,
    })
}

fn classify_at(
    vault: &Vault,
    fixture: &DeadPackFixture,
    finalized_epoch_ms: u64,
) -> Result<crate::core::index::retirement_finalization::PackClass> {
    use crate::core::index::finality::AnchorCandidate;
    let inner = vault.lock_inner()?;
    let tx = inner.db.read()?;
    let identity = tx.identity()?;
    let (previous_anchor, height) = next_anchor_position(&tx)?;
    let candidate = AnchorCandidate {
        vault_id: identity.vault_id,
        previous_anchor,
        height,
        checkpoint: crate::core::index::ObjectName::Checkpoint {
            publisher: identity.trust_anchor.genesis_device,
            publication_seq: 1,
            hash: [3; 32],
            len: 4,
        },
        frontier: fixture.cut.clone(),
        authority_tips: Vec::new(),
        configuration_digest: [7; 32],
        finalized_epoch_ms,
        compacted_versions: Vec::new(),
        head_bitmap_pages: Default::default(),
        retired_bitmap_pages: Default::default(),
        released_bitmap_pages: Default::default(),
        compacted_packs: Vec::new(),
        plans: Vec::new(),
        upgrade_to_format: 0,
        listed: Default::default(),
    }
    .relative_to(&crate::core::storage::anchor_archive::cut_for_anchor(
        &tx,
        previous_anchor,
    )?)?;
    let classes = crate::core::index::retirement_finalization::classify_packs(
        &tx,
        &candidate,
        &[fixture.dead],
        None,
    )?;
    Ok(classes[0].1)
}

#[test]
fn a_device_that_is_not_full_keeps_a_pack_live_after_its_time_deadline_dropped_the_rows()
-> Result<()> {
    use crate::core::index::retirement_finalization::PackClass;
    let root = tempfile::tempdir()?;
    let clock = TestClock::new();
    let source = Vault::create_with_clock(root.path().join("source"), "pw", clock.clone())?;
    let peer = enroll(&source, &root.path().join("peer"), clock.clone())?;
    import_all(&source, &peer)?;
    let fixture = dead_pack_fixture(&peer)?;
    // Far past every deadline of the retirement, without any anchor.
    clock.set(100_000_000);
    {
        let inner = peer.lock_inner()?;
        let tx = inner.db.write()?;
        crate::core::storage::anchor_events::mark_conflict_check_complete(&tx)?;
        inner.stage_retired_versions(&tx)?;
        let row = crate::core::storage::entry_store::location(&tx, &fixture.old)?
            .ok_or_else(|| Error::Corrupted("Missing version location".into()))?;
        assert!(!row.shared_references_held);
        tx.commit()?;
    }
    // Without a confirming anchor no finalization time lets the pack go.
    assert_eq!(classify_at(&peer, &fixture, u64::MAX)?, PackClass::Live);
    confirm_in_archive(&peer, &fixture.cut, BASE_EPOCH_MS)?;
    // Not finalized at this cut: the version is retained, its pack is live.
    assert_eq!(
        classify_at(&peer, &fixture, BASE_EPOCH_MS + 99)?,
        PackClass::Live
    );
    assert_eq!(
        classify_at(&peer, &fixture, BASE_EPOCH_MS + 100)?,
        PackClass::Dead
    );
    Ok(())
}

#[test]
fn a_pack_stays_live_while_a_reference_reset_has_cleared_the_rows_of_a_retained_version()
-> Result<()> {
    use crate::core::index::retirement_finalization::PackClass;
    use crate::core::storage::checkpoint_reset::{FLAGS, Progress, step};
    use crate::core::storage::pack_usage;
    let root = tempfile::tempdir()?;
    let clock = TestClock::new();
    let vault = Vault::create_with_clock(root.path().join("vault"), "pw", clock.clone())?;
    let fixture = dead_pack_fixture(&vault)?;
    {
        let inner = vault.lock_inner()?;
        let store = crate::core::StoreId([7; 16]);
        let summary = pack_usage::Summary {
            anchor: [3; 32],
            pack_bytes: 0,
            reclaimable_bytes: 0,
            planned: false,
        };
        let usage = inner.db.write()?;
        pack_usage::replace(
            &usage,
            store,
            &summary,
            &Default::default(),
            &Default::default(),
        )?;
        usage.commit()?;
        let mut progress = Progress::fresh(&inner.db.write()?)?;
        for round in 0..4096 {
            let tx = inner.db.write()?;
            step(&tx, &mut progress, 1, 64 * 1024)?;
            tx.commit()?;
            if progress.0.phase == FLAGS {
                break;
            }
            assert!(round < 4095);
        }
        assert!(
            crate::core::storage::reference_store::occurrence_page(
                &inner.db.read()?,
                &[],
                None,
                1,
            )?
            .is_empty()
        );
        assert_eq!(
            pack_usage::summary(&inner.db.read()?, store)?,
            Some(summary)
        );
    }
    assert_eq!(classify_at(&vault, &fixture, u64::MAX)?, PackClass::Live);
    confirm_in_archive(&vault, &fixture.cut, BASE_EPOCH_MS)?;
    assert_eq!(
        classify_at(&vault, &fixture, BASE_EPOCH_MS + 99)?,
        PackClass::Live
    );
    assert_eq!(
        classify_at(&vault, &fixture, BASE_EPOCH_MS + 100)?,
        PackClass::Dead
    );
    Ok(())
}

fn pack_units(vault: &Vault, units: &[[u8; 32]]) -> Result<crate::core::index::PackId> {
    for hash in units {
        let bytes = vault.get_cached_ciphertext(hash)?.ok_or(Error::Aborted)?;
        vault.append_remote_pack_unit(*hash, &bytes)?;
    }
    let prepared = vault.flush_remote_pack(true)?.ok_or(Error::Aborted)?;
    vault.publish_pack_slot(prepared.prepared, vec![prepared.locator.clone()])?;
    vault.flush_pending_records()?;
    Ok(prepared.prepared.pack_id)
}

/// A device that holds no copy of a version whose only pack an admitted anchor
/// let go, and that has no store to ask, reads it as unavailable: the index
/// expires the version, but nothing confirms that the pack is gone. It reads
/// again once its author publishes a locator into a pack the anchor keeps.
#[test]
fn a_version_whose_only_pack_an_anchor_let_go_is_unavailable_until_a_new_locator() -> Result<()> {
    let root = tempfile::tempdir()?;
    let clock = TestClock::new();
    let vault = Vault::create_with_clock(root.path().join("vault"), "pw", clock.clone())?;
    vault.write_file("revived", b"content that a racing writer relied on")?;
    let version = vault.head("revived")?.version;
    let units = vault.content_units("revived")?;
    vault.flush_pending_records()?;
    let pack = pack_units(&vault, &units)?;
    assert_eq!(
        vault.read_file("revived")?,
        b"content that a racing writer relied on"
    );
    let pending = PendingDevice::new("partial-reader")?;
    let enrollment = vault.enroll_device(&pending.request()?)?;
    let reader_path = root.path().join("reader");
    let reader = pending.complete(&reader_path, "pw", &enrollment, Default::default())?;
    reader.set_clock(clock.clone())?;
    reader.set_role(crate::core::index::Role::Partial)?;
    vault.flush_pending_records()?;
    for (_, bytes) in vault.export_segments_since(&[])? {
        reader.import_segment(&bytes)?;
    }
    let cut = vault.local_frontier()?;
    install_test_anchor_letting_go(
        &vault,
        &cut,
        clock.now_ms(),
        vec![crate::core::index::ObjectName::pack_slot(pack)],
    )?;
    install_test_anchor_letting_go(
        &reader,
        &cut,
        clock.now_ms(),
        vec![crate::core::index::ObjectName::pack_slot(pack)],
    )?;
    // FORMAT.md §5.4: a physically present copy stays readable when released.
    // The reader holds none and can ask no store, so it cannot report expiry.
    assert_eq!(
        vault.read_file("revived")?,
        b"content that a racing writer relied on"
    );
    assert!(matches!(
        reader.read_file("revived"),
        Err(Error::ContentUnavailable)
    ));
    assert!(matches!(
        reader.read_version_to_writer(&version, Vec::new()),
        Err(Error::ContentUnavailable)
    ));
    assert!(matches!(
        reader.read_range("revived", 0, 4),
        Err(Error::ContentUnavailable)
    ));
    reader.close()?;
    let reader = Vault::open_with_clock(&reader_path, "pw", clock.clone())?;
    assert!(matches!(
        reader.read_file("revived"),
        Err(Error::ContentUnavailable)
    ));
    // Its author publishes a locator into a new pack.
    pack_units(&vault, &units)?;
    let reader_frontier: Vec<_> = reader
        .local_frontier()?
        .into_iter()
        .map(|entry| (entry.device, entry.seq))
        .collect();
    for (_, bytes) in vault.export_segments_since(&reader_frontier)? {
        reader.import_segment(&bytes)?;
    }
    reader.add_content_source(vault.cached_ciphertext_source()?)?;
    assert_eq!(
        reader.read_file("revived")?,
        b"content that a racing writer relied on"
    );
    assert_eq!(
        vault.read_file("revived")?,
        b"content that a racing writer relied on"
    );
    Ok(())
}

#[cfg(feature = "sync")]
mod freeze_review_read {
    use super::*;
    use crate::core::index::ObjectName;
    use crate::core::storage::{StoreConfig, StoreLocation, VolumeConfig};
    use crate::sync::{DirectoryObjectStore, ObjectStore, register_store_content_source};
    use std::io::Read;
    use std::path::{Path, PathBuf};

    type TestResult = std::result::Result<(), Box<dyn std::error::Error>>;
    const BODY: &[u8] = b"content whose every pack an anchor let go";

    /// A reader without a copy of `path`, whose two packs an admitted anchor
    /// let go, and those packs with their bytes.
    struct Released {
        root: tempfile::TempDir,
        reader: Vault,
        packs: Vec<(ObjectName, Vec<u8>)>,
    }

    impl Released {
        fn new() -> Result<Self> {
            Self::with(|_, _| Ok(()))
        }

        /// `prepare` configures the reader before the anchors: a device commits
        /// nothing on top of a synthetic anchor.
        fn with(prepare: impl FnOnce(&Vault, &Path) -> Result<()>) -> Result<Self> {
            let root = tempfile::tempdir()?;
            let clock = TestClock::new();
            let writer = Vault::create_with_clock(root.path().join("writer"), "pw", clock.clone())?;
            // A partial writer keeps its packs in staging until a store has them.
            writer.set_role(Role::Partial)?;
            writer.write_file("path", BODY)?;
            let units = writer.content_units("path")?;
            writer.flush_pending_records()?;
            let pending = PendingDevice::new("released-reader")?.with_role(Role::Partial);
            let bundle = writer.enroll_device(&pending.request()?)?;
            let reader = pending.complete(
                root.path().join("reader"),
                "pw",
                &bundle,
                Default::default(),
            )?;
            reader.set_clock(clock.clone())?;
            prepare(&reader, root.path())?;
            writer.flush_pending_records()?;
            let mut packs = Vec::new();
            // The writer packs a unit again only once its pack is let go.
            for _ in 0..2 {
                let pack = pack_units(&writer, &units)?;
                let mut bytes = Vec::new();
                crate::core::vault::remote_packs::open_staged_spool(
                    &root.path().join("writer"),
                    pack,
                )?
                .read_to_end(&mut bytes)?;
                let pack = ObjectName::pack_slot(pack);
                import_all(&writer, &reader)?;
                let cut = writer.local_frontier()?;
                for vault in [&writer, &reader] {
                    install_test_anchor_letting_go(vault, &cut, clock.now_ms(), vec![pack])?;
                }
                packs.push((pack, bytes));
            }
            Ok(Self {
                root,
                reader,
                packs,
            })
        }

        fn path(&self, id: StoreId) -> PathBuf {
            self.root.path().join(format!("store-{}", id.0[0]))
        }

        /// A directory store with its identity marker, not yet known to the reader.
        fn store(
            &self,
            id: StoreId,
        ) -> std::result::Result<Arc<DirectoryObjectStore>, Box<dyn std::error::Error>> {
            std::fs::create_dir(self.path(id))?;
            let store = DirectoryObjectStore::open(self.path(id), Default::default())?;
            store.put(&ObjectName::Store(id), &mut std::io::empty())?;
            Ok(Arc::new(store))
        }

        fn configure(&self, id: StoreId) -> Result<()> {
            let path = self.path(id);
            self.reader.add_store(StoreConfig::new(
                id,
                StoreLocation::Directory {
                    path,
                    cloud_folder: false,
                },
            ))
        }

        /// A configured store connected as a content source.
        fn connected(
            &self,
            id: StoreId,
        ) -> std::result::Result<Arc<DirectoryObjectStore>, Box<dyn std::error::Error>> {
            let store = self.store(id)?;
            self.configure(id)?;
            register_store_content_source(&self.reader, store.clone())?;
            Ok(store)
        }

        fn verdict(&self) -> Result<&'static str> {
            // Which version is shown and whether the index expires it do not
            // depend on any store.
            let units = self.reader.content_units("path")?;
            for unit in &units {
                let inner = self.reader.lock_inner()?;
                assert!(crate::core::storage::anchor_locks::content_expired(
                    &inner.db.read()?,
                    &[crate::core::index::UnitRef {
                        id: *unit,
                        plain_len: 0,
                    }],
                )?);
            }
            match self.reader.read_file("path") {
                Ok(bytes) => {
                    assert_eq!(bytes, BODY);
                    Ok("readable")
                }
                Err(Error::ContentExpired) => Ok("expired"),
                Err(Error::ContentUnavailable) => Ok("unavailable"),
                Err(Error::Corrupted(_)) => Ok("corrupted"),
                Err(error) => Err(error),
            }
        }
    }

    const FIRST: StoreId = StoreId([1; 16]);
    const SECOND: StoreId = StoreId([2; 16]);

    fn object_path(root: &Path, name: ObjectName) -> PathBuf {
        root.join(
            crate::core::index::store_layout::StoreLayout::default()
                .path_of(&name.to_string())
                .unwrap_or_default(),
        )
    }

    #[test]
    fn freeze_review_read_without_a_content_source_is_unavailable() -> TestResult {
        let fixture = Released::new()?;
        assert_eq!(fixture.verdict()?, "unavailable");
        let store = fixture.store(FIRST)?;
        fixture.configure(FIRST)?;
        assert_eq!(fixture.verdict()?, "unavailable");
        register_store_content_source(&fixture.reader, store.clone())?;
        assert_eq!(fixture.verdict()?, "expired");
        store.cancel_pending();
        assert_eq!(fixture.verdict()?, "unavailable");
        Ok(())
    }

    #[test]
    fn freeze_review_read_needs_every_store_to_confirm() -> TestResult {
        let fixture = Released::new()?;
        fixture.connected(FIRST)?;
        assert_eq!(fixture.verdict()?, "expired");
        // The second store is configured, but not connected.
        let second = fixture.store(SECOND)?;
        fixture.configure(SECOND)?;
        assert_eq!(fixture.verdict()?, "unavailable");
        register_store_content_source(&fixture.reader, second)?;
        assert_eq!(fixture.verdict()?, "expired");
        // Its disk goes away: every name is missing, the marker too.
        let offline = fixture.root.path().join("offline");
        std::fs::rename(fixture.path(SECOND), &offline)?;
        assert_eq!(fixture.verdict()?, "unavailable");
        std::fs::rename(&offline, fixture.path(SECOND))?;
        assert_eq!(fixture.verdict()?, "expired");
        Ok(())
    }

    #[test]
    fn freeze_review_read_asks_a_store_known_only_by_its_packs() -> TestResult {
        let fixture = Released::new()?;
        fixture.connected(FIRST)?;
        let second = fixture.store(SECOND)?;
        fixture
            .reader
            .mark_store_packs(&SECOND, &[fixture.packs[0].0])?;
        assert_eq!(fixture.verdict()?, "unavailable");
        register_store_content_source(&fixture.reader, second)?;
        assert_eq!(fixture.verdict()?, "expired");
        Ok(())
    }

    #[test]
    fn freeze_review_read_of_a_store_without_its_marker_is_unavailable() -> TestResult {
        let fixture = Released::new()?;
        let store = fixture.connected(FIRST)?;
        assert_eq!(fixture.verdict()?, "expired");
        store.delete(&ObjectName::Store(FIRST))?;
        assert_eq!(fixture.verdict()?, "unavailable");
        // Another store's marker does not speak for the configured one.
        store.put(&ObjectName::Store(SECOND), &mut std::io::empty())?;
        assert_eq!(fixture.verdict()?, "unavailable");
        Ok(())
    }

    #[test]
    fn freeze_review_read_returns_a_released_copy_that_is_present() -> TestResult {
        let fixture = Released::new()?;
        let store = fixture.connected(FIRST)?;
        fixture.store(SECOND)?;
        fixture.configure(SECOND)?;
        let (pack, bytes) = &fixture.packs[1];
        store.put(pack, &mut bytes.as_slice())?;
        assert_eq!(fixture.verdict()?, "readable");
        Ok(())
    }

    /// A copy that exists is not absent, whatever is wrong with it.
    #[test]
    fn freeze_review_read_of_a_damaged_copy_is_not_expired() -> TestResult {
        let fixture = Released::new()?;
        fixture.connected(FIRST)?;
        let (pack, bytes) = &fixture.packs[0];
        let path = object_path(&fixture.path(FIRST), *pack);
        std::fs::create_dir_all(path.parent().ok_or("a pack has a parent")?)?;
        std::fs::write(&path, &bytes[1..])?;
        assert_eq!(fixture.verdict()?, "unavailable", "wrong length");
        std::fs::write(&path, vec![0; bytes.len()])?;
        assert_eq!(fixture.verdict()?, "unavailable", "right length");
        std::fs::remove_file(&path)?;
        assert_eq!(fixture.verdict()?, "expired", "absent");
        std::fs::create_dir(&path)?;
        assert_ne!(fixture.verdict()?, "expired", "directory");
        Ok(())
    }

    #[test]
    fn freeze_review_read_needs_every_volume_online() -> TestResult {
        let disks = |root: &Path| -> Vec<PathBuf> {
            (0..4).map(|n| root.join(format!("disk-{n}"))).collect()
        };
        let mut group = None;
        let fixture = Released::with(|reader, root| {
            let disks = disks(&root.canonicalize()?);
            for disk in &disks {
                std::fs::create_dir(disk)?;
            }
            // The first two are a volume group store, the others local storage.
            let volumes = disks[..2].iter().cloned().map(VolumeConfig::new).collect();
            group = Some(
                crate::sync::volumes::add_volume_store(
                    reader,
                    volumes,
                    2,
                    crate::core::ObjectNameEncoding::CURRENT,
                )
                .map_err(|error| Error::Other(error.to_string()))?,
            );
            reader.configure_full_storage(&disks[2..], 2)
        })?;
        let root = fixture.root.path().canonicalize()?;
        let disks = disks(&root);
        let group = group.ok_or("the volume group is configured")?;
        register_store_content_source(
            &fixture.reader,
            crate::sync::open_store_for_vault(&fixture.reader, &group.location)?,
        )?;
        assert_eq!(fixture.verdict()?, "expired");
        for disk in &disks {
            let offline = root.join("offline");
            std::fs::rename(disk, &offline)?;
            // An unmounted disk may leave its empty mount point behind.
            std::fs::create_dir(disk)?;
            assert_eq!(fixture.verdict()?, "unavailable", "{}", disk.display());
            std::fs::remove_dir(disk)?;
            std::fs::rename(&offline, disk)?;
            assert_eq!(fixture.verdict()?, "expired");
        }
        Ok(())
    }

    /// A device whose only store is its own full storage has no one else to
    /// ask: its disks, all online and without the packs, are the whole answer.
    #[test]
    fn freeze_review_read_of_a_device_with_only_its_own_storage_is_expired() -> TestResult {
        let disks = |root: &Path| -> Vec<PathBuf> {
            (0..2).map(|n| root.join(format!("own-{n}"))).collect()
        };
        let fixture = Released::with(|reader, root| {
            let disks = disks(&root.canonicalize()?);
            for disk in &disks {
                std::fs::create_dir(disk)?;
            }
            reader.configure_full_storage(&disks, 2)
        })?;
        assert_eq!(fixture.verdict()?, "expired");
        let root = fixture.root.path().canonicalize()?;
        let disk = &disks(&root)[0];
        let offline = root.join("offline");
        std::fs::rename(disk, &offline)?;
        std::fs::create_dir(disk)?;
        assert_eq!(fixture.verdict()?, "unavailable");
        Ok(())
    }

    // What a device shows and derives must not depend on the physical state of
    // its stores and disks (FORMAT.md sections 7.1 and 7.6).

    const EXPIRED_BODY: &[u8] = b"only version of the file whose pack is let go";
    const PHYSICAL_PATHS: [&str; 4] = ["conflict", "expired", "history", "plain"];

    #[derive(Debug, PartialEq)]
    struct Shown {
        head: String,
        current: VersionId,
        listed_size: u64,
        read: std::result::Result<Vec<u8>, String>,
    }

    #[derive(Debug, PartialEq)]
    struct Observed {
        listing: Vec<(String, u64)>,
        files: Vec<(&'static str, Shown)>,
        /// The next candidate, its checkpoint name replaced: every build takes
        /// a new publication sequence.
        candidate: Vec<u8>,
        /// The five `PageList`s of that candidate and every page they name.
        page_lists: String,
        pages: Vec<(ObjectName, Vec<u8>)>,
        manifest: String,
    }

    /// One history on two devices: `a` keeps its packs in full storage on two
    /// disks of its own, `b` reads the same packs from a directory store.
    struct Physical {
        root: tempfile::TempDir,
        clock: Arc<TestClock>,
        a: Vault,
        b: Vault,
        expired_units: Vec<[u8; 32]>,
        /// The bytes of the packs the anchor let go.
        released: Vec<(ObjectName, Vec<u8>)>,
        store: PathBuf,
    }

    fn files_under(directory: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
        for entry in std::fs::read_dir(directory)? {
            let path = entry?.path();
            if path.is_dir() {
                files_under(&path, out)?;
            } else {
                out.push(path);
            }
        }
        Ok(())
    }

    /// Copy the tree at `from` into the new directory `to`, creating the
    /// entries of every directory one by one in name order or its reverse.
    fn copy_tree(from: &Path, to: &Path, reverse: bool) -> Result<()> {
        std::fs::create_dir(to)?;
        std::fs::set_permissions(to, std::fs::metadata(from)?.permissions())?;
        let mut names = std::fs::read_dir(from)?
            .map(|entry| entry.map(|entry| entry.file_name()))
            .collect::<std::io::Result<Vec<_>>>()?;
        names.sort();
        if reverse {
            names.reverse();
        }
        for name in names {
            let (source, target) = (from.join(&name), to.join(&name));
            if source.is_dir() {
                copy_tree(&source, &target, reverse)?;
            } else {
                std::fs::copy(source, target)?;
            }
        }
        Ok(())
    }

    struct Derived {
        publication: crate::core::vault::CheckpointPublicationReservation,
        claim: crate::core::vault::checkpoint_publication::PreparedCheckpointManifest,
        manifest: crate::core::index::checkpoint_manifest::Manifest,
        candidate: crate::core::index::finality::AnchorCandidate,
    }

    /// Import into `peer` the checkpoint that `owner` built.
    fn import_checkpoint(peer: &Vault, owner: &Vault, built: &Derived) -> Result<()> {
        import_claim(peer, owner, built.publication, &built.claim)
    }

    fn import_claim(
        peer: &Vault,
        owner: &Vault,
        publication: crate::core::vault::CheckpointPublicationReservation,
        claim: &crate::core::vault::checkpoint_publication::PreparedCheckpointManifest,
    ) -> Result<()> {
        peer.start_checkpoint_import(claim.name(), claim.bytes(), Default::default())?;
        for _ in 0..4096 {
            let progress = peer.checkpoint_import_step(
                claim.name(),
                &mut |name| owner.prepared_checkpoint_data(publication, *name).map(Some),
                &mut |device, seq| {
                    owner
                        .segment(&device, seq)
                        .map(|value| value.map(|(_, bytes)| bytes))
                },
            )?;
            if progress.verified {
                return Ok(());
            }
        }
        Err(Error::Aborted)
    }

    /// Build the next checkpoint on `vault` and the candidate that follows it.
    fn derive(vault: &Vault, time_ms: u64) -> Result<Derived> {
        let publication = vault.reserve_checkpoint_publication()?;
        let mut build = vault.start_checkpoint_input_build(publication, Default::default())?;
        let mut complete = false;
        for _ in 0..512 {
            complete = build.step()?.complete;
            if complete {
                break;
            }
        }
        assert!(complete);
        let mut root = None;
        for _ in 0..512 {
            root = build
                .build_shards_step(Default::default(), Default::default())?
                .root;
            if root.is_some() {
                break;
            }
        }
        assert!(root.is_some());
        let claim = build.prepare_manifest(Default::default())?;
        let manifest = vault
            .inspect_checkpoint_manifest_claim(claim.name(), claim.bytes(), Default::default())?
            .ok_or(Error::Aborted)?
            .manifest;

        import_claim(vault, vault, publication, &claim)?;
        let candidate = vault.compute_finality_candidate_for_test(claim.name(), time_ms)?;
        Ok(Derived {
            publication,
            claim,
            manifest,
            candidate,
        })
    }

    impl Physical {
        fn new() -> std::result::Result<Self, Box<dyn std::error::Error>> {
            let root = tempfile::tempdir()?;
            let base = root.path().canonicalize()?;
            let clock = TestClock::new();
            // A partial writer keeps its packs in staging.
            let a = Vault::create_with_clock(base.join("a"), "pw", clock.clone())?;
            a.set_role(Role::Partial)?;
            set_policy(&a)?;
            let pending = PendingDevice::new("second-device")?;
            let bundle = a.enroll_device(&pending.request()?)?;
            let b = pending.complete(base.join("b"), "pw", &bundle, Default::default())?;
            b.set_clock(clock.clone())?;

            // A write stages its units, so packing after each write gives a
            // pack that holds that version alone.
            let packed = |path: &str,
                          data: &[u8]|
             -> std::result::Result<
                (ObjectName, Vec<u8>),
                Box<dyn std::error::Error>,
            > {
                a.write_file(path, data)?;
                let units = a.content_units(path)?;
                let prepared = a.flush_remote_pack(true)?.ok_or(Error::Aborted)?;
                let held: Vec<_> = prepared.locator.units().iter().map(|unit| unit.0).collect();
                assert_eq!(held, units, "{path}");
                a.publish_pack_slot(prepared.prepared, vec![prepared.locator.clone()])?;
                a.flush_pending_records()?;
                assert!(a.flush_remote_pack(true)?.is_none(), "{path}");
                let pack = prepared.prepared.pack_id;
                let mut bytes = Vec::new();
                crate::core::vault::remote_packs::open_staged_spool(&base.join("a"), pack)?
                    .read_to_end(&mut bytes)?;
                Ok((ObjectName::pack_slot(pack), bytes))
            };

            let mut packs = vec![packed("conflict", b"common base")?];
            let retired = packed("history", b"old body that will be retired")?;
            let old = a.head("history")?.version;
            packs.push(packed("history", b"new body that stays current")?);
            packs.push(packed("plain", b"an ordinary file")?);
            let expired = packed("expired", EXPIRED_BODY)?;
            let expired_units = a.content_units("expired")?;
            import_all(&a, &b)?;
            b.write_file("conflict", b"edit of the second device")?;
            b.flush_pending_records()?;
            clock.set(10);
            packs.push(packed("conflict", b"edit of the first device")?);
            let released = vec![expired, retired];
            packs.extend(released.iter().cloned());

            let disks = [base.join("disk-0"), base.join("disk-1")];
            for disk in &disks {
                std::fs::create_dir(disk)?;
            }
            a.configure_full_storage(&disks, 2)?;
            // One call takes a bounded batch of the staged packs.
            for _ in 0..packs.len() {
                a.flush_full_storage()?;
            }
            for disk in &disks {
                let mut files = Vec::new();
                files_under(disk, &mut files)?;
                for (name, pack) in &packs {
                    let held = files
                        .iter()
                        .any(|file| std::fs::read(file).is_ok_and(|bytes| bytes == *pack));
                    assert!(held, "{name} on {}", disk.display());
                }
            }
            a.flush_pending_records()?;
            import_all(&a, &b)?;
            // An author's unpublished work is protected from its own purge.
            assert!(b.purge_version(&old)?.is_some());
            b.flush_pending_records()?;
            import_all(&b, &a)?;

            let store = base.join("store");
            std::fs::create_dir(&store)?;
            let objects = DirectoryObjectStore::open(&store, Default::default())?;
            objects.put(&ObjectName::Store(FIRST), &mut std::io::empty())?;
            for (name, bytes) in &packs {
                objects.put(name, &mut bytes.as_slice())?;
            }

            let cut = a.local_frontier()?;
            assert_eq!(b.local_frontier()?, cut);
            // A first anchor, signed and admitted as usual.
            let first = derive(&a, clock.now_ms())?;
            let encoded = first.candidate.canonical_bytes()?;
            a.publish_candidate_record(&first.candidate)?;
            a.flush_pending_records()?;
            import_all(&a, &b)?;
            import_checkpoint(&b, &a, &first)?;
            for name in a.finality_retention_page_names(&encoded)? {
                let page = a
                    .finality_retention_page(name)?
                    .ok_or(Error::ContentUnavailable)?;
                b.cache_finality_retention_page(name, &page)?;
            }
            let mut votes = Vec::new();
            for vault in [&a, &b] {
                let signer = vault.device_id()?;
                let vote = vault.sign_finality_candidate(&encoded)?;
                votes.push((signer, vote.format_vote(signer)?));
            }
            votes.sort_unstable_by_key(|(signer, _)| *signer);
            let proof = crate::core::index::finality::format_anchor::FormatAnchor {
                candidate: first.candidate.clone(),
                votes,
            }
            .canonical_bytes()?;
            a.flush_pending_records()?;
            b.flush_pending_records()?;
            import_all(&b, &a)?;
            import_all(&a, &b)?;
            // No plan lets the pack of a current file go, so the release is
            // written as the fences of the admitted anchor.
            let names: Vec<_> = released.iter().map(|(name, _)| *name).collect();
            for vault in [&a, &b] {
                let hash = vault.admit_finality_anchor(&proof)?;
                let inner = vault.lock_inner()?;
                let tx = inner.db.write()?;
                crate::core::storage::anchor_locks::put_fences(&tx, hash, &names)?;
                tx.commit()?;
            }
            // Past the grace of the retirement the anchor confirmed.
            clock.set(10_000);
            let fixture = Self {
                root,
                clock,
                a,
                b,
                expired_units,
                released,
                store,
            };
            fixture.connect()?;
            Ok(fixture)
        }

        fn base(&self) -> Result<PathBuf> {
            Ok(self.root.path().canonicalize()?)
        }

        fn connect(&self) -> std::result::Result<(), Box<dyn std::error::Error>> {
            self.b.add_store(StoreConfig::new(
                FIRST,
                StoreLocation::Directory {
                    path: self.store.clone(),
                    cloud_folder: false,
                },
            ))?;
            let store = DirectoryObjectStore::open(&self.store, Default::default())?;
            register_store_content_source(&self.b, Arc::new(store))?;
            Ok(())
        }

        /// Start both devices again over whatever their disks now hold.
        fn restart(self) -> std::result::Result<Self, Box<dyn std::error::Error>> {
            let base = self.base()?;
            let Self {
                root,
                clock,
                a,
                b,
                expired_units,
                released,
                store,
            } = self;
            drop((a, b));
            let a = Vault::open(base.join("a"), "pw")?;
            let b = Vault::open(base.join("b"), "pw")?;
            a.set_clock(clock.clone())?;
            b.set_clock(clock.clone())?;
            let fixture = Self {
                root,
                clock,
                a,
                b,
                expired_units,
                released,
                store,
            };
            fixture.connect()?;
            Ok(fixture)
        }

        /// Delete every file under `directory` that holds a released pack, and
        /// return how many there were.
        fn delete_released(&self, directory: &Path) -> Result<usize> {
            let mut files = Vec::new();
            files_under(directory, &mut files)?;
            let mut deleted = 0;
            for file in files {
                let bytes = std::fs::read(&file)?;
                if self.released.iter().any(|(_, pack)| *pack == bytes) {
                    std::fs::remove_file(file)?;
                    deleted += 1;
                }
            }
            Ok(deleted)
        }

        fn observe(&self, vault: &Vault) -> Result<Observed> {
            // Reads must reach the disks or the store, not an earlier read's
            // copy. `a` keeps none beside its full storage; deleting a unit
            // there would free the packs' own bytes.
            vault.evict_read_cache()?;
            if std::ptr::eq(vault, &self.b) {
                let cas = Arc::clone(&vault.lock_inner()?.cas);
                for unit in &self.expired_units {
                    cas.delete_chunk(unit)?;
                    assert!(vault.get_cached_ciphertext(unit)?.is_none());
                }
            }
            let listed = vault.list("")?;
            let listing = listed
                .iter()
                .map(|entry| (entry.path.clone(), entry.size_bytes))
                .collect::<Vec<_>>();
            let mut files = Vec::new();
            for path in PHYSICAL_PATHS {
                let head = vault.head(path)?;
                files.push((
                    path,
                    Shown {
                        head: format!("{head:?}"),
                        current: vault.current_path_version(path)?,
                        listed_size: listed
                            .iter()
                            .find(|entry| entry.path == path)
                            .ok_or(Error::Aborted)?
                            .size_bytes,
                        read: vault.read_file(path).map_err(|error| format!("{error:?}")),
                    },
                ));
            }

            let Derived {
                mut manifest,
                mut candidate,
                ..
            } = derive(vault, self.clock.now_ms())?;
            manifest.publication_seq = 1;
            let encoded = candidate.canonical_bytes()?;
            let lists = [
                &candidate.head_bitmap_pages,
                &candidate.retired_bitmap_pages,
                &candidate.released_bitmap_pages,
            ];
            let empty = [
                lists[0].top.is_none(),
                lists[1].top.is_none(),
                lists[2].top.is_none(),
                candidate.compacted_versions.is_empty(),
                candidate.compacted_packs.is_empty(),
            ];
            assert_eq!(
                empty, [false; 5],
                "head, retired, released, compacted, packs"
            );
            let page_lists = format!(
                "{lists:?} {:?} {:?}",
                candidate.compacted_versions, candidate.compacted_packs
            );
            let mut pages = Vec::new();
            for name in vault.finality_retention_page_names(&encoded)? {
                let bytes = vault
                    .finality_retention_page(name)?
                    .ok_or(Error::ContentUnavailable)?;
                pages.push((name, bytes));
            }
            candidate.checkpoint = ObjectName::Checkpoint {
                publisher: vault.device_id()?,
                publication_seq: 1,
                hash: [3; 32],
                len: 4,
            };
            Ok(Observed {
                listing,
                files,
                candidate: candidate.canonical_bytes()?,
                page_lists,
                pages,
                manifest: format!("{manifest:?}"),
            })
        }

        /// What both devices show and derive before any physical change.
        fn baseline(&self) -> Result<[Observed; 2]> {
            let observed = [self.observe(&self.a)?, self.observe(&self.b)?];
            for (vault, seen) in [&self.a, &self.b].into_iter().zip(&observed) {
                assert_eq!(vault.head("conflict")?.heads.len(), 2);
                let inner = vault.lock_inner()?;
                let units: Vec<_> = self
                    .expired_units
                    .iter()
                    .map(|unit| crate::core::index::UnitRef {
                        id: *unit,
                        plain_len: 0,
                    })
                    .collect();
                assert!(crate::core::storage::anchor_locks::content_expired(
                    &inner.db.read()?,
                    &units,
                )?);
                drop(inner);
                for (path, shown) in &seen.files {
                    assert!(shown.read.is_ok(), "{path}: {:?}", shown.read);
                }
                // Observing twice without a change gives the same answer.
                assert_eq!(&self.observe(vault)?, seen);
            }
            Ok(observed)
        }

        fn assert_unchanged(&self, before: &[Observed; 2]) -> Result<()> {
            for ((label, vault), before) in [("a", &self.a), ("b", &self.b)].into_iter().zip(before)
            {
                let after = self.observe(vault)?;
                assert_eq!(after.listing, before.listing, "{label}: listing");
                assert_eq!(after.files, before.files, "{label}: files");
                assert_eq!(after.page_lists, before.page_lists, "{label}: page lists");
                assert!(after.pages == before.pages, "{label}: pages");
                assert!(after.candidate == before.candidate, "{label}: candidate");
                assert_eq!(after.manifest, before.manifest, "{label}: manifest");
            }
            Ok(())
        }
    }

    #[test]
    fn freeze_review_physical_state_released_packs_deleted() -> TestResult {
        let fixture = Physical::new()?;
        let mut before = fixture.baseline()?;
        let base = fixture.base()?;
        assert_eq!(fixture.delete_released(&fixture.store)?, 2);
        for disk in ["disk-0", "disk-1"] {
            assert_eq!(fixture.delete_released(&base.join(disk))?, 2, "{disk}");
        }
        // Only the read of the file whose bytes are gone may differ.
        for observed in &mut before {
            for (path, shown) in &mut observed.files {
                if *path == "expired" {
                    assert_eq!(shown.read.as_deref().ok(), Some(EXPIRED_BODY));
                    shown.read = Err(format!("{:?}", Error::ContentExpired));
                }
            }
        }
        fixture.assert_unchanged(&before)?;
        fixture.restart()?.assert_unchanged(&before)?;
        Ok(())
    }

    /// The store moves to another path. A disk of full storage keeps its mount
    /// path, the only one its configuration can name, and gets a new directory.
    #[test]
    fn freeze_review_physical_state_disks_swapped() -> TestResult {
        let mut fixture = Physical::new()?;
        let before = fixture.baseline()?;
        let base = fixture.base()?;
        let moved = base.join("moved-store");
        std::fs::rename(&fixture.store, &moved)?;
        fixture.store = moved;
        for disk in ["disk-0", "disk-1"] {
            let old = base.join(format!("{disk}-old"));
            std::fs::rename(base.join(disk), &old)?;
            copy_tree(&old, &base.join(disk), false)?;
            std::fs::remove_dir_all(old)?;
        }
        let fixture = fixture.restart()?;
        fixture.assert_unchanged(&before)?;
        Ok(())
    }

    /// Every directory of the store and of both disks is created again, its
    /// entries in reverse name order.
    #[test]
    fn freeze_review_physical_state_creation_order_reversed() -> TestResult {
        let fixture = Physical::new()?;
        let before = fixture.baseline()?;
        let base = fixture.base()?;
        for directory in ["store", "disk-0", "disk-1"] {
            let old = base.join(format!("{directory}-old"));
            std::fs::rename(base.join(directory), &old)?;
            copy_tree(&old, &base.join(directory), true)?;
            std::fs::remove_dir_all(old)?;
        }
        fixture.assert_unchanged(&before)?;
        fixture.restart()?.assert_unchanged(&before)?;
        Ok(())
    }
}

/// With several heads of one file, one of them expired, the head, the listed
/// size, the shown version and the bytes read are those of one version, on two
/// devices that applied the records in different orders: one before the anchor
/// let the pack go, one after it, the locator of the expired version arriving
/// after the version itself.
#[test]
fn a_file_with_an_expired_head_is_shown_as_one_version_everywhere() -> Result<()> {
    let root = tempfile::tempdir()?;
    let clock = TestClock::new();
    let a = Vault::create_with_clock(root.path().join("a"), "pw", clock.clone())?;
    let b = enroll(&a, &root.path().join("b"), clock.clone())?;
    a.add_content_source(b.cached_ciphertext_source()?)?;
    a.write_file("path", b"common base")?;
    a.flush_pending_records()?;
    import_all(&a, &b)?;
    let readable_body = b"edit of the second device, which is the longer one";
    b.write_file("path", readable_body)?;
    b.flush_pending_records()?;
    clock.set(10);
    a.write_file("path", b"first device edit")?;
    let expired = a.head("path")?.version;
    let units = a.content_units("path")?;
    a.flush_pending_records()?;
    let pack = pack_units(&a, &units)?;
    let pack_name = crate::core::index::ObjectName::pack_slot(pack);
    // The second device lets the pack go before it applies the edit and the
    // locator of the first.
    let cut = b.local_frontier()?;
    install_test_anchor_letting_go(&b, &cut, clock.now_ms(), vec![pack_name])?;
    import_all(&a, &b)?;
    import_all(&b, &a)?;
    let cut = a.local_frontier()?;
    install_test_anchor_letting_go(&a, &cut, clock.now_ms(), vec![pack_name])?;
    for vault in [&a, &b] {
        let head = vault.head("path")?;
        assert_eq!(head.heads.len(), 2);
        assert_ne!(head.version, expired);
        assert_eq!(head.size, readable_body.len() as u64);
        assert_eq!(head.heads[0].version, head.version);
        let listed = vault
            .list("")?
            .into_iter()
            .find(|entry| entry.path == "path")
            .ok_or(Error::Aborted)?;
        assert_eq!(listed.size_bytes, head.size);
        assert_eq!(vault.current_path_version("path")?, head.version);
        assert_eq!(vault.read_file("path")?, readable_body);
    }
    Ok(())
}

/// An expired version loses to a readable one of the same path on devices
/// that applied the records in different orders; without the anchor the
/// usual order shows it.
#[test]
fn an_expired_version_loses_to_a_readable_one_whatever_the_order() -> Result<()> {
    let root = tempfile::tempdir()?;
    let clock = TestClock::new();
    let a = Vault::create_with_clock(root.path().join("a"), "pw", clock.clone())?;
    let b = enroll(&a, &root.path().join("b"), clock.clone())?;
    a.add_content_source(b.cached_ciphertext_source()?)?;
    a.write_file("path", b"common base")?;
    a.flush_pending_records()?;
    import_all(&a, &b)?;
    // Concurrent edits: the one of the first device is the later, so the
    // usual order shows it.
    b.write_file("path", b"edit of the second device")?;
    b.flush_pending_records()?;
    clock.set(10);
    a.write_file("path", b"edit of the first device")?;
    let expired = a.head("path")?.version;
    let units = a.content_units("path")?;
    a.flush_pending_records()?;
    let pack = pack_units(&a, &units)?;
    import_all(&b, &a)?;
    import_all(&a, &b)?;
    for vault in [&a, &b] {
        assert_eq!(vault.head("path")?.version, expired);
        assert_eq!(vault.read_file("path")?, b"edit of the first device");
    }
    for vault in [&a, &b] {
        let cut = vault.local_frontier()?;
        install_test_anchor_letting_go(
            vault,
            &cut,
            clock.now_ms(),
            vec![crate::core::index::ObjectName::pack_slot(pack)],
        )?;
    }
    for vault in [&a, &b] {
        assert_ne!(vault.head("path")?.version, expired);
        assert_eq!(vault.read_file("path")?, b"edit of the second device");
    }
    Ok(())
}

#[test]
fn replay_retirement_pages_preserve_every_live_unit_and_rollback() -> Result<()> {
    let root = tempfile::tempdir()?;
    let vault = Vault::create(root.path(), "pw")?;
    for i in 0..257_u32 {
        vault.write_file(&format!("replay-{i}"), &i.to_be_bytes())?;
    }
    vault.flush_pending_records()?;
    {
        let inner = vault.lock_inner()?;
        let tx = inner.db.write()?;
        let versions = tx.all_versions()?;
        assert_eq!(versions.len(), 257);
        let expected: HashSet<_> = versions
            .iter()
            .filter_map(|(_, v)| v.record.content())
            .flat_map(|body| body.units.iter().map(|u| u.id))
            .collect();
        assert_eq!(expected.len(), 257);
        inner.stage_retired_versions_with_protected(&tx, &BTreeSet::new(), None)?;
        assert_eq!(inner.stage_retired_versions(&tx)?, expected);
        tx.clear(Table::Entries)?;
        assert_eq!(tx.row_count(Table::Entries)?, 0);
        // Drop the uncommitted replay and check all originals are still usable.
    }
    for i in 0..257_u32 {
        assert_eq!(vault.read_file(&format!("replay-{i}"))?, i.to_be_bytes());
    }
    Ok(())
}
