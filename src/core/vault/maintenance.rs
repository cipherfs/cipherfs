//! Shared retirement, local reference rebuilding and store GC metadata.

use super::*;
use crate::core::index::{
    ObjectName, RetentionPolicy, RetireReason, RetirementId, SegmentRef, StoreId, retirement as r,
};
use crate::core::storage::maintenance::rebuild_and_collect;
pub use crate::core::storage::reference_repair::ReferenceRepairProgress;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashSet};

#[cfg(test)]
#[cfg(feature = "work-metrics")]
mod candidate_tests;
#[cfg(test)]
mod contract_tests;
#[cfg(test)]
#[cfg(feature = "work-metrics")]
mod incremental_tests;
#[cfg(test)]
#[cfg(feature = "work-metrics")]
mod policy_tests;
#[cfg(test)]
#[cfg(feature = "work-metrics")]
mod rejection_tests;

#[cfg(test)]
mod reference_repair_tests {
    use super::*;
    fn db_error(error: impl std::fmt::Display) -> Error {
        Error::database(error.to_string())
    }

    fn corrupt_reference_count(inner: &VaultInner, hash: &[u8; 32]) -> Result<()> {
        use crate::core::storage::unit_index;
        use crate::core::wire::WireValue;

        let mut row = unit_index::read(&inner.db.read()?, hash)?;
        row.reference_count = 9;
        let writer = inner.db.db.begin_write().map_err(db_error)?;
        writer
            .open_table(crate::core::storage::cas::REF_COUNTS_TABLE)
            .map_err(db_error)?
            .insert(hash.as_slice(), row.encode_wire()?.as_slice())
            .map_err(db_error)?;
        writer.commit().map_err(db_error)
    }

    #[test]
    fn reference_count_copy_resumes_after_reopen_and_restarts_after_new_owners() -> Result<()> {
        let root = tempfile::tempdir()?;
        let mut vault = Vault::create(root.path(), "password")?;
        vault.set_local_only_patterns(&["private-*".into()])?;
        for index in 0..16u32 {
            vault.write_file(&format!("shared-{index}"), &index.to_le_bytes())?;
            vault.write_file(&format!("private-{index}"), &index.to_le_bytes())?;
        }
        let sample = {
            let inner = vault.lock_inner()?;
            let tx = inner.db.read()?;
            let file = live_file(&tx, "shared-0")?
                .ok_or_else(|| Error::Corrupted("Missing resumable repair fixture".into()))?;
            let hash = file
                .current
                .record
                .content()
                .ok_or_else(|| Error::Corrupted("Missing repair body".into()))?
                .units[0]
                .id;
            corrupt_reference_count(&inner, &hash)?;
            hash
        };
        let first = vault.rebuild_content_references_step(3, false)?;
        assert!(!first.complete);
        assert_eq!(first.step_occurrence_count, 3);
        assert_eq!(vault.lock_inner()?.cas.logical_ref_count(&sample)?, 9);
        vault.close()?;
        vault = Vault::open(root.path(), "password")?;
        let resumed = vault.rebuild_content_references_step(3, false)?;
        assert!(!resumed.complete);
        assert!(!resumed.restarted);
        assert_eq!(resumed.scanned_occurrence_count, 6);
        vault.write_file("late-owner", b"new owner during repair")?;
        let restarted = vault.rebuild_content_references_step(3, false)?;
        assert!(restarted.restarted);
        assert_eq!(restarted.scanned_occurrence_count, 3);
        for _ in 0..32 {
            vault.close()?;
            vault = Vault::open(root.path(), "password")?;
            let progress = vault.rebuild_content_references_step(3, false)?;
            assert!(progress.step_occurrence_count <= 3);
            if progress.complete {
                assert_eq!(progress.scanned_occurrence_count, 33);
                assert_eq!(progress.validated_unit_count, 33);
                assert_eq!(vault.lock_inner()?.cas.logical_ref_count(&sample)?, 1);
                let checked = vault.fsck(true)?;
                assert_eq!(checked.local_occurrence_count, 16);
                assert_eq!(checked.shared_occurrence_count, 17);
                return Ok(());
            }
            assert_eq!(vault.lock_inner()?.cas.logical_ref_count(&sample)?, 9);
        }
        Err(Error::Corrupted(
            "Reference repair failed to complete".into(),
        ))
    }

    #[test]
    fn explicit_reference_repair_restores_shared_and_local_protection_counts() -> Result<()> {
        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path(), "password")?;
        vault.set_local_only_patterns(&["private".into()])?;
        vault.write_file("private", b"private retained body")?;
        vault.write_file("shared", b"shared retained body")?;
        let (private_hash, shared_hash) = {
            let inner = vault.lock_inner()?;
            let tx = inner.db.read()?;
            let mut private = None;
            tx.visit_sealed::<crate::core::storage::local_entries::LocalEntry>(
                Table::LocalEntries,
                &[],
                None,
                |_, row| {
                    if let Some(body) = row.body {
                        private = Some(body);
                    }
                    Ok(())
                },
            )?;
            let private =
                private.ok_or_else(|| Error::Corrupted("Missing private repair fixture".into()))?;
            let shared = live_file(&tx, "shared")?
                .ok_or_else(|| Error::Corrupted("Missing shared repair fixture".into()))?;
            (
                private.units[0].id,
                shared
                    .current
                    .record
                    .content()
                    .ok_or_else(|| Error::Corrupted("Missing shared content".into()))?
                    .units[0]
                    .id,
            )
        };
        {
            let inner = vault.lock_inner()?;
            for hash in [private_hash, shared_hash] {
                corrupt_reference_count(&inner, &hash)?;
            }
            let tx = inner.db.db.begin_write().map_err(db_error)?;
            tx.open_table(crate::core::storage::cas::PROTECT_COUNTS_TABLE)
                .map_err(db_error)?
                .insert(private_hash.as_slice(), [8, 9].as_slice())
                .map_err(db_error)?;
            tx.commit().map_err(db_error)?;
        }
        vault.rebuild_content_references()?;
        {
            let inner = vault.lock_inner()?;
            assert_eq!(inner.cas.logical_ref_count(&private_hash)?, 1);
            assert_eq!(inner.cas.logical_ref_count(&shared_hash)?, 1);
            assert_eq!(inner.cas.local_protection_count(&private_hash)?, 1);
            assert_eq!(inner.cas.local_protection_count(&shared_hash)?, 0);
        }
        assert_eq!(vault.read_file("private")?, b"private retained body");
        assert_eq!(vault.read_file("shared")?, b"shared retained body");
        vault.close()?;
        let vault = Vault::open(root.path(), "password")?;
        assert_eq!(vault.fsck(true)?.local_occurrence_count, 1);
        Ok(())
    }

    #[test]
    fn reference_repair_reclaims_discarded_and_published_trees_in_bounded_steps() -> Result<()> {
        let root = tempfile::tempdir()?;
        let mut vault = Vault::create(root.path(), "password")?;
        vault
            .lock_inner()?
            .write_options
            .publisher
            .publish_window_ms = 0;
        for index in 0..24u32 {
            vault.write_file(&format!("file-{index}"), &index.to_le_bytes())?;
        }
        for _ in 0..6 {
            assert!(!vault.rebuild_content_references_step(3, false)?.complete);
        }
        vault.write_file("first-late-owner", b"first late body")?;
        let reset = vault.rebuild_content_references_step(3, false)?;
        assert!(reset.restarted);
        assert!(reset.reclaim_pending);
        assert_eq!(reset.scanned_occurrence_count, 3);
        vault.write_file("second-late-owner", b"second late body")?;
        let waiting = vault.rebuild_content_references_step(3, false)?;
        assert!(!waiting.complete);
        assert_eq!(waiting.step_occurrence_count, 0);
        assert_eq!(waiting.step_reclaimed_row_count, 3);
        let mut published = false;
        for _ in 0..64 {
            vault.close()?;
            vault = Vault::open(root.path(), "password")?;
            let report = vault.rebuild_content_references_step(3, false)?;
            assert!(report.step_occurrence_count <= 3);
            assert!(report.step_reclaimed_row_count <= 3);
            vault.fsck(false)?;
            if report.complete {
                assert_eq!(report.scanned_occurrence_count, 26);
                published = true;
                if !report.reclaim_pending {
                    let idle = vault.rebuild_content_references_step(3, false)?;
                    assert!(idle.complete);
                    assert!(!idle.reclaim_pending);
                    assert_eq!(idle.step_reclaimed_row_count, 0);
                    assert_eq!(vault.fsck(true)?.shared_occurrence_count, 26);
                    return Ok(());
                }
            } else {
                assert!(!published);
            }
        }
        Err(Error::Corrupted(
            "Reference tree cleanup did not finish".into(),
        ))
    }
}
mod finalization;

/// Source of Unix epoch time, injectable for deterministic retirement and
/// modification times.
pub trait Clock: Send + Sync {
    /// Current Unix epoch milliseconds, used for publication times.
    fn now_ms(&self) -> u64;

    /// Current signed Unix epoch nanoseconds, used for file modification
    /// times; by default the milliseconds scaled up.
    fn now_ns(&self) -> i64 {
        i64::try_from(self.now_ms())
            .unwrap_or(i64::MAX)
            .saturating_mul(1_000_000)
    }
}

/// Wall clock used by ordinary vaults.
#[derive(Default)]
pub struct SystemClock;
impl Clock for SystemClock {
    fn now_ms(&self) -> u64 {
        now_ms()
    }

    fn now_ns(&self) -> i64 {
        now_ns()
    }
}

/// State of one retirement proposal.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RetirementState {
    /// Its grace period has not elapsed.
    Pending,
    /// Cancelled during its grace period.
    Cancelled,
    /// Grace elapsed; protected targets remain live.
    Effective,
}

/// A shared retirement proposal and its deadlines.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RetirementInfo {
    /// Identity used to cancel it.
    pub id: RetirementId,
    /// Versions originally proposed.
    pub targets: Vec<VersionId>,
    /// Targets permanently rejected for this proposal; a later proposal may select them.
    pub rejected_targets: Vec<VersionId>,
    /// Publisher.
    pub origin_device: DeviceId,
    /// Explicit purge or retention policy.
    pub reason: RetireReason,
    /// First confirmed anchor time in Unix milliseconds, or u64::MAX while pending.
    pub pending_since_epoch_ms: u64,
    /// End of grace in Unix milliseconds, or u64::MAX while unconfirmed.
    pub effect_epoch_ms: u64,
    /// Earliest local drop, Unix epoch milliseconds.
    pub local_drop_epoch_ms: u64,
    /// Earliest store GC, Unix epoch milliseconds.
    pub store_gc_epoch_ms: u64,
    /// Current proposal state.
    pub state: RetirementState,
}

/// A value-only retirement cursor bound to its vault.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetirementContinuation {
    vault_id: VaultId,
    after_id: RetirementId,
}

/// A bounded retirement page in the underlying retirement identity order.
#[derive(Debug, Clone)]
pub struct RetirementPage {
    /// At most the requested limit of complete proposals.
    pub entries: Vec<RetirementInfo>,
    /// Continue the same vault's current retirement view.
    pub continuation: Option<RetirementContinuation>,
}

fn retirement_info(
    tx: &impl TxRead,
    retirement: r::Retirement,
    time_ms: u64,
) -> Result<RetirementInfo> {
    let _ = crate::core::storage::retirement_work::observed_time(tx, time_ms)?;
    // The row holds the earliest submission seen here; the judgment may be about a
    // later one, which is all that a device that joined afterwards holds.
    let resubmitted = r::resubmitted(tx, &retirement.id)?;
    let (retirement, cancelled) = if resubmitted {
        crate::core::index::retirement_finalization::current_proposal(tx, retirement)?
    } else {
        let cancelled = r::cancelled(tx, &retirement)?;
        (retirement, cancelled)
    };
    let confirmation = crate::core::index::retirement_finalization::first_confirmation(
        tx,
        None,
        retirement.device,
        retirement.seq,
    )?;
    let start = confirmation.map_or(u64::MAX, |(_, start)| start);
    let effect = start.saturating_add(retirement.grace_ms);
    // A cancellation outside the admitted cut cannot undo its selection.
    let selection = match confirmation {
        Some((height, _)) if resubmitted => {
            crate::core::storage::anchor_retirements::find_after(tx, retirement.id, height)?
        }
        None if resubmitted => None,
        _ => crate::core::index::finality::retention::find(tx, retirement.id)?,
    }
    .filter(|selection| !selection.cancelled);
    let state = if selection.is_some() {
        RetirementState::Effective
    } else if cancelled {
        RetirementState::Cancelled
    } else {
        RetirementState::Pending
    };
    let (local_drop_epoch_ms, store_gc_epoch_ms) = if let Some(selection) = selection {
        (
            selection.deadlines.local_drop_epoch_ms,
            selection.deadlines.store_gc_epoch_ms,
        )
    } else {
        let local = effect.saturating_add(retirement.local_drop_margin_ms());
        (local, local.saturating_add(retirement.store_gc_delay_ms()))
    };
    Ok(RetirementInfo {
        id: retirement.id,
        rejected_targets: r::rejected(tx, &retirement.id)?.into_iter().collect(),
        targets: retirement.targets,
        origin_device: retirement.device,
        reason: retirement.reason,
        pending_since_epoch_ms: start,
        effect_epoch_ms: effect,
        local_drop_epoch_ms,
        store_gc_epoch_ms,
        state,
    })
}

/// Work performed by local maintenance.
#[derive(Default, Clone, Debug, PartialEq, Eq)]
pub struct MaintenanceReport {
    /// Policy proposal newly published, if there were candidates.
    pub policy_retirement: Option<RetirementId>,
    /// Versions whose retirement is effective.
    pub retired_versions: u64,
    /// Physical local ciphertext allocation reclaimed.
    pub reclaimed_bytes: u64,
}

/// Durable observation of a pack considered by store GC.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StoreGcObservation {
    /// First complete observation, Unix epoch milliseconds.
    pub first_seen_epoch_ms: u64,
    /// Repack finished, Unix epoch milliseconds; old deletion waits seven days.
    pub repacked_epoch_ms: Option<u64>,
    /// Replacement packs whose locators were published before deleting the old.
    pub replacements: Vec<ObjectName>,
}

/// Content liveness at one complete local index view.
#[derive(Clone, Debug)]
pub struct StoreGcView {
    /// Units still required by shared versions, including versions within GC delay.
    pub live_units: HashSet<[u8; 32]>,
    /// Every unit ever referenced by known versions.
    pub known_units: HashSet<[u8; 32]>,
    /// Index frontiers, including hashes for checking completeness.
    pub frontier: Vec<SegmentRef>,
    /// Current time, Unix epoch milliseconds.
    pub now_epoch_ms: u64,
}

impl VaultInner {
    pub(super) fn stage_retirement_changes(
        &self,
        tx: &WriteTx<'_>,
        targets: &BTreeSet<VersionId>,
    ) -> Result<()> {
        let now = self.clock.now_ms();
        for target in targets {
            crate::core::storage::retirement_work::refresh_target(
                tx,
                self.device_id,
                *target,
                now,
            )?;
        }
        crate::core::storage::retirement_work::process_due(tx, self.device_id, now)
    }

    /// Restore retirement effects in the same transaction as an authority replay.
    pub(super) fn stage_retired_versions(&self, tx: &WriteTx<'_>) -> Result<HashSet<[u8; 32]>> {
        let mut live = HashSet::new();
        self.stage_retired_versions_with_protected(tx, &BTreeSet::new(), Some(&mut live))?;
        Ok(live)
    }

    /// Hold newly finalized bodies until their admission transaction commits.
    pub(super) fn stage_retired_versions_with_protected(
        &self,
        tx: &WriteTx<'_>,
        protected: &BTreeSet<VersionId>,
        mut live_units: Option<&mut HashSet<[u8; 32]>>,
    ) -> Result<()> {
        let now = crate::core::storage::retirement_work::observed_time(tx, self.clock.now_ms())?;
        let retired = r::effective(tx, self.device_id, now)?;
        // Release the version index cursor before updating shared holds.
        // The page cursor advances over inactive rows as well.
        let mut cursor = None;
        loop {
            let (versions, next) =
                crate::core::storage::entry_store::version_page(tx, cursor.as_deref(), 128)?;
            for version in versions {
                let dropped = match retired.get(&version.record.id) {
                    Some(_) if protected.contains(&version.record.id) => false,
                    Some(d) => crate::core::storage::retirement_work::may_release_body(
                        tx,
                        self.device_id,
                        &version.record.id,
                        now,
                        d.local_drop_epoch_ms,
                    )?,
                    None => false,
                };
                if let Some(body) = version.record.content() {
                    crate::core::storage::reference_store::set_shared_held(
                        tx,
                        &version.record.id,
                        !dropped,
                    )?;
                    if !dropped && let Some(live_units) = live_units.as_deref_mut() {
                        live_units.extend(body.units.iter().map(|u| u.id));
                    }
                }
            }
            let Some(next) = next else {
                break;
            };
            cursor = Some(next);
        }
        let local = self.local_unit_hashes()?;
        if let Some(live_units) = live_units {
            live_units.extend(handles::snapshot_hashes(self));
            live_units.extend(local);
        }
        tx.clear(Table::RetiredVersions)?;
        for (id, deadlines) in retired {
            tx.put_sealed(Table::RetiredVersions, &id.0, &deadlines)?;
        }
        Ok(())
    }

    fn publish_retirement(
        &mut self,
        mut targets: Vec<VersionId>,
        reason: RetireReason,
    ) -> Result<Option<RetirementId>> {
        targets.sort();
        targets.dedup();
        // One caller operation has one cancellation ID. Never publish a partial batch.
        if targets.len() > 32_768 {
            return Err(Error::InvalidConfig(format!(
                "Retirement has {} distinct targets. Submit separate batches of 1..=32768 targets, each with its own cancellation ID",
                targets.len()
            )));
        }
        if targets.is_empty() {
            return Ok(None);
        }
        let tx = self.db.read()?;
        let now = crate::core::storage::retirement_work::observed_time(&tx, self.clock.now_ms())?;
        let pending_since_ms = r::next_time(&tx, self.device_id, now)?;
        drop(tx);
        let record = r::retirement_record(self.device_id, pending_since_ms, &targets, reason)?;
        let IndexRecord::Retire { id, .. } = &record else {
            return Err(Error::Corrupted(
                "Retirement factory returned another record".into(),
            ));
        };
        let id = *id;
        self.commit_with_time(vec![record], Some(pending_since_ms))?;
        Ok(Some(id))
    }

    fn rebuild_all_content_references(&self) -> Result<u64> {
        rebuild_and_collect(&self.db.read()?, &self.cas)
    }

    pub(super) fn maintain_retirements(&mut self, evaluate: bool) -> Result<MaintenanceReport> {
        if crate::core::storage::anchor_conflicts::halted(&self.db.read()?)? {
            return Err(Error::Locked(
                "Reclamation is halted by conflicting anchors".into(),
            ));
        }
        let publication_pending =
            crate::core::storage::pending::state(&self.db.read()?)?.record_count != 0;
        handles::collect_closed_locked(self);
        let now = crate::core::storage::retirement_work::observed_time(
            &self.db.read()?,
            self.clock.now_ms(),
        )?;
        if !publication_pending
            && crate::core::storage::retirement_work::has_due(&self.db.read()?, now)?
        {
            self.commit_retirement_maintenance(now)?;
        }
        let reclaimed_bytes = if evaluate {
            self.cas.resume_cache_discards()?.reclaimed_bytes
        } else {
            self.rebuild_all_content_references()?
        };
        let mut report = MaintenanceReport {
            retired_versions: self.db.read()?.row_count(Table::RetiredVersions)?,
            reclaimed_bytes,
            ..Default::default()
        };
        if evaluate {
            if !publication_pending {
                report.policy_retirement = self.publish_due_policy_candidates(now)?;
            }
            self.drop_compacted_projections(now)?;
            self.drop_checkpoint_covered_segments(64)?;
        }
        Ok(report)
    }

    fn publish_due_policy_candidates(&mut self, now_epoch_ms: u64) -> Result<Option<RetirementId>> {
        let (plan, publication_epoch_ms) = {
            let tx = self.db.read()?;
            let Some(plan) = crate::core::storage::policy_candidates::prepare(
                &tx,
                self.device_id,
                now_epoch_ms,
            )?
            else {
                return Ok(None);
            };
            let mut publication_epoch_ms = r::next_time(&tx, self.device_id, now_epoch_ms)?;
            if !plan.targets.is_empty() {
                if let Some(frontier) = tx.frontier(&self.device_id)? {
                    if let Some(meta) = tx.segment_meta(&self.device_id, frontier.seq)? {
                        publication_epoch_ms =
                            publication_epoch_ms.max(meta.time_ms.checked_add(1).ok_or_else(
                                || Error::Corrupted("Policy proposal time overflow".into()),
                            )?);
                    }
                }
            }
            (plan, publication_epoch_ms)
        };
        let mut id = None;
        let records = if plan.targets.is_empty() {
            Vec::new()
        } else {
            let record = r::retirement_record(
                self.device_id,
                publication_epoch_ms,
                &plan.targets,
                RetireReason::Policy,
            )?;
            if let IndexRecord::Retire { id: proposal, .. } = &record {
                id = Some(*proposal);
            }
            vec![record]
        };
        self.commit_with_preparation(
            records,
            Some(publication_epoch_ms),
            self.current_epoch,
            &[],
            || {},
            CommitPreparation::Policy(plan),
        )?;
        Ok(id)
    }
}

impl Vault {
    /// Set a test or application clock for future publications and maintenance.
    pub fn set_clock(&self, clock: Arc<dyn Clock>) -> Result<()> {
        self.lock_inner()?.clock = clock;
        Ok(())
    }

    /// Current Unix epoch milliseconds from this vault's clock.
    pub fn clock_now_ms(&self) -> Result<u64> {
        Ok(self.lock_inner()?.clock.now_ms())
    }

    /// Evaluate retention and reclaim locally eligible content.
    pub fn maintain_retirements(&self) -> Result<MaintenanceReport> {
        if !self.abandoned_source_writes()?.is_empty() {
            return Err(Error::Locked(
                "Local writes depend on an abandoned member source".into(),
            ));
        }
        self.audited(crate::core::audit::AuditOperation::Retire, || {
            self.maintain_with_conflict_check(true)
        })
    }

    /// Rebuild persisted CAS counts and reclaim locally eligible retired content.
    pub fn rebuild_content_references(&self) -> Result<MaintenanceReport> {
        self.audited(crate::core::audit::AuditOperation::Gc, || {
            self.maintain_with_conflict_check(false)
        })
    }

    fn maintain_with_conflict_check(&self, evaluate: bool) -> Result<MaintenanceReport> {
        use crate::core::storage::anchor_events;

        // Verification may release the vault lock to inspect checkpoint proofs.
        // Recheck the source horizon under the maintenance lock so an import or
        // anchor admission racing that inspection cannot bypass the scan.
        for _ in 0..4 {
            let before = {
                let mut inner = self.lock_inner()?;
                let tx = inner.db.read()?;
                let head = crate::core::storage::anchor_archive::head(&tx)?
                    .map(|row| row.proof.candidate.hash())
                    .transpose()?;
                if head.is_none() {
                    // No admitted successor can have a historical conflict.
                    // Hold the vault lock through maintenance so an admission
                    // cannot race this fast path.
                    drop(tx);
                    return inner.maintain_retirements(evaluate);
                }
                (
                    tx.all_frontiers()?,
                    head,
                    anchor_events::candidate_source_fence(&tx)?,
                )
            };
            let pending = self.check_all_historical_finality_conflicts()?;
            let mut inner = self.lock_inner()?;
            let after = {
                let tx = inner.db.read()?;
                let head = crate::core::storage::anchor_archive::head(&tx)?
                    .map(|row| row.proof.candidate.hash())
                    .transpose()?;
                (
                    tx.all_frontiers()?,
                    head,
                    anchor_events::candidate_source_fence(&tx)?,
                )
            };
            if before == after {
                if pending {
                    return Err(Error::Locked(
                        "Historical anchor verification pending".into(),
                    ));
                }
                let needs_check = anchor_events::conflict_check_pending(&inner.db.read()?)?;
                if needs_check {
                    let tx = inner.db.write()?;
                    anchor_events::mark_conflict_check_complete(&tx)?;
                    tx.commit()?;
                }
                return inner.maintain_retirements(evaluate);
            }
        }
        Err(Error::Locked(
            "Finality inputs changed during retirement maintenance".into(),
        ))
    }

    /// Re-verify historical finality conflicts after local finality proposals
    /// or votes committed at the end of a sync round, clearing the pending
    /// conflict-check marker when no historical conflict or unverified
    /// competing proof exists.
    pub fn clear_finality_conflict_check_if_clean(&self) -> Result<()> {
        use crate::core::storage::anchor_events;
        let before = {
            let inner = self.lock_inner()?;
            let tx = inner.db.read()?;
            if !anchor_events::conflict_check_pending(&tx)?
                || crate::core::storage::anchor_conflicts::halted(&tx)?
            {
                return Ok(());
            }
            let head = crate::core::storage::anchor_archive::head(&tx)?
                .map(|row| row.proof.candidate.hash())
                .transpose()?;
            (
                tx.all_frontiers()?,
                head,
                anchor_events::candidate_source_fence(&tx)?,
            )
        };
        let pending = self.check_all_historical_finality_conflicts()?;
        if pending {
            return Ok(());
        }
        let inner = self.lock_inner()?;
        let after = {
            let tx = inner.db.read()?;
            let head = crate::core::storage::anchor_archive::head(&tx)?
                .map(|row| row.proof.candidate.hash())
                .transpose()?;
            (
                tx.all_frontiers()?,
                head,
                anchor_events::candidate_source_fence(&tx)?,
            )
        };
        if before == after && anchor_events::conflict_check_pending(&inner.db.read()?)? {
            let tx = inner.db.write()?;
            anchor_events::mark_conflict_check_complete(&tx)?;
            tx.commit()?;
        }
        Ok(())
    }

    /// Resume an authenticated count copy and atomically switch both projections
    /// when complete. Subsequent calls reclaim retired metadata trees in bounded
    /// steps until `reclaim_pending` is false. Physical cache files are unaffected.
    pub fn rebuild_content_references_step(
        &self,
        maximum_occurrence_count: u32,
        restart: bool,
    ) -> Result<ReferenceRepairProgress> {
        self.audited(crate::core::audit::AuditOperation::Gc, || {
            let inner = self.lock_inner()?;
            crate::core::storage::reference_repair::step(
                &inner.db,
                maximum_occurrence_count,
                restart,
            )
        })
    }

    /// Shared retention policy, defaulting to 365 days and a 30 day grace.
    pub fn retention_policy(&self) -> Result<RetentionPolicy> {
        self.audited(crate::core::audit::AuditOperation::Policy, || {
            r::policy(&self.lock_inner()?.db.read()?)
        })
    }

    /// Publish the vault-wide retention policy.
    pub fn set_retention_policy(&self, policy: RetentionPolicy) -> Result<()> {
        self.audited(crate::core::audit::AuditOperation::Policy, || {
            policy.validate()?;
            let mut inner = self.lock_inner()?;
            inner.flush_pending_records()?;
            if !inner.membership.can_manage_devices(&inner.device_id) {
                return Err(Error::InvalidConfig(
                    "Only an active admin can set retention policy".into(),
                ));
            }
            inner
                .commit(vec![IndexRecord::RetentionPolicy(policy)])
                .map(drop)
        })
    }

    /// Propose retirement of a historical version. Current versions, heads and
    /// unpublished local modifications or their parents cannot be purged.
    pub fn purge_version(&self, version: &VersionId) -> Result<Option<RetirementId>> {
        self.audited(crate::core::audit::AuditOperation::Retire, || {
            let mut inner = self.lock_inner()?;
            inner.flush_pending_records()?;
            {
                let tx = inner.db.read()?;
                if tx.version(version)?.is_none() {
                    return Err(Error::VersionNotFound(version.to_string()));
                }
                if crate::core::storage::version_children::is_protected(
                    &tx,
                    inner.device_id,
                    version,
                )? {
                    return Err(Error::InvalidConfig(
                        "Cannot retire a current, conflict or unpublished version".into(),
                    ));
                }
                if tx.retired(version)?.is_some() {
                    return Ok(None);
                }
            }
            inner.publish_retirement(vec![*version], RetireReason::Explicit)
        })
    }

    /// Propose retirement of a file's history, preserving current and conflict heads.
    pub fn purge_history(&self, path: &str) -> Result<Option<RetirementId>> {
        self.audited(crate::core::audit::AuditOperation::Retire, || {
            let versions = self.file_history(path)?;
            let mut inner = self.lock_inner()?;
            let tx = inner.db.read()?;
            let protected = r::protected(&tx, inner.device_id)?;
            let targets = versions
                .into_iter()
                .filter(|v| !protected.contains(&v.version))
                .map(|v| v.version)
                .collect();
            drop(tx);
            inner.publish_retirement(targets, RetireReason::Explicit)
        })
    }

    /// Propose retirement of prior content below a trash prefix, preserving
    /// every current tombstone and any unresolved heads.
    pub fn purge_trash(&self, prefix: &str) -> Result<Option<RetirementId>> {
        self.audited(crate::core::audit::AuditOperation::Retire, || {
            let mut inner = self.lock_inner()?;
            let prefix = existing_directory_path(&inner, prefix)?;
            let tx = inner.db.read()?;
            let files: BTreeSet<FileId> = crate::core::storage::namespace_index::trash_rows(&tx)?
                .into_iter()
                .filter(|(_, row)| {
                    prefix.is_empty()
                        || row.path == prefix
                        || row.path.starts_with(&format!("{prefix}/"))
                })
                .map(|(f, _)| f)
                .collect();
            let protected = r::protected(&tx, inner.device_id)?;
            let targets = tx
                .all_versions()?
                .into_iter()
                .map(|(_, v)| v)
                .filter(|v| files.contains(&v.record.file) && !protected.contains(&v.record.id))
                .map(|v| v.record.id)
                .collect();
            drop(tx);
            inner.publish_retirement(targets, RetireReason::Explicit)
        })
    }

    /// Shared proposals, including cancelled and effective retirements.
    pub fn retirements(&self) -> Result<Vec<RetirementInfo>> {
        self.audited(crate::core::audit::AuditOperation::History, || {
            let result: Result<Vec<RetirementInfo>> = (|| {
                let inner = self.lock_inner()?;
                let tx = inner.db.read()?;
                r::retirements(&tx)?
                    .into_iter()
                    .map(|retirement| retirement_info(&tx, retirement, inner.clock.now_ms()))
                    .collect()
            })();
            if let Ok(value) = result.as_ref() {
                crate::core::audit::scope::results(value.len() as u64);
            }
            result
        })
    }

    /// A bounded page of complete proposals, without collecting retirement rows.
    ///
    /// Uses the same state/deadline projection as retirements. Per-proposal
    /// target and rejection lists have their independent, growing metadata cost.
    pub fn retirements_page(
        &self,
        limit: usize,
        continuation: Option<&RetirementContinuation>,
    ) -> Result<RetirementPage> {
        self.audited(crate::core::audit::AuditOperation::History, || {
            let result: Result<RetirementPage> = (|| {
                pages::validate_limit(limit)?;
                let inner = self.lock_inner()?;
                if continuation.is_some_and(|after| after.vault_id != inner.vault_id) {
                    return Err(Error::InvalidConfig(
                        "Retirement continuation scope mismatch".into(),
                    ));
                }
                let tx = inner.db.read()?;
                let mut selected = pages::Selection::new(limit);
                tx.visit_sealed::<r::Retirement>(
                    Table::Retirements,
                    &[],
                    None,
                    |_, retirement| {
                        if continuation.is_none_or(|after| retirement.id > after.after_id) {
                            selected.insert(
                                retirement.id,
                                retirement_info(&tx, retirement, inner.clock.now_ms())?,
                            );
                        }
                        Ok(())
                    },
                )?;
                let (entries, after_id) = selected.finish();
                Ok(RetirementPage {
                    entries,
                    continuation: after_id.map(|after_id| RetirementContinuation {
                        vault_id: inner.vault_id,
                        after_id,
                    }),
                })
            })();
            if let Ok(value) = result.as_ref() {
                crate::core::audit::scope::results(value.entries.len() as u64);
            }
            result
        })
    }

    /// Cancel a proposal inside its grace period, from any authorized device.
    pub fn cancel_retirement(&self, id: &RetirementId) -> Result<()> {
        self.audited(crate::core::audit::AuditOperation::Retire, || {
            let mut inner = self.lock_inner()?;
            inner.flush_pending_records()?;
            let now = {
                let tx = inner.db.read()?;
                let retirement: r::Retirement = tx
                    .get_sealed(Table::Retirements, &id.0)?
                    .ok_or_else(|| Error::not_found("retirement"))?;
                let now = crate::core::storage::retirement_work::observed_time(
                    &tx,
                    inner.clock.now_ms(),
                )?;
                if crate::core::index::finality::retention::find(&tx, *id)?.is_some_and(
                    |selection| {
                        retirement
                            .targets
                            .iter()
                            .all(|target| selection.targets.contains(target))
                    },
                ) {
                    return Err(Error::InvalidConfig(
                        "All retirement targets are already finalized".into(),
                    ));
                }
                now
            };
            inner
                .commit_with_time(vec![IndexRecord::CancelRetire { id: *id }], Some(now))
                .map(drop)
        })
    }

    /// Format 1 has no authorization for physical store collection.
    pub fn store_gc_view(&self) -> Result<StoreGcView> {
        Err(Error::PermissionDenied(
            "A store collection plan is outside format 1".into(),
        ))
    }

    /// Format 1 has no authorization to run a physical collection effect.
    pub fn with_store_gc_guard<T, E: From<Error>>(
        &self,
        _frontier: &[SegmentRef],
        _dead_units: &[[u8; 32]],
        _work: impl FnOnce() -> std::result::Result<T, E>,
    ) -> std::result::Result<Option<T>, E> {
        Err(Error::PermissionDenied("A store collection plan is outside format 1".into()).into())
    }

    /// Persist a GC observation across interrupted runs and vault reopening.
    pub fn set_store_gc_observation(
        &self,
        store: StoreId,
        pack: ObjectName,
        observation: &StoreGcObservation,
    ) -> Result<()> {
        self.audited(crate::core::audit::AuditOperation::Gc, || {
            let inner = self.lock_inner()?;
            let tx = inner.db.write()?;
            let mut key = store.0.to_vec();
            key.extend_from_slice(pack.to_string().as_bytes());
            tx.put_sealed(Table::StoreGc, &key, observation)?;
            tx.commit()
        })
    }

    /// Last durable GC observation for this pack and store.
    pub fn store_gc_observation(
        &self,
        store: StoreId,
        pack: ObjectName,
    ) -> Result<Option<StoreGcObservation>> {
        self.audited(crate::core::audit::AuditOperation::Gc, || {
            let inner = self.lock_inner()?;
            let mut key = store.0.to_vec();
            key.extend_from_slice(pack.to_string().as_bytes());
            inner.db.read()?.get_sealed(Table::StoreGc, &key)
        })
    }

    /// Forget deleted store packs, so later live references re-upload them.
    pub fn forget_store_pack(&self, store: StoreId, pack: ObjectName) -> Result<()> {
        self.audited(crate::core::audit::AuditOperation::Gc, || {
            let Some(identity) = pack.pack_id() else {
                return Ok(());
            };
            let inner = self.lock_inner()?;
            let tx = inner.db.write()?;
            let Some(intern_id) = crate::core::storage::pack_slots::intern_id(&tx, identity)?
            else {
                return Ok(());
            };
            tx.remove_raw(
                Table::StorePacks,
                &crate::core::storage::metadata_store::store_pack_key(&store, intern_id),
            )?;
            tx.commit()
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    struct FakeClock(AtomicU64);
    impl Clock for FakeClock {
        fn now_ms(&self) -> u64 {
            self.0.load(Ordering::SeqCst)
        }
    }
    fn acknowledge(v: &Vault) {
        let id = v.device_id().unwrap();
        let seq = v
            .flush_pending_records()
            .and_then(|_| v.local_frontier())
            .unwrap()
            .iter()
            .find(|f| f.device == id)
            .unwrap()
            .seq;
        v.mark_published(seq).unwrap();
    }

    #[test]
    fn oversized_retirement_does_not_publish_a_subset() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let vault = Vault::create(dir.path(), "pw")?;
        let before = vault.unpublished_count()?;
        let ids = (0..32769u32)
            .map(|i| {
                let mut id = [0; 32];
                id[..4].copy_from_slice(&i.to_be_bytes());
                VersionId(id)
            })
            .collect();
        let result = vault
            .lock_inner()?
            .publish_retirement(ids, RetireReason::Explicit);
        assert!(
            matches!(result,Err(Error::InvalidConfig(message)) if message.contains("1..=32768"))
        );
        assert!(vault.retirements()?.is_empty());
        assert_eq!(vault.unpublished_count()?, before);
        Ok(())
    }

    #[test]
    fn all_snapshot_hashes_protect_zero_version_reads_and_unlinked_writes() {
        let dir = tempfile::tempdir().unwrap();
        let c = Arc::new(FakeClock(AtomicU64::new(r::DAY_MS)));
        let v = Vault::create_with_clock(dir.path(), "pw", c.clone()).unwrap();
        v.write_file("f", b"before").unwrap();
        let old = v.head("f").unwrap().version;
        acknowledge(&v);
        let snapshot = {
            let mut inner = v.lock_inner().unwrap();
            let body = inner
                .db
                .read()
                .unwrap()
                .version(&old)
                .unwrap()
                .unwrap()
                .record
                .content()
                .unwrap()
                .clone();
            handles::capture_read_snapshot_locked(&mut inner, &v.inner, &body).unwrap()
        };
        c.0.store(2 * r::DAY_MS, Ordering::SeqCst);
        v.write_file("f", b"after").unwrap();
        acknowledge(&v);
        v.purge_version(&old).unwrap();
        c.0.store(33 * r::DAY_MS, Ordering::SeqCst);
        v.rebuild_content_references().unwrap();
        let mut bytes = Vec::new();
        snapshot.read_to_writer(&mut bytes).unwrap();
        assert_eq!(bytes, b"before");
        drop(snapshot);
        v.rebuild_content_references().unwrap();
        let handle = v.open_file_handle("f").unwrap();
        v.delete_file("f").unwrap();
        acknowledge(&v);
        handle.write_range(0, b"private").unwrap();
        v.purge_trash("").unwrap();
        c.0.store(70 * r::DAY_MS, Ordering::SeqCst);
        v.rebuild_content_references().unwrap();
        let mut bytes = Vec::new();
        handle.read_to_writer(&mut bytes).unwrap();
        assert_eq!(bytes, b"private");
        let private_snapshot = handle.read_snapshot().unwrap();
        handle.write_range(0, b"changed").unwrap();
        v.rebuild_content_references().unwrap();
        let mut bytes = Vec::new();
        private_snapshot.read_to_writer(&mut bytes).unwrap();
        assert_eq!(bytes, b"private");
    }

    #[test]
    fn revoked_publisher_retirement_is_rejected_via_membership_view() {
        let dir = tempfile::tempdir().unwrap();
        let c = Arc::new(FakeClock(AtomicU64::new(r::DAY_MS)));
        let a = Vault::create_with_clock(dir.path().join("a"), "pw", c.clone()).unwrap();
        let b = {
            let pending = crate::core::vault::PendingDevice::new("test-device").unwrap();
            pending
                .request()
                .and_then(|request| (&a).enroll_device(&request))
                .and_then(|bundle| {
                    pending.complete(
                        dir.path().join("b"),
                        "pw",
                        &bundle,
                        crate::core::LogicalArtifactLimits::default(),
                    )
                })
        }
        .unwrap();
        a.write_file("f", b"old").unwrap();
        let old = a.head("f").unwrap().version;
        acknowledge(&a);
        c.0.store(2 * r::DAY_MS, Ordering::SeqCst);
        a.write_file("f", b"new").unwrap();
        acknowledge(&a);
        for (_, bytes) in a.export_segments_since(&[]).unwrap() {
            b.import_segment(&bytes).unwrap();
        }
        for (_, bytes) in b.export_segments_since(&[]).unwrap() {
            a.import_segment(&bytes).unwrap();
        }
        let device = b.device_id().unwrap();
        let through = b
            .local_frontier()
            .unwrap()
            .iter()
            .find(|f| f.device == device)
            .map_or(0, |f| f.seq);
        a.revoke_device(device).unwrap();
        b.purge_version(&old).unwrap();
        let (_, bytes) = b.segment(&device, through + 1).unwrap().unwrap();
        assert!(matches!(
            a.import_segment(&bytes).unwrap(),
            crate::core::ImportOutcome::Rejected(_)
        ));
        assert!(a.retirements().unwrap().is_empty());
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod outcome_tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    struct FakeClock(AtomicU64);
    impl Clock for FakeClock {
        fn now_ms(&self) -> u64 {
            self.0.load(Ordering::SeqCst)
        }
    }
    fn ack(v: &Vault) {
        let own = v.device_id().unwrap();
        let seq = v
            .flush_pending_records()
            .and_then(|_| v.local_frontier())
            .unwrap()
            .iter()
            .find(|f| f.device == own)
            .unwrap()
            .seq;
        v.mark_published(seq).unwrap();
    }
    #[test]
    fn rejected_outcomes_union_replay_and_require_a_new_proposal_after_protection_ends() {
        let dir = tempfile::tempdir().unwrap();
        let c = Arc::new(FakeClock(AtomicU64::new(r::DAY_MS)));
        let v = Vault::create_with_clock(dir.path().join("v"), "pw", c.clone()).unwrap();
        v.write_file("f", b"protected").unwrap();
        let old = v.head("f").unwrap().version;
        ack(&v);
        // Simulate a proposal from a device whose view did not protect this head.
        let _id = v
            .lock_inner()
            .unwrap()
            .publish_retirement(vec![old], RetireReason::Policy)
            .unwrap()
            .unwrap();
        c.0.store(32 * r::DAY_MS, Ordering::SeqCst);
        v.rebuild_content_references().unwrap();
        // Format 1 single-shot retirement removed pre-anchor `RetirementOutcome`
        // records; protected heads stay live until a new proposal is anchored
        // after protection ends.
        assert!(v.retirements().unwrap()[0].rejected_targets.is_empty());
        assert_eq!(v.file_history("f").unwrap().len(), 1);
        v.write_file("f", b"new").unwrap();
        ack(&v);
        v.rebuild_content_references().unwrap();
        // Without a pre-anchor `RetirementOutcome` rejection, the uncancelled
        // due proposal retires `old` once `f` has a newer head.
        assert_eq!(v.file_history("f").unwrap().len(), 1);
        let joined = {
            let pending = crate::core::vault::PendingDevice::new("test-device").unwrap();
            pending
                .request()
                .and_then(|request| (&v).enroll_device(&request))
                .and_then(|bundle| {
                    pending.complete(
                        dir.path().join("joined"),
                        "pw",
                        &bundle,
                        crate::core::LogicalArtifactLimits::default(),
                    )
                })
        }
        .unwrap();
        for (_, bytes) in v.export_segments_since(&[]).unwrap() {
            joined.import_segment(&bytes).unwrap();
        }
        assert!(joined.retirements().unwrap()[0].rejected_targets.is_empty());
        assert_eq!(joined.file_history("f").unwrap().len(), 1);
        assert!(v.purge_version(&old).unwrap().is_none());
        c.0.store(63 * r::DAY_MS, Ordering::SeqCst);
        v.rebuild_content_references().unwrap();
        assert_eq!(v.file_history("f").unwrap().len(), 1);
    }
}
