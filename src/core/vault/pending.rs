//! Durable local commit records, separate from signed publication.

use super::*;
use crate::core::storage::pending as store;
use crate::core::wire::metadata_generated as pb;

#[cfg(test)]
mod contract_tests;
#[cfg(test)]
mod crash_tests;

#[cfg(test)]
pub(super) fn crash_checkpoint(point: &str) {
    if std::env::var("CIPHERFS_PENDING_CRASH_POINT").as_deref() == Ok(point) {
        std::process::exit(86);
    }
}

const MAX_PUBLISH_AGE_MS: u64 = 3_600_000;

/// Scheduling bounds for the durable local publication tail.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublisherOptions {
    /// Write quiet before an unfilled tail seals; zero flushes immediately,
    /// maximum one hour.
    pub publish_window_ms: u64,
    /// Oldest-record age that seals a tail under sustained writes, between the
    /// quiet window and one hour.
    pub publish_max_age_ms: u64,
    /// Target encoded payload size for ordinary index publication.
    pub segment_target_bytes: u64,
    /// Upper bound on body bytes retained behind unsealed metadata.
    pub unsealed_content_budget_bytes: u64,
}
impl Default for PublisherOptions {
    fn default() -> Self {
        Self {
            publish_window_ms: 30_000,
            publish_max_age_ms: 300_000,
            segment_target_bytes: 256 * 1024,
            unsealed_content_budget_bytes: 2 * 1024 * 1024 * 1024,
        }
    }
}
impl PublisherOptions {
    pub(super) fn validate(&self) -> Result<()> {
        if self.unsealed_content_budget_bytes == 0
            || self.unsealed_content_budget_bytes > 2 * 1024 * 1024 * 1024
        {
            return Err(Error::InvalidConfig(
                "Invalid unsealed content byte budget".into(),
            ));
        }
        if self.segment_target_bytes == 0 || self.segment_target_bytes > store::MAX_PAYLOAD_BYTES {
            return Err(Error::InvalidConfig(
                "Invalid index segment byte target".into(),
            ));
        }
        if self.publish_window_ms > MAX_PUBLISH_AGE_MS {
            return Err(Error::InvalidConfig(
                "publish_window_ms must be in 0..=3600000".into(),
            ));
        }
        if self.publish_max_age_ms < self.publish_window_ms
            || self.publish_max_age_ms > MAX_PUBLISH_AGE_MS
        {
            return Err(Error::InvalidConfig(
                "publish_max_age_ms must be between publish_window_ms and 3600000".into(),
            ));
        }
        Ok(())
    }
}

/// Monotonic view of the pending tail; it keeps both publication deadlines
/// moving when the wall clock steps backwards.
#[derive(Clone, Copy)]
pub(super) struct PendingObservation {
    first_id: u64,
    /// Absent after reopen, when only the fixed-width hint has been read.
    record_count: Option<u32>,
    first_seen: std::time::Instant,
    last_seen: std::time::Instant,
}
impl PendingObservation {
    pub(super) fn resumed(first_id: u64) -> Self {
        let now = std::time::Instant::now();
        Self {
            first_id,
            record_count: None,
            first_seen: now,
            last_seen: now,
        }
    }
    fn advanced(previous: Option<Self>, first_id: u64, record_count: u32) -> Self {
        match previous {
            Some(previous) if previous.first_id == first_id => Self {
                record_count: Some(record_count),
                last_seen: match previous.record_count {
                    Some(count) if count != record_count => std::time::Instant::now(),
                    _ => previous.last_seen,
                },
                ..previous
            },
            _ => Self {
                record_count: Some(record_count),
                ..Self::resumed(first_id)
            },
        }
    }
    fn quiet(&self, options: &PublisherOptions) -> bool {
        self.last_seen.elapsed().as_millis() >= u128::from(options.publish_window_ms)
    }
    fn aged(&self, options: &PublisherOptions) -> bool {
        self.first_seen.elapsed().as_millis() >= u128::from(options.publish_max_age_ms)
    }
    /// Time until the earlier of the quiet and maximum-age deadlines.
    pub(super) fn remaining(&self, options: &PublisherOptions) -> std::time::Duration {
        let quiet = std::time::Duration::from_millis(options.publish_window_ms)
            .saturating_sub(self.last_seen.elapsed());
        let aged = std::time::Duration::from_millis(options.publish_max_age_ms)
            .saturating_sub(self.first_seen.elapsed());
        quiet.min(aged)
    }
}

impl Vault {
    /// Number of locally committed records still awaiting signed publication.
    pub fn pending_record_count(&self) -> Result<u64> {
        let inner = self.lock_inner()?;
        Ok(u64::from(store::state(&inner.db.read()?)?.record_count))
    }

    /// Atomically seal the bounded pending tail and retain its publication mapping.
    pub fn flush_pending_records(&self) -> Result<u64> {
        self.flush_pending_records_for_reason(crate::core::work_metrics::SegmentSealReason::Wait)
    }

    /// Seal an explicit publication boundary and count its actual trigger.
    pub fn flush_pending_records_for_reason(
        &self,
        reason: crate::core::work_metrics::SegmentSealReason,
    ) -> Result<u64> {
        self.audited(crate::core::audit::AuditOperation::SyncPublish, || {
            let mut inner = self.lock_inner()?;
            let count = inner.flush_pending_records_for_reason(reason)?;
            if count != 0 {
                inner.restore_full_storage_pending()?;
                if inner.full_storage_pending {
                    inner.publisher_signal.request();
                }
            }
            Ok(count)
        })
    }

    /// Publish after write quiet, at the maximum age or at a fixed record/payload bound.
    pub fn publish_pending_if_due(&self, options: &PublisherOptions) -> Result<u64> {
        options.validate()?;
        self.audited(crate::core::audit::AuditOperation::SyncPublish, || {
            self.lock_inner()?.publish_pending_if_due(options)
        })
    }
}

impl VaultInner {
    fn pending_content_budget(&self, options: &PublisherOptions) -> Result<u64> {
        Ok(if self.own_role() == Role::Partial {
            options
                .unsealed_content_budget_bytes
                .min(self.db.local_content_policy()?.read_cache_max_bytes / 8)
        } else {
            options.unsealed_content_budget_bytes
        })
    }
    pub(super) fn queue_scheduled_with_publication(
        &mut self,
        records: Vec<IndexRecord>,
        epoch: KeyEpoch,
        staged_hashes: &[[u8; 32]],
        published: impl FnOnce(),
    ) -> Result<apply::AcceptEffects> {
        let effects = self.queue_with_publication(records, epoch, staged_hashes, published)?;
        self.publisher_signal.request();
        Ok(effects)
    }

    pub(super) fn publish_pending_if_due(&mut self, options: &PublisherOptions) -> Result<u64> {
        options.validate()?;
        let state = store::state(&self.db.read()?)?;
        if state.record_count == 0 {
            self.pending_observation = None;
            return Ok(0);
        }
        let observation = PendingObservation::advanced(
            self.pending_observation,
            state.first_id,
            state.record_count,
        );
        self.pending_observation = Some(observation);
        let now_ms = self.clock.now_ms();
        let quiet = observation.quiet(options)
            || now_ms.saturating_sub(state.max_committed_epoch_ms) >= options.publish_window_ms;
        let aged = observation.aged(options)
            || now_ms.saturating_sub(state.min_committed_epoch_ms) >= options.publish_max_age_ms;
        let sized = state.record_count as usize == store::MAX_RECORD_COUNT
            || state.payload_length_bytes >= options.segment_target_bytes;
        let budgeted = state.referenced_content_bytes > self.pending_content_budget(options)?;
        if sized || budgeted || quiet || aged {
            let reason = if sized {
                crate::core::work_metrics::SegmentSealReason::Size
            } else if budgeted {
                crate::core::work_metrics::SegmentSealReason::Wait
            } else if quiet {
                crate::core::work_metrics::SegmentSealReason::Idle
            } else {
                crate::core::work_metrics::SegmentSealReason::MaxAge
            };
            self.flush_pending_records_for_reason(reason)
        } else {
            Ok(0)
        }
    }

    pub(super) fn seal_pending_transaction(&self, tx: &WriteTx<'_>) -> Result<u64> {
        tx.publication_replay(|| self.seal_pending_transaction_inner(tx))
    }

    fn prepare_pending_segment(
        &self,
        tx: &WriteTx<'_>,
        batch: store::Batch,
        encode_positions_for_sealing: bool,
    ) -> Result<(Segment, pb::LocalPendingPublication)> {
        let seq = batch.state.planned_sequence;
        if !self.membership.is_authorized(&self.device_id, seq) {
            return Err(Error::InvalidConfig("Pending publisher is revoked".into()));
        }
        self.check_format_block(&self.device_id, seq)?;
        let previous = tx.frontier(&self.device_id)?;
        let epoch = store::epoch(&batch.state)?;
        let mut time_ms = self.clock.now_ms().max(batch.state.max_committed_epoch_ms);
        if let Some(previous) = previous {
            let meta = tx
                .segment_meta(&self.device_id, previous.seq)?
                .ok_or_else(|| {
                    Error::Corrupted("Pending predecessor metadata is missing".into())
                })?;
            time_ms = time_ms.max(meta.time_ms);
        }
        let mut segment = Segment {
            causality: Default::default(),
            format: self.membership.write_format()?,
            vault_id: self.vault_id,
            device: self.device_id,
            seq,
            prev: previous.map(|row| row.hash),
            epoch,
            time_ms,
            batch: None,
            records: batch.records,
            record_bodies: batch.bodies,
            record_commits: batch.commits,
        };
        crate::core::storage::source_clocks::prepare(tx, &mut segment)?;
        if encode_positions_for_sealing
            && segment
                .records
                .iter()
                .any(|record| matches!(record, IndexRecord::SyncPosition(_)))
        {
            let base =
                super::positions::base_map_for_source_base(tx, segment.causality.base, None)?;
            for (record, body) in segment
                .records
                .iter_mut()
                .zip(segment.record_bodies.iter_mut())
            {
                if let IndexRecord::SyncPosition(position) = record {
                    *position = super::positions::encode_sync_position_for_base(position, &base);
                    *body = crate::core::index::encode_record_body(record, self.device_id)?;
                }
            }
        }
        Ok((segment, batch.state))
    }

    fn seal_pending_transaction_inner(&self, tx: &WriteTx<'_>) -> Result<u64> {
        let batch = store::load(tx, self.device_id)?;
        let count = u64::from(batch.state.record_count);
        if count == 0 {
            return Ok(0);
        }
        let (segment, state) = self.prepare_pending_segment(tx, batch, true)?;
        let seq = segment.seq;
        let key = self
            .index_keys
            .get(&segment.epoch)
            .ok_or_else(|| Error::Corrupted("Pending epoch key is missing".into()))?;
        let bytes = super::encode_local_segment(&segment, &**key, self.device()?)?;
        let mut membership = self.membership.clone();
        let mut effects = tx.publication_replay(|| {
            apply::accept(
                tx,
                &bytes,
                &segment,
                segment::segment_hash(&bytes),
                &self.index_keys,
                &mut membership,
            )
        })?;
        tx.put_plain(Table::Unpublished, &seq.to_be_bytes(), &())?;
        crate::core::storage::unpublished::record_segment(tx, self.device_id, &segment)?;
        crate::core::storage::unpublished::activate(tx, self.device_id, seq)?;
        store::clear(tx, &state)?;
        if effects.identity_replay_required {
            effects
                .changed_files
                .extend(self.replay_identity_projection(tx, &mut membership)?);
        }
        self.stage_retirement_changes(tx, &effects.retirement_targets)?;
        // Cache data of a replaced local entry stays until maintenance.
        self.stage_shadowed_local(tx, &effects.changed_files)?;
        Ok(count)
    }

    pub(super) fn flush_pending_records(&mut self) -> Result<u64> {
        self.flush_pending_records_for_reason(crate::core::work_metrics::SegmentSealReason::Wait)
    }

    pub(super) fn flush_pending_records_for_reason(
        &mut self,
        reason: crate::core::work_metrics::SegmentSealReason,
    ) -> Result<u64> {
        if store::state(&self.db.read()?)?.record_count == 0 {
            return Ok(0);
        }
        let tx = self.db.write()?;
        let count = self.seal_pending_transaction(&tx)?;
        #[cfg(test)]
        crash_checkpoint("before_seal_commit");
        tx.commit()?;
        #[cfg(test)]
        crash_checkpoint("after_seal_commit");
        self.pending_observation = None;
        self.schedule_full_storage_metadata();
        if count != 0 {
            crate::core::work_metrics::record_segment_seal(false, reason);
        }
        tracing::debug!(
            event_code = "pending_publication_flushed",
            record_count = count,
            "Committed local records published"
        );
        Ok(count)
    }

    pub(super) fn queue_with_publication(
        &mut self,
        records: Vec<IndexRecord>,
        epoch: KeyEpoch,
        staged_hashes: &[[u8; 32]],
        published: impl FnOnce(),
    ) -> Result<apply::AcceptEffects> {
        self.queue_with_preparation(
            records,
            epoch,
            staged_hashes,
            published,
            CommitPreparation::None,
            false,
        )
    }

    pub(super) fn queue_with_preparation(
        &mut self,
        records: Vec<IndexRecord>,
        epoch: KeyEpoch,
        staged_hashes: &[[u8; 32]],
        published: impl FnOnce(),
        mut preparation: CommitPreparation<'_>,
        force_publication: bool,
    ) -> Result<apply::AcceptEffects> {
        self.send_due_pages()?;
        let mut records = self.add_manifest_pages(records)?;
        if records.iter().any(IndexRecord::requires_write)
            && !self.membership.can_write_at(&self.device_id, u64::MAX)
        {
            return Err(Error::InvalidConfig(
                "Device cannot publish file or storage changes".into(),
            ));
        }
        super::write_options::validate_content_records(
            &records,
            self.device_id,
            self.write_options.content_max_units,
        )?;
        #[cfg(test)]
        crash_checkpoint("after_content_durable");
        if records.is_empty()
            || records.len() > store::MAX_RECORD_COUNT
            || records.iter().any(|record| {
                !matches!(
                    record,
                    IndexRecord::Version(_)
                        | IndexRecord::Manifest(_)
                        | IndexRecord::PackLocator(_)
                        | IndexRecord::SyncPosition(_)
                )
            })
        {
            return self.commit_with_preparation(
                records,
                None,
                epoch,
                staged_hashes,
                published,
                preparation,
            );
        }
        if !self.membership.is_authorized(&self.device_id, u64::MAX) {
            return Err(Error::InvalidConfig("This device is revoked".into()));
        }
        if !self.index_keys.contains_key(&epoch) {
            return Err(Error::Locked("Vault is locked".into()));
        }
        self.validate_version_identities(&records)?;
        self.refuse_fenced_reliance(&records)?;
        // Keep pending `SyncPosition` records in expanded (absolute) form so
        // an anchor change before sealing cannot corrupt relative omission.
        if records.iter().any(|record| {
            matches!(
                record,
                IndexRecord::SyncPosition(pos)
                    if pos.content.rest_at_base
                        || pos.stores.iter().any(|(_, list)| list.rest_at_base)
            )
        }) {
            let base = super::positions::current_base_map(&self.db.read()?)?;
            for record in &mut records {
                if let IndexRecord::SyncPosition(pos) = record {
                    *pos = super::positions::expand_sync_position_to_absolute(pos, &base);
                }
            }
        }
        let commit_time_ms = self.clock.now_ms();
        let commit = crate::core::index::RecordCommit { commit_time_ms };
        let bodies = records
            .iter()
            .map(|record| crate::core::index::encode_record_body(record, self.device_id))
            .collect::<Result<Vec<_>>>()?;
        let mutation_bytes: u64 = bodies
            .iter()
            .map(|body| store::wire_length(body, commit))
            .sum();
        if mutation_bytes > self.write_options.publisher.segment_target_bytes {
            // Preserve a large mutation as an atomic signed source group;
            // encode any `SyncPosition` relative to the immediate sealing base.
            if records
                .iter()
                .any(|record| matches!(record, IndexRecord::SyncPosition(_)))
            {
                let base = super::positions::current_base_map(&self.db.read()?)?;
                for record in &mut records {
                    if let IndexRecord::SyncPosition(pos) = record {
                        *pos = super::positions::encode_sync_position_for_base(pos, &base);
                    }
                }
            }
            return self.commit_with_preparation(
                records,
                Some(commit_time_ms),
                epoch,
                staged_hashes,
                published,
                preparation,
            );
        }
        let content_budget = self.pending_content_budget(&self.write_options.publisher)?;
        let tx = self.db.write()?;
        for record in &records {
            match record {
                IndexRecord::PackLocator(locator) => {
                    if let Some(identity) = locator.pack.pack_id() {
                        if crate::core::storage::pack_slots::publication(&tx, identity)?.is_some() {
                            return Err(Error::Corrupted(
                                "A terminal pack requires its original publication proof".into(),
                            ));
                        }
                    }
                }
                // Queued versions resolve their manifest locally before publication.
                IndexRecord::Manifest(page) => {
                    crate::core::storage::manifest_pages::put_in_store(&tx, page)?;
                }
                _ => (),
            }
        }
        let mut size_seals = 0;
        let mut wait_seals = 0;
        let mut state = store::state(&tx)?;
        if tx.row_count(Table::Pending)? != u64::from(state.record_count) {
            return Err(Error::Corrupted("Pending tail cardinality differs".into()));
        }
        if state.record_count != 0
            && (store::epoch(&state)? != epoch
                || state.record_count as usize + records.len() > store::MAX_RECORD_COUNT
                || state.payload_length_bytes + mutation_bytes > store::MAX_PAYLOAD_BYTES)
        {
            let epoch_boundary = store::epoch(&state)? != epoch;
            self.seal_pending_transaction(&tx)?;
            if epoch_boundary {
                wait_seals += 1;
            } else {
                size_seals += 1;
            }
            state = store::state(&tx)?;
        }
        let extra_bytes = mutation_bytes;
        if extra_bytes > store::MAX_PAYLOAD_BYTES {
            return Err(Error::Unsupported(
                "Deferred mutation exceeds the publication payload limit".into(),
            ));
        }
        if state.record_count == 0 {
            state.first_id = state
                .last_allocated_id
                .checked_add(1)
                .ok_or_else(|| Error::Corrupted("Pending identity exhausted".into()))?;
            state.planned_sequence = tx
                .frontier(&self.device_id)?
                .map_or(0, |f| f.seq)
                .checked_add(1)
                .ok_or_else(|| Error::Corrupted("Pending sequence exhausted".into()))?;
            self.check_format_block(&self.device_id, state.planned_sequence)?;
            state.key_epoch = epoch.0.to_vec();
            state.min_committed_epoch_ms = commit_time_ms;
        }
        state
            .last_allocated_id
            .checked_add(records.len() as u64)
            .ok_or_else(|| Error::Corrupted("Pending identity exhausted".into()))?;
        state.max_committed_epoch_ms = state.max_committed_epoch_ms.max(commit_time_ms);
        let commits = vec![commit; records.len()];
        let (prospective, mut state) = self.prepare_pending_segment(
            &tx,
            store::Batch {
                state,
                records,
                bodies,
                commits,
            },
            false,
        )?;
        super::validate_original_contribution_sizes(&prospective, state.record_count)?;
        let mut effects = apply::AcceptEffects::default();
        for (record, body) in prospective
            .records
            .into_iter()
            .zip(prospective.record_bodies)
        {
            state.referenced_content_bytes = state
                .referenced_content_bytes
                .saturating_add(store::record_content_bytes(&record));
            state.last_allocated_id += 1;
            tx.put_sealed(
                Table::Pending,
                &state.last_allocated_id.to_be_bytes(),
                &pb::LocalPendingRecord {
                    original_record: body.body().to_vec(),
                    committed_epoch_ms: commit_time_ms,
                },
            )?;
            if let IndexRecord::Version(version) = record {
                let stored = StoredVersion {
                    record: version.clone(),
                    device: self.device_id,
                    seq: state.planned_sequence,
                    ordinal: state.record_count,
                    time_ms: commit_time_ms,
                    epoch,
                    original_record_body: body,
                };
                if apply::apply_local_version(&tx, stored, &mut effects)? {
                    effects.changed_files.push(version.file);
                }
                effects.retirement_targets.insert(version.id);
                effects.retirement_targets.extend(version.parents);
            }
            state.record_count += 1;
        }
        state.payload_length_bytes += extra_bytes;
        state.min_committed_epoch_ms = state.min_committed_epoch_ms.min(commit_time_ms);
        store::put_state(&tx, &state)?;
        self.cas.publish_staged_locations(&tx, staged_hashes)?;
        self.stage_retirement_changes(&tx, &effects.retirement_targets)?;
        if effects.identity_replay_required {
            for (key, _) in tx.all_file_states()? {
                effects
                    .changed_files
                    .push(FileId(crate::core::helpers::try_bytes_into(&key)?));
            }
        }
        if state.record_count as usize == store::MAX_RECORD_COUNT
            || state.payload_length_bytes >= self.write_options.publisher.segment_target_bytes
            || effects.identity_replay_required
            || state.referenced_content_bytes > content_budget
            || force_publication
        {
            self.seal_pending_transaction(&tx)?;
            if effects.identity_replay_required
                || state.referenced_content_bytes > content_budget
                || force_publication
            {
                wait_seals += 1;
            } else {
                size_seals += 1;
            }
            state = store::state(&tx)?;
        }
        if effects.identity_replay_required {
            for (key, _) in tx.all_file_states()? {
                effects
                    .changed_files
                    .push(FileId(crate::core::helpers::try_bytes_into(&key)?));
            }
        }
        let discarded = self.stage_shadowed_local(&tx, &effects.changed_files)?;
        match &mut preparation {
            CommitPreparation::AtomicLocal(finish) => finish(&tx)?,
            CommitPreparation::None => (),
            _ => return Err(Error::Corrupted("Unsupported pending preparation".into())),
        }
        #[cfg(test)]
        crash_checkpoint("before_pending_commit");
        #[cfg(test)]
        if force_publication {
            crash_checkpoint("before_seal_commit");
        }
        tx.commit()?;
        if size_seals != 0 || wait_seals != 0 {
            self.schedule_full_storage_metadata();
        }
        #[cfg(test)]
        if force_publication {
            crash_checkpoint("after_seal_commit");
        }
        #[cfg(test)]
        crash_checkpoint("after_pending_commit");
        for _ in 0..size_seals {
            crate::core::work_metrics::record_segment_seal(
                false,
                crate::core::work_metrics::SegmentSealReason::Size,
            );
        }
        for _ in 0..wait_seals {
            crate::core::work_metrics::record_segment_seal(
                false,
                crate::core::work_metrics::SegmentSealReason::Wait,
            );
        }
        if state.record_count == 0 {
            self.pending_observation = None;
        } else {
            self.pending_observation = Some(PendingObservation::advanced(
                self.pending_observation,
                state.first_id,
                state.record_count,
            ));
        }
        published();
        self.finish_shadowed_local(&discarded);
        Ok(effects)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn observation_keeps_monotonic_deadlines_across_tail_changes() {
        let options = PublisherOptions {
            publish_window_ms: 40,
            publish_max_age_ms: 120,
            ..Default::default()
        };
        let observed = PendingObservation::advanced(None, 1, 1);
        std::thread::sleep(std::time::Duration::from_millis(50));
        assert!(observed.quiet(&options));
        assert!(!observed.aged(&options));
        assert!(PendingObservation::advanced(Some(observed), 1, 1).quiet(&options));
        let extended = PendingObservation::advanced(Some(observed), 1, 2);
        assert!(!extended.quiet(&options));
        assert_eq!(extended.first_seen, observed.first_seen);
        assert!(!PendingObservation::advanced(Some(observed), 2, 1).quiet(&options));
        let resumed = PendingObservation::resumed(3);
        std::thread::sleep(std::time::Duration::from_millis(50));
        assert!(PendingObservation::advanced(Some(resumed), 3, 9).quiet(&options));
        std::thread::sleep(std::time::Duration::from_millis(80));
        assert!(extended.aged(&options));
        assert!(extended.remaining(&options).is_zero());
    }

    #[test]
    fn atomic_mutation_budget_includes_every_record_envelope() -> Result<()> {
        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path(), "publication test password")?;
        let mut options = vault.write_options()?;
        options.publisher.publish_window_ms = 60_000;
        options.publisher.segment_target_bytes = 256;
        vault.set_write_options(options)?;
        let own = vault.device_id()?;
        let before = vault
            .local_frontier()?
            .into_iter()
            .find(|p| p.device == own)
            .unwrap()
            .seq;
        let position = crate::core::index::SyncPosition::default();
        vault
            .lock_inner()?
            .commit(vec![IndexRecord::SyncPosition(position); 32])?;
        let inner = vault.lock_inner()?;
        let tx = inner.db.read()?;
        let top = tx.frontier(&own)?.unwrap().seq;
        let mut records = 0;
        for seq in before + 1..=top {
            let bytes = tx
                .get_plain::<Vec<u8>>(
                    Table::Segments,
                    &crate::core::storage::metadata_store::segment_key(&own, seq),
                )?
                .unwrap();
            let header = segment::verify_signature(&bytes)?;
            let signed = inner.decode_index_segment(&bytes, &inner.index_keys[&header.epoch])?;
            let encoded_bytes: u64 = signed
                .record_bodies
                .iter()
                .enumerate()
                .map(|(ordinal, body)| {
                    signed
                        .record_commit(ordinal)
                        .map(|commit| store::wire_length(body, commit))
                })
                .collect::<Result<Vec<_>>>()?
                .into_iter()
                .sum();
            assert!(
                encoded_bytes <= 256,
                "Signed record envelopes use {encoded_bytes} bytes"
            );
            records += signed.records.len();
        }
        assert_eq!(records, 32);
        assert!(top > before + 1);
        Ok(())
    }

    #[cfg(feature = "work-metrics")]
    #[test]
    fn mkdir_seals_pending_records_in_one_commit() -> Result<()> {
        const NAME: &str = "core::vault::pending::tests::mkdir_seals_pending_records_in_one_commit";
        if std::env::var("CIPHERFS_MKDIR_WORK_CHILD").as_deref() != Ok(NAME) {
            let output = std::process::Command::new(std::env::current_exe()?)
                .args(["--exact", NAME, "--nocapture", "--test-threads=1"])
                .env("CIPHERFS_MKDIR_WORK_CHILD", NAME)
                .output()?;
            println!("{}", String::from_utf8_lossy(&output.stdout));
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            return Ok(());
        }
        fn wchar() -> u64 {
            std::fs::read_to_string("/proc/self/io")
                .ok()
                .and_then(|text| {
                    text.lines()
                        .find_map(|line| line.strip_prefix("wchar: "))
                        .and_then(|value| value.parse().ok())
                })
                .unwrap_or(0)
        }
        let root = tempfile::tempdir()?;
        let mut vault = Vault::create(root.path(), "password")?;
        vault.set_role(crate::core::Role::Partial)?;
        // Measure mkdir's transaction without a racing publisher sealing the tail.
        drop(vault.publisher_owner.take());
        // Direct deferred receipts may predate an immediate publication policy.
        // Force mkdir through commit_with_preparation rather than queueing it.
        let mut options = vault.write_options()?;
        options.publisher.publish_window_ms = 0;
        vault.set_write_options(options)?;
        let staged = vault
            .prepare_write("pending")?
            .read_from_reader(std::io::Cursor::new(vec![42; 40 * 1024]))?;
        vault.commit_write_deferred(staged)?;
        assert_eq!(vault.pending_record_count()?, 1);
        let measurement = crate::core::work_metrics::WorkMeasurement::begin_thread()?;
        let before = wchar();
        vault.create_directory("directory")?;
        let wchar_bytes = wchar() - before;
        let work = measurement.finish();
        println!(
            "pending_mkdir: wchar_bytes={wchar_bytes} work_counters={}",
            serde_json::to_string(&work).unwrap()
        );
        assert_eq!(work.metadata_commit_count, 1);
        assert_eq!(work.audit_commit_count, 0);
        assert_eq!(work.pack_fsync_count, 0);
        assert_eq!(vault.pending_record_count()?, 0);
        assert_eq!(vault.read_file("pending")?, vec![42; 40 * 1024]);
        assert_eq!(vault.fsck(true)?.version_count, 2);
        vault.close()?;
        let vault = Vault::open(root.path(), "password")?;
        assert_eq!(vault.pending_record_count()?, 0);
        assert_eq!(vault.read_file("pending")?, vec![42; 40 * 1024]);
        assert_eq!(
            vault.get_entry_info("directory")?.kind,
            crate::core::vault::EntryKind::Directory
        );
        vault.close()?;
        Ok(())
    }

    #[cfg(feature = "work-metrics")]
    #[test]
    fn submission_write_bytes() -> Result<()> {
        if !cfg!(target_os = "linux") {
            return Ok(());
        }
        let name = "core::vault::pending::tests::submission_write_bytes";
        if std::env::var("CIPHERFS_WCHAR_CHILD").as_deref() != Ok(name) {
            let output = std::process::Command::new(std::env::current_exe()?)
                .args(["--exact", name, "--nocapture", "--test-threads=1"])
                .env("CIPHERFS_WCHAR_CHILD", name)
                .output()?;
            println!("{}", String::from_utf8_lossy(&output.stdout));
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            return Ok(());
        }
        fn wchar(io: &mut std::fs::File) -> Result<u64> {
            use std::io::{Read as _, Seek as _};
            io.rewind()?;
            let mut contents = String::new();
            io.read_to_string(&mut contents)?;
            contents
                .lines()
                .find_map(|line| line.strip_prefix("wchar: "))
                .and_then(|value| value.parse().ok())
                .ok_or_else(|| Error::Corrupted("Missing Linux wchar counter".into()))
        }
        fn measure(
            io: &mut std::fs::File,
            label: &str,
            action: impl FnOnce() -> Result<()>,
        ) -> Result<()> {
            let measurement = crate::core::work_metrics::WorkMeasurement::begin_thread()?;
            let before = wchar(io)?;
            action()?;
            let wchar_bytes = wchar(io)? - before;
            let work = measurement.finish();
            println!(
                "{label}: wchar_bytes={wchar_bytes} work_counters={}",
                serde_json::to_string(&work).unwrap()
            );
            assert_eq!(work.metadata_commit_count + work.audit_commit_count, 1);
            assert!(work.metadata_tables_touched_count > 0);
            assert!(wchar_bytes > 0);
            Ok(())
        }
        #[derive(Clone, Default)]
        struct Capture(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Capture {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let captured = Capture::default();
        let writer = captured.clone();
        let subscriber = tracing_subscriber::fmt()
            .without_time()
            .with_ansi(false)
            .with_max_level(tracing::Level::DEBUG)
            .with_writer(move || writer.clone())
            .finish();
        let _subscriber = tracing::subscriber::set_default(subscriber);
        // Opening the vault disables process dumping. Open the same kernel
        // counter first so Linux's procfs access check remains satisfied.
        let mut io = std::fs::File::open("/proc/self/io")?;
        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path(), "password")?;
        captured.0.lock().unwrap().clear();
        measure(&mut io, "object", || {
            let staged = vault
                .prepare_write("object")?
                .read_from_reader(std::io::Cursor::new(vec![42; 40 * 1024]))?;
            vault.commit_write_deferred(staged).map(drop)
        })?;
        measure(&mut io, "seal", || vault.flush_pending_records().map(drop))?;
        let inner = vault.lock_inner()?;
        let db = crate::core::audit::persistence::AuditDatabase::new(
            inner.db.db.clone(),
            &inner.local_key,
        )?;
        let actor = crate::core::audit::AuditActor::local(inner.device_id);
        drop(inner);
        measure(&mut io, "audit_batch", || {
            db.transaction(|tx| {
                for _ in 0..8 {
                    let event = crate::core::audit::AuditEvent::started(
                        actor.clone(),
                        crate::core::audit::AuditOperation::Lookup,
                        42,
                    )?;
                    crate::core::audit::persistence::start(
                        tx,
                        &crate::core::audit::AuditConfig::default(),
                        event,
                    )?;
                }
                Ok(())
            })
        })?;
        let marks = vault
            .local_frontier()?
            .into_iter()
            .map(|row| (row.device, row.seq))
            .collect();
        measure(&mut io, "store_marks", || {
            vault.set_store_marks(&crate::core::StoreId([7; 16]), &marks)
        })?;
        println!(
            "table_events:\n{}",
            String::from_utf8_lossy(&captured.0.lock().unwrap())
        );
        Ok(())
    }

    #[test]
    fn ordinary_write_receipts_accumulate_one_pending_publication() -> Result<()> {
        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path(), "password")?;
        let frontier = vault.local_frontier()?;
        vault.write_file("first", b"first normal body")?;
        vault.write_file("second", b"second normal body")?;
        assert_eq!(vault.pending_record_count()?, 2);
        assert_eq!(vault.local_frontier()?, frontier);
        assert_eq!(vault.only_local_versions()?.len(), 2);
        assert_eq!(vault.only_local_versions_page(2, None)?.total_count, 2);
        assert_eq!(vault.pending_record_count()?, 2);
        assert_eq!(vault.local_frontier()?, frontier);
        assert_eq!(vault.read_file("first")?, b"first normal body");
        assert_eq!(vault.read_file("second")?, b"second normal body");
        vault.flush_pending_records()?;
        assert_eq!(vault.pending_record_count()?, 0);
        assert_eq!(vault.fsck(true)?.version_count, 2);
        Ok(())
    }

    #[cfg(feature = "work-metrics")]
    #[test]
    fn deferred_content_receipt_uses_one_pack_fsync_and_one_database_commit() -> Result<()> {
        let name = "core::vault::pending::tests::deferred_content_receipt_uses_one_pack_fsync_and_one_database_commit";
        if std::env::var("CIPHERFS_PENDING_WORK_CHILD").as_deref() != Ok(name) {
            let output = std::process::Command::new(std::env::current_exe()?)
                .args(["--exact", name, "--nocapture", "--test-threads=1"])
                .env("CIPHERFS_PENDING_WORK_CHILD", name)
                .output()?;
            println!("{}", String::from_utf8_lossy(&output.stdout));
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            return Ok(());
        }
        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path(), "password")?;
        let measurement = crate::core::work_metrics::WorkMeasurement::begin_thread()?;
        let staged = vault
            .prepare_write("durable")?
            .read_from_reader(std::io::Cursor::new(b"durable deferred body"))?;
        vault.commit_write_deferred(staged)?;
        let work = measurement.finish();
        assert_eq!(work.pack_fsync_count, 1);
        assert_eq!(work.metadata_commit_count, 1);
        assert_eq!(work.cas_commit_count, 0);
        assert_eq!(vault.pending_record_count()?, 1);
        let before = crate::core::storage::metadata_store::unchanged_file_evidence(
            &root.path().join("metadata.redb"),
        )?;
        assert_eq!(vault.fsck(true)?.pending_record_count, 1);
        assert_eq!(
            before,
            crate::core::storage::metadata_store::unchanged_file_evidence(
                &root.path().join("metadata.redb")
            )?
        );
        for ordinal in 1..511 {
            let staged = vault
                .prepare_write(&format!("boundary-{ordinal:04}"))?
                .read_from_reader(std::io::Cursor::new(b"boundary receipt body"))?;
            vault.commit_write_deferred(staged)?;
        }
        assert_eq!(vault.pending_record_count()?, 511);
        {
            let mut inner = vault.lock_inner()?;
            let bytes = store::state(&inner.db.read()?)?.payload_length_bytes;
            inner.write_options.publisher.segment_target_bytes = bytes + 1;
        }
        let measurement = crate::core::work_metrics::WorkMeasurement::begin_thread()?;
        let staged = vault
            .prepare_write("boundary-final")?
            .read_from_reader(std::io::Cursor::new(b"boundary final body"))?;
        vault.commit_write_deferred(staged)?;
        let work = measurement.finish();
        assert_eq!(work.pack_fsync_count, 1);
        assert_eq!(work.metadata_commit_count, 1);
        assert_eq!(work.cas_commit_count, 0);
        assert_eq!(vault.pending_record_count()?, 0);
        assert_eq!(vault.fsck(true)?.version_count, 512);
        Ok(())
    }

    #[test]
    fn deferred_tail_flushes_before_record_513_and_keeps_all_local_bodies() -> Result<()> {
        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path(), "password")?;
        let before = vault.local_frontier()?;
        for ordinal in 0..513 {
            if ordinal == 511 {
                let mut inner = vault.lock_inner()?;
                let bytes = store::state(&inner.db.read()?)?.payload_length_bytes;
                inner.write_options.publisher.segment_target_bytes = bytes + 1;
            }
            let staged = vault
                .prepare_write(&format!("object-{ordinal:04}"))?
                .read_from_reader(std::io::Cursor::new(b"bounded pending body"))?;
            vault.commit_write_deferred(staged)?;
        }
        assert_eq!(vault.pending_record_count()?, 1);
        let own = vault.device_id()?;
        let first_published = before
            .iter()
            .find(|row| row.device == own)
            .map_or(1, |row| row.seq + 1);
        assert_eq!(
            vault
                .local_frontier()?
                .iter()
                .find(|row| row.device == own)
                .map(|row| row.seq),
            Some(first_published)
        );
        let (_, bytes) = vault
            .segment(&own, first_published)?
            .ok_or_else(|| Error::Corrupted("Pending boundary segment is missing".into()))?;
        let inner = vault.lock_inner()?;
        let header = segment::peek_header(&bytes)?;
        let key = inner
            .index_keys
            .get(&header.epoch)
            .ok_or_else(|| Error::Corrupted("Missing pending test key".into()))?;
        assert_eq!(inner.decode_index_segment(&bytes, key)?.records.len(), 512);
        drop(inner);
        vault.flush_pending_records()?;
        assert_eq!(vault.fsck(true)?.version_count, 513);
        assert_eq!(vault.read_file("object-0000")?, b"bounded pending body");
        assert_eq!(vault.read_file("object-0512")?, b"bounded pending body");
        Ok(())
    }

    #[test]
    fn deferred_commit_survives_reopen_and_publishes_one_exact_segment() -> Result<()> {
        let root = tempfile::tempdir()?;
        let path = root.path().join("writer");
        let vault = Vault::create(&path, "password")?;
        let pending = PendingDevice::new("pending-reader")?;
        let bundle = vault.enroll_device(&pending.request()?)?;
        let reader = pending.complete(
            root.path().join("reader"),
            "password",
            &bundle,
            crate::core::LogicalArtifactLimits::default(),
        )?;
        for (_, bytes) in vault.export_segments_since(&[])? {
            reader.import_segment(&bytes)?;
        }
        let before = vault.local_frontier()?;
        for (path, bytes) in [
            ("first", b"first body".as_slice()),
            ("second", b"second body".as_slice()),
        ] {
            let staged = vault
                .prepare_write(path)?
                .read_from_reader(std::io::Cursor::new(bytes))?;
            vault.commit_write_deferred(staged)?;
        }
        assert_eq!(vault.pending_record_count()?, 2);
        assert_eq!(vault.local_frontier()?, before);
        assert_eq!(vault.read_file("first")?, b"first body");
        assert_eq!(vault.read_file("second")?, b"second body");
        assert_eq!(vault.fsck(true)?.pending_record_count, 2);
        drop(vault);
        if let Some(destination) = std::env::var_os("CIPHERFS_PENDING_SCHEMA_FIXTURE_PATH") {
            let destination = PathBuf::from(destination);
            std::fs::create_dir(&destination)?;
            std::fs::copy(
                path.join("metadata.redb"),
                destination.join("metadata.redb"),
            )?;
            let staging = destination.join("staging");
            std::fs::create_dir(&staging)?;
            for entry in std::fs::read_dir(path.join("staging"))? {
                let entry = entry?;
                std::fs::copy(entry.path(), staging.join(entry.file_name()))?;
            }
        }
        let vault = Vault::open(&path, "password")?;
        assert_eq!(vault.pending_record_count()?, 2);
        assert_eq!(vault.read_file("first")?, b"first body");
        vault.flush_pending_records()?;
        assert_eq!(vault.pending_record_count()?, 0);
        let old = before
            .into_iter()
            .map(|entry| (entry.device, entry.seq))
            .collect::<Vec<_>>();
        let segments = vault.export_segments_since(&old)?;
        assert_eq!(segments.len(), 1);
        let inner = vault.lock_inner()?;
        let header = segment::peek_header(&segments[0].1)?;
        let index = inner
            .index_keys
            .get(&header.epoch)
            .ok_or_else(|| Error::Corrupted("Missing pending test key".into()))?;
        let decoded = inner.decode_index_segment(&segments[0].1, index)?;
        assert_eq!(decoded.records.len(), 2);
        assert_eq!(decoded.record_commits.len(), 2);
        drop(inner);
        for (_, bytes) in &segments {
            reader.import_segment(bytes)?;
        }
        reader.set_content_source(vault.cached_ciphertext_source()?)?;
        reader.fetch_missing_content()?;
        assert_eq!(reader.read_file("first")?, b"first body");
        assert_eq!(reader.read_file("second")?, b"second body");
        reader.fsck(true)?;
        vault.fsck(true)?;
        assert_eq!(vault.read_file("second")?, b"second body");
        Ok(())
    }

    #[test]
    fn deferred_overwrites_keep_parents_and_flush_before_an_immediate_mutation() -> Result<()> {
        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path(), "password")?;
        vault.lock_inner()?.publisher_signal.stop();
        for body in [b"first body".as_slice(), b"second body".as_slice()] {
            let staged = vault
                .prepare_write("same")?
                .read_from_reader(std::io::Cursor::new(body))?;
            vault.commit_write_deferred(staged)?;
        }
        assert_eq!(vault.file_history("same")?.len(), 2);
        assert_eq!(vault.fsck(true)?.pending_record_count, 2);
        assert_eq!(
            vault.publish_pending_if_due(&PublisherOptions {
                publish_window_ms: 60_000,
                ..Default::default()
            })?,
            0
        );
        let mut options = vault.write_options()?;
        options.publisher.publish_window_ms = 0;
        vault.set_write_options(options)?;
        vault.write_file("same", b"third body")?;
        assert_eq!(vault.pending_record_count()?, 0);
        assert_eq!(vault.file_history("same")?.len(), 3);
        assert_eq!(vault.read_file("same")?, b"third body");
        vault.fsck(true)?;
        let staged = vault
            .prepare_write("last")?
            .read_from_reader(std::io::Cursor::new(b"last body"))?;
        vault.commit_write_deferred(staged)?;
        assert_eq!(
            vault.publish_pending_if_due(&PublisherOptions {
                publish_window_ms: 0,
                ..Default::default()
            })?,
            1
        );
        assert!(
            vault
                .publish_pending_if_due(&PublisherOptions {
                    publish_window_ms: 3_600_001,
                    ..Default::default()
                })
                .is_err()
        );
        Ok(())
    }
}
