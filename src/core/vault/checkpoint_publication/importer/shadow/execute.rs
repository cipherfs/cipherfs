//! Actual original effects over the durable causal source order.
//! Common retention/projection factories are shared with ordinary admission.
//! Source-body copies, type/head discovery and control factories still need
//! further bounded splitting beyond the parent/occurrence effect worker.
use super::*;
use crate::core::index::{
    IndexRecord, VersionId,
    apply::{self, IndexEvent},
    causal_source::CausalSource,
};
use crate::core::storage::{
    checkpoint_input as input_work, checkpoint_merge as originals,
    entry_store::retention,
    metadata_store::{ReadTx, StoredVersion, WriteTx, segment_key},
    retirement_work, unpublished,
    version_children::counting,
};
use std::ops::Bound::{Excluded, Unbounded};

pub(super) mod verify;
pub(super) const KEY: &[u8] = b"checkpoint-execution/v1";
const MAX_BYTES: usize = 16 * 1024;
const RESERVE_BYTES: usize = 32 * 1024;
const OP_BYTES: usize = 8192;
pub(super) const OWN_KEY: &[u8] = b"checkpoint-execution-own/v1";
const OWN_CONTROL_BYTES: usize = 24 * 1024;
const EXEC_ORIGINALS: i32 = pb::LocalCheckpointExecutionPhase::OriginalRecords as i32;
const EXEC_TARGETS: i32 = pb::LocalCheckpointExecutionPhase::FinalTargets as i32;
const EXEC_LOCAL: i32 = pb::LocalCheckpointExecutionPhase::LocalNamespace as i32;
const EXEC_COMPLETE: i32 = pb::LocalCheckpointExecutionPhase::Complete as i32;

pub(super) struct Progress(pub(super) pb::LocalCheckpointExecution);
impl WireValue for Progress {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        let p = &self.0;
        if p.base_savepoint_id != 0
            || p.authority_fingerprint.len() != 32
            || p.own_device.len() != 32
            || !(EXEC_ORIGINALS..=EXEC_COMPLETE).contains(&p.phase)
            || p.after_record_ordinal
                .as_ref()
                .is_some_and(|v| v.len() != 4)
            || p.next_source_index > p.source_count
            || p.visited_original_count > p.original_count
            || p.accepted_version_count > p.visited_original_count
            || p.after_version_id.as_ref().is_some_and(|v| v.len() != 32)
            || p.after_local_entry_id
                .as_ref()
                .is_some_and(|v| v.len() != 16)
            || p.visited_local_entry_count > p.local_entry_count
            || p.removed_local_entry_count > p.visited_local_entry_count
            || (p.phase < EXEC_LOCAL
                && (p.visited_local_entry_count != 0 || p.after_local_entry_id.is_some()))
            || (p.phase == EXEC_COMPLETE && p.visited_local_entry_count != p.local_entry_count)
            || (p.phase != EXEC_ORIGINALS
                && (p.next_source_index != p.source_count
                    || p.after_record_ordinal.is_some()
                    || p.visited_original_count != p.original_count))
            || (p.phase == EXEC_ORIGINALS && p.after_version_id.is_some())
            || (p.next_source_index == p.source_count && p.after_record_ordinal.is_some())
        {
            return Err(invalid("Invalid original execution cursor"));
        }
        if let Some(input) = &p.original_input {
            input_work::Progress(input.clone()).encode_wire()?;
            if p.phase != EXEC_ORIGINALS || p.next_source_index == p.source_count {
                return Err(invalid(
                    "Original source scan differs from execution coverage",
                ));
            }
        }
        if let Some(count) = &p.child_count {
            counting::Count(count.clone()).encode_wire()?;
            if p.phase != EXEC_ORIGINALS
                || p.next_source_index == p.source_count
                || count.processed_child_count > p.original_count
                || p.original_input.as_ref().is_none_or(|input| {
                    input.phase != pb::LocalCheckpointOriginalInputPhase::Complete as i32
                        || input.source_position != count.source_position
                        || input
                            .version
                            .as_ref()
                            .is_none_or(|v| v.claimed_identity != count.version_id)
                })
            {
                return Err(invalid("Late-parent count differs from execution coverage"));
            }
        }
        if let Some(retained) = &p.retention {
            retention::Progress(retained.clone()).encode_wire()?;
            if p.phase != EXEC_ORIGINALS
                || p.next_source_index == p.source_count
                || retained.retirement_source_count > p.original_count
                || p.original_input.as_ref().is_none_or(|input| {
                    input.phase != pb::LocalCheckpointOriginalInputPhase::Complete as i32
                        || input.source_position != retained.source_position
                        || input
                            .version
                            .as_ref()
                            .is_none_or(|v| v.claimed_identity != retained.version_id)
                        || (!retained.source_fingerprint.is_empty()
                            && input.source.as_ref().is_none_or(|s| {
                                s.source_fingerprint != retained.source_fingerprint
                            }))
                        || (!retained.source_fingerprint.is_empty()
                            && retained.phase >= retention::RETAIN_REPLACEMENT
                            && input.references.as_ref().is_none_or(|r| !r.complete))
                })
                || p.child_count.as_ref().is_some_and(|c| {
                    !c.complete
                        || c.source_position != retained.source_position
                        || c.version_id != retained.version_id
                })
            {
                return Err(invalid("Retention differs from execution coverage"));
            }
        }
        let bytes = p.encode_to_vec();
        if bytes.len() > MAX_BYTES {
            return Err(invalid("Original execution cursor exceeds bound"));
        }
        Ok(bytes)
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_BYTES {
            return Err(invalid("Original execution cursor exceeds bound"));
        }
        let p = Self(canonical(bytes)?);
        if p.encode_wire()? != bytes {
            return Err(invalid("Noncanonical original execution cursor"));
        }
        Ok(p)
    }
}
impl Progress {
    pub(super) fn complete(&self) -> bool {
        self.0.phase == EXEC_COMPLETE
    }
    fn fresh(tx: &WriteTx<'_>, inner: &VaultInner, state: &State) -> Result<Self> {
        Ok(Self(pb::LocalCheckpointExecution {
            phase: EXEC_ORIGINALS,
            authority_fingerprint: tx
                .policy_authority()
                .ok_or_else(|| invalid("Original execution authority is not verified"))?
                .to_vec(),
            source_count: state.0.scheduled_source_count,
            original_count: state.0.merged_original_record_count,
            own_device: inner.device_id.0.to_vec(),
            evaluation_time_epoch_ms: retirement_work::observed_time(tx, inner.clock.now_ms())?,
            local_entry_count: tx.row_count(Table::LocalEntries)?,
            ..Default::default()
        }))
    }
}
pub(super) fn read(tx: &ReadTx<'_>, state: &State) -> Result<Option<Progress>> {
    let p = tx.get_sealed_bounded::<Progress>(Table::Settings, KEY, MAX_BYTES + 128)?;
    if state.0.phase < SHADOW_EXECUTING_ORIGINAL_EFFECTS {
        if p.is_some() {
            return Err(invalid("Original execution precedes prepared members"));
        }
    } else if p.as_ref().is_none_or(|p| {
        p.complete() != (state.0.phase >= SHADOW_ORIGINAL_EFFECTS_APPLIED_PRIVATELY)
            || p.0.source_count != state.0.scheduled_source_count
            || p.0.original_count != state.0.merged_original_record_count
    }) {
        return Err(invalid("Original execution outer coverage differs"));
    }
    Ok(p)
}
pub(super) fn check(tx: &ReadTx<'_>, state: &State) -> Result<()> {
    if let Some(p) = read(tx, state)? {
        p.encode_wire()?;
        if tx.policy_authority().as_ref().map(|h| h.as_slice())
            != Some(p.0.authority_fingerprint.as_slice())
        {
            return Err(invalid("Original execution final authority differs"));
        }
        if p.0.next_source_index < p.0.source_count {
            schedule::ordered(tx, p.0.next_source_index)?;
        }
        if let Some(input) = &p.0.original_input {
            let source = schedule::ordered(tx, p.0.next_source_index)?;
            if next_original(tx, source, p.0.after_record_ordinal.as_deref())?
                .is_none_or(|row| row.0 != input.source_position)
            {
                return Err(invalid("Original source scan position differs"));
            }
            input_work::check_context(tx, &input_work::Progress(input.clone()), source)?;
        }
        if let Some(count) = &p.0.child_count {
            let source = schedule::ordered(tx, p.0.next_source_index)?;
            let next = next_original(tx, source, p.0.after_record_ordinal.as_deref())?
                .ok_or_else(|| invalid("Counted parent has no pending original"))?;
            if next.0 != count.source_position {
                return Err(invalid("Counted parent original position differs"));
            }
            if !counting::needed(
                tx,
                &VersionId(crate::core::helpers::try_bytes_into(&count.version_id)?),
            )? {
                return Err(invalid("Counted parent identity or retained state differs"));
            }
        }
        if let Some(retained) = &p.0.retention {
            let source = schedule::ordered(tx, p.0.next_source_index)?;
            if next_original(tx, source, p.0.after_record_ordinal.as_deref())?
                .is_none_or(|row| row.0 != retained.source_position)
            {
                return Err(invalid("Retention original position differs"));
            }
            retention::check_context(tx, &retention::Progress(retained.clone()))?;
        }
        if let Some(own) = tx.get_sealed_bounded::<unpublished::activation::Progress>(
            Table::Settings,
            OWN_KEY,
            unpublished::activation::MAX_BYTES,
        )? {
            if p.0.phase != EXEC_ORIGINALS
                || p.0.child_count.is_some()
                || p.0.retention.is_some()
                || p.0.original_input.is_some()
                || own.0.complete
                || p.0.next_source_index == p.0.source_count
                || own.0.device != schedule::ordered(tx, p.0.next_source_index)?.device.0
                || schedule::ordered(tx, p.0.next_source_index)?.seq != own.0.sequence
                || own.0.device != p.0.own_device
                || next_original(
                    tx,
                    schedule::ordered(tx, p.0.next_source_index)?,
                    p.0.after_record_ordinal.as_deref(),
                )?
                .is_some()
            {
                return Err(invalid("Own activation differs from execution source"));
            }
        }
    } else if tx.get_raw_prefix(Table::Settings, OWN_KEY, 0)?.is_some() {
        return Err(invalid("Own activation precedes original execution"));
    }
    Ok(())
}
pub(super) fn step(
    inner: &VaultInner,
    row: &Registration,
    shadow: &Shadow,
    mut state: State,
) -> Result<CheckpointShadowProgress> {
    if state.0.phase >= SHADOW_ORIGINAL_EFFECTS_APPLIED_PRIVATELY {
        return report(row, &state);
    }
    if state.0.phase == SHADOW_MEMBERS_PROJECTED_PRIVATELY {
        let tx = shadow.db.write()?;
        if tx.get_raw(Table::Settings, KEY)?.is_some() {
            return Err(invalid("Unstarted execution has progress"));
        }
        let p = Progress::fresh(&tx, inner, &state)?;
        state.0.phase = SHADOW_EXECUTING_ORIGINAL_EFFECTS;
        tx.put_sealed(Table::Settings, KEY, &p)?;
        inputs::capture_counts(&tx, &mut state)?;
        tx.put_sealed(Table::Settings, PROGRESS, &state)?;
        tx.commit()?;
        shadow_exit("after-execution-base-pinned");
    } else {
        let sources = shadow.db.read()?;
        let mut p = read(&sources, &state)?
            .ok_or_else(|| invalid("Original execution progress is missing"))?;
        let tx = shadow.db.write()?;
        let before = (
            p.0.visited_original_count,
            p.0.next_source_index,
            p.0.accepted_version_count,
            p.0.visited_local_entry_count,
        );
        let activity = run(
            &sources,
            &tx,
            &shadow.execution.membership,
            &shadow.archived_compacted,
            row.options()?,
            &mut p,
        )?;
        if !activity.advanced {
            return Err(invalid("Original execution did not advance"));
        }
        // Drop the read snapshot before committing so redb reclaims freed COW pages immediately.
        drop(sources);
        save(&tx, &mut state, &p)?;
        let own_pending = tx.get_raw_prefix(Table::Settings, OWN_KEY, 0)?.is_some();
        let child_pending =
            p.0.child_count
                .as_ref()
                .is_some_and(|c| c.processed_child_count > 0);
        let retention_pending =
            p.0.retention
                .as_ref()
                .is_some_and(|r| r.next_parent_ordinal > 0 || r.next_unit_ordinal > 0);
        let value_root_pending =
            p.0.retention
                .as_ref()
                .and_then(|r| r.replacement.as_ref())
                .is_some_and(|r| {
                    r.phase >= crate::core::storage::local_value_pages::replacement::REPLACE_CLEANUP
                        && r.new_present
                        && !r.unchanged
                });
        tx.commit()?;
        if p.0.accepted_version_count > before.2 {
            shadow_exit("after-version-effects-applied");
        }
        if p.0.visited_original_count > before.0 {
            shadow_exit("after-original-effects-applied");
        }
        if p.0.next_source_index > before.1 {
            shadow_exit("after-source-effects-applied");
        }
        if p.0.visited_local_entry_count > before.3 {
            shadow_exit("after-local-namespace-checked");
        }
        if activity.own_activation && own_pending {
            shadow_exit("after-own-protection-input");
        }
        if activity.child_count && child_pending {
            shadow_exit("after-parent-children-count");
        }
        if activity.retention && retention_pending {
            shadow_exit("after-version-reference-retained");
        }
        if activity.retention && value_root_pending {
            shadow_exit("after-version-value-root-switched");
        }
        if p.complete() {
            shadow_exit("after-original-execution-complete");
        }
    }
    report(row, &shadow.state(row)?)
}
fn save(tx: &WriteTx<'_>, state: &mut State, p: &Progress) -> Result<()> {
    save_with_overrides(tx, state, p, None)
}
pub(super) fn save_with_overrides(
    tx: &WriteTx<'_>,
    state: &mut State,
    p: &Progress,
    overrides: Option<inputs::OmittedPoolCounts>,
) -> Result<()> {
    state.0.phase = if p.complete() {
        SHADOW_ORIGINAL_EFFECTS_APPLIED_PRIVATELY
    } else {
        SHADOW_EXECUTING_ORIGINAL_EFFECTS
    };
    tx.put_sealed(Table::Settings, KEY, p)?;
    inputs::capture_counts_with_overrides(tx, state, overrides)?;
    tx.put_sealed(Table::Settings, PROGRESS, state)
}
fn next_original(
    sources: &ReadTx<'_>,
    source: SegmentRef,
    after: Option<&[u8]>,
) -> Result<Option<(Vec<u8>, usize)>> {
    if after.is_some_and(|value| value.len() != 4) {
        return Err(invalid("Invalid original ordinal cursor"));
    }
    let prefix = segment_key(&source.device, source.seq);
    let start = after.map(|ordinal| [prefix.as_slice(), ordinal, &[0]].concat());
    let end = crate::core::helpers::prefix_end(&prefix);
    let Some((key, value)) = sources.first_raw_bounded(
        Table::CheckpointMergedOriginals,
        start.as_deref().unwrap_or(&prefix),
        Some(&end),
        44,
        originals::ORIGINAL_MAX_BYTES + 128,
    )?
    else {
        return Ok(None);
    };
    if key.len() != 44 {
        return Err(invalid("Original execution source row exceeds its bound"));
    }
    let cost = originals::read_cost(sources, &key, &value)?;
    Ok(Some((key, cost)))
}
fn apply(
    tx: &WriteTx<'_>,
    original: originals::Original,
    membership: &crate::core::index::MembershipView,
    archived_compacted: &BTreeSet<VersionId>,
    retained: Option<&retention::Progress>,
) -> Result<Option<VersionId>> {
    let record = original.record(
        tx.crypto().version_file(),
        &crate::core::storage::manifest_pages::TxPages(tx),
    )?;
    let mut effects = apply::AcceptEffects::default();
    let extra = (!archived_compacted.is_empty()).then_some(archived_compacted);
    let selected = if let IndexRecord::Version(record) = record {
        let stored = StoredVersion {
            record,
            epoch: original.epoch,
            device: original.source.device,
            seq: original.source.seq,
            ordinal: original.ordinal,
            time_ms: original.time_ms,
            original_record_body: original.record_body,
        };
        let ready = retention::finish(
            tx,
            stored,
            retained.ok_or_else(|| invalid("Original version has no complete retention"))?,
        )?;
        apply::apply_prepared_original_version_with_compacted(ready, extra, &mut effects)?
    } else {
        if retained.is_some() {
            return Err(invalid("Retained input is not an original version"));
        }
        let event = IndexEvent {
            record,
            record_body: original.record_body,
            device: original.source.device,
            seq: original.source.seq,
            ordinal: original.ordinal,
            time_ms: original.time_ms,
        };
        if !original.eligible
            || (crate::core::index::membership::is_membership_input(&event.record)
                && !matches!(event.record, IndexRecord::RetentionPolicy(_)))
        {
            let admission = crate::core::storage::policy_order::begin_admission(tx)?;
            tx.put_index_event(&event)?;
            if matches!(event.record, IndexRecord::RetentionPolicy(_)) {
                crate::core::storage::policy_order::reject_original(tx, &event.device, event.seq);
            }
            admission.complete()?;
        } else {
            let source = CausalSource::read(tx, original.source)?;
            apply::apply_original_control(
                tx,
                &source,
                &event,
                &mut membership.clone(),
                &mut effects,
            )?;
        }
        None
    };
    // Final target refresh runs after every source and own protection has closed.
    // Parent/control related-set loops in common factories still await splitting.
    Ok(selected)
}
#[derive(Default)]
pub(super) struct Activity {
    pub(super) advanced: bool,
    own_activation: bool,
    child_count: bool,
    retention: bool,
}

pub(super) fn run(
    sources: &ReadTx<'_>,
    tx: &WriteTx<'_>,
    membership: &crate::core::index::MembershipView,
    archived_compacted: &BTreeSet<VersionId>,
    options: CheckpointShadowOptions,
    p: &mut Progress,
) -> Result<Activity> {
    p.encode_wire()?;
    let before = p.0.clone();
    let mut activity = Activity::default();
    let mut remaining = options
        .step_max_bytes
        .checked_sub(RESERVE_BYTES)
        .ok_or_else(|| invalid("Original execution byte allowance is too small"))?;
    let maximum = remaining;
    let own = DeviceId(crate::core::helpers::try_bytes_into(&p.0.own_device)?);
    for _ in 0..options.step_max_count {
        if p.complete() {
            break;
        }
        if remaining < OP_BYTES {
            break;
        }
        if p.0.phase == EXEC_ORIGINALS {
            if p.0.next_source_index == p.0.source_count {
                if p.0.visited_original_count != p.0.original_count {
                    return Err(invalid("Original execution union coverage differs"));
                }
                p.0.phase = EXEC_TARGETS;
                remaining -= OP_BYTES;
                continue;
            }
            let source = schedule::ordered(sources, p.0.next_source_index)?;
            if let Some((key, length)) =
                next_original(sources, source, p.0.after_record_ordinal.as_deref())?
            {
                let fresh = p.0.original_input.is_none();
                let mut input =
                    p.0.original_input
                        .clone()
                        .map(input_work::Progress)
                        .map(Ok)
                        .unwrap_or_else(|| input_work::fresh(&key, source))?;
                if input.0.source_position != key || input.source()? != source {
                    return Err(invalid("Original source scan moved to another carrier"));
                }
                if input.0.phase != pb::LocalCheckpointOriginalInputPhase::Complete as i32 {
                    let (used, changed) =
                        input_work::advance(sources, &mut input, remaining - OP_BYTES)?;
                    if !changed && !fresh {
                        if remaining == maximum {
                            return Err(invalid(
                                "Original source cannot fit captured byte allowance",
                            ));
                        }
                        break;
                    }
                    p.0.original_input = Some(input.0);
                    remaining -= OP_BYTES
                        .checked_add(used)
                        .filter(|n| *n <= remaining)
                        .ok_or_else(|| invalid("Original source scan byte allowance exceeded"))?;
                    continue;
                }
                let version_id = input.version_id()?;
                if version_id.is_some() && membership.is_read_only(&source.device) {
                    // Preserve the authenticated original in the merge pool.
                    // Skip the derived retention work, including parent edges.
                    p.0.original_input = None;
                    p.0.after_record_ordinal = Some(key[40..].to_vec());
                    p.0.visited_original_count += 1;
                    remaining -= OP_BYTES;
                    continue;
                }
                if let Some(count) = &p.0.child_count {
                    if count.source_position != key {
                        return Err(invalid("Late-parent count moved to a different original"));
                    }
                    if !count.complete {
                        let mut count = counting::Count(count.clone());
                        counting::advance(tx, &mut count, p.0.original_count)?;
                        p.0.child_count = Some(count.0);
                        activity.child_count = true;
                        remaining -= OP_BYTES;
                        continue;
                    }
                }
                if p.0.child_count.is_none() {
                    if let Some(id) = version_id {
                        if counting::needed(tx, &id)? {
                            p.0.child_count = Some(counting::fresh(id, key.clone())?.0);
                            activity.child_count = true;
                            remaining -= OP_BYTES;
                            continue;
                        }
                    }
                }
                if let Some(saved) = &p.0.retention {
                    if saved.phase < retention::RETAIN_REPLACEMENT {
                        let mut retained = retention::Progress(saved.clone());
                        let (used, changed) = retention::advance_streamed(
                            tx,
                            sources,
                            &mut input,
                            &mut retained,
                            p.0.original_count,
                            remaining - OP_BYTES,
                        )?;
                        if !changed {
                            if remaining == maximum {
                                return Err(invalid(
                                    "Original reference cannot fit captured byte allowance",
                                ));
                            }
                            break;
                        }
                        p.0.original_input = Some(input.0);
                        p.0.retention = Some(retained.0);
                        activity.retention = true;
                        remaining -= OP_BYTES
                            .checked_add(used)
                            .filter(|n| *n <= remaining)
                            .ok_or_else(|| invalid("Original reference byte allowance exceeded"))?;
                        continue;
                    }
                }
                let cost = length
                    .checked_mul(2)
                    .and_then(|n| n.checked_add(OP_BYTES))
                    .ok_or_else(|| invalid("Original execution cost overflow"))?;
                if cost > maximum {
                    return Err(invalid(
                        "One original exceeds the captured execution allowance",
                    ));
                }
                if cost > remaining {
                    break;
                }
                let original = originals::original(
                    sources,
                    source.device,
                    source.seq,
                    u32::from_be_bytes(crate::core::helpers::try_bytes_into(&key[40..])?),
                )?;
                if original.source != source {
                    return Err(invalid("Execution original differs from scheduled source"));
                }
                // Pages arrive with the checkpoint in the shadow, or are already held.
                let shadow = crate::core::storage::manifest_pages::TxPages(tx);
                let held = crate::core::storage::manifest_pages::TxPages(sources);
                let pages = crate::core::index::manifest::Layered(&shadow, &held);
                input.verify_loaded(&original, &pages)?;
                if let IndexRecord::Version(record) =
                    original.record(tx.crypto().version_file(), &pages)?
                {
                    let stored = StoredVersion {
                        record,
                        epoch: original.epoch,
                        device: original.source.device,
                        seq: original.source.seq,
                        ordinal: original.ordinal,
                        time_ms: original.time_ms,
                        original_record_body: original.record_body.clone(),
                    };
                    if let Some(saved) = &p.0.retention {
                        if saved.phase != retention::RETAIN_READY {
                            let mut retained = retention::Progress(saved.clone());
                            let (used, changed) = retention::advance_bounded(
                                tx,
                                &stored,
                                &mut retained,
                                p.0.original_count,
                                remaining - cost,
                            )?;
                            if !changed {
                                if remaining == maximum {
                                    return Err(invalid(
                                        "Original replacement cannot fit captured execution allowance",
                                    ));
                                }
                                break;
                            }
                            p.0.retention = Some(retained.0);
                            activity.retention = true;
                            remaining -= cost
                                .checked_add(used)
                                .filter(|v| *v <= remaining)
                                .ok_or_else(|| {
                                    invalid("Original replacement byte total exceeds allowance")
                                })?;
                            continue;
                        }
                    } else {
                        let selected = original.eligible
                            && apply::checkpoint_version_selected(tx, &stored, membership)?;
                        let children = p.0.child_count.clone().map(counting::Count);
                        let mut retained =
                            retention::fresh(tx, &stored, selected, children.as_ref())?;
                        retained.0.source_fingerprint = input
                            .0
                            .source
                            .as_ref()
                            .ok_or_else(|| invalid("Retained original source fence is missing"))?
                            .source_fingerprint
                            .clone();
                        p.0.retention = Some(retained.0);
                        activity.retention = true;
                        remaining -= cost;
                        continue;
                    }
                }
                let ordinal = original.ordinal;
                let retained = p.0.retention.clone().map(retention::Progress);
                if let Some(id) = apply(
                    tx,
                    original,
                    membership,
                    archived_compacted,
                    retained.as_ref(),
                )? {
                    let mut carried = tx.seg_versions(&source.device, source.seq)?;
                    carried.push(id);
                    tx.put_plain(
                        Table::SegVersions,
                        &segment_key(&source.device, source.seq),
                        &carried,
                    )?;
                    p.0.accepted_version_count += 1;
                }
                p.0.child_count = None;
                p.0.retention = None;
                p.0.original_input = None;
                p.0.after_record_ordinal = Some(ordinal.to_be_bytes().to_vec());
                p.0.visited_original_count += 1;
                remaining -= cost;
            } else {
                if p.0.child_count.is_some()
                    || p.0.retention.is_some()
                    || p.0.original_input.is_some()
                {
                    return Err(invalid("Late-parent count outlived its original"));
                }
                let own_source = source.device == own
                    && tx
                        .get_plain::<()>(Table::Unpublished, &source.seq.to_be_bytes())?
                        .is_some();
                if own_source {
                    if remaining <= OWN_CONTROL_BYTES {
                        break;
                    }
                    let mut activation = if let Some(p) = tx
                        .get_sealed_bounded::<unpublished::activation::Progress>(
                            Table::Settings,
                            OWN_KEY,
                            unpublished::activation::MAX_BYTES,
                        )? {
                        p
                    } else {
                        unpublished::activation::fresh(tx, own, source.seq)?
                    };
                    let (bytes, changed) = unpublished::activation::advance(
                        tx,
                        own,
                        source.seq,
                        &mut activation,
                        remaining - OWN_CONTROL_BYTES,
                    )?;
                    let extra_cursor_bytes =
                        activation.encode_wire()?.len().saturating_sub(24 * 1024);
                    let own_cost = OWN_CONTROL_BYTES
                        .checked_add(bytes)
                        .and_then(|n| n.checked_add(extra_cursor_bytes))
                        .filter(|n| *n <= remaining)
                        .ok_or_else(|| {
                            invalid("Own cursor cannot fit the captured execution byte allowance")
                        })?;
                    if !changed {
                        if remaining == maximum {
                            return Err(invalid(
                                "Own original cannot fit the captured execution byte allowance",
                            ));
                        }
                        break;
                    }
                    activity.own_activation = true;
                    remaining -= own_cost;
                    if !activation.0.complete {
                        tx.put_sealed(Table::Settings, OWN_KEY, &activation)?;
                        continue;
                    }
                    tx.remove_raw(Table::Settings, OWN_KEY)?;
                }
                p.0.next_source_index += 1;
                p.0.after_record_ordinal = None;
                if !own_source {
                    remaining -= OP_BYTES;
                }
            }
        } else if p.0.phase == EXEC_TARGETS {
            let key = crate::core::storage::entry_store::location_page(
                tx,
                p.0.after_version_id.as_deref(),
                1,
            )?
            .pop()
            .map(|(key, _, _)| key.to_vec());
            if let Some(key) = key {
                let id = VersionId(crate::core::helpers::try_bytes_into(&key)?);
                retirement_work::refresh_target(tx, own, id, p.0.evaluation_time_epoch_ms)?;
                p.0.after_version_id = Some(key);
            } else {
                // Rejection publication and resumable local maintenance are
                // separate from applying the complete signed original union.
                p.0.phase = EXEC_LOCAL;
            }
            remaining -= OP_BYTES;
        } else {
            let lower = if p.0.after_local_entry_id.is_none() {
                Unbounded
            } else {
                Excluded(p.0.after_local_entry_id.as_deref().unwrap_or_default())
            };
            let table = tx
                .coordinated_transaction()?
                .open_table(Table::LocalEntries.definition())
                .map_err(db_error)?;
            let key = table
                .range((lower, Unbounded))
                .map_err(db_error)?
                .next()
                .transpose()
                .map_err(db_error)?
                .map(|(key, _)| key.value().to_vec());
            drop(table);
            let Some(key) = key else {
                if p.0.visited_local_entry_count != p.0.local_entry_count {
                    return Err(invalid("Local namespace closure coverage differs"));
                }
                p.0.phase = EXEC_COMPLETE;
                remaining -= OP_BYTES;
                continue;
            };
            let cost = crate::core::storage::local_value_pages::full_read_cost_bound(
                tx,
                Table::LocalEntries,
                &key,
            )?
            .checked_mul(2)
            .and_then(|n| n.checked_add(OP_BYTES))
            .ok_or_else(|| invalid("Local namespace closure cost overflow"))?;
            if cost > maximum {
                return Err(invalid(
                    "One local entry exceeds the captured execution allowance",
                ));
            }
            if cost > remaining {
                break;
            }
            let id = crate::core::index::FileId(crate::core::helpers::try_bytes_into(&key)?);
            let entry = crate::core::storage::local_entries::by_id(tx, &id)?
                .ok_or_else(|| invalid("Local closure entry is missing"))?;
            if entry.id != id {
                return Err(invalid("Local closure identity differs"));
            }
            if crate::core::vault::local_only::shadowed_local_entry(tx, &entry)? {
                // Only logical ownership changes in the inactive generation.
                // Physical cache reclamation follows publication and pin checks.
                crate::core::storage::local_entries::remove(tx, &entry)?;
                p.0.removed_local_entry_count += 1;
            }
            p.0.visited_local_entry_count += 1;
            p.0.after_local_entry_id = Some(key);
            remaining -= cost;
        }
    }
    p.encode_wire()?;
    activity.advanced = p.0 != before || activity.own_activation;
    Ok(activity)
}
