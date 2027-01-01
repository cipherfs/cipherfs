//! Reclamation plans and completions applied from signed sources.
use super::metadata_store::{Table, TxRead, WriteTx};
use crate::core::index::finality::retained_state::PageList;
use crate::core::index::finality::{ReclamationCompleted, ReclamationPlan};
use crate::core::index::{DeviceId, StoreId, apply::IndexEvent};
use crate::core::wire::{
    WireValue, generated as shared,
    index::{device_from_bytes, device_to_bytes, digest_from_proto, digest_to_proto},
    metadata_generated as pb, required,
};
use crate::core::{Error, Result};
use prost::Message;

/// Position of the record that carried a plan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::core) struct Position {
    pub(in crate::core) author: DeviceId,
    pub(in crate::core) seq: u64,
    pub(in crate::core) ordinal: u32,
}

/// A plan with its author and position.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::core) struct StoredPlan {
    pub(in crate::core) position: Position,
    pub(in crate::core) plan: ReclamationPlan,
}

fn invalid(message: &str) -> Error {
    Error::Corrupted(message.into())
}

fn plan_to_proto(plan: &ReclamationPlan) -> Result<shared::ReclamationPlan> {
    plan.to_proto()
}

fn plan_from_proto(value: &shared::ReclamationPlan) -> Result<ReclamationPlan> {
    ReclamationPlan::from_proto(value)
}

impl WireValue for pb::LocalReclamationPlan {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        if self.seq == 0 {
            return Err(invalid("Stored reclamation plan has no source"));
        }
        device_from_bytes(&self.author_device_id)?;
        plan_from_proto(required(self.plan.as_ref(), "stored plan")?)?;
        Ok(self.encode_to_vec())
    }

    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        let value: Self = crate::core::wire::decode_message(bytes)?;
        if value.encode_wire()? != bytes {
            return Err(invalid("Noncanonical stored reclamation plan"));
        }
        Ok(value)
    }
}

impl WireValue for pb::LocalReclamationCompletion {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        if self.seq == 0 {
            return Err(invalid("Stored reclamation completion has no source"));
        }
        device_from_bytes(&self.author_device_id)?;
        let completed = required(self.completed.as_ref(), "stored completion")?;
        ReclamationCompleted {
            plan: digest_from_proto(required(completed.plan.as_ref(), "completed plan")?)?,
        }
        .validate()?;
        Ok(self.encode_to_vec())
    }

    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        let value: Self = crate::core::wire::decode_message(bytes)?;
        if value.encode_wire()? != bytes {
            return Err(invalid("Noncanonical stored reclamation completion"));
        }
        Ok(value)
    }
}

/// Store an applied plan. The same plan applied again must come from the same position.
pub(in crate::core) fn put_plan(
    tx: &WriteTx<'_>,
    source: DeviceId,
    seq: u64,
    event: &IndexEvent,
    plan: &ReclamationPlan,
) -> Result<()> {
    let identity = plan.identity()?;
    let row = pb::LocalReclamationPlan {
        author_device_id: device_to_bytes(source),
        seq,
        ordinal: event.ordinal,
        plan: Some(plan_to_proto(plan)?),
    };
    // The same plan published twice keeps the position that sorts first, so
    // every device records the same author and position whatever the order.
    if let Some(existing) =
        tx.get_sealed::<pb::LocalReclamationPlan>(Table::ReclamationPlans, &identity)?
    {
        let position = |row: &pb::LocalReclamationPlan| -> Result<_> {
            Ok((
                device_from_bytes(&row.author_device_id)?,
                row.seq,
                row.ordinal,
            ))
        };
        if position(&existing)? <= position(&row)? {
            return Ok(());
        }
    }
    tx.put_sealed(Table::ReclamationPlans, &identity, &row)
}

/// The plan with this identity, if applied.
pub(in crate::core) fn plan(
    tx: &(impl TxRead + ?Sized),
    identity: &[u8; 32],
) -> Result<Option<StoredPlan>> {
    if !tx.table_exists(Table::ReclamationPlans)? {
        return Ok(None);
    }
    tx.get_sealed::<pb::LocalReclamationPlan>(Table::ReclamationPlans, identity)?
        .map(|row| {
            Ok(StoredPlan {
                position: Position {
                    author: device_from_bytes(&row.author_device_id)?,
                    seq: row.seq,
                    ordinal: row.ordinal,
                },
                plan: plan_from_proto(required(row.plan.as_ref(), "stored plan")?)?,
            })
        })
        .transpose()
}

/// Store an applied completion by plan, author and position.
pub(in crate::core) fn put_completion(
    tx: &WriteTx<'_>,
    source: DeviceId,
    seq: u64,
    event: &IndexEvent,
    completed: &ReclamationCompleted,
) -> Result<()> {
    let key = [
        completed.plan.as_slice(),
        source.0.as_slice(),
        &seq.to_be_bytes(),
        &event.ordinal.to_be_bytes(),
    ]
    .concat();
    let row = pb::LocalReclamationCompletion {
        author_device_id: device_to_bytes(source),
        seq,
        ordinal: event.ordinal,
        completed: Some(shared::ReclamationCompleted {
            plan: Some(digest_to_proto(&completed.plan)),
        }),
    };
    tx.put_sealed(Table::ReclamationCompletions, &key, &row)
}

/// A completion record applied here, with the position of its author.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::core) struct StoredCompletion {
    pub(in crate::core) position: Position,
    pub(in crate::core) completed: ReclamationCompleted,
}

/// The completions applied for a plan, in the order of their position:
/// author, then sequence, then ordinal.
pub(in crate::core) fn completions(
    tx: &(impl TxRead + ?Sized),
    plan: &[u8; 32],
) -> Result<Vec<StoredCompletion>> {
    if !tx.table_exists(Table::ReclamationCompletions)? {
        return Ok(Vec::new());
    }
    let end = crate::core::helpers::prefix_end(plan);
    tx.range_raw(Table::ReclamationCompletions, plan, Some(&end), usize::MAX)?
        .into_iter()
        .map(|(key, sealed)| {
            let row = tx.open_sealed::<pb::LocalReclamationCompletion>(
                Table::ReclamationCompletions,
                &key,
                &sealed,
            )?;
            let completed = required(row.completed.as_ref(), "stored completion")?;
            Ok(StoredCompletion {
                position: Position {
                    author: device_from_bytes(&row.author_device_id)?,
                    seq: row.seq,
                    ordinal: row.ordinal,
                },
                completed: ReclamationCompleted {
                    plan: digest_from_proto(required(completed.plan.as_ref(), "completed plan")?)?,
                },
            })
        })
        .collect()
}

/// The row an admitted anchor gave a plan it accepted, if any. A plan an
/// anchor listed twice, or two anchors listed, is the same plan: the first
/// accepted row in anchor order stands.
pub(in crate::core) fn accepted_row(
    tx: &(impl TxRead + ?Sized),
    plan: &[u8; 32],
) -> Result<Option<AnchorPlanRow>> {
    Ok(all_anchor_plans(tx)?
        .into_iter()
        .map(|(_, row)| row)
        .find(|row| row.accepted && row.plan == *plan))
}

/// Whether a completion counts: its plan identity matches an accepted plan.
pub(in crate::core) fn counts(row: &AnchorPlanRow, completed: &ReclamationCompleted) -> bool {
    row.accepted && completed.plan == row.plan
}

/// Merge plan and completion rows from any original records still present in
/// the applied log (including proof-carrier segments retained in `Table::Segments`
/// when Format-1 checkpoints prune tags `100..=101` from record shards).
pub(in crate::core) fn rederive(tx: &WriteTx<'_>) -> Result<()> {
    let mut events = Vec::new();
    tx.visit_raw(Table::AuthorIndex, &[], None, |key, _| {
        if key.len() >= 45 && (key[44] == 32 || key[44] == 33) {
            events.push(key[..44].to_vec());
        }
        Ok(())
    })?;
    for key in events {
        let Some(event) = tx.get_sealed::<IndexEvent>(Table::IndexEvents, &key)? else {
            return Err(invalid("Plan original is missing"));
        };
        let applied = tx
            .frontier(&event.device)?
            .is_some_and(|frontier| event.seq <= frontier.applied_seq);
        if !applied {
            continue;
        }
        match &event.record {
            crate::core::index::IndexRecord::ReclamationPlan(plan) => {
                put_plan(tx, event.device, event.seq, &event, plan)?
            }
            crate::core::index::IndexRecord::ReclamationCompleted(completed) => {
                put_completion(tx, event.device, event.seq, &event, completed)?
            }
            _ => {}
        }
    }
    if tx.table_exists(Table::Segments)? {
        let mut proof_segments = Vec::new();
        tx.visit_raw(Table::Segments, &[], None, |key, wire| {
            if key.len() == 40 {
                proof_segments.push((key.to_vec(), wire.to_vec()));
            }
            Ok(())
        })?;
        for (key, wire) in proof_segments {
            let Ok((device, seq)) = crate::core::storage::metadata_store::decode_segment_key(&key)
            else {
                continue;
            };
            let applied = tx
                .frontier(&device)?
                .is_some_and(|frontier| seq <= frontier.applied_seq);
            if !applied {
                continue;
            }
            let Ok(header) = crate::core::index::segment::peek_header(&wire) else {
                continue;
            };
            let Some(index_key) = tx.proof_index_key(header.epoch) else {
                continue;
            };
            let Some(identity_key) = tx.crypto().object_identity_key() else {
                continue;
            };
            let Ok(decoded) = crate::core::index::segment::decode_with_pages(
                &wire,
                &index_key,
                identity_key,
                &crate::core::storage::manifest_pages::TxPages(tx),
            ) else {
                continue;
            };
            for (ordinal, record) in decoded.records.iter().enumerate() {
                if !matches!(
                    record,
                    crate::core::index::IndexRecord::ReclamationPlan(_)
                        | crate::core::index::IndexRecord::ReclamationCompleted(_)
                ) {
                    continue;
                }
                let event = IndexEvent {
                    record: record.clone(),
                    record_body: decoded.record_body(ordinal)?.clone(),
                    device: decoded.device,
                    seq: decoded.seq,
                    ordinal: ordinal as u32,
                    time_ms: decoded.record_commit(ordinal)?.commit_time_ms,
                };
                match &event.record {
                    crate::core::index::IndexRecord::ReclamationPlan(plan) => {
                        put_plan(tx, decoded.device, decoded.seq, &event, plan)?
                    }
                    crate::core::index::IndexRecord::ReclamationCompleted(completed) => {
                        put_completion(tx, decoded.device, decoded.seq, &event, completed)?
                    }
                    _ => {}
                }
            }
        }
    }
    if tx.table_exists(Table::CheckpointContributions)? {
        use crate::core::index::checkpoint::ContributionKind;
        let mut proof_descriptors = Vec::new();
        tx.visit_raw(Table::CheckpointContributions, &[], None, |key, sealed| {
            if key.len() == 41 && key[40] == ContributionKind::SegmentDescriptors as u8 {
                proof_descriptors.push((key.to_vec(), sealed.to_vec()));
            }
            Ok(())
        })?;
        for (key, sealed) in proof_descriptors {
            let Ok((device, seq)) =
                crate::core::storage::metadata_store::decode_segment_key(&key[..40])
            else {
                continue;
            };
            let applied = tx
                .frontier(&device)?
                .is_some_and(|frontier| seq <= frontier.applied_seq);
            if !applied {
                continue;
            }
            let Ok(item) = super::checkpoint_contributions::open(tx, &key, &sealed) else {
                continue;
            };
            let Ok(descriptor) = crate::core::wire::decode_message::<shared::CheckpointSegmentInput>(
                item.contribution.value(),
            ) else {
                continue;
            };
            if descriptor.proof_source.is_empty() {
                continue;
            }
            let wire = &descriptor.proof_source;
            let Ok(header) = crate::core::index::segment::peek_header(wire) else {
                continue;
            };
            let Some(index_key) = tx.proof_index_key(header.epoch) else {
                continue;
            };
            let Some(identity_key) = tx.crypto().object_identity_key() else {
                continue;
            };
            let Ok(decoded) = crate::core::index::segment::decode_with_pages(
                wire,
                &index_key,
                identity_key,
                &crate::core::storage::manifest_pages::TxPages(tx),
            ) else {
                continue;
            };
            for (ordinal, record) in decoded.records.iter().enumerate() {
                if !matches!(
                    record,
                    crate::core::index::IndexRecord::ReclamationPlan(_)
                        | crate::core::index::IndexRecord::ReclamationCompleted(_)
                ) {
                    continue;
                }
                let event = IndexEvent {
                    record: record.clone(),
                    record_body: decoded.record_body(ordinal)?.clone(),
                    device: decoded.device,
                    seq: decoded.seq,
                    ordinal: ordinal as u32,
                    time_ms: decoded.record_commit(ordinal)?.commit_time_ms,
                };
                match &event.record {
                    crate::core::index::IndexRecord::ReclamationPlan(plan) => {
                        put_plan(tx, decoded.device, decoded.seq, &event, plan)?
                    }
                    crate::core::index::IndexRecord::ReclamationCompleted(completed) => {
                        put_completion(tx, decoded.device, decoded.seq, &event, completed)?
                    }
                    _ => {}
                }
            }
        }
    }
    Ok(())
}

/// A plan an admitted anchor listed, with that anchor's verdict.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::core) struct AnchorPlanRow {
    pub(in crate::core) plan: [u8; 32],
    pub(in crate::core) store: StoreId,
    pub(in crate::core) accepted: bool,
    pub(in crate::core) dead_packs: PageList,
    pub(in crate::core) repacked_packs: PageList,
    pub(in crate::core) superseded_objects: PageList,
    pub(in crate::core) delete_count: u64,
    pub(in crate::core) delete_bytes: u64,
    pub(in crate::core) not_before_epoch_ms: u64,
}

fn row_from_proto(plan: [u8; 32], row: &pb::LocalAnchorPlan) -> Result<AnchorPlanRow> {
    let value = AnchorPlanRow {
        plan,
        store: StoreId(crate::core::helpers::try_bytes_into(&row.store_id)?),
        accepted: row.accepted,
        dead_packs: PageList::from_proto(row.dead_packs.as_ref())?,
        repacked_packs: PageList::from_proto(row.repacked_packs.as_ref())?,
        superseded_objects: PageList::from_proto(row.superseded_objects.as_ref())?,
        delete_count: row.delete_count,
        delete_bytes: row.delete_bytes,
        not_before_epoch_ms: row.not_before_epoch_ms,
    };
    if value.store.0 == [0; 16]
        || value.delete_count == 0
        || (value.dead_packs.is_empty()
            && value.repacked_packs.is_empty()
            && value.superseded_objects.is_empty())
    {
        return Err(invalid("Invalid anchor plan row"));
    }
    Ok(value)
}

impl WireValue for pb::LocalAnchorPlan {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        row_from_proto([0; 32], self)?;
        Ok(self.encode_to_vec())
    }

    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        let value: Self = crate::core::wire::decode_message(bytes)?;
        if value.encode_wire()? != bytes {
            return Err(invalid("Noncanonical anchor plan row"));
        }
        Ok(value)
    }
}

fn anchor_plan_key(anchor: &[u8; 32], plan: &[u8; 32]) -> Vec<u8> {
    [anchor.as_slice(), plan.as_slice()].concat()
}

/// Record the plans an anchor listed, in the transaction that admits it.
///
/// Every listed plan must have been applied from a signed source. Verdicts are
/// not recomputed: the complete vote set of the anchor stands behind them.
pub(in crate::core) fn admit(
    tx: &WriteTx<'_>,
    anchor: [u8; 32],
    decisions: &[crate::core::index::finality::PlanDecision],
) -> Result<()> {
    for decision in decisions {
        let stored = plan(tx, &decision.plan)?
            .ok_or_else(|| invalid("An anchor lists a plan that was not applied"))?;
        let row = pb::LocalAnchorPlan {
            store_id: stored.plan.store.0.to_vec(),
            accepted: decision.accepted,
            dead_packs: stored.plan.dead_packs.to_proto()?,
            repacked_packs: stored.plan.repacked_packs.to_proto()?,
            superseded_objects: stored.plan.superseded_objects.to_proto()?,
            delete_count: stored.plan.delete_count,
            delete_bytes: stored.plan.delete_bytes,
            not_before_epoch_ms: stored.plan.not_before_epoch_ms,
        };
        let key = anchor_plan_key(&anchor, &decision.plan);
        if let Some(existing) = tx.get_sealed::<pb::LocalAnchorPlan>(Table::AnchorPlans, &key)? {
            if existing != row {
                return Err(invalid("An admitted anchor's plan row differs"));
            }
            continue;
        }
        tx.put_sealed(Table::AnchorPlans, &key, &row)?;
    }
    Ok(())
}

/// Record any listed plans whose signed originals are locally held (used when
/// activating an archived anchor chain whose pruned historical plans are
/// already enforced via `released_bitmap_pages`).
pub(in crate::core) fn admit_available(
    tx: &WriteTx<'_>,
    anchor: [u8; 32],
    decisions: &[crate::core::index::finality::PlanDecision],
) -> Result<()> {
    let available: Vec<_> = decisions
        .iter()
        .filter(|decision| plan(tx, &decision.plan).ok().flatten().is_some())
        .cloned()
        .collect();
    admit(tx, anchor, &available)
}

/// Plans an admitted anchor listed, ordered by plan identity.
pub(in crate::core) fn anchor_plans(
    tx: &(impl TxRead + ?Sized),
    anchor: &[u8; 32],
) -> Result<Vec<AnchorPlanRow>> {
    if !tx.table_exists(Table::AnchorPlans)? {
        return Ok(Vec::new());
    }
    let end = crate::core::helpers::prefix_end(anchor);
    tx.range_raw(Table::AnchorPlans, anchor, Some(&end), usize::MAX)?
        .into_iter()
        .map(|(key, sealed)| {
            let plan: [u8; 32] = crate::core::helpers::try_bytes_into(
                key.get(32..)
                    .filter(|plan| plan.len() == 32)
                    .ok_or_else(|| invalid("Invalid anchor plan key"))?,
            )?;
            let row = tx.open_sealed::<pb::LocalAnchorPlan>(Table::AnchorPlans, &key, &sealed)?;
            row_from_proto(plan, &row)
        })
        .collect()
}

/// Forget the plans of an anchor that a verified return replaces.
pub(in crate::core) fn remove_anchor(tx: &WriteTx<'_>, anchor: &[u8; 32]) -> Result<()> {
    if !tx.table_exists(Table::AnchorPlans)? {
        return Ok(());
    }
    let end = crate::core::helpers::prefix_end(anchor);
    for (key, _) in tx.range_raw(Table::AnchorPlans, anchor, Some(&end), usize::MAX)? {
        tx.remove_raw(Table::AnchorPlans, &key)?;
    }
    Ok(())
}

/// Every applied plan with its author and position.
pub(in crate::core) fn all_plans(
    tx: &(impl TxRead + ?Sized),
) -> Result<Vec<([u8; 32], StoredPlan)>> {
    if !tx.table_exists(Table::ReclamationPlans)? {
        return Ok(Vec::new());
    }
    tx.all_sealed::<pb::LocalReclamationPlan>(Table::ReclamationPlans)?
        .into_iter()
        .map(|(key, row)| {
            let identity: [u8; 32] = crate::core::helpers::try_bytes_into(&key)?;
            Ok((
                identity,
                StoredPlan {
                    position: Position {
                        author: device_from_bytes(&row.author_device_id)?,
                        seq: row.seq,
                        ordinal: row.ordinal,
                    },
                    plan: plan_from_proto(required(row.plan.as_ref(), "stored plan")?)?,
                },
            ))
        })
        .collect()
}

/// Every plan row of every admitted anchor, with the anchor that gave it.
pub(in crate::core) fn all_anchor_plans(
    tx: &(impl TxRead + ?Sized),
) -> Result<Vec<([u8; 32], AnchorPlanRow)>> {
    if !tx.table_exists(Table::AnchorPlans)? {
        return Ok(Vec::new());
    }
    tx.all_sealed::<pb::LocalAnchorPlan>(Table::AnchorPlans)?
        .into_iter()
        .map(|(key, row)| {
            if key.len() != 64 {
                return Err(invalid("Invalid anchor plan key"));
            }
            let anchor: [u8; 32] = crate::core::helpers::try_bytes_into(&key[..32])?;
            let plan: [u8; 32] = crate::core::helpers::try_bytes_into(&key[32..])?;
            Ok((anchor, row_from_proto(plan, &row)?))
        })
        .collect()
}

/// Every applied plan record `(plan_id, author, seq)` in `Table::ReclamationPlans`.
pub(in crate::core) fn all_plan_sources(
    tx: &(impl TxRead + ?Sized),
) -> Result<Vec<([u8; 32], DeviceId, u64)>> {
    if !tx.table_exists(Table::ReclamationPlans)? {
        return Ok(Vec::new());
    }
    tx.all_sealed::<pb::LocalReclamationPlan>(Table::ReclamationPlans)?
        .into_iter()
        .map(|(key, row)| {
            let id: [u8; 32] = crate::core::helpers::try_bytes_into(&key)?;
            Ok((id, device_from_bytes(&row.author_device_id)?, row.seq))
        })
        .collect()
}

/// Every applied completion record `(plan_id, author, seq)` in `Table::ReclamationCompletions`.
pub(in crate::core) fn all_completion_sources(
    tx: &(impl TxRead + ?Sized),
) -> Result<Vec<([u8; 32], DeviceId, u64)>> {
    if !tx.table_exists(Table::ReclamationCompletions)? {
        return Ok(Vec::new());
    }
    tx.all_sealed::<pb::LocalReclamationCompletion>(Table::ReclamationCompletions)?
        .into_iter()
        .map(|(key, row)| {
            if key.len() < 32 {
                return Err(invalid("Invalid reclamation completion key"));
            }
            let id: [u8; 32] = crate::core::helpers::try_bytes_into(&key[..32])?;
            Ok((id, device_from_bytes(&row.author_device_id)?, row.seq))
        })
        .collect()
}

/// Whether a plan against this anchor has been applied.
///
/// Callers pass the head anchor: a plan that the next anchor judged, or left
/// out, names an older anchor and waits no longer.
pub(in crate::core) fn plan_waiting(
    tx: &(impl TxRead + ?Sized),
    anchor: &[u8; 32],
) -> Result<bool> {
    Ok(all_plans(tx)?
        .iter()
        .any(|(_, stored)| stored.plan.previous_anchor == *anchor))
}
