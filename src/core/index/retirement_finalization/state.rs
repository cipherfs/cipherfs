//! Derived candidate references never authorize physical deletion by themselves.
use super::*;
use crate::core::index::{
    DeviceId, IndexRecord, SegmentRef, apply::IndexEvent, causal_source::CausalSource,
};
use crate::core::storage::metadata_store::{Table, TxRead, WriteTx};
use crate::core::wire::{WireValue, metadata_generated as ifpb};
use crate::core::{Error, Result};
use prost::Message;
use std::collections::BTreeSet;

pub(in crate::core) const PREFIX: &[u8] = b"retirement-finalization/v1/";
fn invalid(message: &str) -> Error {
    Error::Corrupted(message.into())
}
fn prefix(id: RetirementId) -> Vec<u8> {
    [PREFIX, &id.0].concat()
}
fn end(id: RetirementId) -> Vec<u8> {
    [prefix(id), vec![255; 77]].concat()
}
fn key(id: RetirementId, event: &IndexEvent) -> Vec<u8> {
    [prefix(id), event.key()].concat()
}
struct Reference(
    ifpb::LegacyLocalRetirementFinalizationReference,
    RetirementFinalization,
);
impl WireValue for Reference {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        if self.0.source_hash.len() != 32
            || self.0.original_record_hash.len() != 32
            || self.0.committed_epoch_ms < self.1.effective_time_epoch_ms
            || self.0.declaration != self.1.to_proto().encode_to_vec()
        {
            return Err(invalid("Candidate reference fields differ"));
        }
        let bytes = self.0.encode_to_vec();
        if bytes.len() > 512 {
            return Err(invalid("Candidate reference exceeds its bound"));
        }
        Ok(bytes)
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > 512 {
            return Err(invalid("Candidate reference exceeds its bound"));
        }
        let wire: ifpb::LegacyLocalRetirementFinalizationReference =
            crate::core::wire::decode_message(bytes)?;
        let declaration =
            RetirementFinalization::from_proto(&crate::core::wire::decode_message::<
                ifpb::LegacyRetirementFinalization,
            >(&wire.declaration)?)?;
        let reference = Self(wire, declaration);
        if reference.encode_wire()? != bytes {
            return Err(invalid("Noncanonical candidate reference"));
        }
        Ok(reference)
    }
}
fn open(tx: &impl TxRead, row_key: &[u8], bytes: &[u8]) -> Result<(Reference, SegmentRef, u32)> {
    let reference =
        Reference::decode_wire(&tx.crypto().open(Table::Settings.name(), row_key, bytes)?)?;
    let position = PREFIX.len() + 32;
    if row_key.len() != position + 44 || !row_key.starts_with(&prefix(reference.1.proposal)) {
        return Err(invalid("Candidate projection identity differs"));
    }
    let source = SegmentRef {
        device: DeviceId(crate::core::helpers::try_bytes_into(
            &row_key[position..position + 32],
        )?),
        seq: u64::from_be_bytes(crate::core::helpers::try_bytes_into(
            &row_key[position + 32..position + 40],
        )?),
        hash: crate::core::helpers::try_bytes_into(&reference.0.source_hash)?,
    };
    let ordinal = u32::from_be_bytes(crate::core::helpers::try_bytes_into(
        &row_key[position + 40..],
    )?);
    crate::core::storage::source_clocks::read(tx, source)?;
    crate::core::storage::source_index::require_record(
        tx,
        &source.device,
        source.seq,
        ordinal,
        &IndexRecord::RetirementFinalization(reference.1.clone()),
    )?;
    Ok((reference, source, ordinal))
}
pub(in crate::core) fn has_declaration(tx: &impl TxRead, id: RetirementId) -> Result<bool> {
    let rows = tx.range_raw_bounded(Table::Settings, &prefix(id), Some(&end(id)), 1, 128, 1024)?;
    if let Some((key, bytes)) = rows.first() {
        open(tx, key, bytes)?;
    }
    Ok(!rows.is_empty())
}
pub(in crate::core) fn clear(tx: &WriteTx<'_>) -> Result<()> {
    for (key, _) in tx.range_raw(
        Table::Settings,
        PREFIX,
        Some(&crate::core::helpers::prefix_end(PREFIX)),
        usize::MAX,
    )? {
        tx.remove_raw(Table::Settings, &key)?;
    }
    Ok(())
}
pub(in crate::core) fn prepare(
    tx: &impl TxRead,
    cut: &Cut,
    id: RetirementId,
    time_epoch_ms: u64,
) -> Result<RetirementFinalization> {
    let evaluation = cut::evaluate(tx, cut, id, None)?;
    if time_epoch_ms < evaluation.deadline_epoch_ms {
        return Err(Error::InvalidConfig(
            "Retirement grace has not elapsed".into(),
        ));
    }
    let accepted = evaluation.accepted;
    let accepted_set = accepted.iter().copied().collect::<BTreeSet<_>>();
    let rejected = evaluation
        .targets
        .into_iter()
        .filter(|id| !accepted_set.contains(id))
        .collect::<Vec<_>>();
    let vault = tx.identity()?.vault_id;
    Ok(RetirementFinalization {
        proposal: id,
        effective_time_epoch_ms: time_epoch_ms,
        accepted_targets_root: target_root(vault, id, true, &accepted),
        rejected_targets_root: target_root(vault, id, false, &rejected),
    })
}
pub(in crate::core) fn admit(
    tx: &WriteTx<'_>,
    source: &CausalSource<'_>,
    event: &IndexEvent,
) -> Result<Vec<VersionId>> {
    let IndexRecord::RetirementFinalization(value) = &event.record else {
        return Err(invalid("Expected retirement candidate"));
    };
    let past = Cut::before(source, event.ordinal);
    if value.effective_time_epoch_ms > event.time_ms
        || !past.authorizes(tx, source.device, source.seq)?
    {
        return Err(invalid(
            "Retirement candidate time or original authority differs",
        ));
    }
    let expected = prepare(tx, &past, value.proposal, value.effective_time_epoch_ms)
        .map_err(|_| invalid("Retirement candidate has no complete valid original cut"))?;
    if expected != *value {
        return Err(invalid("Retirement candidate target roots differ"));
    }
    let reference = Reference(
        ifpb::LegacyLocalRetirementFinalizationReference {
            source_hash: tx
                .segment_hash(&event.device, event.seq)?
                .ok_or_else(|| invalid("Candidate source hash is missing"))?
                .to_vec(),
            original_record_hash: blake3::hash(event.record_body.body()).as_bytes().to_vec(),
            committed_epoch_ms: event.time_ms,
            declaration: value.to_proto().encode_to_vec(),
        },
        value.clone(),
    );
    tx.put_sealed(Table::Settings, &key(value.proposal, event), &reference)?;
    let targets = cut::evaluate(tx, &past, value.proposal, None)?.targets;
    if let Some(proposal) = tx.get_sealed::<crate::core::index::retirement::Retirement>(
        Table::Retirements,
        &value.proposal.0,
    )? {
        crate::core::storage::retirement_work::cancel_candidate_work(tx, &proposal)?;
    }
    Ok(targets)
}
pub(in crate::core) fn selected_targets(
    tx: &WriteTx<'_>,
    id: RetirementId,
) -> Result<Option<Vec<VersionId>>> {
    if let Some(frozen) = crate::core::index::finality::retention::find(tx, id)? {
        return Ok(Some(frozen.targets));
    }
    let rows = tx.range_raw_bounded(
        Table::Settings,
        &prefix(id),
        Some(&end(id)),
        usize::MAX,
        128,
        1024,
    )?;
    if rows.is_empty() {
        return Ok(None);
    }
    let complete = Cut::applied(tx)?;
    let mut selected = BTreeSet::new();
    for (key, bytes) in rows {
        let (reference, source_ref, ordinal) = open(tx, &key, &bytes)?;
        let event = tx
            .get_sealed::<IndexEvent>(Table::IndexEvents, &key[PREFIX.len() + 32..])?
            .ok_or_else(|| invalid("Candidate original is missing"))?;
        if event.key() != key[PREFIX.len() + 32..]
            || event.ordinal != ordinal
            || event.time_ms != reference.0.committed_epoch_ms
            || blake3::hash(event.record_body.body()).as_bytes().as_slice()
                != reference.0.original_record_hash
            || event.record != IndexRecord::RetirementFinalization(reference.1.clone())
        {
            return Err(invalid(
                "Candidate reference differs from its complete original",
            ));
        }
        if !complete.contains_event(&event) || !complete.authorizes(tx, event.device, event.seq)? {
            continue;
        }
        let source = CausalSource::read(tx, source_ref)?;
        let past = Cut::before(&source, event.ordinal);
        if prepare(tx, &past, id, reference.1.effective_time_epoch_ms)? != reference.1 {
            return Err(invalid(
                "Candidate reference no longer matches its original cut",
            ));
        }
        let intrinsic = cut::evaluate(tx, &past, id, None)?;
        if !complete.authorizes(tx, intrinsic.proposal_source.0, intrinsic.proposal_source.1)? {
            continue;
        }
        let current = cut::evaluate(tx, &complete, id, Some(intrinsic.deadline_epoch_ms))?
            .accepted
            .into_iter()
            .collect::<BTreeSet<_>>();
        selected.extend(
            intrinsic
                .accepted
                .into_iter()
                .filter(|id| current.contains(id)),
        );
    }
    Ok(Some(selected.into_iter().collect()))
}
