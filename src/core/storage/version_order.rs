//! Canonical comparison facts do not replace an authenticated replay witness.
use super::{
    entry_store,
    metadata_store::{StoredVersion, Table, TxRead, WriteTx},
};
use crate::core::{
    Error, Result,
    helpers::try_bytes_into,
    index::{Candidate, DeviceId},
    wire::metadata_generated as pb,
};

fn source(version: &StoredVersion) -> pb::LocalVersionComparison {
    pb::LocalVersionComparison {
        key_epoch: version.epoch.0.to_vec(),
        author: version.device.0.to_vec(),
        sequence: version.seq,
        ordinal: version.ordinal,
        time_epoch_ms: version.time_ms,
    }
}
pub(super) fn validate(value: &pb::LocalVersionComparison) -> Result<()> {
    if value.key_epoch.len() != 32 || value.author.len() != 32 || value.sequence == 0 {
        return Err(Error::Corrupted("Invalid version comparison source".into()));
    }
    Ok(())
}
fn rank(value: &pb::LocalVersionComparison) -> Result<(u64, DeviceId, u64, u32)> {
    validate(value)?;
    Ok((
        value.time_epoch_ms,
        DeviceId(try_bytes_into(&value.author)?),
        value.sequence,
        value.ordinal,
    ))
}
fn canonical(
    row: &pb::LocalVersionLocation,
    selected: &StoredVersion,
) -> Result<pb::LocalVersionComparison> {
    let selected = source(selected);
    match &row.comparison_source {
        Some(value) => {
            if rank(value)? >= rank(&selected)? {
                return Err(Error::Corrupted(
                    "Nonminimal version comparison source".into(),
                ));
            }
            Ok(value.clone())
        }
        None => Ok(selected),
    }
}
fn minimum(
    left: pb::LocalVersionComparison,
    right: pb::LocalVersionComparison,
) -> Result<pb::LocalVersionComparison> {
    let (a, b) = (rank(&left)?, rank(&right)?);
    if a == b && left != right {
        return Err(Error::Corrupted(
            "Conflicting version comparison source".into(),
        ));
    }
    Ok(if a <= b { left } else { right })
}

/// Called only after this original passed membership and identity admission.
pub(in crate::core) fn observe_duplicate(
    tx: &WriteTx<'_>,
    selected: &StoredVersion,
    incoming: &StoredVersion,
) -> Result<bool> {
    if source(selected) == source(incoming) {
        return Ok(false);
    }
    let mut row = entry_store::location(tx, &selected.record.id)?
        .ok_or_else(|| Error::Corrupted("Comparison version location missing".into()))?;
    let previous = canonical(&row, selected)?;
    let next = minimum(previous.clone(), source(incoming))?;
    if next == previous {
        return Ok(false);
    }
    row.comparison_source = (next != source(selected)).then_some(next);
    tx.put_sealed(Table::VersionIndex, &selected.record.id.0, &row)?;
    Ok(true)
}

/// Preserve the minimum when replay deliberately restores another valid witness.
pub(in crate::core) fn prepare_put(
    tx: &WriteTx<'_>,
    previous: Option<&StoredVersion>,
    incoming: &StoredVersion,
) -> Result<Option<Option<pb::LocalVersionComparison>>> {
    let Some(previous) = previous else {
        return Ok(None);
    };
    if source(previous) == source(incoming) {
        return Ok(None);
    }
    let row = entry_store::location(tx, &incoming.record.id)?
        .ok_or_else(|| Error::Corrupted("Comparison version location missing".into()))?;
    let next = minimum(canonical(&row, previous)?, source(incoming))?;
    let comparison = (next != source(incoming)).then_some(next);
    Ok((row.comparison_source != comparison).then_some(comparison))
}

pub(in crate::core) fn finish_put(
    tx: &WriteTx<'_>,
    incoming: &StoredVersion,
    comparison: Option<Option<pb::LocalVersionComparison>>,
) -> Result<()> {
    if let Some(comparison) = comparison {
        let mut row = entry_store::location(tx, &incoming.record.id)?
            .ok_or_else(|| Error::Corrupted("Comparison version location missing".into()))?;
        row.comparison_source = comparison;
        tx.put_sealed(Table::VersionIndex, &incoming.record.id.0, &row)?;
    }
    Ok(())
}

pub(in crate::core) fn candidate(tx: &impl TxRead, version: &StoredVersion) -> Result<Candidate> {
    let mut candidate = Candidate {
        version: version.record.id,
        device: version.device,
        seq: version.seq,
        ordinal: version.ordinal,
        time_ms: version.time_ms,
        is_tombstone: version.record.is_tombstone(),
        expired: false,
    };
    let row = entry_store::location(tx, &version.record.id)?
        .ok_or_else(|| Error::Corrupted("Comparison version location missing".into()))?;
    if row.file_id != version.record.file.0 || !row.active {
        return Err(Error::Corrupted(
            "Comparison version owner or activity changed".into(),
        ));
    }
    if row.comparison_source.is_some() {
        let value = canonical(&row, version)?;
        let device = DeviceId(try_bytes_into(&value.author)?);
        super::source_index::require_version_position(
            tx,
            &device,
            value.sequence,
            value.ordinal,
            &version.record.file,
            &version.record.id,
        )?;
        candidate.device = device;
        candidate.seq = value.sequence;
        candidate.ordinal = value.ordinal;
        candidate.time_ms = value.time_epoch_ms;
    }
    Ok(candidate)
}
