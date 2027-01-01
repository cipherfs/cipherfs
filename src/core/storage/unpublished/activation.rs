//! Source-fenced, bounded own-original validation before protection activation.
use super::*;
use crate::core::storage::{local_value_pages as pages, own_input};
use std::ops::Bound::{Excluded, Included, Unbounded};

pub(in crate::core) const MAX_BYTES: usize = 32 * 1024;

#[derive(Clone)]
pub(in crate::core) struct Progress(pub(in crate::core) pb::LocalCheckpointOwnActivation);
fn invalid() -> Error {
    Error::Corrupted("Own activation cursor or source differs".into())
}
fn ordinal(bytes: Option<&[u8]>) -> Result<Option<u32>> {
    bytes
        .map(|value| {
            let bytes: [u8; 4] = value.try_into().map_err(|_| invalid())?;
            Ok(u32::from_be_bytes(bytes))
        })
        .transpose()
}
impl WireValue for Progress {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        let p = &self.0;
        let after = ordinal(p.after_ordinal.as_deref())?;
        if p.device.len() != 32
            || p.sequence == 0
            || p.source_count > SOURCE_RECORD_MAX_COUNT as u64
            || p.processed_source_count > p.source_count
            || (p.processed_source_count == 0) != p.after_ordinal.is_none()
            || after.is_some_and(|n| n as usize >= SOURCE_RECORD_MAX_COUNT)
            || p.current_source.is_empty() != p.input.is_none()
            || (p.current_source.is_empty() && (p.current_was_protected || p.current_accepted))
            || (p.complete
                && (!p.current_source.is_empty() || p.processed_source_count != p.source_count))
        {
            return Err(invalid());
        }
        if !p.current_source.is_empty() {
            if p.current_source.len() != 12
                || p.current_source[..8] != p.sequence.to_be_bytes()
                || u32::from_be_bytes(crate::core::helpers::try_bytes_into(
                    &p.current_source[8..],
                )?) as usize
                    >= SOURCE_RECORD_MAX_COUNT
                || after.is_some_and(|n| &p.current_source[8..] <= n.to_be_bytes().as_slice())
            {
                return Err(invalid());
            }
            own_input::validate_activation(
                p.input.as_ref().ok_or_else(invalid)?,
                p.current_was_protected,
            )?;
        }
        let bytes = p.encode_to_vec();
        if bytes.len() > MAX_BYTES {
            return Err(invalid());
        }
        Ok(bytes)
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_BYTES {
            return Err(invalid());
        }
        let p: pb::LocalCheckpointOwnActivation = crate::core::wire::decode_message(bytes)?;
        if p.encode_to_vec() != bytes {
            return Err(invalid());
        }
        let p = Self(p);
        p.encode_wire()?;
        Ok(p)
    }
}
pub(in crate::core) fn fresh(tx: &WriteTx<'_>, own: DeviceId, sequence: u64) -> Result<Progress> {
    let count = tx
        .get_sealed_bounded::<u64>(Table::UnpublishedVersions, &sequence.to_be_bytes(), 128)?
        .ok_or_else(invalid)?;
    let p = Progress(pb::LocalCheckpointOwnActivation {
        device: own.0.to_vec(),
        sequence,
        source_count: count,
        ..Default::default()
    });
    p.encode_wire()?;
    Ok(p)
}
fn next(tx: &WriteTx<'_>, p: &Progress) -> Result<Option<Vec<u8>>> {
    let start = source_key(
        p.0.sequence,
        ordinal(p.0.after_ordinal.as_deref())?.unwrap_or(0),
    );
    let lower = if p.0.after_ordinal.is_some() {
        Excluded(start.as_slice())
    } else {
        Included(start.as_slice())
    };
    let table = tx
        .coordinated_transaction()?
        .open_table(Table::UnpublishedVersions.definition())
        .map_err(crate::core::storage::metadata_store::db_error)?;
    let Some(row) = table
        .range((lower, Unbounded))
        .map_err(crate::core::storage::metadata_store::db_error)?
        .next()
    else {
        return Ok(None);
    };
    let (key, _) = row.map_err(crate::core::storage::metadata_store::db_error)?;
    crate::core::work_metrics::record(crate::core::work_metrics::Counter::MetadataScanRow, 1);
    if !key.value().starts_with(&p.0.sequence.to_be_bytes()) {
        return Ok(None);
    }
    if key.value().len() != 12 {
        return Err(invalid());
    }
    Ok(Some(key.value().to_vec()))
}
fn accepted(tx: &WriteTx<'_>, own: DeviceId, sequence: u64, id: &VersionId) -> Result<bool> {
    let ids = tx.seg_versions(&own, sequence)?;
    if ids.len() > SOURCE_RECORD_MAX_COUNT {
        return Err(invalid());
    }
    Ok(ids.contains(id))
}

/// One bounded validation operation; count and markers change only after the
/// complete immutable original and every parent/unit ordinal have been checked.
/// Returns actual page bytes and whether the cursor made progress.
pub(in crate::core) fn advance(
    tx: &WriteTx<'_>,
    own: DeviceId,
    sequence: u64,
    p: &mut Progress,
    maximum_bytes: usize,
) -> Result<(usize, bool)> {
    p.encode_wire()?;
    if p.0.device != own.0
        || p.0.sequence != sequence
        || tx
            .get_plain::<()>(Table::Unpublished, &sequence.to_be_bytes())?
            .is_none()
        || tx.get_sealed_bounded::<u64>(Table::UnpublishedVersions, &sequence.to_be_bytes(), 128)?
            != Some(p.0.source_count)
    {
        return Err(invalid());
    }
    if p.0.complete {
        return Ok((0, false));
    }
    let mut next_state = p.clone();
    let started = next_state.0.current_source.is_empty();
    if next_state.0.current_source.is_empty() {
        let Some(key) = next(tx, &next_state)? else {
            if next_state.0.processed_source_count != next_state.0.source_count {
                return Err(invalid());
            }
            next_state.0.complete = true;
            *p = next_state;
            return Ok((0, true));
        };
        if next_state.0.processed_source_count == next_state.0.source_count {
            return Err(invalid());
        }
        let hint = state::hint(tx, &key)?;
        let mut reverse = hint.version_id.0.to_vec();
        reverse.extend_from_slice(&key);
        if tx
            .get_sealed::<()>(Table::UnpublishedProtection, &reverse)?
            .is_some()
            != hint.protected
        {
            return Err(invalid());
        }
        next_state.0.current_accepted = accepted(tx, own, sequence, &hint.version_id)?;
        next_state.0.current_was_protected = hint.protected;
        next_state.0.current_source = key;
        next_state.0.input = Some(Default::default());
    }
    let key = &next_state.0.current_source;
    let hint = state::hint(tx, key)?;
    let mut budget = pages::ByteBudget::limited(maximum_bytes);
    let mut references = 1;
    let input = next_state.0.input.as_mut().ok_or_else(invalid)?;
    if own_input::advance_activation(
        tx,
        own,
        (&hint.version_id, next_state.0.current_was_protected),
        key,
        input,
        &mut references,
        &mut budget,
    )? {
        if !started
            && accepted(tx, own, sequence, &hint.version_id)? != next_state.0.current_accepted
        {
            return Err(invalid());
        }
        let mut reverse = hint.version_id.0.to_vec();
        reverse.extend_from_slice(key);
        if hint.protected != next_state.0.current_was_protected
            || tx
                .get_sealed::<()>(Table::UnpublishedProtection, &reverse)?
                .is_some()
                != hint.protected
        {
            return Err(invalid());
        }
        let processed = next_state
            .0
            .processed_source_count
            .checked_add(1)
            .filter(|n| *n <= next_state.0.source_count)
            .ok_or_else(invalid)?;
        if !hint.protected && next_state.0.current_accepted {
            let mut row = entry_store::location(tx, &hint.version_id)?
                .filter(|r| r.active)
                .ok_or_else(invalid)?;
            row.unpublished_source_count =
                row.unpublished_source_count.checked_add(1).ok_or_else(|| {
                    Error::Corrupted("Own unpublished protection count overflow".into())
                })?;
            let fingerprint = crate::core::helpers::try_bytes_into(
                &input
                    .input_bytes
                    .as_ref()
                    .ok_or_else(invalid)?
                    .source_fingerprint,
            )?;
            // Recheck the exact authenticated root before any count changes.
            let current = state::read_bound(tx, key, &fingerprint)?;
            if current.version_id != hint.version_id || current.protected {
                return Err(invalid());
            }
            tx.put_sealed(Table::VersionIndex, &hint.version_id.0, &row)?;
            tx.put_sealed(Table::UnpublishedProtection, &reverse, &())?;
            state::set_bound(tx, key, hint.version_id, &fingerprint, true)?;
        }
        next_state.0.processed_source_count = processed;
        next_state.0.after_ordinal = Some(key[8..].to_vec());
        next_state.0.current_source.clear();
        next_state.0.current_was_protected = false;
        next_state.0.current_accepted = false;
        next_state.0.input = None;
    }
    next_state.encode_wire()?;
    let changed = next_state.0 != p.0;
    *p = next_state;
    Ok((budget.used_from(maximum_bytes), changed))
}

#[cfg(test)]
#[cfg(feature = "work-metrics")]
mod tests;
