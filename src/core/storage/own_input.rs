//! Complete original own carriers under the due writer's existing allowances.
use super::local_value_pages::{ByteBudget, SourceReader};
use super::metadata_store::{Table, TxRead};
use crate::core::index::{DeviceId, VersionId};
use crate::core::wire::metadata_generated as pb;
use crate::core::{Error, Result};
use prost::Message;

fn error(message: &str) -> Error {
    Error::Corrupted(message.into())
}

pub(super) fn validate(value: &pb::LocalOwnInput) -> Result<()> {
    validate_mode(value, true)
}
pub(super) fn validate_activation(value: &pb::LocalOwnInput, protected: bool) -> Result<()> {
    validate_mode(value, protected)
}
fn validate_mode(value: &pb::LocalOwnInput, protected: bool) -> Result<()> {
    if value.location_fingerprint.is_empty() {
        return if value == &pb::LocalOwnInput::default() {
            Ok(())
        } else {
            Err(error("Invalid fresh own input"))
        };
    }
    if value.location_fingerprint.len() != 32 {
        return Err(error("Invalid own input location fence"));
    }
    let raw = value
        .input_bytes
        .as_ref()
        .ok_or_else(|| error("Missing own raw cursor"))?;
    let source = value
        .input_version
        .as_ref()
        .ok_or_else(|| error("Missing own original cursor"))?;
    let references = value
        .input_scan
        .as_ref()
        .ok_or_else(|| error("Missing own reference cursor"))?;
    super::local_value_pages::validate_scan(raw)?;
    super::original_input_scan::validate(source)?;
    if source.current.is_some()
        || (source.phase > pb::LocalVersionScanPhase::Fresh as i32
            && source.own_protected != Some(protected))
        || (source.phase == pb::LocalVersionScanPhase::Fresh as i32
            && !raw.source_fingerprint.is_empty())
        || (source.phase > pb::LocalVersionScanPhase::Fresh as i32
            && raw.source_fingerprint != source.source_fingerprint)
    {
        return Err(error("Own source cursor roles disagree"));
    }
    if let Some(iterator) = &references.original {
        super::original_references::validate(iterator)?;
        if source.phase != pb::LocalVersionScanPhase::Complete as i32 || !raw.complete {
            return Err(error(
                "Own references precede complete original authentication",
            ));
        }
    } else if references != &pb::LocalReferenceScan::default() {
        return Err(error("Missing own original reference iterator"));
    }
    Ok(())
}

pub(super) fn advance(
    tx: &impl TxRead,
    own: DeviceId,
    id: &VersionId,
    key: &[u8],
    value: &mut pb::LocalOwnInput,
    remaining: &mut usize,
    budget: &mut ByteBudget,
) -> Result<bool> {
    advance_mode(tx, own, (id, true), key, value, remaining, budget, false)
}
pub(super) fn advance_activation(
    tx: &impl TxRead,
    own: DeviceId,
    target: (&VersionId, bool),
    key: &[u8],
    value: &mut pb::LocalOwnInput,
    remaining: &mut usize,
    budget: &mut ByteBudget,
) -> Result<bool> {
    advance_mode(tx, own, target, key, value, remaining, budget, true)
}
#[allow(clippy::too_many_arguments)]
fn advance_mode(
    tx: &impl TxRead,
    own: DeviceId,
    target: (&VersionId, bool),
    key: &[u8],
    value: &mut pb::LocalOwnInput,
    remaining: &mut usize,
    budget: &mut ByteBudget,
    activation: bool,
) -> Result<bool> {
    let (id, protected) = target;
    validate_mode(value, protected)?;

    if key.len() != 12 {
        return Err(error("Invalid own original position"));
    }
    let sequence = u64::from_be_bytes(crate::core::helpers::try_bytes_into(&key[..8])?);
    let ordinal = u32::from_be_bytes(crate::core::helpers::try_bytes_into(&key[8..])?);
    if sequence == 0 || ordinal as usize >= super::unpublished::SOURCE_RECORD_MAX_COUNT {
        return Err(error("Invalid own original position"));
    }
    let state = if activation {
        super::unpublished::activation_hint(tx, key)?
    } else {
        super::unpublished::read_source_state(tx, key)?
    };
    if state.version_id != *id || state.protected != protected {
        return Err(error("Own original protection state differs"));
    }
    if tx.get_plain::<()>(Table::Unpublished, &key[..8])?.is_none()
        || tx
            .get_sealed::<u64>(Table::UnpublishedVersions, &key[..8])?
            .is_none_or(|n| n == 0 || n > super::unpublished::SOURCE_RECORD_MAX_COUNT as u64)
    {
        return Err(error(
            "Own original marker or source count is missing or invalid",
        ));
    }
    let (row, fence) = super::entry_store::location_with_fence(tx, id)?
        .filter(|(row, _)| activation || row.active)
        .ok_or_else(|| error("Own protection has no active version"))?;
    // Private reconstruction can reseal an identical derived header. Bind every
    // canonical field so independent replay has the same fence; ordinary due
    // proofs keep their stronger physical-header revision fence.
    let fence = if activation {
        tx.crypto().lookup(
            "checkpoint-own-location/v1",
            &[id.0.as_slice(), &row.encode_to_vec()].concat(),
        )
    } else {
        fence
    };
    let mut next = value.clone();
    if next.location_fingerprint.is_empty() {
        next = pb::LocalOwnInput {
            location_fingerprint: fence.to_vec(),
            input_bytes: Some(Default::default()),
            input_version: Some(super::original_input_scan::fresh()),
            input_scan: Some(Default::default()),
        };
    } else if next.location_fingerprint != fence {
        return Err(error("Own original version location changed"));
    }
    let raw = next
        .input_bytes
        .as_mut()
        .ok_or_else(|| error("Missing own bytes"))?;
    let source = next
        .input_version
        .as_mut()
        .ok_or_else(|| error("Missing own source"))?;
    let references = next
        .input_scan
        .as_mut()
        .ok_or_else(|| error("Missing own references"))?;
    let mut complete = false;
    let (table, address) = super::unpublished::original_address(tx, key)?;
    let open = if table == Table::CheckpointMergedOriginals {
        SourceReader::open_replacement_scan
    } else if activation {
        SourceReader::open_activation_scan
    } else {
        SourceReader::open_scan
    };
    if let Some(mut reader) = open(tx, table, &address, &raw.source_fingerprint, budget)? {
        if reader.fingerprint() != &state.fingerprint {
            return Err(error(
                "Own original protection differs from its authenticated root",
            ));
        }
        let done = super::original_input_scan::advance_own_reader(
            &mut reader,
            id,
            protected,
            activation,
            (table == Table::CheckpointMergedOriginals).then_some(address.as_slice()),
            raw,
            source,
        )?;
        if done {
            if source.author_identity != own.0
                || source.sequence != sequence
                || source.ordinal != ordinal
                || source.own_protected != Some(protected)
            {
                return Err(error(
                    "Own original carrier position or protection disagrees",
                ));
            }
            if super::original_references::advance_on_reader(
                tx,
                &mut reader,
                id,
                source,
                &row,
                references,
                remaining,
            )? {
                super::original_view::validate_body(id, &row.file_id, raw, source, references)?;
                if row.shared_release_next_ordinal.is_some() && tx.retired(id)?.is_none() {
                    return Err(error("Own original suffix has no retired view"));
                }
                complete = true;
            }
        }
    }
    validate_mode(&next, protected)?;
    *value = next;
    Ok(complete)
}

#[cfg(test)]
#[cfg(feature = "work-metrics")]
pub(super) mod tests;
