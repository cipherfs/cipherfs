//! Private bounded shared-ownership reset before native checkpoint selection.
use super::metadata_store::{Table, TxRead, WriteTx};
use super::{cas, entry_store, local_value_pages::ByteBudget, reference_store};
use crate::core::index::VersionId;
use crate::core::wire::{WireValue, metadata_generated as pb};
use crate::core::{Error, Result};
use prost::Message;
use std::collections::BTreeMap;

pub(in crate::core) const KEY: &[u8] = b"checkpoint-reference-reset/v1";
pub(in crate::core) const MAX_BYTES: usize = 32 * 1024;
const CONTROL_BYTES: usize = 40 * 1024;
const ROW_BYTES: usize = 2048;
pub(in crate::core) const AUTHENTICATE: i32 =
    pb::LocalCheckpointReferenceResetPhase::AuthenticateSelectedInputs as i32;
pub(in crate::core) const VALIDATE_GROUPS: i32 =
    pb::LocalCheckpointReferenceResetPhase::ValidateCountGroups as i32;
pub(in crate::core) const RELEASE: i32 = pb::LocalCheckpointReferenceResetPhase::Release as i32;
pub(in crate::core) const FLAGS: i32 = pb::LocalCheckpointReferenceResetPhase::Flags as i32;
pub(in crate::core) const COMPLETE: i32 = pb::LocalCheckpointReferenceResetPhase::Complete as i32;
fn invalid(s: &str) -> Error {
    Error::Corrupted(s.into())
}
fn bump(n: &mut u64) -> Result<()> {
    *n = n
        .checked_add(1)
        .ok_or_else(|| invalid("Reference reset count overflow"))?;
    Ok(())
}
pub(in crate::core) struct Progress(pub(in crate::core) pb::LocalCheckpointReferenceReset);
impl WireValue for Progress {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        let p = &self.0;
        if p.after_key.as_ref().is_some_and(Vec::is_empty) {
            return Err(invalid("Empty optional checkpoint cursor"));
        }
        let key_valid = match p.phase {
            AUTHENTICATE | FLAGS => {
                matches!(p.after_key.as_deref().unwrap_or_default().len(), 0 | 32)
            }
            VALIDATE_GROUPS | RELEASE => {
                matches!(p.after_key.as_deref().unwrap_or_default().len(), 0 | 69)
            }
            COMPLETE => p.after_key.is_none(),
            _ => false,
        };
        if !key_valid
            || !matches!(p.pending_version.len(), 0 | 32)
            || !matches!(p.pending_hash.len(), 0 | 32)
            || (p.phase != AUTHENTICATE && !p.pending_version.is_empty())
            || (p.pending_version.is_empty() != p.input_bytes.is_none())
            || (p.input_bytes.is_some() != p.input_version.is_some())
            || (p.input_bytes.is_some() != p.input_references.is_some())
            || (p.phase != VALIDATE_GROUPS
                && (!p.pending_hash.is_empty()
                    || p.pending_shared_count != 0
                    || p.pending_local_count != 0))
            || (p.pending_hash.is_empty()
                != (p.pending_shared_count == 0 && p.pending_local_count == 0))
            || (p.phase == AUTHENTICATE
                && (p.validated_occurrence_count != 0 || p.validated_group_count != 0))
            || (p.phase == VALIDATE_GROUPS
                && (p.after_key.is_none() != (p.validated_occurrence_count == 0)))
            || (p.phase == VALIDATE_GROUPS
                && p.after_key.is_some()
                && p.after_key.as_deref().unwrap_or_default().get(..32)
                    != Some(p.pending_hash.as_slice()))
            || p.validated_shared_reference_count > p.validated_occurrence_count
            || (p.phase >= RELEASE
                && p.validated_shared_reference_count != p.expected_shared_reference_count)
            || p.validated_protected_group_count > p.validated_group_count
            || p.validated_group_count > p.validated_occurrence_count
            || p.released_shared_reference_count > p.validated_occurrence_count
            || p.cleared_version_count > p.validated_version_count
            || (p.phase < RELEASE && p.released_shared_reference_count != 0)
            || (p.phase < FLAGS && p.cleared_version_count != 0)
        {
            return Err(invalid("Invalid checkpoint reference reset cursor"));
        }
        if let Some(raw) = &p.input_bytes {
            super::local_value_pages::validate_scan(raw)?;
        }
        if let Some(source) = &p.input_version {
            super::original_input_scan::validate(source)?;
        }
        if let Some(refs) = p
            .input_references
            .as_ref()
            .and_then(|v| v.original.as_ref())
        {
            super::original_references::validate(refs)?;
        }
        let bytes = p.encode_to_vec();
        if bytes.len() > MAX_BYTES {
            return Err(invalid(
                "Checkpoint reference reset cursor exceeds its bound",
            ));
        }
        Ok(bytes)
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_BYTES {
            return Err(invalid(
                "Checkpoint reference reset cursor exceeds its bound",
            ));
        }
        let p: pb::LocalCheckpointReferenceReset = crate::core::wire::decode_message(bytes)?;
        let result = Self(p);
        if result.encode_wire()? != bytes {
            return Err(invalid("Noncanonical checkpoint reference reset cursor"));
        }
        Ok(result)
    }
}
impl Progress {
    pub(in crate::core) fn fresh(tx: &WriteTx<'_>) -> Result<Self> {
        Ok(Self(pb::LocalCheckpointReferenceReset {
            phase: AUTHENTICATE,
            initial_source_generation: tx
                .get_sealed::<super::reference_repair::Generation>(
                    Table::Settings,
                    super::reference_repair::SOURCE_GENERATION_KEY,
                )?
                .map_or(0, |g| g.0),
            ..Default::default()
        }))
    }
}
fn next_occurrence(tx: &WriteTx<'_>, after: &[u8]) -> Result<Option<Vec<u8>>> {
    let mut start = after.to_vec();
    if !start.is_empty() {
        start.push(0);
    }
    reference_store::occurrence_page(tx, &start, None, 1)?
        .pop()
        .map(|(key, _)| {
            if key.len() != 69 {
                Err(invalid("Reference reset occurrence key length differs"))
            } else {
                Ok(key)
            }
        })
        .transpose()
}
fn validate_version(
    tx: &WriteTx<'_>,
    p: &mut Progress,
    raw_budget: &mut ByteBudget,
    refs_budget: &mut usize,
) -> Result<bool> {
    if p.0.pending_version.is_empty() {
        let Some(key) = entry_store::location_page(tx, p.0.after_key.as_deref(), 1)?
            .pop()
            .map(|(key, _, _)| key.to_vec())
        else {
            p.0.phase = VALIDATE_GROUPS;
            p.0.after_key = None;
            return Ok(true);
        };
        p.0.pending_version = key;
        p.0.input_bytes = Some(Default::default());
        p.0.input_version = Some(super::original_input_scan::fresh());
        p.0.input_references = Some(Default::default());
    }
    let id = VersionId(crate::core::helpers::try_bytes_into(&p.0.pending_version)?);
    let row = entry_store::location(tx, &id)?
        .ok_or_else(|| invalid("Reference reset original location disappeared"))?;
    let (table, key) = entry_store::input_address(tx, &id, &row)?;
    if !super::original_input_scan::advance_combined(
        tx,
        table,
        &key,
        &id,
        p.0.input_bytes
            .as_mut()
            .ok_or_else(|| invalid("Missing reset raw scan"))?,
        p.0.input_version
            .as_mut()
            .ok_or_else(|| invalid("Missing reset original scan"))?,
        raw_budget,
    )? {
        return Ok(false);
    }
    if !super::original_references::advance(
        tx,
        table,
        &key,
        &id,
        p.0.input_version
            .as_ref()
            .ok_or_else(|| invalid("Missing reset original"))?,
        &row,
        p.0.input_references
            .as_mut()
            .ok_or_else(|| invalid("Missing reset reference scan"))?,
        refs_budget,
        raw_budget,
    )? {
        return Ok(false);
    }
    let source =
        p.0.input_version
            .as_ref()
            .ok_or_else(|| invalid("Missing reset original"))?;
    if row.current != source.current.is_some()
        || (row.shared_release_next_ordinal.is_some() && tx.retired(&id)?.is_none())
    {
        return Err(invalid("Reference reset original ownership fence differs"));
    }
    let view = super::original_view::validate_body(
        &id,
        &row.file_id,
        p.0.input_bytes
            .as_ref()
            .ok_or_else(|| invalid("Missing reset raw closure"))?,
        source,
        p.0.input_references
            .as_ref()
            .ok_or_else(|| invalid("Missing reset reference closure"))?,
    )?;
    super::original_view::require_position(tx, &id, &view.file, source)?;
    let held = if row.shared_references_held {
        view.content_unit_count.unwrap_or(0)
    } else if let Some(next) = row.shared_release_next_ordinal {
        view.content_unit_count
            .ok_or_else(|| invalid("Reset suffix has no content source"))?
            .checked_sub(next)
            .ok_or_else(|| invalid("Reset suffix is outside its original"))?
    } else {
        0
    };
    p.0.expected_shared_reference_count =
        p.0.expected_shared_reference_count
            .checked_add(held)
            .ok_or_else(|| invalid("Expected shared reset count overflow"))?;
    p.0.after_key = Some(std::mem::take(&mut p.0.pending_version));
    p.0.input_bytes = None;
    p.0.input_version = None;
    p.0.input_references = None;
    bump(&mut p.0.validated_version_count)?;
    Ok(true)
}
fn flush_group(tx: &WriteTx<'_>, p: &mut Progress) -> Result<()> {
    if p.0.pending_hash.is_empty() {
        return Ok(());
    }
    let hash = crate::core::helpers::try_bytes_into(&p.0.pending_hash)?;
    cas::validate_reference_reset_group(
        tx,
        &hash,
        p.0.pending_shared_count,
        p.0.pending_local_count,
    )?;
    bump(&mut p.0.validated_group_count)?;
    if p.0.pending_local_count != 0 {
        bump(&mut p.0.validated_protected_group_count)?;
    }
    p.0.pending_hash.clear();
    p.0.pending_shared_count = 0;
    p.0.pending_local_count = 0;
    Ok(())
}
fn validate_occurrence(tx: &WriteTx<'_>, p: &mut Progress) -> Result<()> {
    let Some(key) = next_occurrence(tx, p.0.after_key.as_deref().unwrap_or_default())? else {
        flush_group(tx, p)?;
        let native = tx.coordinated_transaction()?;
        if super::unit_index::stats(tx)?.reference_count_rows != p.0.validated_group_count
            || p.0.expected_shared_reference_count != p.0.validated_shared_reference_count
            || native
                .open_table(cas::PROTECT_COUNTS_TABLE)
                .map_err(super::metadata_store::db_error)?
                .len()
                .map_err(super::metadata_store::db_error)?
                != p.0.validated_protected_group_count
        {
            return Err(invalid(
                "Reference reset count roots contain unexplained groups",
            ));
        }
        p.0.phase = RELEASE;
        p.0.after_key = None;
        return Ok(());
    };
    let row = reference_store::occurrence(tx, &key)?
        .ok_or_else(|| invalid("Reference reset occurrence disappeared"))?;
    let (hash, owner, ordinal) = reference_store::decode(&key, &row)?;
    if p.0.pending_hash.as_slice() != hash {
        flush_group(tx, p)?;
        p.0.pending_hash = hash.to_vec();
    }
    match owner {
        reference_store::Owner::Shared(_) => {
            bump(&mut p.0.pending_shared_count)?;
            bump(&mut p.0.validated_shared_reference_count)?;
        }
        reference_store::Owner::Local(file) => {
            reference_store::require_local_index_occurrence(tx, &file, &hash, ordinal)?;
            bump(&mut p.0.pending_local_count)?;
        }
    }
    bump(&mut p.0.validated_occurrence_count)?;
    p.0.after_key = Some(key);
    Ok(())
}
fn release_occurrence(tx: &WriteTx<'_>, p: &mut Progress) -> Result<()> {
    let Some(key) = next_occurrence(tx, p.0.after_key.as_deref().unwrap_or_default())? else {
        p.0.phase = FLAGS;
        p.0.after_key = None;
        return Ok(());
    };
    let row = reference_store::occurrence(tx, &key)?
        .ok_or_else(|| invalid("Reference reset release row disappeared"))?;
    let (hash, owner, _) = reference_store::decode(&key, &row)?;
    if matches!(owner, reference_store::Owner::Shared(_)) {
        let counts = cas::prepare_shared_reference_counts(tx, &BTreeMap::from([(hash, -1)]))?;
        reference_store::remove_shared_occurrence(tx, &key)?;
        cas::apply_shared_reference_counts(tx, counts)?;
        bump(&mut p.0.released_shared_reference_count)?;
    }
    p.0.after_key = Some(key);
    Ok(())
}
fn clear_flags(tx: &WriteTx<'_>, p: &mut Progress) -> Result<()> {
    let Some((key, mut row, _)) =
        entry_store::location_page(tx, p.0.after_key.as_deref(), 1)?.pop()
    else {
        if p.0.cleared_version_count != p.0.validated_version_count {
            return Err(invalid("Reference reset version coverage changed"));
        }
        p.0.phase = COMPLETE;
        p.0.after_key = None;
        return Ok(());
    };
    if row.shared_references_held || row.shared_release_next_ordinal.is_some() {
        row.shared_references_held = false;
        row.shared_release_next_ordinal = None;
        tx.put_sealed(Table::VersionIndex, &key, &row)?;
    }
    bump(&mut p.0.cleared_version_count)?;
    p.0.after_key = Some(key.to_vec());
    Ok(())
}
pub(in crate::core) fn step(
    tx: &WriteTx<'_>,
    p: &mut Progress,
    count: usize,
    encoded_bytes: usize,
) -> Result<()> {
    if count == 0 || count > 4096 || encoded_bytes < CONTROL_BYTES + ROW_BYTES {
        return Err(invalid("Invalid reference reset step bounds"));
    }
    let mut remaining = count.min((encoded_bytes - CONTROL_BYTES) / ROW_BYTES);
    let mut refs_budget = count;
    let mut raw_budget = ByteBudget::default();
    while remaining > 0 {
        remaining -= 1;
        match p.0.phase {
            AUTHENTICATE => {
                if !validate_version(tx, p, &mut raw_budget, &mut refs_budget)? {
                    break;
                }
            }
            VALIDATE_GROUPS => validate_occurrence(tx, p)?,
            RELEASE => release_occurrence(tx, p)?,
            FLAGS => clear_flags(tx, p)?,
            COMPLETE => break,
            _ => return Err(invalid("Unknown reference reset phase")),
        }
    }
    p.encode_wire()?;
    Ok(())
}

#[cfg(test)]
mod phase_zero_tests {
    use super::*;

    #[test]
    fn reference_reset_rejects_unspecified_phase() -> Result<()> {
        let progress = Progress(pb::LocalCheckpointReferenceReset {
            phase: AUTHENTICATE,
            ..Default::default()
        });
        progress.encode_wire()?;
        assert!(Progress::decode_wire(&[]).is_err());
        Ok(())
    }
}
