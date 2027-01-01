//! Stream authenticated ownership groups into explicit reference repair.

use super::metadata_store::{StoredVersion, Table, TxRead};
use super::{ContentAddressedStorage, entry_store, local_entries::LocalEntry, reference_store};
use crate::core::{Error, Result};

fn invalid(message: &str) -> Error {
    Error::Corrupted(message.into())
}

pub(in crate::core) fn rebuild_and_collect(
    tx: &impl TxRead,
    cas: &ContentAddressedStorage,
) -> Result<u64> {
    // At most one current source per origin and one hash group are retained.
    // Source records have the protocol's existing per-record size limits.
    let mut sources = SourceValidator::default();
    cas.rebuild_sorted_reference_counts(|emit| {
        let mut previous = None;
        let (mut total, mut local) = (0u32, 0u32);
        reference_store::visit_occurrences(tx, &[], None, |key, reference| {
            let (hash, owner, ordinal) = reference_store::decode(key, &reference)?;
            let is_local = sources.validate(tx, hash, owner, ordinal)?;
            if previous != Some(hash) {
                if let Some(previous) = previous {
                    emit(previous, total, local)?;
                }
                previous = Some(hash);
                total = 0;
                local = 0;
            }
            total = total
                .checked_add(1)
                .ok_or_else(|| invalid("CAS reference count overflow"))?;
            if is_local {
                local = local
                    .checked_add(1)
                    .ok_or_else(|| invalid("CAS protection count overflow"))?;
            }
            Ok(())
        })?;
        if let Some(previous) = previous {
            emit(previous, total, local)?;
        }
        Ok(())
    })?;
    let discarded = cas.resume_cache_discards()?;
    discarded
        .reclaimed_bytes
        .checked_add(cas.reclaim_unreferenced_chunks()?)
        .ok_or_else(|| Error::Other("Reclaimed byte count overflow".into()))
}

#[derive(Default)]
pub(super) struct SourceValidator {
    shared_input: Option<StoredVersion>,
    local_input: Option<LocalEntry>,
}

impl SourceValidator {
    pub(super) fn validate(
        &mut self,
        tx: &impl TxRead,
        hash: [u8; 32],
        owner: reference_store::Owner,
        ordinal: u32,
    ) -> Result<bool> {
        match owner {
            reference_store::Owner::Shared(id) => {
                let location = entry_store::location(tx, &id)?
                    .ok_or_else(|| invalid("Shared reference owner is missing"))?;
                if !location.active
                    || (!location.shared_references_held
                        && !location
                            .shared_release_next_ordinal
                            .is_some_and(|next| u64::from(ordinal) >= next))
                {
                    return Err(invalid("Shared reference has no held active owner"));
                }
                if self
                    .shared_input
                    .as_ref()
                    .is_none_or(|input| input.record.id != id)
                {
                    self.shared_input = Some(if location.shared_release_next_ordinal.is_some() {
                        super::retirement_work::require_release_owner(tx, &id, &location)?
                    } else {
                        entry_store::read_input_identity(tx, &id, &location, false)?
                    });
                }
                let body = self
                    .shared_input
                    .as_ref()
                    .and_then(|input| input.record.content())
                    .ok_or_else(|| invalid("Shared reference has no content source"))?;
                reference_store::validate_shared_state(&location, body.units.len())?;
                body.units
                    .get(ordinal as usize)
                    .filter(|unit| unit.id == hash)
                    .ok_or_else(|| invalid("Shared occurrence differs from original"))?;
                Ok(false)
            }
            reference_store::Owner::Local(id) => {
                if self.local_input.as_ref().is_none_or(|input| input.id != id) {
                    self.local_input = Some(
                        tx.get_sealed::<LocalEntry>(Table::LocalEntries, &id.0)?
                            .ok_or_else(|| invalid("Local reference owner is missing"))?,
                    );
                }
                let input = self
                    .local_input
                    .as_ref()
                    .ok_or_else(|| invalid("Local reference owner disappeared"))?;
                if input.id != id
                    || input
                        .body
                        .as_ref()
                        .and_then(|body| body.units.get(ordinal as usize))
                        .is_none_or(|unit| unit.id != hash)
                {
                    return Err(invalid("Local occurrence differs from original"));
                }
                Ok(true)
            }
        }
    }
}
