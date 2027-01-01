//! Bounded local cache address cleanup. Shared deletion needs separate authority.

use super::*;
use std::ops::Bound::{Excluded, Included, Unbounded};

struct Selection {
    hashes: Vec<[u8; 32]>,
    previous: Option<[u8; 32]>,
}

impl ContentAddressedStorage {
    fn select_cache_discards(&self) -> Result<Selection> {
        let read = self
            .db
            .begin_read()
            .inspect(|_| {
                crate::core::work_metrics::record(
                    crate::core::work_metrics::Counter::CasReadTransaction,
                    1,
                )
            })
            .map_err(|error| Error::database(error.to_string()))?;
        let settings = read
            .open_table(SETTINGS_TABLE)
            .map_err(|error| Error::database(error.to_string()))?;
        let previous = settings
            .get(CACHE_DISCARD_CURSOR_KEY)
            .inspect(|row| crate::core::work_metrics::cas_point(row.is_some()))?
            .map(|row| crate::core::helpers::try_bytes_into::<32>(row.value()))
            .transpose()?;
        let table = read
            .open_table(CACHE_DISCARD_TABLE)
            .map_err(|error| Error::database(error.to_string()))?;
        let mut hashes = Vec::new();
        let mut append = |entry: Result<(KvBytes<'_>, KvBytes<'_>)>| -> Result<()> {
            let (key, value) = entry?;
            crate::core::work_metrics::record(crate::core::work_metrics::Counter::CasScanRow, 1);
            if !value.value().is_empty() {
                return Err(Error::Corrupted("Invalid cache discard task".into()));
            }
            hashes.push(crate::core::helpers::try_bytes_into::<32>(key.value())?);
            Ok(())
        };
        let lower = previous
            .as_ref()
            .map_or(Unbounded, |hash| Excluded(hash.as_slice()));
        let mut selected_count = 0;
        for entry in table
            .range((lower, Unbounded))?
            .take(CACHE_DISCARD_PAGE_ENTRY_COUNT)
        {
            append(entry)?;
            selected_count += 1;
        }
        if let Some(previous) = &previous {
            for entry in table
                .range((Unbounded, Included(previous.as_slice())))?
                .take(CACHE_DISCARD_PAGE_ENTRY_COUNT - selected_count)
            {
                append(entry)?;
            }
        }
        Ok(Selection { hashes, previous })
    }

    /// Resume at most 512 pending local addresses without scanning directories.
    /// Persisted rotation prevents a page of pins from starving later tasks.
    pub(in crate::core) fn resume_cache_discards(&self) -> Result<CacheDiscardReport> {
        let _mutation = self.mutation()?;
        let mut state = self.state()?;
        let selection = self.select_cache_discards()?;
        if selection.hashes.is_empty() {
            return Ok(CacheDiscardReport::default());
        }
        // Check the complete page before any unlink. The shared coordinator
        // excludes every owner/staging/pin mutation until the final commit.
        let read = self.db.begin_read().inspect(|_| {
            crate::core::work_metrics::record(
                crate::core::work_metrics::Counter::CasReadTransaction,
                1,
            )
        })?;
        let counts = read.open_table(REF_COUNTS_TABLE).map_err(db_error)?;
        let protection = read.open_table(PROTECT_COUNTS_TABLE).map_err(db_error)?;
        let fences = read.open_table(RETIRED_UNITS_TABLE).map_err(db_error)?;
        let occurrences =
            match read.open_table(super::super::metadata_store::Table::UnitRefs.definition()) {
                Ok(table) => Some(table),
                Err(KvTableError::TableDoesNotExist(_)) if self.standalone => None,
                Err(error) => return Err(db_error(error)),
            };
        let mut completed = Vec::new();
        let mut unowned = Vec::new();
        for hash in &selection.hashes {
            let unit = counts
                .get(hash.as_slice())
                .inspect(|row| crate::core::work_metrics::cas_point(row.is_some()))?
                .map(|row| {
                    bounded(row.value(), unit_index::MAX_ROW_BYTES)?;
                    UnitRow::decode_wire(row.value())
                })
                .transpose()?
                .unwrap_or_default();
            let count = unit.reference_count;
            let protected = protection
                .get(hash.as_slice())
                .inspect(|row| crate::core::work_metrics::cas_point(row.is_some()))?
                .map(|row| {
                    bounded(row.value(), 8)?;
                    ProtectionCount::decode_wire(row.value()).map(|value| value.0)
                })
                .transpose()?
                .unwrap_or(0);
            let fence = fences
                .get(hash.as_slice())
                .inspect(|row| crate::core::work_metrics::cas_point(row.is_some()))?;
            if protected > count || fence.is_some_and(|row| !row.value().is_empty()) {
                return Err(Error::Corrupted(
                    "Invalid cache discard ownership or fence".into(),
                ));
            }
            if count != 0 {
                completed.push(*hash);
            } else if !state.staged.contains_key(hash) && self.runtime_pin_count(hash)? == 0 {
                // A native zero-count/task/fence hint cannot override even one
                // retained occurrence. Probe only this exact hash prefix;
                // unrelated owners are outside the range, with no value copy.
                if unit.first_shared_reference.is_some() {
                    return Err(Error::Corrupted(
                        "Cache discard has an uncounted shared occurrence".into(),
                    ));
                }
                let end = hash_successor(hash);
                let upper = end
                    .as_ref()
                    .map_or(Unbounded, |hash| Excluded(hash.as_slice()));
                if let Some(occurrences) = &occurrences
                    && let Some(occurrence) = occurrences
                        .range((Included(hash.as_slice()), upper))?
                        .next()
                {
                    occurrence?;
                    crate::core::work_metrics::record(
                        crate::core::work_metrics::Counter::MetadataScanRow,
                        1,
                    );
                    return Err(Error::Corrupted(
                        "Unowned cache task still has retained occurrences".into(),
                    ));
                }
                unowned.push(*hash);
                completed.push(*hash);
            }
        }
        drop((counts, protection, fences, occurrences));
        drop(read);
        let mut report = CacheDiscardReport::default();
        for hash in &unowned {
            report.reclaimed_bytes = report
                .reclaimed_bytes
                .checked_add(self.release_address(&state, hash)?)
                .ok_or_else(|| Error::Other("Cache discard byte count overflow".into()))?;
            state.touched.remove(hash);
        }
        let next = selection.hashes.last().copied();
        if !completed.is_empty() || next.is_some() && next != selection.previous {
            let tx = self.db.begin_write().inspect(|_| {
                crate::core::work_metrics::record(
                    crate::core::work_metrics::Counter::CasWriteTransaction,
                    1,
                )
            })?;
            for hash in &unowned {
                unit_index::write_cache_native(&tx, hash, false)?;
            }
            {
                let mut tasks = tx.open_table(CACHE_DISCARD_TABLE).map_err(db_error)?;
                for hash in &completed {
                    tasks.remove(hash.as_slice())?;
                }
                let mut settings = tx.open_table(SETTINGS_TABLE).map_err(db_error)?;
                if let Some(next) = &next {
                    settings.insert(CACHE_DISCARD_CURSOR_KEY, next.as_slice())?;
                }
            }
            tx.commit()
                .inspect(|_| {
                    crate::core::work_metrics::record(
                        crate::core::work_metrics::Counter::CasCommit,
                        1,
                    )
                })
                .map_err(|error| Error::database(error.to_string()))?;
        }
        report.completed_count = completed.len() as u64;
        Ok(report)
    }
}

fn bounded(value: &[u8], max_bytes: usize) -> Result<()> {
    if value.len() > max_bytes {
        return Err(Error::Corrupted(
            "Oversized cache discard projection".into(),
        ));
    }
    Ok(())
}

fn db_error(error: KvTableError) -> Error {
    Error::database(error.to_string())
}

fn hash_successor(hash: &[u8; 32]) -> Option<[u8; 32]> {
    let mut next = *hash;
    for byte in next.iter_mut().rev() {
        if let Some(value) = byte.checked_add(1) {
            *byte = value;
            return Some(next);
        }
        *byte = 0;
    }
    None
}
