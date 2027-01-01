//! Resumable authenticated count copying with an atomic native table switch.

use super::cas::{PROTECT_COUNTS_TABLE, REF_COUNTS_TABLE};
use super::kv::TableDef;
use super::metadata_store::{MetadataStore, ReadTx, Table, TxRead, db_error};
use super::table_generation::{Replacement, TableSet};
use super::{maintenance::SourceValidator, reference_store, unit_index};
use crate::core::wire::{WireValue, metadata_generated as pb};
use crate::core::{Error, Result};
use prost::Message;
use serde::{Deserialize, Serialize};

pub(in crate::core) const SOURCE_GENERATION_KEY: &[u8] = b"reference-source-generation/v1";
const JOB_KEY: &[u8; 19] = b"reference-counts/v1";
pub(in crate::core) const COUNTS_TABLE: TableDef<'static> =
    TableDef::new("reference_repair_counts");
pub(in crate::core) const PROTECTION_TABLE: TableDef<'static> =
    TableDef::new("reference_repair_protection");
pub(in crate::core) const RETIRED_COUNTS_TABLE: TableDef<'static> =
    TableDef::new("reference_retired_counts");
pub(in crate::core) const RETIRED_PROTECTION_TABLE: TableDef<'static> =
    TableDef::new("reference_retired_protection");
const TABLES: TableSet = TableSet {
    journal_key: b"reference-table-generation/v1",
    replacements: &[
        Replacement {
            active: REF_COUNTS_TABLE,
            staged: COUNTS_TABLE,
            retired: RETIRED_COUNTS_TABLE,
        },
        Replacement {
            active: PROTECT_COUNTS_TABLE,
            staged: PROTECTION_TABLE,
            retired: RETIRED_PROTECTION_TABLE,
        },
    ],
};
pub(in crate::core) const STEP_MAX_OCCURRENCE_COUNT: u32 = 4096;

/// Progress of an explicit resumable repair; staged counts publish only at completion.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReferenceRepairProgress {
    /// Whether the complete validated count projection has been published.
    pub complete: bool,
    /// Occurrences validated in this invocation.
    pub step_occurrence_count: u64,
    /// Occurrences validated in the current source generation.
    pub scanned_occurrence_count: u64,
    /// Complete distinct hash groups copied in this generation.
    pub validated_unit_count: u64,
    /// A changed source set or explicit restart discarded the previous checkpoint.
    pub restarted: bool,
    /// Old published or discarded staged rows still await bounded local cleanup.
    pub reclaim_pending: bool,
    /// Retired native rows removed in this invocation, independently bounded.
    pub step_reclaimed_row_count: u64,
}

struct Journal(pb::LocalCompactionJournal);

#[cfg(test)]
pub(in crate::core) fn table_generation_vector() -> Result<Vec<u8>> {
    super::table_generation::synthetic_journal(&TABLES)
}

pub(in crate::core) struct Generation(pub(in crate::core) u64);
impl WireValue for Generation {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        if self.0 == 0 {
            return Err(invalid("Reference source generation is zero"));
        }
        Ok(pb::LocalReferenceSourceGeneration { generation: self.0 }.encode_to_vec())
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        let value: pb::LocalReferenceSourceGeneration = crate::core::wire::decode_message(bytes)?;
        if value.generation == 0 {
            return Err(invalid("Reference source generation is zero"));
        }
        Ok(Self(value.generation))
    }
}

fn invalid(message: &str) -> Error {
    Error::Corrupted(message.into())
}

impl WireValue for Journal {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        validate(&self.0)?;
        Ok(self.0.encode_to_vec())
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        let value = crate::core::wire::decode_message(bytes)?;
        validate(&value)?;
        Ok(Self(value))
    }
}

fn validate(value: &pb::LocalCompactionJournal) -> Result<()> {
    if value.kind != 1
        || !(1..=3).contains(&value.phase)
        || value.after_key.as_ref().is_some_and(|v| v.len() != 69)
        || !matches!(value.pending_hash.len(), 0 | 32)
        || value.pending_protection_count > value.pending_reference_count
        || (value.pending_hash.is_empty() != (value.pending_reference_count == 0))
        || (value.phase != 1 && !value.pending_hash.is_empty())
        || value.validated_unit_count > value.scanned_occurrence_count
        || value.staged_unit_row_count < value.validated_unit_count
        || value
            .after_unit_hash
            .as_ref()
            .is_some_and(|hash| hash.len() != 32)
        || (!value.copying_unit_fields && value.after_unit_hash.is_some())
        || (value.copying_unit_fields && !value.pending_hash.is_empty())
        || (value.phase > 1 && !value.copying_unit_fields)
        || (value.after_key.is_none() != (value.scanned_occurrence_count == 0))
        || (!value.after_key.is_none()
            && !matches!(value.after_key.as_deref().unwrap_or_default()[32], 1 | 2))
        || (!value.pending_hash.is_empty()
            && value.after_key.as_deref().unwrap_or_default().get(..32)
                != Some(value.pending_hash.as_slice()))
    {
        return Err(invalid("Invalid reference repair checkpoint"));
    }
    Ok(())
}

pub(in crate::core) fn check(tx: &ReadTx<'_>) -> Result<()> {
    TABLES.check_read(tx)?;
    let source = tx.get_sealed::<Journal>(Table::CompactionJournal, JOB_KEY)?;
    if source.is_some()
        != tx
            .get_raw(Table::CompactionJournal, TABLES.journal_key)?
            .is_some()
    {
        return Err(invalid(
            "Reference copy and table-generation journal presence differs",
        ));
    }
    Ok(())
}

pub(in crate::core) fn step(
    db: &MetadataStore,
    maximum_occurrence_count: u32,
    restart: bool,
) -> Result<ReferenceRepairProgress> {
    if maximum_occurrence_count == 0 || maximum_occurrence_count > STEP_MAX_OCCURRENCE_COUNT {
        return Err(Error::InvalidConfig(
            "Reference repair occurrence budget must be 1..=4096".into(),
        ));
    }
    let tx = db.write()?;
    let generation = tx
        .get_sealed::<Generation>(Table::Settings, SOURCE_GENERATION_KEY)?
        .map(|generation| generation.0)
        .unwrap_or(0);
    let revision = unit_index::stats(&tx)?.revision;
    let previous = tx.get_sealed::<Journal>(Table::CompactionJournal, JOB_KEY)?;
    let cleanup = TABLES.reclaim(&tx, maximum_occurrence_count)?;
    let reset = restart
        || previous.as_ref().is_none_or(|journal| {
            journal.0.source_generation != generation
                || (journal.0.phase != 3 && journal.0.unit_index_revision != revision)
        });
    let restarted = previous.is_some() && reset;
    if reset && cleanup.pending {
        let previous = previous.as_ref().map(|j| &j.0);
        let report = ReferenceRepairProgress {
            scanned_occurrence_count: previous.map_or(0, |j| j.scanned_occurrence_count),
            validated_unit_count: previous.map_or(0, |j| j.validated_unit_count),
            reclaim_pending: true,
            step_reclaimed_row_count: cleanup.step_row_count,
            ..Default::default()
        };
        tx.commit()?;
        return Ok(report);
    }
    let mut journal = if reset {
        pb::LocalCompactionJournal {
            kind: 1,
            phase: 1,
            source_generation: generation,
            unit_index_revision: revision,
            ..Default::default()
        }
    } else {
        previous
            .ok_or_else(|| invalid("Reference repair checkpoint disappeared"))?
            .0
    };
    if journal.phase == 3 {
        let report = ReferenceRepairProgress {
            complete: true,
            scanned_occurrence_count: journal.scanned_occurrence_count,
            validated_unit_count: journal.validated_unit_count,
            reclaim_pending: cleanup.pending,
            step_reclaimed_row_count: cleanup.step_row_count,
            ..Default::default()
        };
        if cleanup.step_row_count != 0 {
            tx.commit()?;
        }
        return Ok(report);
    }
    let native = tx.coordinated_transaction()?;
    if reset {
        // Discarding stale staged trees also uses a constant-size rename.
        TABLES.discard(&tx)?;
    }
    let mut step_occurrence_count = 0;
    if journal.phase == 1 && !journal.copying_unit_fields {
        let mut start = journal.after_key.clone().unwrap_or_default();
        if !start.is_empty() {
            start.push(0);
        }
        let rows =
            reference_store::occurrence_page(&tx, &start, None, maximum_occurrence_count as usize)?;
        let mut sources = SourceValidator::default();
        let mut counts = native.open_table(COUNTS_TABLE).map_err(db_error)?;
        let mut protection = native.open_table(PROTECTION_TABLE).map_err(db_error)?;
        let mut flush = |journal: &mut pb::LocalCompactionJournal| -> Result<()> {
            if journal.pending_hash.is_empty() {
                return Ok(());
            }
            let hash = crate::core::helpers::try_bytes_into(&journal.pending_hash)?;
            let mut row = unit_index::read(&tx, &hash)?;
            row.reference_count = journal.pending_reference_count;
            counts
                .insert(
                    journal.pending_hash.as_slice(),
                    row.encode_wire()?.as_slice(),
                )
                .map_err(db_error)?;
            journal.staged_unit_row_count = journal
                .staged_unit_row_count
                .checked_add(1)
                .ok_or_else(|| invalid("Reference repair staged row count overflow"))?;
            if journal.pending_protection_count != 0 {
                protection
                    .insert(
                        journal.pending_hash.as_slice(),
                        pb::LocalProtectionCount {
                            local_only_count: journal.pending_protection_count,
                        }
                        .encode_to_vec()
                        .as_slice(),
                    )
                    .map_err(db_error)?;
            }
            journal.validated_unit_count = journal
                .validated_unit_count
                .checked_add(1)
                .ok_or_else(|| invalid("Reference repair unit count overflow"))?;
            journal.pending_hash.clear();
            journal.pending_reference_count = 0;
            journal.pending_protection_count = 0;
            Ok(())
        };
        for (key, sealed) in &rows {
            let row: pb::LocalUnitReference = tx.open_sealed(Table::UnitRefs, key, sealed)?;
            let (hash, owner, ordinal) = reference_store::decode(key, &row)?;
            let local = sources.validate(&tx, hash, owner, ordinal)?;
            if journal.pending_hash.as_slice() != hash {
                flush(&mut journal)?;
                journal.pending_hash = hash.to_vec();
            }
            journal.pending_reference_count = journal
                .pending_reference_count
                .checked_add(1)
                .ok_or_else(|| invalid("Reference repair occurrence count overflow"))?;
            if local {
                journal.pending_protection_count = journal
                    .pending_protection_count
                    .checked_add(1)
                    .ok_or_else(|| invalid("Reference repair protection count overflow"))?;
            }
            journal.scanned_occurrence_count = journal
                .scanned_occurrence_count
                .checked_add(1)
                .ok_or_else(|| invalid("Reference repair progress overflow"))?;
            journal.after_key = Some(key.clone());
            step_occurrence_count += 1;
        }
        if rows.len() < maximum_occurrence_count as usize {
            flush(&mut journal)?;
            journal.copying_unit_fields = true;
        }
    }
    if journal.phase == 1
        && journal.copying_unit_fields
        && step_occurrence_count < u64::from(maximum_occurrence_count)
    {
        let mut start = journal.after_unit_hash.clone().unwrap_or_default();
        if !start.is_empty() {
            start.push(0);
        }
        let remaining = maximum_occurrence_count as usize - step_occurrence_count as usize;
        let rows = tx.range_raw_bounded(
            Table::UnitIndex,
            &start,
            None,
            remaining,
            32,
            unit_index::MAX_ROW_BYTES,
        )?;
        // unused import removed
        let mut staged = native.open_table(COUNTS_TABLE).map_err(db_error)?;
        for (key, value) in &rows {
            if key.len() != 32 {
                return Err(invalid("Invalid unit identity during reference repair"));
            }
            let mut row = unit_index::UnitRow::decode_wire(value)?;
            if staged.get(key.as_slice()).map_err(db_error)?.is_none() {
                row.reference_count = 0;
                if !row.is_empty() {
                    staged
                        .insert(key.as_slice(), row.encode_wire()?.as_slice())
                        .map_err(db_error)?;
                    journal.staged_unit_row_count = journal
                        .staged_unit_row_count
                        .checked_add(1)
                        .ok_or_else(|| invalid("Reference repair staged row count overflow"))?;
                }
            }
            journal.after_unit_hash = Some(key.clone());
        }
        if rows.len() < remaining {
            journal.phase = 2;
        }
    }
    if journal.phase == 2 && !TABLES.pending(&tx)? {
        if native
            .open_table(COUNTS_TABLE)
            .map_err(db_error)?
            .len()
            .map_err(db_error)?
            != journal.staged_unit_row_count
        {
            return Err(invalid("Reference repair staging cardinality differs"));
        }
        TABLES.publish(&tx)?;
        unit_index::write_stats(
            native,
            &unit_index::Stats {
                reference_count_rows: journal.validated_unit_count,
                revision: revision
                    .checked_add(1)
                    .ok_or_else(|| invalid("Unit revision overflow"))?,
            },
        )?;
        journal.phase = 3;
    }
    let report = ReferenceRepairProgress {
        complete: journal.phase == 3,
        step_occurrence_count,
        scanned_occurrence_count: journal.scanned_occurrence_count,
        validated_unit_count: journal.validated_unit_count,
        restarted,
        reclaim_pending: TABLES.pending(&tx)?,
        step_reclaimed_row_count: cleanup.step_row_count,
    };
    tx.put_sealed(Table::CompactionJournal, JOB_KEY, &Journal(journal))?;
    tx.commit()?;
    Ok(report)
}
