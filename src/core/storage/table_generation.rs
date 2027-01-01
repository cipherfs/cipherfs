//! Atomic table publication followed by durable, bounded retirement cleanup.

use super::kv::{KvTableError, TableDef};
use super::metadata_store::{ReadTx, Table, TxRead, WriteTx, db_error};
use crate::core::wire::{WireValue, metadata_generated as pb};
use crate::core::{Error, Result};
use prost::Message;
use std::collections::BTreeSet;

type Definition = TableDef<'static>;
const MAX_TABLE_COUNT: usize = 72;
const MAX_KEY_BYTES: usize = 4096;
// A complete original may occupy 32 MiB; cleanup never copies its value.
const RECLAIM_MAX_BYTES: usize = 40 * 1024 * 1024;
const JOURNAL_MAX_BYTES: usize = 256;

#[derive(Clone, Copy)]
pub(in crate::core) struct Replacement {
    pub(in crate::core) active: Definition,
    pub(in crate::core) staged: Definition,
    pub(in crate::core) retired: Definition,
}

/// A compile-time registry owned by a projection builder. This mechanism grants
/// no authority to publish: the caller must validate its entire staged state and
/// source fence in the same coordinated transaction before calling `publish`.
pub(in crate::core) struct TableSet<'a> {
    pub(in crate::core) journal_key: &'a [u8],
    pub(in crate::core) replacements: &'a [Replacement],
}

#[derive(Default, Debug)]
pub(in crate::core) struct ReclaimProgress {
    pub(in crate::core) pending: bool,
    pub(in crate::core) step_row_count: u64,
}

struct Journal(pb::LocalTableGeneration);
impl WireValue for Journal {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        let value = &self.0;
        if value.generation == 0
            || value.layout_hash.len() != 32
            || !matches!(
                pb::LocalTableGenerationPhase::try_from(value.phase),
                Ok(pb::LocalTableGenerationPhase::RetiredRowsPending
                    | pb::LocalTableGenerationPhase::ReclamationComplete)
            )
            || !matches!(
                pb::LocalTableGenerationAction::try_from(value.action),
                Ok(pb::LocalTableGenerationAction::PublishedStagedTables
                    | pb::LocalTableGenerationAction::DiscardedStagedGeneration)
            )
            || value.retired_table_index as usize > MAX_TABLE_COUNT
            || value.reclaimed_row_count > value.retired_row_count
            || (value.phase == pb::LocalTableGenerationPhase::ReclamationComplete as i32
                && value.reclaimed_row_count != value.retired_row_count)
        {
            return Err(invalid("Invalid table generation journal"));
        }
        Ok(value.encode_to_vec())
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > JOURNAL_MAX_BYTES {
            return Err(invalid("Table generation journal exceeds its bound"));
        }
        let result = Self(crate::core::wire::decode_message(bytes)?);
        if result.encode_wire()? != bytes {
            return Err(invalid("Noncanonical table generation journal"));
        }
        Ok(result)
    }
}

fn invalid(message: &str) -> Error {
    Error::Corrupted(message.into())
}

#[cfg(test)]
pub(super) fn synthetic_journal(set: &TableSet<'_>) -> Result<Vec<u8>> {
    let value = Journal(pb::LocalTableGeneration {
        generation: 128,
        layout_hash: set.layout_hash()?.to_vec(),
        phase: pb::LocalTableGenerationPhase::RetiredRowsPending as i32,
        action: pb::LocalTableGenerationAction::PublishedStagedTables as i32,
        retired_table_index: 1,
        retired_row_count: 17,
        reclaimed_row_count: 9,
    });
    let wire = value.encode_wire()?;
    if Journal::decode_wire(&wire)?.encode_wire()? != wire {
        return Err(invalid("Table generation synthetic wire differs"));
    }
    Ok(wire)
}

impl TableSet<'_> {
    fn layout_hash(&self) -> Result<[u8; 32]> {
        if self.journal_key.is_empty()
            || self.journal_key.len() > 128
            || self.replacements.is_empty()
            || self.replacements.len() > MAX_TABLE_COUNT
        {
            return Err(invalid("Invalid table generation registry size"));
        }
        let mut names = BTreeSet::new();
        let mut hasher =
            blake3::Hasher::new_derive_key(crate::core::format::labels::LOCAL_TABLE_GENERATION);
        for pair in self.replacements {
            for table in [pair.active, pair.staged, pair.retired] {
                let name = table.name();
                if name.is_empty()
                    || name.len() > 128
                    || !name
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
                    || name == Table::CompactionJournal.name()
                    || !names.insert(name.to_owned())
                {
                    return Err(invalid("Invalid or overlapping table generation names"));
                }
                hasher.update(&(name.len() as u32).to_be_bytes());
                hasher.update(name.as_bytes());
            }
        }
        Ok(*hasher.finalize().as_bytes())
    }

    /// Verify the sealed registry and exact remaining native cardinalities.
    /// Table roots are inspected, never their rows or previous value bodies.
    pub(in crate::core) fn pending(&self, tx: &WriteTx<'_>) -> Result<bool> {
        Ok(self
            .load(tx)?
            .is_some_and(|j| j.0.phase == pb::LocalTableGenerationPhase::RetiredRowsPending as i32))
    }

    fn load(&self, tx: &WriteTx<'_>) -> Result<Option<Journal>> {
        let native = tx.coordinated_transaction()?;
        let names = native.table_names()?.into_iter().collect::<BTreeSet<_>>();
        self.load_with(tx, |table| {
            if !names.contains(table.name()) {
                return Ok(None);
            }
            Ok(Some(
                native
                    .open_table(table)
                    .map_err(db_error)?
                    .len()
                    .map_err(db_error)?,
            ))
        })
    }

    pub(in crate::core) fn check_read(&self, tx: &ReadTx<'_>) -> Result<()> {
        self.load_with(tx, |table| match tx.native().open_table(table) {
            Ok(table) => Ok(Some(table.len().map_err(db_error)?)),
            Err(KvTableError::TableDoesNotExist(_)) => Ok(None),
            Err(error) => Err(db_error(error)),
        })
        .map(drop)
    }

    fn load_with(
        &self,
        tx: &impl TxRead,
        mut row_count: impl FnMut(Definition) -> Result<Option<u64>>,
    ) -> Result<Option<Journal>> {
        let layout = self.layout_hash()?;
        let journal = tx.get_sealed_bounded::<Journal>(
            Table::CompactionJournal,
            self.journal_key,
            JOURNAL_MAX_BYTES,
        )?;
        if let Some(Journal(value)) = &journal {
            if value.layout_hash != layout
                || value.retired_table_index as usize > self.replacements.len()
                || (value.phase == pb::LocalTableGenerationPhase::RetiredRowsPending as i32
                    && value.retired_table_index as usize == self.replacements.len())
                || (value.phase == pb::LocalTableGenerationPhase::ReclamationComplete as i32
                    && value.retired_table_index as usize != self.replacements.len())
            {
                return Err(invalid(
                    "Table generation registry differs from its journal",
                ));
            }
        }
        let mut remaining = 0u64;
        for (index, pair) in self.replacements.iter().enumerate() {
            for table in [pair.active, pair.staged] {
                if row_count(table)?.is_none() {
                    return Err(invalid("Required table generation tree is missing"));
                }
            }
            let count = match row_count(pair.retired)? {
                Some(count) => count,
                None if journal.is_some() => {
                    return Err(invalid("Journaled retired generation tree is missing"));
                }
                None => 0,
            };
            if journal
                .as_ref()
                .is_none_or(|j| index < j.0.retired_table_index as usize)
                && count != 0
            {
                return Err(invalid(
                    "Retired table has rows outside its generation journal",
                ));
            }
            remaining = remaining
                .checked_add(count)
                .ok_or_else(|| invalid("Retired row count overflow"))?;
        }
        if let Some(Journal(value)) = &journal {
            if value.retired_row_count - value.reclaimed_row_count != remaining {
                return Err(invalid(
                    "Retired table cardinality differs from its journal",
                ));
            }
        }
        Ok(journal)
    }

    pub(in crate::core) fn publish(&self, tx: &WriteTx<'_>) -> Result<()> {
        self.retire(tx, true)
    }

    pub(in crate::core) fn discard(&self, tx: &WriteTx<'_>) -> Result<()> {
        self.retire(tx, false)
    }

    fn retire(&self, tx: &WriteTx<'_>, publish: bool) -> Result<()> {
        let previous = self.load(tx)?;
        if previous
            .as_ref()
            .is_some_and(|j| j.0.phase != pb::LocalTableGenerationPhase::ReclamationComplete as i32)
        {
            return Err(invalid("Previous table generation still needs reclamation"));
        }
        let generation = previous
            .map(|j| j.0.generation)
            .unwrap_or(0)
            .checked_add(1)
            .ok_or_else(|| invalid("Table generation overflow"))?;
        let native = tx.coordinated_transaction()?;
        let mut count = 0u64;
        for pair in self.replacements {
            let old = if publish { pair.active } else { pair.staged };
            count = count
                .checked_add(
                    native
                        .open_table(old)
                        .map_err(db_error)?
                        .len()
                        .map_err(db_error)?,
                )
                .ok_or_else(|| invalid("Retired row count overflow"))?;
            // Only an independently checked EMPTY tree is deleted here.
            native.delete_table(pair.retired).map_err(db_error)?;
            native.rename_table(old, pair.retired).map_err(db_error)?;
            if publish {
                native
                    .rename_table(pair.staged, pair.active)
                    .map_err(db_error)?;
            }
            drop(native.open_table(pair.staged).map_err(db_error)?);
        }
        tx.put_sealed(
            Table::CompactionJournal,
            self.journal_key,
            &Journal(pb::LocalTableGeneration {
                generation,
                layout_hash: self.layout_hash()?.to_vec(),
                phase: if count == 0 {
                    pb::LocalTableGenerationPhase::ReclamationComplete as i32
                } else {
                    pb::LocalTableGenerationPhase::RetiredRowsPending as i32
                },
                action: if publish {
                    pb::LocalTableGenerationAction::PublishedStagedTables as i32
                } else {
                    pb::LocalTableGenerationAction::DiscardedStagedGeneration as i32
                },
                retired_table_index: if count == 0 {
                    self.replacements.len() as u32
                } else {
                    0
                },
                retired_row_count: count,
                reclaimed_row_count: 0,
            }),
        )
    }

    /// Remove at most the selected rows and fixed byte budget. Progress and
    /// removals share the caller's transaction; no body bytes are copied/opened.
    pub(in crate::core) fn reclaim(
        &self,
        tx: &WriteTx<'_>,
        maximum_row_count: u32,
    ) -> Result<ReclaimProgress> {
        if !(1..=4096).contains(&maximum_row_count) {
            return Err(Error::InvalidConfig(
                "Table reclamation row budget must be 1..=4096".into(),
            ));
        }
        let Some(mut journal) = self.load(tx)? else {
            return Ok(ReclaimProgress::default());
        };
        if journal.0.phase == pb::LocalTableGenerationPhase::ReclamationComplete as i32 {
            return Ok(ReclaimProgress::default());
        }
        let native = tx.coordinated_transaction()?;
        let mut result = ReclaimProgress {
            pending: true,
            ..Default::default()
        };
        let mut bytes = 0usize;
        while (journal.0.retired_table_index as usize) < self.replacements.len() {
            let pair = &self.replacements[journal.0.retired_table_index as usize];
            let mut table = native.open_table(pair.retired).map_err(db_error)?;
            let (owned_key, size) = {
                let Some((key, value)) = table.first().map_err(db_error)? else {
                    journal.0.retired_table_index += 1;
                    continue;
                };
                crate::core::work_metrics::record(
                    crate::core::work_metrics::Counter::MetadataScanRow,
                    1,
                );
                crate::core::work_metrics::metadata_value_prefix(0, value.value().len());
                let size = key
                    .value()
                    .len()
                    .checked_add(value.value().len())
                    .ok_or_else(|| invalid("Retired row size overflow"))?;
                if key.value().len() > MAX_KEY_BYTES || size > RECLAIM_MAX_BYTES {
                    return Err(invalid(
                        "Retired row exceeds its physical reclamation bound",
                    ));
                }
                if result.step_row_count == u64::from(maximum_row_count)
                    || size > RECLAIM_MAX_BYTES - bytes
                {
                    break;
                }
                (key.value().to_vec(), size)
            };
            table.remove(owned_key.as_slice()).map_err(db_error)?;
            result.step_row_count += 1;
            bytes += size;
            journal.0.reclaimed_row_count += 1;
        }
        if journal.0.retired_table_index as usize == self.replacements.len() {
            if journal.0.reclaimed_row_count != journal.0.retired_row_count {
                return Err(invalid("Reclaimed table generation row count differs"));
            }
            journal.0.phase = pb::LocalTableGenerationPhase::ReclamationComplete as i32;
            result.pending = false;
        }
        tx.put_sealed(Table::CompactionJournal, self.journal_key, &journal)?;
        Ok(result)
    }
}

#[cfg(test)]
mod tests;
