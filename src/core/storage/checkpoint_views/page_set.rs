//! Bounded-cache anonymous page inventory for explicit data verification.
use super::{db_error, invalid};
use crate::core::Result;
use crate::core::storage::RedbFileBuilder as _;
use crate::core::work_metrics::{Counter, record};
use redb::{
    Database, ReadTransaction, ReadableDatabase, ReadableTable, TableDefinition, WriteTransaction,
};

const CACHE_BYTES: usize = 4 * 1024 * 1024;
const BATCH_MAX_COUNT: usize = 4096;
const PAGES: TableDefinition<&[u8], u8> = TableDefinition::new("expected_pages");

pub(super) struct Builder {
    // Transactions drop before the anonymous database on every error path.
    writer: Option<WriteTransaction>,
    database: Database,
    pending_count: usize,
}

impl Builder {
    pub(super) fn new() -> Result<Self> {
        // Page identities are already keyed opaque bytes. No original body,
        // plaintext name or logical row key enters this temporary database.
        let database = Database::builder()
            .set_cache_size(CACHE_BYTES)
            .create_on_file(tempfile::tempfile()?)
            .map_err(db_error)?;
        let writer = database.begin_write().map_err(db_error)?;
        record(Counter::FsckScratchWriteTransaction, 1);
        writer.open_table(PAGES).map_err(db_error)?;
        Ok(Self {
            writer: Some(writer),
            database,
            pending_count: 0,
        })
    }

    pub(super) fn insert(&mut self, key: &[u8; 68], kind: u8) -> Result<()> {
        if !matches!(kind, 1 | 2) {
            return Err(invalid("Invalid expected page ownership kind"));
        }
        if self.writer.is_none() {
            self.writer = Some(self.database.begin_write().map_err(db_error)?);
            record(Counter::FsckScratchWriteTransaction, 1);
        }
        {
            let writer = self
                .writer
                .as_ref()
                .ok_or_else(|| invalid("Missing page inventory writer"))?;
            let mut table = writer.open_table(PAGES).map_err(db_error)?;
            record(Counter::FsckScratchPointLookup, 1);
            if table.get(key.as_slice()).map_err(db_error)?.is_some() {
                return Err(invalid("Expected page ownership overlaps"));
            }
            table.insert(key.as_slice(), kind).map_err(db_error)?;
        }
        self.pending_count += 1;
        if self.pending_count == BATCH_MAX_COUNT {
            self.commit()?;
        }
        Ok(())
    }

    fn commit(&mut self) -> Result<()> {
        if let Some(writer) = self.writer.take() {
            writer.commit().map_err(db_error)?;
            record(Counter::FsckScratchCommit, 1);
        }
        self.pending_count = 0;
        Ok(())
    }

    pub(super) fn finish(mut self) -> Result<Pages> {
        self.commit()?;
        let reader = self.database.begin_read().map_err(db_error)?;
        record(Counter::FsckScratchReadTransaction, 1);
        Ok(Pages {
            reader,
            _database: self.database,
        })
    }
}

pub(super) struct Pages {
    reader: ReadTransaction,
    _database: Database,
}

impl Pages {
    pub(super) fn kind(&self, key: &[u8; 68]) -> Result<Option<u8>> {
        let table = self.reader.open_table(PAGES).map_err(db_error)?;
        record(Counter::FsckScratchPointLookup, 1);
        let value = table
            .get(key.as_slice())
            .map_err(db_error)?
            .map(|value| value.value());
        Ok(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn page_inventory_batches_and_rejects_duplicate_ownership_without_replacing_it() -> Result<()> {
        let mut pages = Builder::new()?;
        for ordinal in 0..=BATCH_MAX_COUNT {
            let mut key = [0; 68];
            key[..8].copy_from_slice(&(ordinal as u64).to_be_bytes());
            pages.insert(&key, 1 + (ordinal % 2) as u8)?;
        }
        assert!(pages.insert(&[0; 68], 2).is_err());
        let pages = pages.finish()?;
        for ordinal in 0..=BATCH_MAX_COUNT {
            let mut key = [0; 68];
            key[..8].copy_from_slice(&(ordinal as u64).to_be_bytes());
            assert_eq!(pages.kind(&key)?, Some(1 + (ordinal % 2) as u8));
        }
        assert_eq!(pages.kind(&[99; 68])?, None);
        Ok(())
    }
}
