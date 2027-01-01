//! `redb` implementation of the [`super::KvDatabase`] backend.

use super::{KvBytes, KvDurability, KvRangeIter, KvTableError, KvTableStats};
use crate::core::storage::RedbFileBuilder as _;
use crate::core::{Error, Result};
use redb::{
    CompactionMode, Database, Durability, ReadOnlyTable, ReadTransaction, ReadableDatabase,
    ReadableTable, ReadableTableMetadata, Table, TableDefinition, TableError, TableHandle,
    WriteTransaction,
};
use std::ops::{Bound, RangeBounds};

fn db_error(error: impl std::fmt::Display) -> Error {
    Error::database(error.to_string())
}

fn map_bounds<'k, R: RangeBounds<&'k [u8]>>(range: R) -> (Bound<&'k [u8]>, Bound<&'k [u8]>) {
    let map = |b: Bound<&&'k [u8]>| match b {
        Bound::Included(v) => Bound::Included(*v),
        Bound::Excluded(v) => Bound::Excluded(*v),
        Bound::Unbounded => Bound::Unbounded,
    };
    (map(range.start_bound()), map(range.end_bound()))
}

fn map_table_error(name: &str, error: TableError) -> KvTableError {
    match error {
        TableError::TableDoesNotExist(_) => KvTableError::TableDoesNotExist(name.to_owned()),
        other => KvTableError::Other(db_error(other)),
    }
}

pub(super) fn open_file(path: &std::path::Path) -> Result<Database> {
    crate::core::storage::local_database_builder()
        .open(path)
        .map_err(db_error)
}

pub(super) fn create_file(file: std::fs::File) -> Result<Database> {
    crate::core::storage::local_database_builder()
        .create_on_file(file)
        .map_err(db_error)
}

pub(super) fn create_verifier(
    file: std::fs::File,
    cache_bytes: usize,
    resident_bytes: usize,
) -> Result<Database> {
    let mut builder = Database::builder();
    builder.set_cache_size(cache_bytes.saturating_sub(resident_bytes));
    let backend = crate::core::storage::checkpoint_verifier_backend::VerifierBackend::new(
        file,
        resident_bytes,
    )?;
    builder.create_with_backend(backend).map_err(db_error)
}

pub(super) fn begin_read(db: &Database) -> Result<ReadTransaction> {
    db.begin_read().map_err(db_error)
}

pub(super) fn begin_write(db: &Database) -> Result<WriteTransaction> {
    db.begin_write().map_err(db_error)
}

pub(super) fn compact(db: &mut Database) -> Result<bool> {
    db.compact(CompactionMode::Maximum).map_err(db_error)
}

pub(super) fn open_read_table(
    tx: &ReadTransaction,
    name: &str,
) -> std::result::Result<ReadOnlyTable<&'static [u8], &'static [u8]>, KvTableError> {
    tx.open_table(TableDefinition::<&[u8], &[u8]>::new(name))
        .map_err(|error| map_table_error(name, error))
}

pub(super) fn open_write_table<'a>(
    tx: &'a WriteTransaction,
    name: &str,
) -> std::result::Result<Table<'a, &'static [u8], &'static [u8]>, KvTableError> {
    tx.open_table(TableDefinition::<&[u8], &[u8]>::new(name))
        .map_err(|error| map_table_error(name, error))
}

pub(super) fn list_read_tables(tx: &ReadTransaction) -> Result<Vec<String>> {
    Ok(tx
        .list_tables()
        .map_err(db_error)?
        .map(|table| table.name().to_owned())
        .collect())
}

pub(super) fn list_write_tables(tx: &WriteTransaction) -> Result<Vec<String>> {
    Ok(tx
        .list_tables()
        .map_err(db_error)?
        .map(|table| table.name().to_owned())
        .collect())
}

pub(super) fn rename_table(
    tx: &WriteTransaction,
    from: &str,
    to: &str,
) -> std::result::Result<(), KvTableError> {
    tx.rename_table(
        TableDefinition::<&[u8], &[u8]>::new(from),
        TableDefinition::<&[u8], &[u8]>::new(to),
    )
    .map_err(|error| map_table_error(from, error))
}

pub(super) fn delete_table(
    tx: &WriteTransaction,
    name: &str,
) -> std::result::Result<bool, KvTableError> {
    tx.delete_table(TableDefinition::<&[u8], &[u8]>::new(name))
        .map_err(|error| map_table_error(name, error))
}

pub(super) fn set_durability(tx: &mut WriteTransaction, durability: KvDurability) {
    let mode = match durability {
        KvDurability::Immediate => Durability::Immediate,
        KvDurability::None => Durability::None,
    };
    let _ = tx.set_durability(mode);
}

pub(super) fn commit(tx: WriteTransaction) -> Result<()> {
    tx.commit().map_err(db_error)
}

pub(super) fn read_table_get<'a>(
    table: &'a ReadOnlyTable<&'static [u8], &'static [u8]>,
    key: &[u8],
) -> Result<Option<KvBytes<'a>>> {
    Ok(table.get(key).map_err(db_error)?.map(KvBytes::Redb))
}

pub(super) fn read_table_len(table: &ReadOnlyTable<&'static [u8], &'static [u8]>) -> Result<u64> {
    table.len().map_err(db_error)
}

#[allow(dead_code)]
pub(super) fn read_table_stats(
    table: &ReadOnlyTable<&'static [u8], &'static [u8]>,
) -> Result<KvTableStats> {
    let stats = table.stats().map_err(db_error)?;
    Ok(KvTableStats {
        stored_bytes: stats.stored_bytes(),
        metadata_bytes: stats.metadata_bytes(),
        fragmented_bytes: stats.fragmented_bytes(),
    })
}

pub(super) fn read_table_first<'a>(
    table: &'a ReadOnlyTable<&'static [u8], &'static [u8]>,
) -> Result<Option<(KvBytes<'a>, KvBytes<'a>)>> {
    Ok(table
        .first()
        .map_err(db_error)?
        .map(|(k, v)| (KvBytes::Redb(k), KvBytes::Redb(v))))
}

#[allow(dead_code)]
pub(super) fn read_table_last<'a>(
    table: &'a ReadOnlyTable<&'static [u8], &'static [u8]>,
) -> Result<Option<(KvBytes<'a>, KvBytes<'a>)>> {
    Ok(table
        .last()
        .map_err(db_error)?
        .map(|(k, v)| (KvBytes::Redb(k), KvBytes::Redb(v))))
}

pub(super) fn read_table_range<'a, 'k, R: RangeBounds<&'k [u8]>>(
    table: &'a ReadOnlyTable<&'static [u8], &'static [u8]>,
    range: R,
) -> Result<KvRangeIter<'a>> {
    Ok(KvRangeIter::Redb(
        table.range(map_bounds(range)).map_err(db_error)?,
    ))
}

pub(super) fn write_table_get<'a>(
    table: &'a Table<'_, &'static [u8], &'static [u8]>,
    key: &[u8],
) -> Result<Option<KvBytes<'a>>> {
    Ok(table.get(key).map_err(db_error)?.map(KvBytes::Redb))
}

pub(super) fn write_table_len(table: &Table<'_, &'static [u8], &'static [u8]>) -> Result<u64> {
    table.len().map_err(db_error)
}

pub(super) fn write_table_first<'a>(
    table: &'a Table<'_, &'static [u8], &'static [u8]>,
) -> Result<Option<(KvBytes<'a>, KvBytes<'a>)>> {
    Ok(table
        .first()
        .map_err(db_error)?
        .map(|(k, v)| (KvBytes::Redb(k), KvBytes::Redb(v))))
}

#[allow(dead_code)]
pub(super) fn write_table_last<'a>(
    table: &'a Table<'_, &'static [u8], &'static [u8]>,
) -> Result<Option<(KvBytes<'a>, KvBytes<'a>)>> {
    Ok(table
        .last()
        .map_err(db_error)?
        .map(|(k, v)| (KvBytes::Redb(k), KvBytes::Redb(v))))
}

pub(super) fn write_table_range<'a, 'k, R: RangeBounds<&'k [u8]>>(
    table: &'a Table<'_, &'static [u8], &'static [u8]>,
    range: R,
) -> Result<KvRangeIter<'a>> {
    Ok(KvRangeIter::Redb(
        table.range(map_bounds(range)).map_err(db_error)?,
    ))
}

pub(super) fn write_table_retain(
    table: &mut Table<'_, &'static [u8], &'static [u8]>,
    mut predicate: impl FnMut(&[u8], &[u8]) -> bool,
) -> Result<()> {
    table.retain(|k, v| predicate(k, v)).map_err(db_error)
}

pub(super) fn write_table_insert<'a>(
    table: &'a mut Table<'_, &'static [u8], &'static [u8]>,
    key: &[u8],
    value: &[u8],
) -> Result<Option<KvBytes<'a>>> {
    Ok(table
        .insert(key, value)
        .map_err(db_error)?
        .map(KvBytes::Redb))
}

pub(super) fn write_table_remove<'a>(
    table: &'a mut Table<'_, &'static [u8], &'static [u8]>,
    key: &[u8],
) -> Result<Option<KvBytes<'a>>> {
    Ok(table.remove(key).map_err(db_error)?.map(KvBytes::Redb))
}
