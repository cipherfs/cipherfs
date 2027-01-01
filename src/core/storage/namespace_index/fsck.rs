//! Namespace checks with an anonymous, bounded-cache disk aggregation.

use super::{child_key, directory_path, namespace_key, parent_key, split_parent, steps};
use crate::core::index::FileId;
use crate::core::storage::RedbFileBuilder as _;
use crate::core::storage::metadata_store::{ChildEntry, Table, TxRead, db_error};
use crate::core::storage::{entry_store, local_entries};
use crate::core::wire::metadata_generated as pb;
use crate::core::{Error, Result};
use redb::{ReadableDatabase, ReadableTable, ReadableTableMetadata, TableDefinition};

const FSCK_SCRATCH_CACHE_BYTES: usize = 8 * 1024 * 1024;
const EXPECTED_DIRECTORIES: TableDefinition<&[u8], u64> =
    TableDefinition::new("expected_directories");

#[derive(Default)]
pub(in crate::core) struct NamespaceReport {
    pub(in crate::core) namespace_entry_count: u64,
    pub(in crate::core) directory_count: u64,
    pub(in crate::core) local_entry_count: u64,
}

fn invalid(message: &str) -> Error {
    Error::Corrupted(message.into())
}

fn record(counter: crate::core::work_metrics::Counter) {
    crate::core::work_metrics::record(counter, 1);
}

pub(in crate::core) fn check(tx: &impl TxRead) -> Result<NamespaceReport> {
    use crate::core::work_metrics::Counter;
    // Anonymous file handles are removed by the OS even if the checker crashes.
    // Only keyed directory identities and counts enter this temporary database.
    let scratch = redb::Database::builder()
        .set_cache_size(FSCK_SCRATCH_CACHE_BYTES)
        .create_on_file(tempfile::tempfile()?)
        .map_err(db_error)?;
    let writer = scratch.begin_write().map_err(db_error)?;
    record(Counter::FsckScratchWriteTransaction);
    let mut expected = writer.open_table(EXPECTED_DIRECTORIES).map_err(db_error)?;
    let mut report = NamespaceReport::default();
    let mut previous = None;
    let mut kinds = 0u8;
    tx.visit_sealed::<pb::LocalNamespaceEntry>(Table::Namespace, &[], None, |key, row| {
        if key.len() != 80
            || !matches!(
                pb::LocalEntryKind::try_from(row.kind),
                Ok(pb::LocalEntryKind::File | pb::LocalEntryKind::Directory)
            )
        {
            return Err(invalid("Invalid namespace entry shape"));
        }
        let parent = directory_path(tx, &key[..32])?;
        if child_key(tx, &parent, &row.name) != key[..64] {
            return Err(invalid("Namespace child lookup differs"));
        }
        let path = if parent.is_empty() {
            row.name.clone()
        } else {
            format!("{parent}/{}", row.name)
        };
        let file = FileId(crate::core::helpers::try_bytes_into(&key[64..])?);
        let entry =
            entry_store::entry(tx, &file)?.ok_or_else(|| invalid("Namespace owner is missing"))?;
        if entry.state.namespace_kind != crate::core::index::NamespaceKind::Path
            || entry.state.deleted
            || entry.state.path != path
            || entry.state.directory != (row.kind == pb::LocalEntryKind::Directory as i32)
        {
            return Err(invalid("Namespace entry differs from its current owner"));
        }
        let prefix = crate::core::helpers::try_bytes_into::<64>(&key[..64])?;
        if previous != Some(prefix) {
            previous = Some(prefix);
            kinds = 0;
        }
        let bit = 1u8 << row.kind;
        // Directory counts count one live path per kind, including contenders.
        if kinds & bit == 0 {
            kinds |= bit;
            let components = steps(&path);
            let length = components.len();
            for (ordinal, (parent, name)) in components.into_iter().enumerate() {
                if row.kind == pb::LocalEntryKind::File as i32 && ordinal + 1 == length {
                    continue;
                }
                let key = child_key(tx, parent, name);
                record(Counter::FsckScratchPointLookup);
                let count = expected
                    .get(key.as_slice())
                    .map_err(db_error)?
                    .map_or(0, |count| count.value());
                let count = count
                    .checked_add(1)
                    .ok_or_else(|| invalid("Expected directory count overflow"))?;
                expected.insert(key.as_slice(), count).map_err(db_error)?;
            }
        }
        report.namespace_entry_count = report
            .namespace_entry_count
            .checked_add(1)
            .ok_or_else(|| invalid("Namespace check count overflow"))?;
        Ok(())
    })?;
    drop(expected);
    writer.commit().map_err(db_error)?;
    record(Counter::FsckScratchCommit);
    let read = scratch.begin_read().map_err(db_error)?;
    record(Counter::FsckScratchReadTransaction);
    let expected = read.open_table(EXPECTED_DIRECTORIES).map_err(db_error)?;
    let mut live_entries = 0u64;
    entry_store::visit(tx, |key, entry| {
        if key != entry.input.record.file.0 {
            return Err(invalid("Current namespace owner identity differs"));
        }
        if entry.state.deleted
            || entry.state.namespace_kind == crate::core::index::NamespaceKind::Object
        {
            return Ok(());
        }
        let (_, name) = split_parent(&entry.state.path);
        let row = tx
            .get_sealed::<pb::LocalNamespaceEntry>(
                Table::Namespace,
                &namespace_key(tx, &entry.state.path, entry.input.record.file),
            )?
            .ok_or_else(|| invalid("Current owner has no namespace entry"))?;
        if row.name != name
            || row.kind
                != if entry.state.directory {
                    pb::LocalEntryKind::Directory as i32
                } else {
                    pb::LocalEntryKind::File as i32
                }
        {
            return Err(invalid("Current owner namespace projection differs"));
        }
        live_entries = live_entries
            .checked_add(1)
            .ok_or_else(|| invalid("Live namespace count overflow"))?;
        Ok(())
    })?;
    if live_entries != report.namespace_entry_count {
        return Err(invalid("Namespace ownership cardinality differs"));
    }
    tx.visit_sealed::<ChildEntry>(Table::Dirs, &[], None, |key, row| {
        if key.len() != 64 {
            return Err(invalid("Invalid directory count key"));
        }
        let parent = directory_path(tx, &key[..32])?;
        if child_key(tx, &parent, &row.name) != key || row.file_paths != 0 {
            return Err(invalid("Directory count identity differs"));
        }
        record(Counter::FsckScratchPointLookup);
        if expected
            .get(key)
            .map_err(db_error)?
            .map(|count| count.value())
            != Some(row.below)
            || row.below == 0
        {
            return Err(invalid("Directory count differs from live namespace paths"));
        }
        report.directory_count = report
            .directory_count
            .checked_add(1)
            .ok_or_else(|| invalid("Directory check count overflow"))?;
        Ok(())
    })?;
    if report.directory_count != expected.len().map_err(db_error)? {
        return Err(invalid("Directory count projection is incomplete"));
    }
    tx.visit_sealed::<String>(Table::DirectoryPaths, &[], None, |key, path| {
        if path.is_empty() || parent_key(tx, &path) != key {
            return Err(invalid("Directory path lookup differs"));
        }
        crate::core::index::validate_path(&path)?;
        let (parent, name) = split_parent(&path);
        record(Counter::FsckScratchPointLookup);
        if expected
            .get(child_key(tx, parent, name).as_slice())
            .map_err(db_error)?
            .is_none()
        {
            return Err(invalid("Directory path has no live directory"));
        }
        Ok(())
    })?;
    tx.visit_sealed::<local_entries::LocalEntry>(Table::LocalEntries, &[], None, |key, entry| {
        if key != entry.id.0 {
            return Err(invalid("Local namespace owner identity differs"));
        }
        crate::core::index::validate_path(&entry.path)?;
        let path = local_entries::by_path(tx, &entry.path)?
            .ok_or_else(|| invalid("Local path projection is missing"))?;
        if path.id != entry.id {
            return Err(invalid("Local path projection owner differs"));
        }
        let (parent, name) = split_parent(&entry.path);
        let child = tx
            .get_sealed::<local_entries::LocalChild>(
                Table::LocalChildren,
                &local_entries::child_key(tx, parent, name),
            )?
            .ok_or_else(|| invalid("Local child projection is missing"))?;
        if child.name != name || child.directory != entry.is_directory() {
            return Err(invalid("Local child projection differs"));
        }
        report.local_entry_count = report
            .local_entry_count
            .checked_add(1)
            .ok_or_else(|| invalid("Local namespace check count overflow"))?;
        Ok(())
    })?;
    if tx.row_count(Table::LocalPaths)? != report.local_entry_count
        || tx.row_count(Table::LocalChildren)? != report.local_entry_count
    {
        return Err(invalid("Local path/child ownership cardinality differs"));
    }
    Ok(report)
}
