//! Pure-Rust in-memory MVCC key-value engine for [`super::KvDatabase`].
//!
//! Provides snapshot-isolated concurrent reads and serialized atomic multi-table
//! write transactions with full lexicographic range/reverse-range queries and
//! table rename/delete semantics matching `redb`.

use super::KvTableError;
use crate::core::{Error, Result};
use std::collections::BTreeMap;
use std::ops::{Bound, RangeBounds};
use std::sync::{Arc, Condvar, Mutex, RwLock};

type TableData = BTreeMap<Vec<u8>, Vec<u8>>;
type Snapshot = BTreeMap<String, Arc<TableData>>;

struct WriterGate {
    active: Mutex<bool>,
    condvar: Condvar,
}

impl WriterGate {
    fn new() -> Self {
        Self {
            active: Mutex::new(false),
            condvar: Condvar::new(),
        }
    }

    fn lock(self: &Arc<Self>) -> Result<WriterPermit> {
        let mut active = self
            .active
            .lock()
            .map_err(|_| Error::Locked("In-memory KV writer lock poisoned".into()))?;
        while *active {
            active = self
                .condvar
                .wait(active)
                .map_err(|_| Error::Locked("In-memory KV writer condvar poisoned".into()))?;
        }
        *active = true;
        Ok(WriterPermit {
            gate: Arc::clone(self),
        })
    }
}

struct WriterPermit {
    gate: Arc<WriterGate>,
}

impl Drop for WriterPermit {
    fn drop(&mut self) {
        if let Ok(mut active) = self.gate.active.lock() {
            *active = false;
            self.gate.condvar.notify_one();
        }
    }
}

pub(super) struct MemoryEngine {
    tables: Arc<RwLock<Snapshot>>,
    writer_gate: Arc<WriterGate>,
}

impl MemoryEngine {
    pub(super) fn new() -> Self {
        Self {
            tables: Arc::new(RwLock::new(BTreeMap::new())),
            writer_gate: Arc::new(WriterGate::new()),
        }
    }

    pub(super) fn begin_read(&self) -> MemoryReadTx {
        let snapshot = self
            .tables
            .read()
            .map(|guard| guard.clone())
            .unwrap_or_default();
        MemoryReadTx { snapshot }
    }

    pub(super) fn begin_write(&self) -> Result<MemoryWriteTx> {
        let permit = self.writer_gate.lock()?;
        let staged = self
            .tables
            .read()
            .map_err(|_| Error::Locked("In-memory KV snapshot lock poisoned".into()))?
            .clone();
        Ok(MemoryWriteTx {
            engine: Arc::clone(&self.tables),
            staged: Mutex::new(staged),
            _permit: permit,
        })
    }
}

pub(in crate::core) struct MemoryReadTx {
    snapshot: Snapshot,
}

impl MemoryReadTx {
    pub(super) fn open_table(
        &self,
        name: &str,
    ) -> std::result::Result<MemoryReadTable, KvTableError> {
        self.snapshot
            .get(name)
            .cloned()
            .map(|data| MemoryReadTable { data })
            .ok_or_else(|| KvTableError::TableDoesNotExist(name.to_owned()))
    }

    pub(super) fn list_tables(&self) -> Vec<String> {
        self.snapshot.keys().cloned().collect()
    }
}

pub(in crate::core) struct MemoryReadTable {
    data: Arc<TableData>,
}

impl MemoryReadTable {
    pub(super) fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.data.get(key).cloned()
    }

    pub(super) fn len(&self) -> u64 {
        self.data.len() as u64
    }

    pub(super) fn first(&self) -> Option<(Vec<u8>, Vec<u8>)> {
        self.data
            .first_key_value()
            .map(|(k, v)| (k.clone(), v.clone()))
    }

    pub(super) fn last(&self) -> Option<(Vec<u8>, Vec<u8>)> {
        self.data
            .last_key_value()
            .map(|(k, v)| (k.clone(), v.clone()))
    }

    pub(super) fn range<'k, R: RangeBounds<&'k [u8]>>(&self, range: R) -> Vec<(Vec<u8>, Vec<u8>)> {
        collect_range(&self.data, range)
    }
}

pub(in crate::core) struct MemoryWriteTx {
    engine: Arc<RwLock<Snapshot>>,
    staged: Mutex<Snapshot>,
    _permit: WriterPermit,
}

impl MemoryWriteTx {
    pub(super) fn open_table(&self, name: &str) -> MemoryWriteTable<'_> {
        if let Ok(mut staged) = self.staged.lock() {
            staged
                .entry(name.to_owned())
                .or_insert_with(|| Arc::new(BTreeMap::new()));
        }
        MemoryWriteTable {
            staged: &self.staged,
            name: name.to_owned(),
        }
    }

    pub(super) fn list_tables(&self) -> Vec<String> {
        self.staged
            .lock()
            .map(|guard| guard.keys().cloned().collect())
            .unwrap_or_default()
    }

    pub(super) fn rename_table(
        &self,
        from: &str,
        to: &str,
    ) -> std::result::Result<(), KvTableError> {
        let mut staged = self.staged.lock().map_err(|_| {
            KvTableError::Other(Error::Locked("In-memory KV write state poisoned".into()))
        })?;
        let Some(data) = staged.remove(from) else {
            return Err(KvTableError::TableDoesNotExist(from.to_owned()));
        };
        if staged.contains_key(to) {
            // Restore source table before returning error so tx stays consistent.
            staged.insert(from.to_owned(), data);
            return Err(KvTableError::Other(Error::database(format!(
                "Table '{to}' already exists"
            ))));
        }
        staged.insert(to.to_owned(), data);
        Ok(())
    }

    pub(super) fn delete_table(&self, name: &str) -> bool {
        self.staged
            .lock()
            .map(|mut guard| guard.remove(name).is_some())
            .unwrap_or(false)
    }

    pub(super) fn commit(self) -> Result<()> {
        let staged = self
            .staged
            .into_inner()
            .map_err(|_| Error::Locked("In-memory KV write state poisoned".into()))?;
        let mut guard = self
            .engine
            .write()
            .map_err(|_| Error::Locked("In-memory KV commit lock poisoned".into()))?;
        *guard = staged;
        Ok(())
    }
}

pub(in crate::core) struct MemoryWriteTable<'a> {
    staged: &'a Mutex<Snapshot>,
    name: String,
}

impl MemoryWriteTable<'_> {
    pub(super) fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
        let guard = self.staged.lock().ok()?;
        guard.get(&self.name)?.get(key).cloned()
    }

    pub(super) fn len(&self) -> u64 {
        self.staged
            .lock()
            .ok()
            .and_then(|guard| guard.get(&self.name).map(|table| table.len() as u64))
            .unwrap_or(0)
    }

    pub(super) fn first(&self) -> Option<(Vec<u8>, Vec<u8>)> {
        let guard = self.staged.lock().ok()?;
        guard
            .get(&self.name)?
            .first_key_value()
            .map(|(k, v)| (k.clone(), v.clone()))
    }

    pub(super) fn last(&self) -> Option<(Vec<u8>, Vec<u8>)> {
        let guard = self.staged.lock().ok()?;
        guard
            .get(&self.name)?
            .last_key_value()
            .map(|(k, v)| (k.clone(), v.clone()))
    }

    pub(super) fn range<'k, R: RangeBounds<&'k [u8]>>(&self, range: R) -> Vec<(Vec<u8>, Vec<u8>)> {
        let Ok(guard) = self.staged.lock() else {
            return Vec::new();
        };
        let Some(table) = guard.get(&self.name) else {
            return Vec::new();
        };
        collect_range(table, range)
    }

    pub(super) fn insert(&mut self, key: &[u8], value: &[u8]) -> Option<Vec<u8>> {
        let mut guard = self.staged.lock().ok()?;
        let table = guard
            .entry(self.name.clone())
            .or_insert_with(|| Arc::new(BTreeMap::new()));
        Arc::make_mut(table).insert(key.to_vec(), value.to_vec())
    }

    pub(super) fn remove(&mut self, key: &[u8]) -> Option<Vec<u8>> {
        let mut guard = self.staged.lock().ok()?;
        let table = guard.get_mut(&self.name)?;
        Arc::make_mut(table).remove(key)
    }

    pub(super) fn retain(&mut self, mut predicate: impl FnMut(&[u8], &[u8]) -> bool) {
        if let Ok(mut guard) = self.staged.lock()
            && let Some(table) = guard.get_mut(&self.name)
        {
            Arc::make_mut(table).retain(|k, v| predicate(k, v));
        }
    }
}

fn collect_range<'k, R: RangeBounds<&'k [u8]>>(
    table: &TableData,
    range: R,
) -> Vec<(Vec<u8>, Vec<u8>)> {
    let start = match range.start_bound() {
        Bound::Included(bytes) => Bound::Included(*bytes),
        Bound::Excluded(bytes) => Bound::Excluded(*bytes),
        Bound::Unbounded => Bound::Unbounded,
    };
    let end = match range.end_bound() {
        Bound::Included(bytes) => Bound::Included(*bytes),
        Bound::Excluded(bytes) => Bound::Excluded(*bytes),
        Bound::Unbounded => Bound::Unbounded,
    };
    // BTreeMap::range panics if start > end; match redb by returning empty.
    let empty = match (start, end) {
        (Bound::Included(s), Bound::Included(e)) => s > e,
        (Bound::Included(s), Bound::Excluded(e))
        | (Bound::Excluded(s), Bound::Included(e))
        | (Bound::Excluded(s), Bound::Excluded(e)) => s >= e,
        _ => false,
    };
    if empty {
        return Vec::new();
    }
    table
        .range::<[u8], _>((start, end))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect()
}
