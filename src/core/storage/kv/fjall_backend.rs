//! Pure-Rust LSM-Tree (`fjall`) implementation of [`super::KvDatabase`].
//!
//! Layout inside one `fjall::Database` directory:
//! - Keyspace `_catalog`:
//!   - `b"N"` -> `next_table_id: u64be`
//!   - `[b'T', table_name_utf8...]` -> `table_id: u64be`
//!   - `[b'C', table_id_u64be]` -> `row_count: u64be`
//! - Keyspace `t_{table_id}` (one independent LSM-Tree per logical table):
//!   - `logical_key_bytes` -> `value_bytes`
//!
//! This per-table keyspace layout gives:
//! - Isolated LSM-Trees per table: small/empty tables (`VersionChildren`,
//!   `RetirementWork`, `Settings`, `Versions`, etc.) stay tiny (0–1 SSTables)
//!   instead of being buried inside a single multi-GiB LSM-Tree.
//! - Zero key-prefix overhead (saves 8 bytes/row and avoids key allocations).
//! - O(1) `rename_table` (catalog metadata swap only, zero row copies).
//! - O(1) `len()` (maintained per-table counter).
//! - Single-WAL atomic multi-table commits via `OwnedWriteBatch`.
//! - Lock-free cross-table MVCC snapshot reads via `fjall::Snapshot`.

use super::{KvDurability, KvTableError};
use crate::core::{Error, Result};
use fjall::{
    Database, Keyspace, KeyspaceCreateOptions, PersistMode, Readable, Snapshot,
    config::CompressionPolicy,
};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ops::{Bound, RangeBounds};
use std::path::Path;
use std::sync::{Arc, Condvar, Mutex, RwLock};

const NEXT_TABLE_ID_KEY: &[u8] = b"N";
const TABLE_NAME_PREFIX: u8 = b'T';
const TABLE_COUNT_PREFIX: u8 = b'C';
// Fjall 3.1 rejects empty keys (`&[]`); a 1-byte prefix guarantees non-empty
// physical keys while preserving exact lexicographic ordering.
const ROW_KEY_PREFIX: u8 = 0x01;

fn encode_row_key(logical_key: &[u8]) -> Vec<u8> {
    let mut key = Vec::with_capacity(1 + logical_key.len());
    key.push(ROW_KEY_PREFIX);
    key.extend_from_slice(logical_key);
    key
}

fn db_error(error: impl std::fmt::Display) -> Error {
    Error::database(error.to_string())
}

fn encode_table_name_key(name: &str) -> Vec<u8> {
    let mut key = Vec::with_capacity(1 + name.len());
    key.push(TABLE_NAME_PREFIX);
    key.extend_from_slice(name.as_bytes());
    key
}

fn encode_table_count_key(table_id: u64) -> [u8; 9] {
    let mut key = [0u8; 9];
    key[0] = TABLE_COUNT_PREFIX;
    key[1..9].copy_from_slice(&table_id.to_be_bytes());
    key
}

fn decode_u64_be(bytes: &[u8]) -> Result<u64> {
    let array: [u8; 8] = bytes
        .try_into()
        .map_err(|_| Error::Corrupted("Invalid Fjall catalog u64 value".into()))?;
    Ok(u64::from_be_bytes(array))
}

fn table_keyspace_name(table_id: u64) -> String {
    format!("t_{table_id}")
}

fn owned_range_bounds<'k, R: RangeBounds<&'k [u8]>>(
    range: R,
) -> Option<(Bound<Vec<u8>>, Bound<Vec<u8>>)> {
    let start_raw = match range.start_bound() {
        Bound::Included(bytes) => Bound::Included(*bytes),
        Bound::Excluded(bytes) => Bound::Excluded(*bytes),
        Bound::Unbounded => Bound::Unbounded,
    };
    let end_raw = match range.end_bound() {
        Bound::Included(bytes) => Bound::Included(*bytes),
        Bound::Excluded(bytes) => Bound::Excluded(*bytes),
        Bound::Unbounded => Bound::Unbounded,
    };
    let empty = match (start_raw, end_raw) {
        (Bound::Included(s), Bound::Included(e)) => s > e,
        (Bound::Included(s), Bound::Excluded(e))
        | (Bound::Excluded(s), Bound::Included(e))
        | (Bound::Excluded(s), Bound::Excluded(e)) => s >= e,
        _ => false,
    };
    if empty {
        return None;
    }
    let start = match start_raw {
        Bound::Included(b) => Bound::Included(encode_row_key(b)),
        Bound::Excluded(b) => Bound::Excluded(encode_row_key(b)),
        Bound::Unbounded => Bound::Unbounded,
    };
    let end = match end_raw {
        Bound::Included(b) => Bound::Included(encode_row_key(b)),
        Bound::Excluded(b) => Bound::Excluded(encode_row_key(b)),
        Bound::Unbounded => Bound::Unbounded,
    };
    Some((start, end))
}

struct KeyspaceRegistry {
    db: Database,
    cache: RwLock<HashMap<u64, Keyspace>>,
}

impl KeyspaceRegistry {
    fn new(db: Database) -> Self {
        Self {
            db,
            cache: RwLock::new(HashMap::new()),
        }
    }

    fn get_or_open(&self, table_id: u64) -> Result<Keyspace> {
        if let Ok(guard) = self.cache.read()
            && let Some(ks) = guard.get(&table_id)
        {
            return Ok(ks.clone());
        }
        let mut guard = self
            .cache
            .write()
            .map_err(|_| Error::Locked("Fjall keyspace cache poisoned".into()))?;
        if let Some(ks) = guard.get(&table_id) {
            return Ok(ks.clone());
        }
        let name = table_keyspace_name(table_id);
        let ks = self
            .db
            .keyspace(&name, || {
                KeyspaceCreateOptions::default()
                    .max_memtable_size(32 * 1024 * 1024)
                    .data_block_compression_policy(CompressionPolicy::disabled())
            })
            .map_err(db_error)?;
        guard.insert(table_id, ks.clone());
        Ok(ks)
    }
}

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
            .map_err(|_| Error::Locked("Fjall writer lock poisoned".into()))?;
        while *active {
            active = self
                .condvar
                .wait(active)
                .map_err(|_| Error::Locked("Fjall writer condvar poisoned".into()))?;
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

pub(in crate::core) struct FjallEngine {
    db: Database,
    catalog: Keyspace,
    keyspaces: Arc<KeyspaceRegistry>,
    writer_gate: Arc<WriterGate>,
}

impl FjallEngine {
    pub(super) fn create(path: &Path) -> Result<Self> {
        if path.exists() {
            return Err(Error::AlreadyExists(
                "Fjall metadata database already exists".into(),
            ));
        }
        Self::open_or_create(path)
    }

    pub(super) fn open(path: &Path) -> Result<Self> {
        if !path.is_dir() {
            return Err(Error::NotFound(
                "Fjall metadata database directory does not exist".into(),
            ));
        }
        Self::open_or_create(path)
    }

    fn open_or_create(path: &Path) -> Result<Self> {
        // Default 512 MiB block cache (tunable via CIPHERFS_FJALL_CACHE_MIB).
        // Data blocks disable LZ4 because MetadataStore values are already
        // high-entropy XChaCha20-Poly1305 ciphertext, avoiding wasted CPU.
        let cache_mib: u64 = std::env::var("CIPHERFS_FJALL_CACHE_MIB")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .filter(|&v| v >= 8)
            .unwrap_or(512);
        let db = Database::builder(path)
            .cache_size(cache_mib * 1024 * 1024)
            .manual_journal_persist(true)
            .open()
            .map_err(db_error)?;
        let catalog = db
            .keyspace("_catalog", KeyspaceCreateOptions::default)
            .map_err(db_error)?;
        let keyspaces = Arc::new(KeyspaceRegistry::new(db.clone()));
        Ok(Self {
            db,
            catalog,
            keyspaces,
            writer_gate: Arc::new(WriterGate::new()),
        })
    }

    pub(super) fn begin_read(&self) -> FjallReadTx {
        FjallReadTx {
            snapshot: self.db.snapshot(),
            catalog: self.catalog.clone(),
            keyspaces: Arc::clone(&self.keyspaces),
        }
    }

    pub(super) fn begin_write(&self) -> Result<FjallWriteTx> {
        let permit = self.writer_gate.lock()?;
        let snapshot = self.db.snapshot();

        let next_table_id = snapshot
            .get(&self.catalog, NEXT_TABLE_ID_KEY)
            .map_err(db_error)?
            .map(|bytes| decode_u64_be(&bytes))
            .transpose()?
            .unwrap_or(1);

        let mut tables = BTreeMap::new();
        for guard in snapshot.prefix(&self.catalog, [TABLE_NAME_PREFIX]) {
            let (k, v) = guard.into_inner().map_err(db_error)?;
            let name = std::str::from_utf8(&k[1..])
                .map_err(|_| Error::Corrupted("Invalid UTF-8 table name in Fjall catalog".into()))?
                .to_owned();
            tables.insert(name, decode_u64_be(&v)?);
        }

        let mut counts = BTreeMap::new();
        for guard in snapshot.prefix(&self.catalog, [TABLE_COUNT_PREFIX]) {
            let (k, v) = guard.into_inner().map_err(db_error)?;
            if k.len() != 9 {
                return Err(Error::Corrupted(
                    "Invalid table count key in Fjall catalog".into(),
                ));
            }
            let table_id = decode_u64_be(&k[1..9])?;
            counts.insert(table_id, decode_u64_be(&v)?);
        }

        let original_tables = tables.clone();
        let original_counts = counts.clone();

        Ok(FjallWriteTx {
            db: self.db.clone(),
            catalog: self.catalog.clone(),
            keyspaces: Arc::clone(&self.keyspaces),
            snapshot,
            durability: KvDurability::Immediate,
            state: Mutex::new(WriteState {
                next_table_id,
                original_next_table_id: next_table_id,
                tables,
                original_tables,
                counts,
                original_counts,
                deleted_table_ids: BTreeSet::new(),
                edits: BTreeMap::new(),
            }),
            _permit: permit,
        })
    }

    pub(super) fn compact(&mut self) -> Result<bool> {
        self.db.persist(PersistMode::SyncAll).map_err(db_error)?;
        Ok(false)
    }
}

pub(in crate::core) struct FjallReadTx {
    snapshot: Snapshot,
    catalog: Keyspace,
    keyspaces: Arc<KeyspaceRegistry>,
}

impl FjallReadTx {
    pub(super) fn open_table(
        &self,
        name: &str,
    ) -> std::result::Result<FjallReadTable, KvTableError> {
        let Some(bytes) = self
            .snapshot
            .get(&self.catalog, encode_table_name_key(name))
            .map_err(|e| KvTableError::Other(db_error(e)))?
        else {
            return Err(KvTableError::TableDoesNotExist(name.to_owned()));
        };
        let table_id = decode_u64_be(&bytes).map_err(KvTableError::Other)?;
        let keyspace = self
            .keyspaces
            .get_or_open(table_id)
            .map_err(KvTableError::Other)?;
        Ok(FjallReadTable {
            snapshot: self.snapshot.clone(),
            catalog: self.catalog.clone(),
            keyspace,
            table_id,
        })
    }

    pub(super) fn list_tables(&self) -> Result<Vec<String>> {
        let mut names = Vec::new();
        for guard in self.snapshot.prefix(&self.catalog, [TABLE_NAME_PREFIX]) {
            let key = guard.key().map_err(db_error)?;
            let name = std::str::from_utf8(&key[1..]).map_err(|_| {
                Error::Corrupted("Invalid UTF-8 table name in Fjall catalog".into())
            })?;
            names.push(name.to_owned());
        }
        Ok(names)
    }
}

pub(in crate::core) struct FjallReadTable {
    snapshot: Snapshot,
    catalog: Keyspace,
    keyspace: Keyspace,
    table_id: u64,
}

impl FjallReadTable {
    pub(super) fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        Ok(self
            .snapshot
            .get(&self.keyspace, encode_row_key(key))
            .map_err(db_error)?
            .map(|value| value.to_vec()))
    }

    pub(super) fn len(&self) -> Result<u64> {
        Ok(self
            .snapshot
            .get(&self.catalog, encode_table_count_key(self.table_id))
            .map_err(db_error)?
            .map(|bytes| decode_u64_be(&bytes))
            .transpose()?
            .unwrap_or(0))
    }

    pub(super) fn first(&self) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
        let Some(guard) = self.snapshot.iter(&self.keyspace).next() else {
            return Ok(None);
        };
        let (k, v) = guard.into_inner().map_err(db_error)?;
        Ok(Some((k[1..].to_vec(), v.to_vec())))
    }

    pub(super) fn last(&self) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
        let Some(guard) = self.snapshot.iter(&self.keyspace).next_back() else {
            return Ok(None);
        };
        let (k, v) = guard.into_inner().map_err(db_error)?;
        Ok(Some((k[1..].to_vec(), v.to_vec())))
    }

    pub(super) fn range<'k, R: RangeBounds<&'k [u8]>>(&self, range: R) -> Result<FjallRangeIter> {
        let Some((start, end)) = owned_range_bounds(range) else {
            return Ok(FjallRangeIter { inner: None });
        };
        Ok(FjallRangeIter {
            inner: Some(self.snapshot.range(&self.keyspace, (start, end))),
        })
    }
}

pub(in crate::core) struct FjallRangeIter {
    inner: Option<fjall::Iter>,
}

impl Iterator for FjallRangeIter {
    type Item = Result<(Vec<u8>, Vec<u8>)>;

    fn next(&mut self) -> Option<Self::Item> {
        let guard = self.inner.as_mut()?.next()?;
        Some(
            guard
                .into_inner()
                .map_err(db_error)
                .map(|(k, v)| (k[1..].to_vec(), v.to_vec())),
        )
    }
}

impl DoubleEndedIterator for FjallRangeIter {
    fn next_back(&mut self) -> Option<Self::Item> {
        let guard = self.inner.as_mut()?.next_back()?;
        Some(
            guard
                .into_inner()
                .map_err(db_error)
                .map(|(k, v)| (k[1..].to_vec(), v.to_vec())),
        )
    }
}

struct WriteState {
    next_table_id: u64,
    original_next_table_id: u64,
    tables: BTreeMap<String, u64>,
    original_tables: BTreeMap<String, u64>,
    counts: BTreeMap<u64, u64>,
    original_counts: BTreeMap<u64, u64>,
    deleted_table_ids: BTreeSet<u64>,
    edits: BTreeMap<u64, BTreeMap<Vec<u8>, Option<Vec<u8>>>>,
}

pub(in crate::core) struct FjallWriteTx {
    db: Database,
    catalog: Keyspace,
    keyspaces: Arc<KeyspaceRegistry>,
    snapshot: Snapshot,
    durability: KvDurability,
    state: Mutex<WriteState>,
    _permit: WriterPermit,
}

impl FjallWriteTx {
    pub(super) fn open_table(&self, name: &str) -> Result<FjallWriteTable<'_>> {
        let table_id = {
            let mut state = self
                .state
                .lock()
                .map_err(|_| Error::Locked("Fjall write state poisoned".into()))?;
            if let Some(&id) = state.tables.get(name) {
                id
            } else {
                let id = state.next_table_id;
                state.next_table_id = id
                    .checked_add(1)
                    .ok_or_else(|| Error::Corrupted("Fjall table id overflow".into()))?;
                state.tables.insert(name.to_owned(), id);
                state.counts.insert(id, 0);
                id
            }
        };
        let keyspace = self.keyspaces.get_or_open(table_id)?;
        Ok(FjallWriteTable {
            tx: self,
            keyspace,
            table_id,
        })
    }

    pub(super) fn list_tables(&self) -> Result<Vec<String>> {
        let state = self
            .state
            .lock()
            .map_err(|_| Error::Locked("Fjall write state poisoned".into()))?;
        Ok(state.tables.keys().cloned().collect())
    }

    pub(super) fn rename_table(
        &self,
        from: &str,
        to: &str,
    ) -> std::result::Result<(), KvTableError> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| KvTableError::Other(Error::Locked("Fjall write state poisoned".into())))?;
        let Some(table_id) = state.tables.remove(from) else {
            return Err(KvTableError::TableDoesNotExist(from.to_owned()));
        };
        if state.tables.contains_key(to) {
            state.tables.insert(from.to_owned(), table_id);
            return Err(KvTableError::Other(Error::database(format!(
                "Table '{to}' already exists"
            ))));
        }
        state.tables.insert(to.to_owned(), table_id);
        Ok(())
    }

    pub(super) fn delete_table(&self, name: &str) -> Result<bool> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| Error::Locked("Fjall write state poisoned".into()))?;
        let Some(table_id) = state.tables.remove(name) else {
            return Ok(false);
        };
        state.counts.remove(&table_id);
        state.edits.remove(&table_id);
        if state.original_counts.contains_key(&table_id)
            || state.original_tables.values().any(|&id| id == table_id)
        {
            state.deleted_table_ids.insert(table_id);
        }
        Ok(true)
    }

    pub(super) fn set_durability(&mut self, durability: KvDurability) {
        self.durability = durability;
    }

    pub(super) fn commit(self) -> Result<()> {
        let state = self
            .state
            .into_inner()
            .map_err(|_| Error::Locked("Fjall write state poisoned".into()))?;

        let persist_mode = match self.durability {
            KvDurability::Immediate => Some(PersistMode::SyncData),
            KvDurability::None => None,
        };

        let mut batch = self.db.batch().durability(persist_mode);

        if state.next_table_id != state.original_next_table_id {
            batch.insert(
                &self.catalog,
                NEXT_TABLE_ID_KEY,
                state.next_table_id.to_be_bytes(),
            );
        }

        // Removed or renamed-away table names.
        for name in state.original_tables.keys() {
            if !state.tables.contains_key(name) {
                batch.remove(&self.catalog, encode_table_name_key(name));
            }
        }
        // Added or updated table names.
        for (name, &table_id) in &state.tables {
            if state.original_tables.get(name) != Some(&table_id) {
                batch.insert(
                    &self.catalog,
                    encode_table_name_key(name),
                    table_id.to_be_bytes(),
                );
            }
        }

        // Removed table counts.
        for &table_id in state.original_counts.keys() {
            if !state.counts.contains_key(&table_id) {
                batch.remove(&self.catalog, encode_table_count_key(table_id));
            }
        }
        // Added or updated table counts.
        for (&table_id, &count) in &state.counts {
            if state.original_counts.get(&table_id) != Some(&count) {
                batch.insert(
                    &self.catalog,
                    encode_table_count_key(table_id),
                    count.to_be_bytes(),
                );
            }
        }

        // Purge keys of any deleted pre-existing tables atomically within the batch.
        for table_id in state.deleted_table_ids {
            let ks = self.keyspaces.get_or_open(table_id)?;
            for guard in self.snapshot.iter(&ks) {
                let key = guard.key().map_err(db_error)?;
                batch.remove(&ks, key);
            }
        }

        // Apply row mutations to each table's dedicated keyspace.
        for (table_id, table_edits) in state.edits {
            let ks = self.keyspaces.get_or_open(table_id)?;
            for (logical_key, value) in table_edits {
                let phys_key = encode_row_key(&logical_key);
                match value {
                    Some(bytes) => batch.insert(&ks, phys_key, bytes),
                    None => batch.remove(&ks, phys_key),
                }
            }
        }

        if batch.is_empty() {
            if let Some(mode) = persist_mode {
                self.db.persist(mode).map_err(db_error)?;
            }
            return Ok(());
        }

        batch.commit().map_err(db_error)
    }
}

pub(in crate::core) struct FjallWriteTable<'a> {
    tx: &'a FjallWriteTx,
    keyspace: Keyspace,
    table_id: u64,
}

impl FjallWriteTable<'_> {
    fn is_deleted_from_base(&self, state: &WriteState) -> bool {
        state.deleted_table_ids.contains(&self.table_id)
            || !state
                .original_tables
                .values()
                .any(|&id| id == self.table_id)
    }

    pub(super) fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        let state = self
            .tx
            .state
            .lock()
            .map_err(|_| Error::Locked("Fjall write state poisoned".into()))?;
        if let Some(table_edits) = state.edits.get(&self.table_id)
            && let Some(entry) = table_edits.get(key)
        {
            return Ok(entry.clone());
        }
        if self.is_deleted_from_base(&state) {
            return Ok(None);
        }
        drop(state);
        Ok(self
            .tx
            .snapshot
            .get(&self.keyspace, encode_row_key(key))
            .map_err(db_error)?
            .map(|v| v.to_vec()))
    }

    pub(super) fn len(&self) -> Result<u64> {
        let state = self
            .tx
            .state
            .lock()
            .map_err(|_| Error::Locked("Fjall write state poisoned".into()))?;
        Ok(state.counts.get(&self.table_id).copied().unwrap_or(0))
    }

    pub(super) fn first(&self) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
        let state = self
            .tx
            .state
            .lock()
            .map_err(|_| Error::Locked("Fjall write state poisoned".into()))?;
        let base_deleted = self.is_deleted_from_base(&state);
        let first_overlay = state.edits.get(&self.table_id).and_then(|map| {
            map.iter()
                .find_map(|(k, v)| v.as_ref().map(|bytes| (k.clone(), bytes.clone())))
        });
        if base_deleted {
            return Ok(first_overlay);
        }
        let mut first_base = None;
        for guard in self.tx.snapshot.iter(&self.keyspace) {
            let (k, v) = guard.into_inner().map_err(db_error)?;
            let logical = &k[1..];
            if let Some((ov_k, _)) = &first_overlay
                && logical >= ov_k.as_slice()
            {
                break;
            }
            if state
                .edits
                .get(&self.table_id)
                .is_some_and(|map| map.contains_key(logical))
            {
                continue;
            }
            first_base = Some((logical.to_vec(), v.to_vec()));
            break;
        }
        Ok(match (first_base, first_overlay) {
            (Some(b), Some(o)) => Some(if b.0 <= o.0 { b } else { o }),
            (Some(b), None) => Some(b),
            (None, Some(o)) => Some(o),
            (None, None) => None,
        })
    }

    pub(super) fn last(&self) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
        let state = self
            .tx
            .state
            .lock()
            .map_err(|_| Error::Locked("Fjall write state poisoned".into()))?;
        let base_deleted = self.is_deleted_from_base(&state);
        let last_overlay = state.edits.get(&self.table_id).and_then(|map| {
            map.iter()
                .rev()
                .find_map(|(k, v)| v.as_ref().map(|bytes| (k.clone(), bytes.clone())))
        });
        if base_deleted {
            return Ok(last_overlay);
        }
        let mut last_base = None;
        for guard in self.tx.snapshot.iter(&self.keyspace).rev() {
            let (k, v) = guard.into_inner().map_err(db_error)?;
            let logical = &k[1..];
            if let Some((ov_k, _)) = &last_overlay
                && logical <= ov_k.as_slice()
            {
                break;
            }
            if state
                .edits
                .get(&self.table_id)
                .is_some_and(|map| map.contains_key(logical))
            {
                continue;
            }
            last_base = Some((logical.to_vec(), v.to_vec()));
            break;
        }
        Ok(match (last_base, last_overlay) {
            (Some(b), Some(o)) => Some(if b.0 >= o.0 { b } else { o }),
            (Some(b), None) => Some(b),
            (None, Some(o)) => Some(o),
            (None, None) => None,
        })
    }

    pub(super) fn range<'k, R: RangeBounds<&'k [u8]>>(&self, range: R) -> Result<FjallMergeIter> {
        let start_raw = match range.start_bound() {
            Bound::Included(b) => Bound::Included(*b),
            Bound::Excluded(b) => Bound::Excluded(*b),
            Bound::Unbounded => Bound::Unbounded,
        };
        let end_raw = match range.end_bound() {
            Bound::Included(b) => Bound::Included(*b),
            Bound::Excluded(b) => Bound::Excluded(*b),
            Bound::Unbounded => Bound::Unbounded,
        };
        let Some((phys_start, phys_end)) = owned_range_bounds((start_raw, end_raw)) else {
            return Ok(FjallMergeIter::empty());
        };

        let (base_deleted, overlay) = {
            let state = self
                .tx
                .state
                .lock()
                .map_err(|_| Error::Locked("Fjall write state poisoned".into()))?;
            let deleted = self.is_deleted_from_base(&state);
            let overlay: Vec<(Vec<u8>, Option<Vec<u8>>)> = state
                .edits
                .get(&self.table_id)
                .map(|map| {
                    map.range::<[u8], _>((start_raw, end_raw))
                        .map(|(k, v)| (k.clone(), v.clone()))
                        .collect()
                })
                .unwrap_or_default();
            (deleted, overlay)
        };

        let base = if base_deleted {
            None
        } else {
            Some(
                self.tx
                    .snapshot
                    .range(&self.keyspace, (phys_start, phys_end)),
            )
        };

        Ok(FjallMergeIter::new(base, overlay))
    }

    pub(super) fn insert(&mut self, key: &[u8], value: &[u8]) -> Result<Option<Vec<u8>>> {
        let mut state = self
            .tx
            .state
            .lock()
            .map_err(|_| Error::Locked("Fjall write state poisoned".into()))?;
        let existed =
            if let Some(entry) = state.edits.get(&self.table_id).and_then(|map| map.get(key)) {
                entry.is_some()
            } else if self.is_deleted_from_base(&state) {
                false
            } else {
                self.tx
                    .snapshot
                    .contains_key(&self.keyspace, encode_row_key(key))
                    .map_err(db_error)?
            };
        if !existed {
            let count = state.counts.entry(self.table_id).or_insert(0);
            *count = count
                .checked_add(1)
                .ok_or_else(|| Error::Corrupted("Fjall table row count overflow".into()))?;
        }
        state
            .edits
            .entry(self.table_id)
            .or_default()
            .insert(key.to_vec(), Some(value.to_vec()));
        Ok(None)
    }

    pub(super) fn remove(&mut self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        let mut state = self
            .tx
            .state
            .lock()
            .map_err(|_| Error::Locked("Fjall write state poisoned".into()))?;
        let previous =
            if let Some(entry) = state.edits.get(&self.table_id).and_then(|map| map.get(key)) {
                entry.clone()
            } else if self.is_deleted_from_base(&state) {
                None
            } else {
                self.tx
                    .snapshot
                    .get(&self.keyspace, encode_row_key(key))
                    .map_err(db_error)?
                    .map(|v| v.to_vec())
            };
        if previous.is_some() {
            let count = state.counts.entry(self.table_id).or_insert(0);
            *count = count
                .checked_sub(1)
                .ok_or_else(|| Error::Corrupted("Fjall table row count underflow".into()))?;
            state
                .edits
                .entry(self.table_id)
                .or_default()
                .insert(key.to_vec(), None);
        }
        Ok(previous)
    }

    pub(super) fn retain(&mut self, mut predicate: impl FnMut(&[u8], &[u8]) -> bool) -> Result<()> {
        let mut to_remove = Vec::new();
        for row in self.range((Bound::<&[u8]>::Unbounded, Bound::<&[u8]>::Unbounded))? {
            let (k, v) = row?;
            if !predicate(&k, &v) {
                to_remove.push(k);
            }
        }
        for k in to_remove {
            self.remove(&k)?;
        }
        Ok(())
    }
}

/// Lazy double-ended merge iterator over a Fjall base snapshot range and the
/// in-memory write-transaction overlay. Touches only O(log N) entries when the
/// caller calls `.next()` or `.next_back()`.
pub(in crate::core) struct FjallMergeIter {
    base: Option<fjall::Iter>,
    overlay: std::vec::IntoIter<(Vec<u8>, Option<Vec<u8>>)>,
    base_front: Option<(Vec<u8>, Vec<u8>)>,
    overlay_front: Option<(Vec<u8>, Option<Vec<u8>>)>,
    base_back: Option<(Vec<u8>, Vec<u8>)>,
    overlay_back: Option<(Vec<u8>, Option<Vec<u8>>)>,
}

impl FjallMergeIter {
    fn empty() -> Self {
        Self {
            base: None,
            overlay: Vec::new().into_iter(),
            base_front: None,
            overlay_front: None,
            base_back: None,
            overlay_back: None,
        }
    }

    fn new(base: Option<fjall::Iter>, overlay: Vec<(Vec<u8>, Option<Vec<u8>>)>) -> Self {
        Self {
            base,
            overlay: overlay.into_iter(),
            base_front: None,
            overlay_front: None,
            base_back: None,
            overlay_back: None,
        }
    }

    fn ensure_base_front(&mut self) -> Result<()> {
        if self.base_front.is_none() {
            if let Some(iter) = self.base.as_mut() {
                if let Some(guard) = iter.next() {
                    let (k, v) = guard.into_inner().map_err(db_error)?;
                    self.base_front = Some((k[1..].to_vec(), v.to_vec()));
                } else if let Some(back) = self.base_back.take() {
                    self.base_front = Some(back);
                }
            } else if let Some(back) = self.base_back.take() {
                self.base_front = Some(back);
            }
        }
        Ok(())
    }

    fn ensure_overlay_front(&mut self) {
        if self.overlay_front.is_none() {
            self.overlay_front = self.overlay.next().or_else(|| self.overlay_back.take());
        }
    }

    fn ensure_base_back(&mut self) -> Result<()> {
        if self.base_back.is_none() {
            if let Some(iter) = self.base.as_mut() {
                if let Some(guard) = iter.next_back() {
                    let (k, v) = guard.into_inner().map_err(db_error)?;
                    self.base_back = Some((k[1..].to_vec(), v.to_vec()));
                } else if let Some(front) = self.base_front.take() {
                    self.base_back = Some(front);
                }
            } else if let Some(front) = self.base_front.take() {
                self.base_back = Some(front);
            }
        }
        Ok(())
    }

    fn ensure_overlay_back(&mut self) {
        if self.overlay_back.is_none() {
            self.overlay_back = self
                .overlay
                .next_back()
                .or_else(|| self.overlay_front.take());
        }
    }
}

impl Iterator for FjallMergeIter {
    type Item = Result<(Vec<u8>, Vec<u8>)>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if let Err(err) = self.ensure_base_front() {
                return Some(Err(err));
            }
            self.ensure_overlay_front();
            match (&self.base_front, &self.overlay_front) {
                (None, None) => return None,
                (Some(_), None) => return self.base_front.take().map(Ok),
                (None, Some(_)) => {
                    let (k, v) = self.overlay_front.take()?;
                    if let Some(bytes) = v {
                        return Some(Ok((k, bytes)));
                    }
                }
                (Some((bk, _)), Some((ok, _))) => match bk.cmp(ok) {
                    std::cmp::Ordering::Less => return self.base_front.take().map(Ok),
                    std::cmp::Ordering::Equal => {
                        self.base_front = None;
                        let (k, v) = self.overlay_front.take()?;
                        if let Some(bytes) = v {
                            return Some(Ok((k, bytes)));
                        }
                    }
                    std::cmp::Ordering::Greater => {
                        let (k, v) = self.overlay_front.take()?;
                        if let Some(bytes) = v {
                            return Some(Ok((k, bytes)));
                        }
                    }
                },
            }
        }
    }
}

impl DoubleEndedIterator for FjallMergeIter {
    fn next_back(&mut self) -> Option<Self::Item> {
        loop {
            if let Err(err) = self.ensure_base_back() {
                return Some(Err(err));
            }
            self.ensure_overlay_back();
            match (&self.base_back, &self.overlay_back) {
                (None, None) => return None,
                (Some(_), None) => return self.base_back.take().map(Ok),
                (None, Some(_)) => {
                    let (k, v) = self.overlay_back.take()?;
                    if let Some(bytes) = v {
                        return Some(Ok((k, bytes)));
                    }
                }
                (Some((bk, _)), Some((ok, _))) => match bk.cmp(ok) {
                    std::cmp::Ordering::Greater => return self.base_back.take().map(Ok),
                    std::cmp::Ordering::Equal => {
                        self.base_back = None;
                        let (k, v) = self.overlay_back.take()?;
                        if let Some(bytes) = v {
                            return Some(Ok((k, bytes)));
                        }
                    }
                    std::cmp::Ordering::Less => {
                        let (k, v) = self.overlay_back.take()?;
                        if let Some(bytes) = v {
                            return Some(Ok((k, bytes)));
                        }
                    }
                },
            }
        }
    }
}
