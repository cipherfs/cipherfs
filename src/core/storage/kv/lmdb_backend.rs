//! LMDB (`heed`) implementation of [`super::KvDatabase`].
//!
//! Layout inside one LMDB environment directory (`metadata.lmdb/`):
//! - Named DBI `_catalog`:
//!   - `b"N"` -> `next_table_id: u64be`
//!   - `[b'T', table_name_utf8...]` -> `table_id: u64be`
//! - Named DBI `t_{table_id}` (one independent B+tree per logical table):
//!   - `[0x01, logical_key_bytes...]` -> `value_bytes`
//!
//! This layout gives:
//! - Zero-copy mmap B+tree reads with no compaction or SSTable fan-out
//! - O(1) `rename_table` (catalog swap only, zero row copies)
//! - O(1) `len()` via native LMDB `mdb_stat`
//! - Atomic multi-table commits in a single LMDB `RwTxn`
//! - Thread-independent MVCC snapshot reads (`WithoutTls`)

use super::{KvDurability, KvTableError};
use crate::core::{Error, Result};
use heed::types::Bytes;
use heed::{CommitOrAbort, Database, Env, EnvFlags, EnvOpenOptions, RoTxn, WithoutTls};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::ops::{Bound, RangeBounds};
use std::path::Path;
use std::sync::{Arc, Condvar, Mutex, RwLock};

type LmdbDb = Database<'static, Bytes, Bytes>;

const NEXT_TABLE_ID_KEY: &[u8] = b"N";
const TABLE_NAME_PREFIX: u8 = b'T';
// LMDB rejects 0-byte keys (`MDB_BAD_VALSIZE`); a 1-byte prefix guarantees
// non-empty keys while preserving exact lexicographic ordering.
const ROW_KEY_PREFIX: u8 = 0x01;
const RANGE_PAGE_SIZE: usize = 64;

fn db_error(error: impl std::fmt::Display) -> Error {
    Error::database(error.to_string())
}

fn encode_table_name_key(name: &str) -> Vec<u8> {
    let mut key = Vec::with_capacity(1 + name.len());
    key.push(TABLE_NAME_PREFIX);
    key.extend_from_slice(name.as_bytes());
    key
}

fn encode_row_key(logical_key: &[u8]) -> Vec<u8> {
    let mut key = Vec::with_capacity(1 + logical_key.len());
    key.push(ROW_KEY_PREFIX);
    key.extend_from_slice(logical_key);
    key
}

fn decode_u64_be(bytes: &[u8]) -> Result<u64> {
    let array: [u8; 8] = bytes
        .try_into()
        .map_err(|_| Error::Corrupted("Invalid LMDB catalog u64 value".into()))?;
    Ok(u64::from_be_bytes(array))
}

fn table_dbi_name(table_id: u64) -> String {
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

fn as_slice_bounds<'a>(
    start: &'a Bound<Vec<u8>>,
    end: &'a Bound<Vec<u8>>,
) -> (Bound<&'a [u8]>, Bound<&'a [u8]>) {
    let s = match start {
        Bound::Included(v) => Bound::Included(v.as_slice()),
        Bound::Excluded(v) => Bound::Excluded(v.as_slice()),
        Bound::Unbounded => Bound::Unbounded,
    };
    let e = match end {
        Bound::Included(v) => Bound::Included(v.as_slice()),
        Bound::Excluded(v) => Bound::Excluded(v.as_slice()),
        Bound::Unbounded => Bound::Unbounded,
    };
    (s, e)
}

fn bounds_empty(start: &Bound<Vec<u8>>, end: &Bound<Vec<u8>>) -> bool {
    match (start, end) {
        (Bound::Included(s), Bound::Included(e)) => s > e,
        (Bound::Included(s), Bound::Excluded(e))
        | (Bound::Excluded(s), Bound::Included(e))
        | (Bound::Excluded(s), Bound::Excluded(e)) => s >= e,
        _ => false,
    }
}

fn open_dbi(env: &Env<WithoutTls>, table_id: u64) -> Result<Option<LmdbDb>> {
    let name = table_dbi_name(table_id);
    let rtxn = env.read_txn().map_err(db_error)?;
    let committed = env
        .open_databases_and_commit(rtxn, |rdo, rtxn| {
            rdo.open_database::<Bytes, Bytes>(rtxn, Some(&name))
                .map(CommitOrAbort::<_, ()>::Commit)
        })
        .map_err(db_error)?;
    match committed {
        CommitOrAbort::Commit(db) => Ok(db),
        CommitOrAbort::Abort(()) => Err(Error::Aborted),
    }
}

fn create_dbi(env: &Env<WithoutTls>, table_id: u64) -> Result<LmdbDb> {
    let name = table_dbi_name(table_id);
    let wtxn = env.write_txn().map_err(db_error)?;
    let committed = env
        .create_databases_and_commit(wtxn, |wdo, wtxn| {
            wdo.create_database::<Bytes, Bytes>(wtxn, Some(&name))
                .map(CommitOrAbort::<_, ()>::Commit)
        })
        .map_err(db_error)?;
    match committed {
        CommitOrAbort::Commit(db) => Ok(db),
        CommitOrAbort::Abort(()) => Err(Error::Aborted),
    }
}

struct DbiRegistry {
    cache: RwLock<HashMap<u64, LmdbDb>>,
}

impl DbiRegistry {
    fn new() -> Self {
        Self {
            cache: RwLock::new(HashMap::new()),
        }
    }

    fn get_cached(&self, table_id: u64) -> Option<LmdbDb> {
        self.cache
            .read()
            .ok()
            .and_then(|g| g.get(&table_id).copied())
    }

    fn get_or_open(&self, env: &Env<WithoutTls>, table_id: u64) -> Result<Option<LmdbDb>> {
        if let Some(db) = self.get_cached(table_id) {
            return Ok(Some(db));
        }
        let Some(db) = open_dbi(env, table_id)? else {
            return Ok(None);
        };
        self.insert(table_id, db);
        Ok(Some(db))
    }

    fn get_or_create(&self, env: &Env<WithoutTls>, table_id: u64) -> Result<LmdbDb> {
        if let Some(db) = self.get_cached(table_id) {
            return Ok(db);
        }
        let db = create_dbi(env, table_id)?;
        self.insert(table_id, db);
        Ok(db)
    }

    fn insert(&self, table_id: u64, db: LmdbDb) {
        if let Ok(mut g) = self.cache.write() {
            g.insert(table_id, db);
        }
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
            .map_err(|_| Error::Locked("LMDB writer lock poisoned".into()))?;
        while *active {
            active = self
                .condvar
                .wait(active)
                .map_err(|_| Error::Locked("LMDB writer condvar poisoned".into()))?;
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

pub(in crate::core) struct LmdbEngine {
    env: Env<WithoutTls>,
    catalog: LmdbDb,
    dbis: Arc<DbiRegistry>,
    writer_gate: Arc<WriterGate>,
}

impl LmdbEngine {
    pub(super) fn create(path: &Path) -> Result<Self> {
        if path.exists() {
            return Err(Error::AlreadyExists(
                "LMDB metadata database already exists".into(),
            ));
        }
        std::fs::create_dir_all(path)?;
        Self::open_or_create(path)
    }

    pub(super) fn open(path: &Path) -> Result<Self> {
        if !path.is_dir() {
            return Err(Error::NotFound(
                "LMDB metadata database directory does not exist".into(),
            ));
        }
        Self::open_or_create(path)
    }

    #[allow(unsafe_code)]
    fn open_or_create(path: &Path) -> Result<Self> {
        #[cfg(test)]
        let default_map_gib: usize = 1;
        #[cfg(not(test))]
        let default_map_gib: usize = 1024;
        let map_gib: usize = std::env::var("CIPHERFS_LMDB_MAP_SIZE_GIB")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .filter(|&v| v >= 1)
            .unwrap_or(default_map_gib);
        let map_size = map_gib
            .checked_mul(1024 * 1024 * 1024)
            .unwrap_or(usize::MAX / 2);

        let env: Env<WithoutTls> = unsafe {
            EnvOpenOptions::new()
                .read_txn_without_tls()
                .max_dbs(256)
                .map_size(map_size)
                .flags(EnvFlags::NO_READ_AHEAD)
                .open(path)
                .map_err(db_error)?
        };
        let wtxn = env.write_txn().map_err(db_error)?;
        let catalog = match env
            .create_databases_and_commit(wtxn, |wdo, wtxn| {
                wdo.create_database::<Bytes, Bytes>(wtxn, Some("_catalog"))
                    .map(CommitOrAbort::<_, ()>::Commit)
            })
            .map_err(db_error)?
        {
            CommitOrAbort::Commit(db) => db,
            CommitOrAbort::Abort(()) => return Err(Error::Aborted),
        };

        let dbis = Arc::new(DbiRegistry::new());
        // Pre-open all existing table DBIs so read transactions stay lock-free.
        let mut existing_ids = Vec::new();
        {
            let rtxn = env.read_txn().map_err(db_error)?;
            for item in catalog
                .prefix_iter(&rtxn, &[TABLE_NAME_PREFIX])
                .map_err(db_error)?
            {
                let (_, v) = item.map_err(db_error)?;
                existing_ids.push(decode_u64_be(v)?);
            }
        }
        for id in existing_ids {
            let _ = dbis.get_or_open(&env, id)?;
        }

        Ok(Self {
            env,
            catalog,
            dbis,
            writer_gate: Arc::new(WriterGate::new()),
        })
    }

    pub(super) fn begin_read(&self) -> Result<LmdbReadTx> {
        let txn = self.env.clone().static_read_txn().map_err(db_error)?;
        Ok(LmdbReadTx {
            env: self.env.clone(),
            catalog: self.catalog,
            dbis: Arc::clone(&self.dbis),
            txn: Arc::new(txn),
        })
    }

    pub(super) fn begin_write(&self) -> Result<LmdbWriteTx> {
        let permit = self.writer_gate.lock()?;
        let txn = self.env.clone().static_read_txn().map_err(db_error)?;

        let next_table_id = self
            .catalog
            .get(&txn, NEXT_TABLE_ID_KEY)
            .map_err(db_error)?
            .map(decode_u64_be)
            .transpose()?
            .unwrap_or(1);

        let mut tables = BTreeMap::new();
        for item in self
            .catalog
            .prefix_iter(&txn, &[TABLE_NAME_PREFIX])
            .map_err(db_error)?
        {
            let (k, v) = item.map_err(db_error)?;
            let name = std::str::from_utf8(&k[1..])
                .map_err(|_| Error::Corrupted("Invalid UTF-8 table name in LMDB catalog".into()))?
                .to_owned();
            tables.insert(name, decode_u64_be(v)?);
        }

        let original_tables = tables.clone();

        Ok(LmdbWriteTx {
            env: self.env.clone(),
            catalog: self.catalog,
            dbis: Arc::clone(&self.dbis),
            txn: Arc::new(txn),
            durability: KvDurability::Immediate,
            state: Mutex::new(WriteState {
                next_table_id,
                original_next_table_id: next_table_id,
                tables,
                original_tables,
                counts: HashMap::new(),
                deleted_table_ids: BTreeSet::new(),
                edits: BTreeMap::new(),
            }),
            _permit: permit,
        })
    }

    pub(super) fn compact(&mut self) -> Result<bool> {
        self.env.force_sync().map_err(db_error)?;
        Ok(false)
    }
}

pub(in crate::core) struct LmdbReadTx {
    env: Env<WithoutTls>,
    catalog: LmdbDb,
    dbis: Arc<DbiRegistry>,
    txn: Arc<RoTxn<'static, WithoutTls>>,
}

impl LmdbReadTx {
    pub(super) fn open_table(
        &self,
        name: &str,
    ) -> std::result::Result<LmdbReadTable, KvTableError> {
        let Some(bytes) = self
            .catalog
            .get(&self.txn, &encode_table_name_key(name))
            .map_err(|e| KvTableError::Other(db_error(e)))?
        else {
            return Err(KvTableError::TableDoesNotExist(name.to_owned()));
        };
        let table_id = decode_u64_be(bytes).map_err(KvTableError::Other)?;
        let db = self
            .dbis
            .get_or_open(&self.env, table_id)
            .map_err(KvTableError::Other)?;
        Ok(LmdbReadTable {
            txn: Arc::clone(&self.txn),
            db,
        })
    }

    pub(super) fn list_tables(&self) -> Result<Vec<String>> {
        let mut names = Vec::new();
        for item in self
            .catalog
            .prefix_iter(&self.txn, &[TABLE_NAME_PREFIX])
            .map_err(db_error)?
        {
            let (k, _) = item.map_err(db_error)?;
            let name = std::str::from_utf8(&k[1..])
                .map_err(|_| Error::Corrupted("Invalid UTF-8 table name in LMDB catalog".into()))?;
            names.push(name.to_owned());
        }
        Ok(names)
    }
}

pub(in crate::core) struct LmdbReadTable {
    txn: Arc<RoTxn<'static, WithoutTls>>,
    db: Option<LmdbDb>,
}

impl LmdbReadTable {
    pub(super) fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        let Some(db) = self.db else {
            return Ok(None);
        };
        Ok(db
            .get(&self.txn, &encode_row_key(key))
            .map_err(db_error)?
            .map(|v| v.to_vec()))
    }

    pub(super) fn len(&self) -> Result<u64> {
        let Some(db) = self.db else {
            return Ok(0);
        };
        db.len(&self.txn).map_err(db_error)
    }

    pub(super) fn first(&self) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
        let Some(db) = self.db else {
            return Ok(None);
        };
        Ok(db
            .first(&self.txn)
            .map_err(db_error)?
            .map(|(k, v)| (k[1..].to_vec(), v.to_vec())))
    }

    pub(super) fn last(&self) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
        let Some(db) = self.db else {
            return Ok(None);
        };
        Ok(db
            .last(&self.txn)
            .map_err(db_error)?
            .map(|(k, v)| (k[1..].to_vec(), v.to_vec())))
    }

    pub(super) fn range<'k, R: RangeBounds<&'k [u8]>>(&self, range: R) -> Result<LmdbRangeIter> {
        let Some(db) = self.db else {
            return Ok(LmdbRangeIter::empty());
        };
        let Some((start, end)) = owned_range_bounds(range) else {
            return Ok(LmdbRangeIter::empty());
        };
        Ok(LmdbRangeIter::new(Arc::clone(&self.txn), db, start, end))
    }
}

/// Paged, zero-`unsafe`, lazy `DoubleEndedIterator` over an LMDB range.
/// `.next()` fetches pages of 64 entries; `.next_back()` fetches 1 entry at a
/// time so reverse predecessor queries (`range(..=k).next_back()`) touch a
/// single B+tree leaf lookup.
pub(in crate::core) struct LmdbRangeIter {
    txn: Option<Arc<RoTxn<'static, WithoutTls>>>,
    db: Option<LmdbDb>,
    start: Bound<Vec<u8>>,
    end: Bound<Vec<u8>>,
    front_buf: VecDeque<(Vec<u8>, Vec<u8>)>,
    back_buf: VecDeque<(Vec<u8>, Vec<u8>)>,
    exhausted: bool,
}

impl LmdbRangeIter {
    fn empty() -> Self {
        Self {
            txn: None,
            db: None,
            start: Bound::Unbounded,
            end: Bound::Unbounded,
            front_buf: VecDeque::new(),
            back_buf: VecDeque::new(),
            exhausted: true,
        }
    }

    fn new(
        txn: Arc<RoTxn<'static, WithoutTls>>,
        db: LmdbDb,
        start: Bound<Vec<u8>>,
        end: Bound<Vec<u8>>,
    ) -> Self {
        Self {
            txn: Some(txn),
            db: Some(db),
            start,
            end,
            front_buf: VecDeque::new(),
            back_buf: VecDeque::new(),
            exhausted: false,
        }
    }

    fn refill_front(&mut self) -> Result<()> {
        if self.exhausted || bounds_empty(&self.start, &self.end) {
            self.exhausted = true;
            return Ok(());
        }
        let (Some(txn), Some(db)) = (&self.txn, self.db) else {
            self.exhausted = true;
            return Ok(());
        };
        let bounds = as_slice_bounds(&self.start, &self.end);
        let mut last_key: Option<Vec<u8>> = None;
        let mut count = 0usize;
        for item in db.range(txn, &bounds).map_err(db_error)? {
            let (k, v) = item.map_err(db_error)?;
            self.front_buf.push_back((k[1..].to_vec(), v.to_vec()));
            last_key = Some(k.to_vec());
            count += 1;
            if count >= RANGE_PAGE_SIZE {
                break;
            }
        }
        if count < RANGE_PAGE_SIZE {
            self.exhausted = true;
        } else if let Some(last) = last_key {
            self.start = Bound::Excluded(last);
        }
        Ok(())
    }

    fn refill_back(&mut self) -> Result<()> {
        if self.exhausted || bounds_empty(&self.start, &self.end) {
            self.exhausted = true;
            return Ok(());
        }
        let (Some(txn), Some(db)) = (&self.txn, self.db) else {
            self.exhausted = true;
            return Ok(());
        };
        let bounds = as_slice_bounds(&self.start, &self.end);
        if let Some(item) = db.rev_range(txn, &bounds).map_err(db_error)?.next() {
            let (k, v) = item.map_err(db_error)?;
            self.back_buf.push_back((k[1..].to_vec(), v.to_vec()));
            self.end = Bound::Excluded(k.to_vec());
        } else {
            self.exhausted = true;
        }
        Ok(())
    }
}

impl Iterator for LmdbRangeIter {
    type Item = Result<(Vec<u8>, Vec<u8>)>;

    fn next(&mut self) -> Option<Self::Item> {
        if let Some(item) = self.front_buf.pop_front() {
            return Some(Ok(item));
        }
        if let Err(err) = self.refill_front() {
            self.exhausted = true;
            return Some(Err(err));
        }
        if let Some(item) = self.front_buf.pop_front() {
            return Some(Ok(item));
        }
        self.back_buf.pop_back().map(Ok)
    }
}

impl DoubleEndedIterator for LmdbRangeIter {
    fn next_back(&mut self) -> Option<Self::Item> {
        if let Some(item) = self.back_buf.pop_front() {
            return Some(Ok(item));
        }
        if let Err(err) = self.refill_back() {
            self.exhausted = true;
            return Some(Err(err));
        }
        if let Some(item) = self.back_buf.pop_front() {
            return Some(Ok(item));
        }
        self.front_buf.pop_back().map(Ok)
    }
}

struct WriteState {
    next_table_id: u64,
    original_next_table_id: u64,
    tables: BTreeMap<String, u64>,
    original_tables: BTreeMap<String, u64>,
    counts: HashMap<u64, u64>,
    deleted_table_ids: BTreeSet<u64>,
    edits: BTreeMap<u64, BTreeMap<Vec<u8>, Option<Vec<u8>>>>,
}

pub(in crate::core) struct LmdbWriteTx {
    env: Env<WithoutTls>,
    catalog: LmdbDb,
    dbis: Arc<DbiRegistry>,
    txn: Arc<RoTxn<'static, WithoutTls>>,
    durability: KvDurability,
    state: Mutex<WriteState>,
    _permit: WriterPermit,
}

impl LmdbWriteTx {
    pub(super) fn open_table(&self, name: &str) -> Result<LmdbWriteTable<'_>> {
        let table_id = {
            let mut state = self
                .state
                .lock()
                .map_err(|_| Error::Locked("LMDB write state poisoned".into()))?;
            if let Some(&id) = state.tables.get(name) {
                id
            } else {
                let id = state.next_table_id;
                state.next_table_id = id
                    .checked_add(1)
                    .ok_or_else(|| Error::Corrupted("LMDB table id overflow".into()))?;
                state.tables.insert(name.to_owned(), id);
                state.counts.insert(id, 0);
                id
            }
        };
        let db = self.dbis.get_or_open(&self.env, table_id)?;
        Ok(LmdbWriteTable {
            tx: self,
            db,
            table_id,
        })
    }

    pub(super) fn list_tables(&self) -> Result<Vec<String>> {
        let state = self
            .state
            .lock()
            .map_err(|_| Error::Locked("LMDB write state poisoned".into()))?;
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
            .map_err(|_| KvTableError::Other(Error::Locked("LMDB write state poisoned".into())))?;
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
            .map_err(|_| Error::Locked("LMDB write state poisoned".into()))?;
        let Some(table_id) = state.tables.remove(name) else {
            return Ok(false);
        };
        state.counts.remove(&table_id);
        state.edits.remove(&table_id);
        if state.original_tables.values().any(|&id| id == table_id) {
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
            .map_err(|_| Error::Locked("LMDB write state poisoned".into()))?;

        // Drop the read snapshot before committing the write txn so LMDB can
        // immediately reuse freed pages on the next transaction.
        drop(self.txn);

        // Ensure DBIs exist for all tables being written before opening the
        // single atomic write transaction.
        let mut write_dbis = HashMap::with_capacity(state.edits.len());
        for (&table_id, table_edits) in &state.edits {
            if !table_edits.is_empty() {
                write_dbis.insert(table_id, self.dbis.get_or_create(&self.env, table_id)?);
            }
        }
        let mut delete_dbis = Vec::with_capacity(state.deleted_table_ids.len());
        for &table_id in &state.deleted_table_ids {
            if let Some(db) = self.dbis.get_or_open(&self.env, table_id)? {
                delete_dbis.push(db);
            }
        }

        let mut wtxn = self.env.write_txn().map_err(db_error)?;

        if state.next_table_id != state.original_next_table_id {
            self.catalog
                .put(
                    &mut wtxn,
                    NEXT_TABLE_ID_KEY,
                    &state.next_table_id.to_be_bytes(),
                )
                .map_err(db_error)?;
        }

        // Removed or renamed-away table names.
        for name in state.original_tables.keys() {
            if !state.tables.contains_key(name) {
                self.catalog
                    .delete(&mut wtxn, &encode_table_name_key(name))
                    .map_err(db_error)?;
            }
        }
        // Added or updated table names.
        for (name, &table_id) in &state.tables {
            if state.original_tables.get(name) != Some(&table_id) {
                self.catalog
                    .put(
                        &mut wtxn,
                        &encode_table_name_key(name),
                        &table_id.to_be_bytes(),
                    )
                    .map_err(db_error)?;
            }
        }

        // Clear any deleted pre-existing tables (instant LMDB freelist reclaim).
        for db in delete_dbis {
            db.clear(&mut wtxn).map_err(db_error)?;
        }

        // Apply row mutations in sorted key order per table DBI.
        for (table_id, table_edits) in state.edits {
            if table_edits.is_empty() {
                continue;
            }
            let Some(&db) = write_dbis.get(&table_id) else {
                continue;
            };
            for (logical_key, value) in table_edits {
                let phys_key = encode_row_key(&logical_key);
                match value {
                    Some(bytes) => db.put(&mut wtxn, &phys_key, &bytes).map_err(db_error)?,
                    None => {
                        let _ = db.delete(&mut wtxn, &phys_key).map_err(db_error)?;
                    }
                }
            }
        }

        wtxn.commit().map_err(db_error)?;
        let _ = self.durability;
        Ok(())
    }
}

pub(in crate::core) struct LmdbWriteTable<'a> {
    tx: &'a LmdbWriteTx,
    db: Option<LmdbDb>,
    table_id: u64,
}

impl LmdbWriteTable<'_> {
    fn is_deleted_from_base(&self, state: &WriteState) -> bool {
        state.deleted_table_ids.contains(&self.table_id)
            || !state
                .original_tables
                .values()
                .any(|&id| id == self.table_id)
    }

    fn ensure_count_loaded(&self, state: &mut WriteState) -> Result<u64> {
        if let Some(&c) = state.counts.get(&self.table_id) {
            return Ok(c);
        }
        let base = if self.is_deleted_from_base(state) {
            0
        } else if let Some(db) = self.db {
            db.len(&self.tx.txn).map_err(db_error)?
        } else {
            0
        };
        state.counts.insert(self.table_id, base);
        Ok(base)
    }

    pub(super) fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        let state = self
            .tx
            .state
            .lock()
            .map_err(|_| Error::Locked("LMDB write state poisoned".into()))?;
        if let Some(table_edits) = state.edits.get(&self.table_id)
            && let Some(entry) = table_edits.get(key)
        {
            return Ok(entry.clone());
        }
        if self.is_deleted_from_base(&state) {
            return Ok(None);
        }
        drop(state);
        let Some(db) = self.db else {
            return Ok(None);
        };
        Ok(db
            .get(&self.tx.txn, &encode_row_key(key))
            .map_err(db_error)?
            .map(|v| v.to_vec()))
    }

    pub(super) fn len(&self) -> Result<u64> {
        let mut state = self
            .tx
            .state
            .lock()
            .map_err(|_| Error::Locked("LMDB write state poisoned".into()))?;
        self.ensure_count_loaded(&mut state)
    }

    pub(super) fn first(&self) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
        let state = self
            .tx
            .state
            .lock()
            .map_err(|_| Error::Locked("LMDB write state poisoned".into()))?;
        let base_deleted = self.is_deleted_from_base(&state);
        let first_overlay = state.edits.get(&self.table_id).and_then(|map| {
            map.iter()
                .find_map(|(k, v)| v.as_ref().map(|bytes| (k.clone(), bytes.clone())))
        });
        if base_deleted {
            return Ok(first_overlay);
        }
        let Some(db) = self.db else {
            return Ok(first_overlay);
        };
        let mut first_base = None;
        for item in db.iter(&self.tx.txn).map_err(db_error)? {
            let (k, v) = item.map_err(db_error)?;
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
            .map_err(|_| Error::Locked("LMDB write state poisoned".into()))?;
        let base_deleted = self.is_deleted_from_base(&state);
        let last_overlay = state.edits.get(&self.table_id).and_then(|map| {
            map.iter()
                .rev()
                .find_map(|(k, v)| v.as_ref().map(|bytes| (k.clone(), bytes.clone())))
        });
        if base_deleted {
            return Ok(last_overlay);
        }
        let Some(db) = self.db else {
            return Ok(last_overlay);
        };
        let mut last_base = None;
        for item in db.rev_iter(&self.tx.txn).map_err(db_error)? {
            let (k, v) = item.map_err(db_error)?;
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

    pub(super) fn range<'k, R: RangeBounds<&'k [u8]>>(&self, range: R) -> Result<LmdbMergeIter> {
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
            return Ok(LmdbMergeIter::empty());
        };

        let (base_deleted, overlay) = {
            let state = self
                .tx
                .state
                .lock()
                .map_err(|_| Error::Locked("LMDB write state poisoned".into()))?;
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
            self.db
                .map(|db| LmdbRangeIter::new(Arc::clone(&self.tx.txn), db, phys_start, phys_end))
        };

        Ok(LmdbMergeIter::new(base, overlay))
    }

    pub(super) fn insert(&mut self, key: &[u8], value: &[u8]) -> Result<Option<Vec<u8>>> {
        let mut state = self
            .tx
            .state
            .lock()
            .map_err(|_| Error::Locked("LMDB write state poisoned".into()))?;
        let existed =
            if let Some(entry) = state.edits.get(&self.table_id).and_then(|map| map.get(key)) {
                entry.is_some()
            } else if self.is_deleted_from_base(&state) {
                false
            } else if let Some(db) = self.db {
                db.get(&self.tx.txn, &encode_row_key(key))
                    .map_err(db_error)?
                    .is_some()
            } else {
                false
            };
        if !existed {
            let count = self.ensure_count_loaded(&mut state)?;
            state.counts.insert(
                self.table_id,
                count
                    .checked_add(1)
                    .ok_or_else(|| Error::Corrupted("LMDB table row count overflow".into()))?,
            );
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
            .map_err(|_| Error::Locked("LMDB write state poisoned".into()))?;
        let previous =
            if let Some(entry) = state.edits.get(&self.table_id).and_then(|map| map.get(key)) {
                entry.clone()
            } else if self.is_deleted_from_base(&state) {
                None
            } else if let Some(db) = self.db {
                db.get(&self.tx.txn, &encode_row_key(key))
                    .map_err(db_error)?
                    .map(|v| v.to_vec())
            } else {
                None
            };
        if previous.is_some() {
            let count = self.ensure_count_loaded(&mut state)?;
            state.counts.insert(
                self.table_id,
                count
                    .checked_sub(1)
                    .ok_or_else(|| Error::Corrupted("LMDB table row count underflow".into()))?,
            );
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

/// Lazy double-ended merge iterator over an LMDB base snapshot range and the
/// in-memory write-transaction overlay.
pub(in crate::core) struct LmdbMergeIter {
    base: Option<LmdbRangeIter>,
    overlay: std::vec::IntoIter<(Vec<u8>, Option<Vec<u8>>)>,
    base_front: Option<(Vec<u8>, Vec<u8>)>,
    overlay_front: Option<(Vec<u8>, Option<Vec<u8>>)>,
    base_back: Option<(Vec<u8>, Vec<u8>)>,
    overlay_back: Option<(Vec<u8>, Option<Vec<u8>>)>,
}

impl LmdbMergeIter {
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

    fn new(base: Option<LmdbRangeIter>, overlay: Vec<(Vec<u8>, Option<Vec<u8>>)>) -> Self {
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
                if let Some(item) = iter.next() {
                    self.base_front = Some(item?);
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
                if let Some(item) = iter.next_back() {
                    self.base_back = Some(item?);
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

impl Iterator for LmdbMergeIter {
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

impl DoubleEndedIterator for LmdbMergeIter {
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
