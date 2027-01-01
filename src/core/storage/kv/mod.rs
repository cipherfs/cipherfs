#![allow(missing_docs)]
//! Pluggable key-value storage backend abstraction for [`super::MetadataStore`].
//!
//! `MetadataStore` layers local authenticated encryption (AAD per table/key),
//! schema validation, pooled original tables, and group commit on top of a
//! byte-slice key-value engine implementing [`KvBackend`].
//!
//! Built-in engines (`Redb`, `Memory`) dispatch through zero-allocation enum
//! variants on the hot path, while [`KvDatabase::from_backend`] accepts any
//! custom [`KvBackend`] implementation (for example an LSM-Tree engine such as
//! Fjall or RocksDB).

#[cfg(feature = "fjall-backend")]
pub(in crate::core) mod fjall_backend;
#[cfg(feature = "lmdb-backend")]
pub(in crate::core) mod lmdb_backend;
pub(in crate::core) mod memory;
pub(in crate::core) mod redb_backend;

use crate::core::{Error, Result};
use std::ops::{Bound, RangeBounds};

/// Identifies the storage engine backing a [`KvDatabase`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum MetadataBackendKind {
    /// Single-file copy-on-write B-tree (`redb`). Default backend.
    Redb,
    /// Pure-Rust LSM-Tree directory engine (`fjall`).
    Fjall,
    /// Memory-mapped B+tree directory engine (`lmdb` / `heed`).
    Lmdb,
    /// Pure-Rust in-memory MVCC B-tree engine (ephemeral / testing).
    Memory,
    /// External or user-supplied [`KvBackend`] implementation.
    Custom(&'static str),
}

impl MetadataBackendKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Redb => "redb",
            Self::Fjall => "fjall",
            Self::Lmdb => "lmdb",
            Self::Memory => "memory",
            Self::Custom(name) => name,
        }
    }
}

impl std::fmt::Display for MetadataBackendKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A named byte-slice KV table (`&[u8] -> &[u8]`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(in crate::core) struct TableDef<'a> {
    name: &'a str,
}

impl<'a> TableDef<'a> {
    pub(in crate::core) const fn new(name: &'a str) -> Self {
        Self { name }
    }

    pub(in crate::core) const fn name(self) -> &'a str {
        self.name
    }
}

/// Optional physical storage statistics reported by a table (for diagnostics).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KvTableStats {
    pub stored_bytes: u64,
    pub metadata_bytes: u64,
    pub fragmented_bytes: u64,
}

impl KvTableStats {
    pub fn stored_bytes(&self) -> u64 {
        self.stored_bytes
    }

    pub fn metadata_bytes(&self) -> u64 {
        self.metadata_bytes
    }

    pub fn fragmented_bytes(&self) -> u64 {
        self.fragmented_bytes
    }
}

/// Commit durability mode requested by [`KvWriteTx::set_durability`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KvDurability {
    /// Flush and sync before returning from commit.
    Immediate,
    /// Commit to the engine without forcing an immediate durability barrier;
    /// caller coordinates a subsequent durability barrier.
    None,
}

/// Owned range bounds for dynamic [`KvBackend`] trait calls.
#[derive(Clone, Debug)]
pub struct KvKeyRange {
    pub start: Bound<Vec<u8>>,
    pub end: Bound<Vec<u8>>,
}

impl KvKeyRange {
    pub fn from_bounds<'a, R: RangeBounds<&'a [u8]>>(range: &R) -> Self {
        let map_bound = |bound: Bound<&&[u8]>| match bound {
            Bound::Included(bytes) => Bound::Included(bytes.to_vec()),
            Bound::Excluded(bytes) => Bound::Excluded(bytes.to_vec()),
            Bound::Unbounded => Bound::Unbounded,
        };
        Self {
            start: map_bound(range.start_bound()),
            end: map_bound(range.end_bound()),
        }
    }
}

/// Error returned when opening a table that may not exist.
#[derive(Debug)]
pub enum KvTableError {
    TableDoesNotExist(String),
    Other(Error),
}

impl std::fmt::Display for KvTableError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TableDoesNotExist(name) => write!(f, "Table '{name}' does not exist"),
            Self::Other(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for KvTableError {}

impl From<Error> for KvTableError {
    fn from(error: Error) -> Self {
        Self::Other(error)
    }
}

impl From<KvTableError> for Error {
    fn from(error: KvTableError) -> Self {
        match error {
            KvTableError::TableDoesNotExist(name) => {
                Error::database(format!("Table '{name}' does not exist"))
            }
            KvTableError::Other(error) => error,
        }
    }
}

/// A borrowed or owned byte slice returned by a KV read.
///
/// Built-in `redb` reads borrow directly from the underlying page cache without
/// copying, so prefix and length checks remain zero-copy.
pub enum KvBytes<'a> {
    Redb(redb::AccessGuard<'a, &'static [u8]>),
    Owned(Vec<u8>),
}

impl KvBytes<'_> {
    pub fn value(&self) -> &[u8] {
        match self {
            Self::Redb(guard) => guard.value(),
            Self::Owned(bytes) => bytes.as_slice(),
        }
    }

    pub fn len(&self) -> usize {
        self.value().len()
    }

    pub fn is_empty(&self) -> bool {
        self.value().is_empty()
    }
}

impl AsRef<[u8]> for KvBytes<'_> {
    fn as_ref(&self) -> &[u8] {
        self.value()
    }
}

impl std::ops::Deref for KvBytes<'_> {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        self.value()
    }
}

// ---------------------------------------------------------------------------
// Pluggable trait layer for custom / external KV engines
// ---------------------------------------------------------------------------

/// Pluggable transactional byte-slice KV storage engine.
///
/// Implementations must provide:
/// - Snapshot-isolated concurrent read transactions (`begin_read`).
/// - Serialized atomic multi-table write transactions (`begin_write`), aborting
///   cleanly if dropped without calling `commit`.
/// - Lexicographic byte-order range iteration (forward and reverse).
pub trait KvBackend: Send + Sync + 'static {
    fn kind(&self) -> MetadataBackendKind;
    fn begin_read(&self) -> Result<Box<dyn KvReadTxBackend>>;
    fn begin_write(&self) -> Result<Box<dyn KvWriteTxBackend>>;
    fn compact(&mut self) -> Result<bool> {
        Ok(false)
    }
    /// Whether this backend prefers B-tree row grouping (predecessor range seeks)
    /// over 1-row-per-key exact point lookups. B-tree engines (`redb`) return `true`;
    /// LSM-Tree engines (`fjall`, `rocksdb`) return `false` so Bloom filters apply.
    fn prefers_row_grouping(&self) -> bool {
        false
    }
}

/// Read-only snapshot transaction on a custom [`KvBackend`].
pub trait KvReadTxBackend: Send {
    fn open_table(
        &self,
        name: &str,
    ) -> std::result::Result<Box<dyn KvReadTableBackend + '_>, KvTableError>;
    fn list_tables(&self) -> Result<Vec<String>>;
}

/// Atomic read-write transaction on a custom [`KvBackend`].
pub trait KvWriteTxBackend: Send {
    fn open_table(
        &self,
        name: &str,
    ) -> std::result::Result<Box<dyn KvWriteTableBackend + '_>, KvTableError>;
    fn list_tables(&self) -> Result<Vec<String>>;
    fn rename_table(&self, from: &str, to: &str) -> std::result::Result<(), KvTableError>;
    fn delete_table(&self, name: &str) -> std::result::Result<bool, KvTableError>;
    fn set_durability(&mut self, durability: KvDurability);
    fn commit(self: Box<Self>) -> Result<()>;
}

/// Read-only operations on a table opened from a custom [`KvBackend`].
pub trait KvReadTableBackend {
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>>;
    fn len(&self) -> Result<u64>;
    fn is_empty(&self) -> Result<bool> {
        Ok(self.len()? == 0)
    }
    fn first(&self) -> Result<Option<(Vec<u8>, Vec<u8>)>>;
    fn last(&self) -> Result<Option<(Vec<u8>, Vec<u8>)>>;
    fn range(&self, bounds: KvKeyRange) -> Result<Vec<(Vec<u8>, Vec<u8>)>>;
}

/// Read-write operations on a table opened from a custom [`KvBackend`].
pub trait KvWriteTableBackend: KvReadTableBackend {
    fn insert(&mut self, key: &[u8], value: &[u8]) -> Result<Option<Vec<u8>>>;
    fn remove(&mut self, key: &[u8]) -> Result<Option<Vec<u8>>>;
}

// ---------------------------------------------------------------------------
// Unified zero-overhead database / transaction / table facades
// ---------------------------------------------------------------------------

enum KvEngine {
    Redb(redb::Database),
    #[cfg(feature = "fjall-backend")]
    Fjall(fjall_backend::FjallEngine),
    #[cfg(feature = "lmdb-backend")]
    Lmdb(lmdb_backend::LmdbEngine),
    Memory(memory::MemoryEngine),
    Custom(Box<dyn KvBackend>),
}

/// Unified transactional KV database handle backing [`super::MetadataStore`],
/// [`super::ContentAddressedStorage`], and [`crate::core::audit::persistence::AuditDatabase`].
pub struct KvDatabase {
    engine: KvEngine,
}

impl KvDatabase {
    /// Open an existing `redb` database file with CipherFS's default cache budget.
    pub fn open_redb(path: impl AsRef<std::path::Path>) -> Result<Self> {
        let db = redb_backend::open_file(path.as_ref())?;
        Ok(Self {
            engine: KvEngine::Redb(db),
        })
    }

    /// Create a new `redb` database on an exclusively created file handle.
    pub fn create_redb_file(file: std::fs::File) -> Result<Self> {
        let db = redb_backend::create_file(file)?;
        Ok(Self {
            engine: KvEngine::Redb(db),
        })
    }

    /// Create a disposable `redb` database using the resident-prefix verifier backend.
    pub(in crate::core) fn create_redb_verifier(
        file: std::fs::File,
        cache_bytes: usize,
        resident_bytes: usize,
    ) -> Result<Self> {
        let db = redb_backend::create_verifier(file, cache_bytes, resident_bytes)?;
        Ok(Self {
            engine: KvEngine::Redb(db),
        })
    }

    /// Create a fresh in-memory MVCC KV database (no files on disk).
    pub fn create_in_memory() -> Self {
        Self {
            engine: KvEngine::Memory(memory::MemoryEngine::new()),
        }
    }

    /// Create a new `fjall` LSM-Tree metadata database directory.
    #[cfg(feature = "fjall-backend")]
    pub fn create_fjall(path: impl AsRef<std::path::Path>) -> Result<Self> {
        let engine = fjall_backend::FjallEngine::create(path.as_ref())?;
        Ok(Self {
            engine: KvEngine::Fjall(engine),
        })
    }

    /// Open an existing `fjall` LSM-Tree metadata database directory.
    #[cfg(feature = "fjall-backend")]
    pub fn open_fjall(path: impl AsRef<std::path::Path>) -> Result<Self> {
        let engine = fjall_backend::FjallEngine::open(path.as_ref())?;
        Ok(Self {
            engine: KvEngine::Fjall(engine),
        })
    }

    /// Create a new LMDB (`heed`) metadata database directory.
    #[cfg(feature = "lmdb-backend")]
    pub fn create_lmdb(path: impl AsRef<std::path::Path>) -> Result<Self> {
        let engine = lmdb_backend::LmdbEngine::create(path.as_ref())?;
        Ok(Self {
            engine: KvEngine::Lmdb(engine),
        })
    }

    /// Open an existing LMDB (`heed`) metadata database directory.
    #[cfg(feature = "lmdb-backend")]
    pub fn open_lmdb(path: impl AsRef<std::path::Path>) -> Result<Self> {
        let engine = lmdb_backend::LmdbEngine::open(path.as_ref())?;
        Ok(Self {
            engine: KvEngine::Lmdb(engine),
        })
    }

    /// Losslessly copy every table and row from `source` into `destination`,
    /// verifying exact table names and per-table row counts after commit.
    pub fn copy_all(source: &Self, destination: &Self) -> Result<(usize, u64)> {
        const BATCH_ROWS: usize = 50_000;
        let read = source.begin_read()?;
        let mut table_names = read.list_tables()?;
        table_names.sort();

        let mut total_rows = 0u64;
        let mut expected_counts = Vec::with_capacity(table_names.len());

        for name in &table_names {
            let src_table = read.open_table_by_name(name)?;
            let expected = src_table.len()?;
            expected_counts.push((name.clone(), expected));

            // Ensure even empty tables are created in destination.
            let mut write = destination.begin_write()?;
            write.set_durability(KvDurability::None);
            let mut dst_table = write.open_table_by_name(name)?;
            let mut in_batch = 0usize;

            for row in src_table.iter()? {
                let (key, value) = row?;
                dst_table.insert(key.value(), value.value())?;
                total_rows += 1;
                in_batch += 1;
                if in_batch >= BATCH_ROWS {
                    drop(dst_table);
                    write.commit()?;
                    write = destination.begin_write()?;
                    write.set_durability(KvDurability::None);
                    dst_table = write.open_table_by_name(name)?;
                    in_batch = 0;
                }
            }
            drop(dst_table);
            write.commit()?;
        }
        drop(read);

        // Final durability barrier commit.
        let mut barrier = destination.begin_write()?;
        barrier.set_durability(KvDurability::Immediate);
        barrier.commit()?;

        // Verify exact table set and per-table row counts.
        let verify = destination.begin_read()?;
        let mut dst_names = verify.list_tables()?;
        dst_names.sort();
        if dst_names != table_names {
            return Err(Error::Corrupted(format!(
                "Backend conversion table set mismatch: expected {} tables, got {}",
                table_names.len(),
                dst_names.len()
            )));
        }
        for (name, expected) in expected_counts {
            let actual = verify.open_table_by_name(&name)?.len()?;
            if actual != expected {
                return Err(Error::Corrupted(format!(
                    "Backend conversion row count mismatch in table '{name}': expected {expected}, got {actual}"
                )));
            }
        }
        Ok((table_names.len(), total_rows))
    }

    /// Wrap any custom [`KvBackend`] implementation.
    pub fn from_backend(backend: impl KvBackend) -> Self {
        Self {
            engine: KvEngine::Custom(Box::new(backend)),
        }
    }

    pub fn kind(&self) -> MetadataBackendKind {
        match &self.engine {
            KvEngine::Redb(_) => MetadataBackendKind::Redb,
            #[cfg(feature = "fjall-backend")]
            KvEngine::Fjall(_) => MetadataBackendKind::Fjall,
            #[cfg(feature = "lmdb-backend")]
            KvEngine::Lmdb(_) => MetadataBackendKind::Lmdb,
            KvEngine::Memory(_) => MetadataBackendKind::Memory,
            KvEngine::Custom(backend) => backend.kind(),
        }
    }

    /// Whether this engine benefits from B-tree row-grouping optimizations.
    pub fn prefers_row_grouping(&self) -> bool {
        match &self.engine {
            KvEngine::Redb(_) => true,
            #[cfg(feature = "fjall-backend")]
            KvEngine::Fjall(_) => false,
            #[cfg(feature = "lmdb-backend")]
            KvEngine::Lmdb(_) => true,
            KvEngine::Memory(_) => false,
            KvEngine::Custom(backend) => backend.prefers_row_grouping(),
        }
    }

    pub(in crate::core) fn begin_read(&self) -> Result<KvReadTx> {
        match &self.engine {
            KvEngine::Redb(db) => Ok(KvReadTx::Redb(redb_backend::begin_read(db)?)),
            #[cfg(feature = "fjall-backend")]
            KvEngine::Fjall(engine) => Ok(KvReadTx::Fjall(engine.begin_read())),
            #[cfg(feature = "lmdb-backend")]
            KvEngine::Lmdb(engine) => Ok(KvReadTx::Lmdb(engine.begin_read()?)),
            KvEngine::Memory(engine) => Ok(KvReadTx::Memory(engine.begin_read())),
            KvEngine::Custom(backend) => Ok(KvReadTx::Custom(backend.begin_read()?)),
        }
    }

    pub(in crate::core) fn begin_write(&self) -> Result<KvWriteTx> {
        match &self.engine {
            KvEngine::Redb(db) => Ok(KvWriteTx::Redb(redb_backend::begin_write(db)?)),
            #[cfg(feature = "fjall-backend")]
            KvEngine::Fjall(engine) => Ok(KvWriteTx::Fjall(engine.begin_write()?)),
            #[cfg(feature = "lmdb-backend")]
            KvEngine::Lmdb(engine) => Ok(KvWriteTx::Lmdb(engine.begin_write()?)),
            KvEngine::Memory(engine) => Ok(KvWriteTx::Memory(engine.begin_write()?)),
            KvEngine::Custom(backend) => Ok(KvWriteTx::Custom(backend.begin_write()?)),
        }
    }

    pub(in crate::core) fn compact(&mut self) -> Result<bool> {
        match &mut self.engine {
            KvEngine::Redb(db) => redb_backend::compact(db),
            #[cfg(feature = "fjall-backend")]
            KvEngine::Fjall(engine) => engine.compact(),
            #[cfg(feature = "lmdb-backend")]
            KvEngine::Lmdb(engine) => engine.compact(),
            KvEngine::Memory(_) => Ok(false),
            KvEngine::Custom(backend) => backend.compact(),
        }
    }

    #[cfg(test)]
    pub(in crate::core) fn as_redb(&self) -> Option<&redb::Database> {
        match &self.engine {
            KvEngine::Redb(db) => Some(db),
            _ => None,
        }
    }
}

/// Snapshot-isolated read transaction across any [`KvDatabase`] backend.
pub(in crate::core) enum KvReadTx {
    Redb(redb::ReadTransaction),
    #[cfg(feature = "fjall-backend")]
    Fjall(fjall_backend::FjallReadTx),
    #[cfg(feature = "lmdb-backend")]
    Lmdb(lmdb_backend::LmdbReadTx),
    Memory(memory::MemoryReadTx),
    Custom(Box<dyn KvReadTxBackend>),
}

impl KvReadTx {
    pub(in crate::core) fn open_table(
        &self,
        def: TableDef<'_>,
    ) -> std::result::Result<KvReadTable<'_>, KvTableError> {
        self.open_table_by_name(def.name())
    }

    pub(in crate::core) fn open_table_by_name(
        &self,
        name: &str,
    ) -> std::result::Result<KvReadTable<'_>, KvTableError> {
        match self {
            Self::Redb(tx) => redb_backend::open_read_table(tx, name).map(KvReadTable::Redb),
            #[cfg(feature = "fjall-backend")]
            Self::Fjall(tx) => tx.open_table(name).map(KvReadTable::Fjall),
            #[cfg(feature = "lmdb-backend")]
            Self::Lmdb(tx) => tx.open_table(name).map(KvReadTable::Lmdb),
            Self::Memory(tx) => tx.open_table(name).map(KvReadTable::Memory),
            Self::Custom(tx) => tx.open_table(name).map(KvReadTable::Custom),
        }
    }

    pub(in crate::core) fn list_tables(&self) -> Result<Vec<String>> {
        match self {
            Self::Redb(tx) => redb_backend::list_read_tables(tx),
            #[cfg(feature = "fjall-backend")]
            Self::Fjall(tx) => tx.list_tables(),
            #[cfg(feature = "lmdb-backend")]
            Self::Lmdb(tx) => tx.list_tables(),
            Self::Memory(tx) => Ok(tx.list_tables()),
            Self::Custom(tx) => tx.list_tables(),
        }
    }
}

/// Atomic read-write transaction across any [`KvDatabase`] backend.
pub(in crate::core) enum KvWriteTx {
    Redb(redb::WriteTransaction),
    #[cfg(feature = "fjall-backend")]
    Fjall(fjall_backend::FjallWriteTx),
    #[cfg(feature = "lmdb-backend")]
    Lmdb(lmdb_backend::LmdbWriteTx),
    Memory(memory::MemoryWriteTx),
    Custom(Box<dyn KvWriteTxBackend>),
}

impl KvWriteTx {
    pub(in crate::core) fn open_table(
        &self,
        def: TableDef<'_>,
    ) -> std::result::Result<KvWriteTable<'_>, KvTableError> {
        self.open_table_by_name(def.name())
    }

    pub(in crate::core) fn open_table_by_name(
        &self,
        name: &str,
    ) -> std::result::Result<KvWriteTable<'_>, KvTableError> {
        match self {
            Self::Redb(tx) => redb_backend::open_write_table(tx, name).map(KvWriteTable::Redb),
            #[cfg(feature = "fjall-backend")]
            Self::Fjall(tx) => tx
                .open_table(name)
                .map(KvWriteTable::Fjall)
                .map_err(KvTableError::Other),
            #[cfg(feature = "lmdb-backend")]
            Self::Lmdb(tx) => tx
                .open_table(name)
                .map(KvWriteTable::Lmdb)
                .map_err(KvTableError::Other),
            Self::Memory(tx) => Ok(KvWriteTable::Memory(tx.open_table(name))),
            Self::Custom(tx) => tx.open_table(name).map(KvWriteTable::Custom),
        }
    }

    pub(in crate::core) fn list_tables(&self) -> Result<Vec<String>> {
        match self {
            Self::Redb(tx) => redb_backend::list_write_tables(tx),
            #[cfg(feature = "fjall-backend")]
            Self::Fjall(tx) => tx.list_tables(),
            #[cfg(feature = "lmdb-backend")]
            Self::Lmdb(tx) => tx.list_tables(),
            Self::Memory(tx) => Ok(tx.list_tables()),
            Self::Custom(tx) => tx.list_tables(),
        }
    }

    pub(in crate::core) fn rename_table(
        &self,
        from: &str,
        to: &str,
    ) -> std::result::Result<(), KvTableError> {
        match self {
            Self::Redb(tx) => redb_backend::rename_table(tx, from, to),
            #[cfg(feature = "fjall-backend")]
            Self::Fjall(tx) => tx.rename_table(from, to),
            #[cfg(feature = "lmdb-backend")]
            Self::Lmdb(tx) => tx.rename_table(from, to),
            Self::Memory(tx) => tx.rename_table(from, to),
            Self::Custom(tx) => tx.rename_table(from, to),
        }
    }

    pub(in crate::core) fn delete_table(
        &self,
        name: &str,
    ) -> std::result::Result<bool, KvTableError> {
        match self {
            Self::Redb(tx) => redb_backend::delete_table(tx, name),
            #[cfg(feature = "fjall-backend")]
            Self::Fjall(tx) => tx.delete_table(name).map_err(KvTableError::Other),
            #[cfg(feature = "lmdb-backend")]
            Self::Lmdb(tx) => tx.delete_table(name).map_err(KvTableError::Other),
            Self::Memory(tx) => Ok(tx.delete_table(name)),
            Self::Custom(tx) => tx.delete_table(name),
        }
    }

    pub(in crate::core) fn set_durability(&mut self, durability: KvDurability) {
        match self {
            Self::Redb(tx) => redb_backend::set_durability(tx, durability),
            #[cfg(feature = "fjall-backend")]
            Self::Fjall(tx) => tx.set_durability(durability),
            #[cfg(feature = "lmdb-backend")]
            Self::Lmdb(tx) => tx.set_durability(durability),
            Self::Memory(_) => {}
            Self::Custom(tx) => tx.set_durability(durability),
        }
    }

    pub(in crate::core) fn commit(self) -> Result<()> {
        match self {
            Self::Redb(tx) => redb_backend::commit(tx),
            #[cfg(feature = "fjall-backend")]
            Self::Fjall(tx) => tx.commit(),
            #[cfg(feature = "lmdb-backend")]
            Self::Lmdb(tx) => tx.commit(),
            Self::Memory(tx) => tx.commit(),
            Self::Custom(tx) => tx.commit(),
        }
    }
}

/// Shared read operations for both [`KvReadTable`] and [`KvWriteTable`].
pub(in crate::core) trait KvReadableTable {
    fn get(&self, key: &[u8]) -> Result<Option<KvBytes<'_>>>;
    fn len(&self) -> Result<u64>;
    fn is_empty(&self) -> Result<bool> {
        Ok(self.len()? == 0)
    }
    fn first(&self) -> Result<Option<(KvBytes<'_>, KvBytes<'_>)>>;
    #[allow(dead_code)]
    fn last(&self) -> Result<Option<(KvBytes<'_>, KvBytes<'_>)>>;
    fn iter(&self) -> Result<KvRangeIter<'_>>;
    fn range<'k, R: RangeBounds<&'k [u8]>>(&self, range: R) -> Result<KvRangeIter<'_>>;
}

/// Read-only handle to one table inside a [`KvReadTx`].
pub(in crate::core) enum KvReadTable<'a> {
    Redb(redb::ReadOnlyTable<&'static [u8], &'static [u8]>),
    #[cfg(feature = "fjall-backend")]
    Fjall(fjall_backend::FjallReadTable),
    #[cfg(feature = "lmdb-backend")]
    Lmdb(lmdb_backend::LmdbReadTable),
    Memory(memory::MemoryReadTable),
    Custom(Box<dyn KvReadTableBackend + 'a>),
}

impl KvReadTable<'_> {
    pub(in crate::core) fn get(&self, key: &[u8]) -> Result<Option<KvBytes<'_>>> {
        <Self as KvReadableTable>::get(self, key)
    }

    pub(in crate::core) fn len(&self) -> Result<u64> {
        <Self as KvReadableTable>::len(self)
    }

    pub(in crate::core) fn is_empty(&self) -> Result<bool> {
        <Self as KvReadableTable>::is_empty(self)
    }

    pub(in crate::core) fn first(&self) -> Result<Option<(KvBytes<'_>, KvBytes<'_>)>> {
        <Self as KvReadableTable>::first(self)
    }

    #[allow(dead_code)]
    pub(in crate::core) fn last(&self) -> Result<Option<(KvBytes<'_>, KvBytes<'_>)>> {
        <Self as KvReadableTable>::last(self)
    }

    #[allow(dead_code)]
    pub(in crate::core) fn iter(&self) -> Result<KvRangeIter<'_>> {
        <Self as KvReadableTable>::iter(self)
    }

    pub(in crate::core) fn range<'k, R: RangeBounds<&'k [u8]>>(
        &self,
        range: R,
    ) -> Result<KvRangeIter<'_>> {
        <Self as KvReadableTable>::range(self, range)
    }

    #[allow(dead_code)]
    pub(in crate::core) fn stats(&self) -> Result<KvTableStats> {
        match self {
            Self::Redb(table) => redb_backend::read_table_stats(table),
            #[cfg(feature = "fjall-backend")]
            Self::Fjall(_) => Ok(KvTableStats::default()),
            #[cfg(feature = "lmdb-backend")]
            Self::Lmdb(_) => Ok(KvTableStats::default()),
            Self::Memory(_) | Self::Custom(_) => Ok(KvTableStats::default()),
        }
    }
}

impl KvReadableTable for KvReadTable<'_> {
    fn get(&self, key: &[u8]) -> Result<Option<KvBytes<'_>>> {
        match self {
            Self::Redb(table) => redb_backend::read_table_get(table, key),
            #[cfg(feature = "fjall-backend")]
            Self::Fjall(table) => Ok(table.get(key)?.map(KvBytes::Owned)),
            #[cfg(feature = "lmdb-backend")]
            Self::Lmdb(table) => Ok(table.get(key)?.map(KvBytes::Owned)),
            Self::Memory(table) => Ok(table.get(key).map(KvBytes::Owned)),
            Self::Custom(table) => Ok(table.get(key)?.map(KvBytes::Owned)),
        }
    }

    fn len(&self) -> Result<u64> {
        match self {
            Self::Redb(table) => redb_backend::read_table_len(table),
            #[cfg(feature = "fjall-backend")]
            Self::Fjall(table) => table.len(),
            #[cfg(feature = "lmdb-backend")]
            Self::Lmdb(table) => table.len(),
            Self::Memory(table) => Ok(table.len()),
            Self::Custom(table) => table.len(),
        }
    }

    fn first(&self) -> Result<Option<(KvBytes<'_>, KvBytes<'_>)>> {
        match self {
            Self::Redb(table) => redb_backend::read_table_first(table),
            #[cfg(feature = "fjall-backend")]
            Self::Fjall(table) => Ok(table
                .first()?
                .map(|(k, v)| (KvBytes::Owned(k), KvBytes::Owned(v)))),
            #[cfg(feature = "lmdb-backend")]
            Self::Lmdb(table) => Ok(table
                .first()?
                .map(|(k, v)| (KvBytes::Owned(k), KvBytes::Owned(v)))),
            Self::Memory(table) => Ok(table
                .first()
                .map(|(k, v)| (KvBytes::Owned(k), KvBytes::Owned(v)))),
            Self::Custom(table) => Ok(table
                .first()?
                .map(|(k, v)| (KvBytes::Owned(k), KvBytes::Owned(v)))),
        }
    }

    fn last(&self) -> Result<Option<(KvBytes<'_>, KvBytes<'_>)>> {
        match self {
            Self::Redb(table) => redb_backend::read_table_last(table),
            #[cfg(feature = "fjall-backend")]
            Self::Fjall(table) => Ok(table
                .last()?
                .map(|(k, v)| (KvBytes::Owned(k), KvBytes::Owned(v)))),
            #[cfg(feature = "lmdb-backend")]
            Self::Lmdb(table) => Ok(table
                .last()?
                .map(|(k, v)| (KvBytes::Owned(k), KvBytes::Owned(v)))),
            Self::Memory(table) => Ok(table
                .last()
                .map(|(k, v)| (KvBytes::Owned(k), KvBytes::Owned(v)))),
            Self::Custom(table) => Ok(table
                .last()?
                .map(|(k, v)| (KvBytes::Owned(k), KvBytes::Owned(v)))),
        }
    }

    fn iter(&self) -> Result<KvRangeIter<'_>> {
        KvReadableTable::range(self, (Bound::<&[u8]>::Unbounded, Bound::<&[u8]>::Unbounded))
    }

    fn range<'k, R: RangeBounds<&'k [u8]>>(&self, range: R) -> Result<KvRangeIter<'_>> {
        match self {
            Self::Redb(table) => redb_backend::read_table_range(table, range),
            #[cfg(feature = "fjall-backend")]
            Self::Fjall(table) => Ok(KvRangeIter::Fjall(table.range(range)?)),
            #[cfg(feature = "lmdb-backend")]
            Self::Lmdb(table) => Ok(KvRangeIter::Lmdb(table.range(range)?)),
            Self::Memory(table) => Ok(KvRangeIter::Owned(table.range(range).into_iter())),
            Self::Custom(table) => {
                let rows = table.range(KvKeyRange::from_bounds(&range))?;
                Ok(KvRangeIter::Owned(rows.into_iter()))
            }
        }
    }
}

/// Read-write handle to one table inside a [`KvWriteTx`].
pub(in crate::core) enum KvWriteTable<'a> {
    Redb(redb::Table<'a, &'static [u8], &'static [u8]>),
    #[cfg(feature = "fjall-backend")]
    Fjall(fjall_backend::FjallWriteTable<'a>),
    #[cfg(feature = "lmdb-backend")]
    Lmdb(lmdb_backend::LmdbWriteTable<'a>),
    Memory(memory::MemoryWriteTable<'a>),
    Custom(Box<dyn KvWriteTableBackend + 'a>),
}

impl KvWriteTable<'_> {
    pub(in crate::core) fn get(&self, key: &[u8]) -> Result<Option<KvBytes<'_>>> {
        <Self as KvReadableTable>::get(self, key)
    }

    pub(in crate::core) fn len(&self) -> Result<u64> {
        <Self as KvReadableTable>::len(self)
    }

    pub(in crate::core) fn is_empty(&self) -> Result<bool> {
        <Self as KvReadableTable>::is_empty(self)
    }

    pub(in crate::core) fn first(&self) -> Result<Option<(KvBytes<'_>, KvBytes<'_>)>> {
        <Self as KvReadableTable>::first(self)
    }

    #[allow(dead_code)]
    pub(in crate::core) fn last(&self) -> Result<Option<(KvBytes<'_>, KvBytes<'_>)>> {
        <Self as KvReadableTable>::last(self)
    }

    #[allow(dead_code)]
    pub(in crate::core) fn iter(&self) -> Result<KvRangeIter<'_>> {
        <Self as KvReadableTable>::iter(self)
    }

    pub(in crate::core) fn range<'k, R: RangeBounds<&'k [u8]>>(
        &self,
        range: R,
    ) -> Result<KvRangeIter<'_>> {
        <Self as KvReadableTable>::range(self, range)
    }

    pub(in crate::core) fn insert(
        &mut self,
        key: &[u8],
        value: &[u8],
    ) -> Result<Option<KvBytes<'_>>> {
        match self {
            Self::Redb(table) => redb_backend::write_table_insert(table, key, value),
            #[cfg(feature = "fjall-backend")]
            Self::Fjall(table) => Ok(table.insert(key, value)?.map(KvBytes::Owned)),
            #[cfg(feature = "lmdb-backend")]
            Self::Lmdb(table) => Ok(table.insert(key, value)?.map(KvBytes::Owned)),
            Self::Memory(table) => Ok(table.insert(key, value).map(KvBytes::Owned)),
            Self::Custom(table) => Ok(table.insert(key, value)?.map(KvBytes::Owned)),
        }
    }

    pub(in crate::core) fn remove(&mut self, key: &[u8]) -> Result<Option<KvBytes<'_>>> {
        match self {
            Self::Redb(table) => redb_backend::write_table_remove(table, key),
            #[cfg(feature = "fjall-backend")]
            Self::Fjall(table) => Ok(table.remove(key)?.map(KvBytes::Owned)),
            #[cfg(feature = "lmdb-backend")]
            Self::Lmdb(table) => Ok(table.remove(key)?.map(KvBytes::Owned)),
            Self::Memory(table) => Ok(table.remove(key).map(KvBytes::Owned)),
            Self::Custom(table) => Ok(table.remove(key)?.map(KvBytes::Owned)),
        }
    }

    pub(in crate::core) fn retain(
        &mut self,
        mut predicate: impl FnMut(&[u8], &[u8]) -> bool,
    ) -> Result<()> {
        match self {
            Self::Redb(table) => redb_backend::write_table_retain(table, predicate),
            #[cfg(feature = "fjall-backend")]
            Self::Fjall(table) => table.retain(predicate),
            #[cfg(feature = "lmdb-backend")]
            Self::Lmdb(table) => table.retain(predicate),
            Self::Memory(table) => {
                table.retain(predicate);
                Ok(())
            }
            Self::Custom(table) => {
                let rows = table.range(KvKeyRange {
                    start: Bound::Unbounded,
                    end: Bound::Unbounded,
                })?;
                for (k, v) in rows {
                    if !predicate(&k, &v) {
                        table.remove(&k)?;
                    }
                }
                Ok(())
            }
        }
    }
}

impl KvReadableTable for KvWriteTable<'_> {
    fn get(&self, key: &[u8]) -> Result<Option<KvBytes<'_>>> {
        match self {
            Self::Redb(table) => redb_backend::write_table_get(table, key),
            #[cfg(feature = "fjall-backend")]
            Self::Fjall(table) => Ok(table.get(key)?.map(KvBytes::Owned)),
            #[cfg(feature = "lmdb-backend")]
            Self::Lmdb(table) => Ok(table.get(key)?.map(KvBytes::Owned)),
            Self::Memory(table) => Ok(table.get(key).map(KvBytes::Owned)),
            Self::Custom(table) => Ok(table.get(key)?.map(KvBytes::Owned)),
        }
    }

    fn len(&self) -> Result<u64> {
        match self {
            Self::Redb(table) => redb_backend::write_table_len(table),
            #[cfg(feature = "fjall-backend")]
            Self::Fjall(table) => table.len(),
            #[cfg(feature = "lmdb-backend")]
            Self::Lmdb(table) => table.len(),
            Self::Memory(table) => Ok(table.len()),
            Self::Custom(table) => table.len(),
        }
    }

    fn first(&self) -> Result<Option<(KvBytes<'_>, KvBytes<'_>)>> {
        match self {
            Self::Redb(table) => redb_backend::write_table_first(table),
            #[cfg(feature = "fjall-backend")]
            Self::Fjall(table) => Ok(table
                .first()?
                .map(|(k, v)| (KvBytes::Owned(k), KvBytes::Owned(v)))),
            #[cfg(feature = "lmdb-backend")]
            Self::Lmdb(table) => Ok(table
                .first()?
                .map(|(k, v)| (KvBytes::Owned(k), KvBytes::Owned(v)))),
            Self::Memory(table) => Ok(table
                .first()
                .map(|(k, v)| (KvBytes::Owned(k), KvBytes::Owned(v)))),
            Self::Custom(table) => Ok(table
                .first()?
                .map(|(k, v)| (KvBytes::Owned(k), KvBytes::Owned(v)))),
        }
    }

    fn last(&self) -> Result<Option<(KvBytes<'_>, KvBytes<'_>)>> {
        match self {
            Self::Redb(table) => redb_backend::write_table_last(table),
            #[cfg(feature = "fjall-backend")]
            Self::Fjall(table) => Ok(table
                .last()?
                .map(|(k, v)| (KvBytes::Owned(k), KvBytes::Owned(v)))),
            #[cfg(feature = "lmdb-backend")]
            Self::Lmdb(table) => Ok(table
                .last()?
                .map(|(k, v)| (KvBytes::Owned(k), KvBytes::Owned(v)))),
            Self::Memory(table) => Ok(table
                .last()
                .map(|(k, v)| (KvBytes::Owned(k), KvBytes::Owned(v)))),
            Self::Custom(table) => Ok(table
                .last()?
                .map(|(k, v)| (KvBytes::Owned(k), KvBytes::Owned(v)))),
        }
    }

    fn iter(&self) -> Result<KvRangeIter<'_>> {
        KvReadableTable::range(self, (Bound::<&[u8]>::Unbounded, Bound::<&[u8]>::Unbounded))
    }

    fn range<'k, R: RangeBounds<&'k [u8]>>(&self, range: R) -> Result<KvRangeIter<'_>> {
        match self {
            Self::Redb(table) => redb_backend::write_table_range(table, range),
            #[cfg(feature = "fjall-backend")]
            Self::Fjall(table) => Ok(KvRangeIter::FjallMerge(table.range(range)?)),
            #[cfg(feature = "lmdb-backend")]
            Self::Lmdb(table) => Ok(KvRangeIter::LmdbMerge(table.range(range)?)),
            Self::Memory(table) => Ok(KvRangeIter::Owned(table.range(range).into_iter())),
            Self::Custom(table) => {
                let rows = table.range(KvKeyRange::from_bounds(&range))?;
                Ok(KvRangeIter::Owned(rows.into_iter()))
            }
        }
    }
}

/// Forward and reverse range iterator over KV rows.
pub(in crate::core) enum KvRangeIter<'a> {
    Redb(redb::Range<'a, &'static [u8], &'static [u8]>),
    #[cfg(feature = "fjall-backend")]
    Fjall(fjall_backend::FjallRangeIter),
    #[cfg(feature = "fjall-backend")]
    FjallMerge(fjall_backend::FjallMergeIter),
    #[cfg(feature = "lmdb-backend")]
    Lmdb(lmdb_backend::LmdbRangeIter),
    #[cfg(feature = "lmdb-backend")]
    LmdbMerge(lmdb_backend::LmdbMergeIter),
    Owned(std::vec::IntoIter<(Vec<u8>, Vec<u8>)>),
}

impl<'a> Iterator for KvRangeIter<'a> {
    type Item = Result<(KvBytes<'a>, KvBytes<'a>)>;

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Redb(iter) => iter.next().map(|row| {
                row.map(|(k, v)| (KvBytes::Redb(k), KvBytes::Redb(v)))
                    .map_err(|error| Error::database(error.to_string()))
            }),
            #[cfg(feature = "fjall-backend")]
            Self::Fjall(iter) => iter
                .next()
                .map(|row| row.map(|(k, v)| (KvBytes::Owned(k), KvBytes::Owned(v)))),
            #[cfg(feature = "fjall-backend")]
            Self::FjallMerge(iter) => iter
                .next()
                .map(|row| row.map(|(k, v)| (KvBytes::Owned(k), KvBytes::Owned(v)))),
            #[cfg(feature = "lmdb-backend")]
            Self::Lmdb(iter) => iter
                .next()
                .map(|row| row.map(|(k, v)| (KvBytes::Owned(k), KvBytes::Owned(v)))),
            #[cfg(feature = "lmdb-backend")]
            Self::LmdbMerge(iter) => iter
                .next()
                .map(|row| row.map(|(k, v)| (KvBytes::Owned(k), KvBytes::Owned(v)))),
            Self::Owned(iter) => iter
                .next()
                .map(|(k, v)| Ok((KvBytes::Owned(k), KvBytes::Owned(v)))),
        }
    }
}

impl<'a> DoubleEndedIterator for KvRangeIter<'a> {
    fn next_back(&mut self) -> Option<Self::Item> {
        match self {
            Self::Redb(iter) => iter.next_back().map(|row| {
                row.map(|(k, v)| (KvBytes::Redb(k), KvBytes::Redb(v)))
                    .map_err(|error| Error::database(error.to_string()))
            }),
            #[cfg(feature = "fjall-backend")]
            Self::Fjall(iter) => iter
                .next_back()
                .map(|row| row.map(|(k, v)| (KvBytes::Owned(k), KvBytes::Owned(v)))),
            #[cfg(feature = "fjall-backend")]
            Self::FjallMerge(iter) => iter
                .next_back()
                .map(|row| row.map(|(k, v)| (KvBytes::Owned(k), KvBytes::Owned(v)))),
            #[cfg(feature = "lmdb-backend")]
            Self::Lmdb(iter) => iter
                .next_back()
                .map(|row| row.map(|(k, v)| (KvBytes::Owned(k), KvBytes::Owned(v)))),
            #[cfg(feature = "lmdb-backend")]
            Self::LmdbMerge(iter) => iter
                .next_back()
                .map(|row| row.map(|(k, v)| (KvBytes::Owned(k), KvBytes::Owned(v)))),
            Self::Owned(iter) => iter
                .next_back()
                .map(|(k, v)| Ok((KvBytes::Owned(k), KvBytes::Owned(v)))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::storage::metadata_store::{MetadataStore, Table, TxRead};

    /// Wraps `MemoryEngine` behind the public dynamic [`KvBackend`] trait to
    /// prove arbitrary external backends work end-to-end with `MetadataStore`.
    struct CustomMemoryBackend {
        engine: memory::MemoryEngine,
    }

    struct CustomReadTx(memory::MemoryReadTx);
    struct CustomWriteTx(memory::MemoryWriteTx);
    struct CustomReadTable(memory::MemoryReadTable);
    struct CustomWriteTable<'a>(memory::MemoryWriteTable<'a>);

    impl KvReadTableBackend for CustomReadTable {
        fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
            Ok(self.0.get(key))
        }
        fn len(&self) -> Result<u64> {
            Ok(self.0.len())
        }
        fn first(&self) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
            Ok(self.0.first())
        }
        fn last(&self) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
            Ok(self.0.last())
        }
        fn range(&self, bounds: KvKeyRange) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
            let start = match &bounds.start {
                Bound::Included(v) => Bound::Included(v.as_slice()),
                Bound::Excluded(v) => Bound::Excluded(v.as_slice()),
                Bound::Unbounded => Bound::Unbounded,
            };
            let end = match &bounds.end {
                Bound::Included(v) => Bound::Included(v.as_slice()),
                Bound::Excluded(v) => Bound::Excluded(v.as_slice()),
                Bound::Unbounded => Bound::Unbounded,
            };
            Ok(self.0.range((start, end)))
        }
    }

    impl KvReadTableBackend for CustomWriteTable<'_> {
        fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
            Ok(self.0.get(key))
        }
        fn len(&self) -> Result<u64> {
            Ok(self.0.len())
        }
        fn first(&self) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
            Ok(self.0.first())
        }
        fn last(&self) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
            Ok(self.0.last())
        }
        fn range(&self, bounds: KvKeyRange) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
            let start = match &bounds.start {
                Bound::Included(v) => Bound::Included(v.as_slice()),
                Bound::Excluded(v) => Bound::Excluded(v.as_slice()),
                Bound::Unbounded => Bound::Unbounded,
            };
            let end = match &bounds.end {
                Bound::Included(v) => Bound::Included(v.as_slice()),
                Bound::Excluded(v) => Bound::Excluded(v.as_slice()),
                Bound::Unbounded => Bound::Unbounded,
            };
            Ok(self.0.range((start, end)))
        }
    }

    impl KvWriteTableBackend for CustomWriteTable<'_> {
        fn insert(&mut self, key: &[u8], value: &[u8]) -> Result<Option<Vec<u8>>> {
            Ok(self.0.insert(key, value))
        }
        fn remove(&mut self, key: &[u8]) -> Result<Option<Vec<u8>>> {
            Ok(self.0.remove(key))
        }
    }

    impl KvReadTxBackend for CustomReadTx {
        fn open_table(
            &self,
            name: &str,
        ) -> std::result::Result<Box<dyn KvReadTableBackend + '_>, KvTableError> {
            Ok(Box::new(CustomReadTable(self.0.open_table(name)?)))
        }
        fn list_tables(&self) -> Result<Vec<String>> {
            Ok(self.0.list_tables())
        }
    }

    impl KvWriteTxBackend for CustomWriteTx {
        fn open_table(
            &self,
            name: &str,
        ) -> std::result::Result<Box<dyn KvWriteTableBackend + '_>, KvTableError> {
            Ok(Box::new(CustomWriteTable(self.0.open_table(name))))
        }
        fn list_tables(&self) -> Result<Vec<String>> {
            Ok(self.0.list_tables())
        }
        fn rename_table(&self, from: &str, to: &str) -> std::result::Result<(), KvTableError> {
            self.0.rename_table(from, to)
        }
        fn delete_table(&self, name: &str) -> std::result::Result<bool, KvTableError> {
            Ok(self.0.delete_table(name))
        }
        fn set_durability(&mut self, _durability: KvDurability) {}
        fn commit(self: Box<Self>) -> Result<()> {
            self.0.commit()
        }
    }

    impl KvBackend for CustomMemoryBackend {
        fn kind(&self) -> MetadataBackendKind {
            MetadataBackendKind::Custom("test-memory")
        }
        fn begin_read(&self) -> Result<Box<dyn KvReadTxBackend>> {
            Ok(Box::new(CustomReadTx(self.engine.begin_read())))
        }
        fn begin_write(&self) -> Result<Box<dyn KvWriteTxBackend>> {
            Ok(Box::new(CustomWriteTx(self.engine.begin_write()?)))
        }
    }

    fn exercise_metadata_store(mut store: MetadataStore) -> Result<()> {
        store.unlock(&[0x42; 32], false)?;

        // Write, commit, read back sealed values + range/last queries.
        {
            let tx = store.write()?;
            tx.put_sealed(Table::Settings, b"k1", &100u64)?;
            tx.put_sealed(Table::Settings, b"k2", &200u64)?;
            tx.put_sealed(Table::Settings, b"k3", &300u64)?;
            tx.commit()?;
        }

        // Snapshot isolation: hold a read tx while a writer updates and commits.
        let snapshot = store.read()?;
        assert_eq!(
            snapshot.get_sealed::<u64>(Table::Settings, b"k2")?,
            Some(200)
        );
        {
            let tx = store.write()?;
            tx.put_sealed(Table::Settings, b"k2", &999u64)?;
            tx.remove_raw(Table::Settings, b"k3")?;
            tx.commit()?;
        }
        // Snapshot still sees pre-commit values.
        assert_eq!(
            snapshot.get_sealed::<u64>(Table::Settings, b"k2")?,
            Some(200)
        );
        assert_eq!(
            snapshot.get_sealed::<u64>(Table::Settings, b"k3")?,
            Some(300)
        );
        drop(snapshot);

        // Fresh reader sees committed values.
        let latest = store.read()?;
        assert_eq!(latest.get_sealed::<u64>(Table::Settings, b"k2")?, Some(999));
        assert_eq!(latest.get_sealed::<u64>(Table::Settings, b"k3")?, None);
        let range = latest.range_raw(Table::Settings, b"k1", Some(b"k3"), 10)?;
        assert_eq!(range.len(), 2);
        assert_eq!(range[0].0, b"k1");
        assert_eq!(range[1].0, b"k2");
        let last = latest.last_raw(Table::Settings, b"k1", b"k2")?;
        assert_eq!(last.map(|(k, _)| k), Some(b"k2".to_vec()));
        drop(latest);

        // Uncommitted write aborts cleanly on drop.
        {
            let tx = store.write()?;
            tx.put_sealed(Table::Settings, b"k1", &777u64)?;
        }
        assert_eq!(
            store.read()?.get_sealed::<u64>(Table::Settings, b"k1")?,
            Some(100)
        );
        Ok(())
    }

    #[test]
    fn metadata_store_backend_parity_redb_memory_and_custom() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let redb_store = MetadataStore::create(dir.path().join("meta.redb"))?;
        assert_eq!(redb_store.backend_kind(), MetadataBackendKind::Redb);
        exercise_metadata_store(redb_store)?;

        let mem_store = MetadataStore::create_in_memory()?;
        assert_eq!(mem_store.backend_kind(), MetadataBackendKind::Memory);
        exercise_metadata_store(mem_store)?;

        let custom_store = MetadataStore::create_with_backend(CustomMemoryBackend {
            engine: memory::MemoryEngine::new(),
        })?;
        assert_eq!(
            custom_store.backend_kind(),
            MetadataBackendKind::Custom("test-memory")
        );
        exercise_metadata_store(custom_store)?;

        #[cfg(feature = "fjall-backend")]
        {
            let fjall_path = dir.path().join("meta.fjall");
            let fjall_store = MetadataStore::create_fjall(&fjall_path)?;
            assert_eq!(fjall_store.backend_kind(), MetadataBackendKind::Fjall);
            exercise_metadata_store(fjall_store)?;
            // Reopen persisted Fjall store and verify data survived close/reopen.
            let mut reopened = MetadataStore::open_fjall(&fjall_path)?;
            reopened.unlock(&[0x42; 32], false)?;
            assert_eq!(
                reopened.read()?.get_sealed::<u64>(Table::Settings, b"k1")?,
                Some(100)
            );
            assert_eq!(
                reopened.read()?.get_sealed::<u64>(Table::Settings, b"k2")?,
                Some(999)
            );
            assert_eq!(
                reopened.read()?.get_sealed::<u64>(Table::Settings, b"k3")?,
                None
            );
        }
        Ok(())
    }

    #[cfg(feature = "fjall-backend")]
    #[test]
    fn lossless_roundtrip_conversion_redb_to_fjall_and_back() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let redb_src = dir.path().join("src.redb");
        let fjall_mid = dir.path().join("mid.fjall");
        let redb_dst = dir.path().join("dst.redb");

        {
            let mut store = MetadataStore::create(&redb_src)?;
            store.unlock(&[0x77; 32], false)?;
            let tx = store.write()?;
            for i in 0u64..128 {
                tx.put_sealed(Table::Settings, &format!("item-{i:04}").into_bytes(), &i)?;
            }
            tx.commit()?;
        }

        // Convert redb -> fjall
        {
            let src = KvDatabase::open_redb(&redb_src)?;
            let dst = KvDatabase::create_fjall(&fjall_mid)?;
            let (tables, rows) = KvDatabase::copy_all(&src, &dst)?;
            assert!(tables >= Table::ALL.len());
            assert!(rows >= 128);
        }

        // Open converted fjall store and verify all sealed values decrypt cleanly
        {
            let mut store = MetadataStore::open_fjall(&fjall_mid)?;
            store.unlock(&[0x77; 32], false)?;
            let tx = store.read()?;
            for i in 0u64..128 {
                assert_eq!(
                    tx.get_sealed::<u64>(Table::Settings, &format!("item-{i:04}").into_bytes())?,
                    Some(i)
                );
            }
        }

        // Convert fjall -> redb (reversible rollback!)
        {
            let src = KvDatabase::open_fjall(&fjall_mid)?;
            let file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .open(&redb_dst)?;
            let dst = KvDatabase::create_redb_file(file)?;
            KvDatabase::copy_all(&src, &dst)?;
        }

        // Verify rolled-back redb store opens and decrypts identically
        {
            let mut store = MetadataStore::open(&redb_dst)?;
            store.unlock(&[0x77; 32], false)?;
            let tx = store.read()?;
            for i in 0u64..128 {
                assert_eq!(
                    tx.get_sealed::<u64>(Table::Settings, &format!("item-{i:04}").into_bytes())?,
                    Some(i)
                );
            }
        }
        Ok(())
    }

    #[cfg(feature = "fjall-backend")]
    #[test]
    fn vault_end_to_end_crud_batch_write_reopen_and_fsck_on_fjall() -> Result<()> {
        use crate::core::vault::Vault;
        let dir = tempfile::tempdir()?;
        let vault_dir = dir.path().join("fjall-vault");

        // Create a real Vault on redb, write files, convert to fjall, remove redb,
        // reopen Vault on fjall, batch-write more files, close, reopen, and fsck(true)!
        {
            let vault = Vault::create(&vault_dir, "test-passphrase")?;
            vault.write_file("hello.txt", b"hello from redb")?;
            vault.close()?;
        }

        // Convert metadata.redb -> metadata.fjall and move metadata.redb aside as backup.
        {
            let src = KvDatabase::open_redb(vault_dir.join("metadata.redb"))?;
            let dst = KvDatabase::create_fjall(vault_dir.join("metadata.fjall"))?;
            KvDatabase::copy_all(&src, &dst)?;
        }
        std::fs::rename(
            vault_dir.join("metadata.redb"),
            vault_dir.join("metadata.redb.bak"),
        )?;

        // Open Vault — auto-detects metadata.fjall/!
        {
            let vault = Vault::open(&vault_dir, "test-passphrase")?;
            assert_eq!(vault.read_file("hello.txt")?, b"hello from redb");
            let batch: Vec<(String, Vec<u8>)> = (0..32)
                .map(|i| {
                    (
                        format!("batch/file-{i:03}.bin"),
                        vec![(i as u8).wrapping_mul(7); 4096],
                    )
                })
                .collect();
            let refs: Vec<(&str, &[u8], crate::core::attributes::ContentType)> = batch
                .iter()
                .map(|(p, d)| {
                    (
                        p.as_str(),
                        d.as_slice(),
                        crate::core::attributes::ContentType::Given(
                            "application/octet-stream".into(),
                        ),
                    )
                })
                .collect();
            vault.write_files_published_batch(&refs)?;
            for (p, d) in &batch {
                assert_eq!(vault.read_file(p)?, *d);
            }
            vault.fsck(true)?;
            vault.close()?;
        }

        // Reopen again on Fjall to verify persistence after clean close.
        {
            let vault = Vault::open(&vault_dir, "test-passphrase")?;
            assert_eq!(vault.read_file("hello.txt")?, b"hello from redb");
            assert_eq!(
                vault.read_file("batch/file-031.bin")?,
                vec![(31u8).wrapping_mul(7); 4096]
            );
            vault.fsck(true)?;
            vault.close()?;
        }
        Ok(())
    }

    #[cfg(feature = "lmdb-backend")]
    #[test]
    fn vault_end_to_end_crud_batch_write_reopen_and_fsck_on_lmdb() -> Result<()> {
        use crate::core::vault::Vault;
        let dir = tempfile::tempdir()?;
        let vault_dir = dir.path().join("lmdb-vault");

        {
            let vault = Vault::create(&vault_dir, "test-passphrase")?;
            vault.write_file("hello.txt", b"hello from redb")?;
            vault.close()?;
        }

        {
            let src = KvDatabase::open_redb(vault_dir.join("metadata.redb"))?;
            let dst = KvDatabase::create_lmdb(vault_dir.join("metadata.lmdb"))?;
            KvDatabase::copy_all(&src, &dst)?;
        }
        std::fs::rename(
            vault_dir.join("metadata.redb"),
            vault_dir.join("metadata.redb.bak"),
        )?;

        {
            let vault = Vault::open(&vault_dir, "test-passphrase")?;
            assert_eq!(vault.read_file("hello.txt")?, b"hello from redb");
            let batch: Vec<(String, Vec<u8>)> = (0..32)
                .map(|i| {
                    (
                        format!("batch/file-{i:03}.bin"),
                        vec![(i as u8).wrapping_mul(11); 4096],
                    )
                })
                .collect();
            let refs: Vec<(&str, &[u8], crate::core::attributes::ContentType)> = batch
                .iter()
                .map(|(p, d)| {
                    (
                        p.as_str(),
                        d.as_slice(),
                        crate::core::attributes::ContentType::Given(
                            "application/octet-stream".into(),
                        ),
                    )
                })
                .collect();
            vault.write_files_published_batch(&refs)?;
            for (p, d) in &batch {
                assert_eq!(vault.read_file(p)?, *d);
            }
            vault.fsck(true)?;
            vault.close()?;
        }

        {
            let vault = Vault::open(&vault_dir, "test-passphrase")?;
            assert_eq!(vault.read_file("hello.txt")?, b"hello from redb");
            assert_eq!(
                vault.read_file("batch/file-031.bin")?,
                vec![(31u8).wrapping_mul(11); 4096]
            );
            vault.fsck(true)?;
            vault.close()?;
        }
        Ok(())
    }
}
