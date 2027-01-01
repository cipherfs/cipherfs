//! Device-local unit bookkeeping, private write buffers and on-demand sources.

use super::kv::{KvBytes, KvDatabase, KvReadTable, KvReadTx, KvTableError, KvWriteTx, TableDef};
use super::metadata_store::{MetadataStore, WriteTx, db_error};
use super::{
    schema,
    unit_index::{self, UnitRow},
};
use crate::core::wire::WireValue;
use crate::core::work_metrics::{Counter::RedbCommitDuration, timed};
use crate::core::{Error, Result};
use prost::Message;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};

/// Reference counts table definition
pub(in crate::core) const REF_COUNTS_TABLE: TableDef<'static> = TableDef::new("unit_index");
pub(in crate::core) const PROTECT_COUNTS_TABLE: TableDef<'static> = TableDef::new("protect_count");
pub(in crate::core) const RETIRED_UNITS_TABLE: TableDef<'static> = TableDef::new("retired_units");
pub(in crate::core) const CACHE_DISCARD_TABLE: TableDef<'static> = TableDef::new("cache_discard");
pub(in crate::core) const SETTINGS_TABLE: TableDef<'static> = TableDef::new("settings");
const CONTENT_TABLES: [TableDef<'static>; 6] = [
    REF_COUNTS_TABLE,
    PROTECT_COUNTS_TABLE,
    RETIRED_UNITS_TABLE,
    CACHE_DISCARD_TABLE,
    super::reference_repair::COUNTS_TABLE,
    super::reference_repair::PROTECTION_TABLE,
];

pub(in crate::core) fn checkpoint_baseline_tables() -> Vec<TableDef<'static>> {
    use super::metadata_store::Table;
    let mut tables: Vec<_> = Table::ALL
        .into_iter()
        .filter(|table| {
            !matches!(
                table,
                Table::CompactionJournal
                    | Table::OpenStagingPacks
                    | Table::OpenStagingUnits
                    | Table::StoreReclaimers
                    | Table::AuditOutbox
                    | Table::AuditCursor
                    | Table::AuditCache
            )
        })
        .map(Table::definition)
        .collect();
    for table in CONTENT_TABLES {
        if !tables.iter().any(|old| old.name() == table.name()) {
            tables.push(table);
        }
    }
    tables
}
const CACHE_DISCARD_PAGE_ENTRY_COUNT: usize = 512;
// Public scheduling hint only; it cannot authorize address or body removal.
const CACHE_DISCARD_CURSOR_KEY: &[u8] = b"cache-discard-after-hash/v1";
const MISSING_RECONCILE_CURSOR_KEY: &[u8] = b"missing-reconcile-after-hash/v1";

mod discard;
mod staged_ciphertext;

#[cfg(all(test, feature = "work-metrics"))]
mod bounded_open_tests;
#[cfg(all(test, feature = "work-metrics"))]
pub(in crate::core) mod discard_tests;

#[derive(Default)]
pub(in crate::core) struct CacheDiscardReport {
    pub(in crate::core) completed_count: u64,
    pub(in crate::core) reclaimed_bytes: u64,
}

/// Initialize content indices only in a genuinely new local database.
pub(super) fn initialize_tables(transaction: &KvWriteTx) -> Result<()> {
    for definition in CONTENT_TABLES {
        transaction
            .open_table(definition)
            .map_err(|error| Error::database(error.to_string()))?;
    }
    Ok(())
}

/// Opening a local database must never initialize missing content indices.
pub(super) fn require_tables(transaction: &KvReadTx) -> Result<()> {
    for definition in CONTENT_TABLES {
        transaction
            .open_table(definition)
            .map_err(|error| match error {
                KvTableError::TableDoesNotExist(_) => {
                    Error::Corrupted("Required local content table is missing".into())
                }
                other => Error::database(other.to_string()),
            })?;
    }
    Ok(())
}
const SOURCE_MAX_SIZE_BYTES: usize = 32 * 1024 * 1024;

/// How a source says one unit's bytes are encrypted. The same unit may have
/// several ciphertexts, one per scheme, key epoch and subtree, so a source
/// that knows which one it sends states it and the receiver opens the bytes
/// under exactly that. `None` leaves the receiver to find it by opening.
pub type StatedEncryption = Option<crate::core::index::UnitEncryption>;

/// A reader's check of one candidate copy of a unit: the encryption the copy
/// states, if any, and its bytes. It returns the encryption the copy opened
/// under, or an error to move on to the next candidate. Only a holder of the
/// unit's keys can check a copy, so the check comes from the keyed layer.
pub type UnitCheck<'a> = dyn FnMut(StatedEncryption, &[u8]) -> Result<StatedEncryption> + 'a;

/// A peer or collection of peers able to supply an addressed ciphertext unit.
///
/// Implementations return `None` when no reachable peer has the object. CAS
/// verifies the hash before caching; the file reader verifies its AEAD envelope.
pub trait CiphertextSource: Send + Sync {
    /// Stable non-secret identity for replacing a source across reconnections.
    /// This method must perform no I/O; `None` leaves identity to the Arc instance.
    fn source_id(&self) -> Option<String> {
        None
    }

    /// Whether this source can never serve again, such as a closed peer
    /// connection. Closed sources are dropped before the next fetch instead of
    /// accumulating across failed exchanges. This method must perform no I/O.
    fn is_closed(&self) -> bool {
        false
    }

    /// Fetch one complete ciphertext object without changing remote content.
    fn fetch_ciphertext(&self, hash_bytes: &[u8]) -> Result<Option<Vec<u8>>>;

    /// Fetch one unit with how its bytes are encrypted, when the source knows.
    fn fetch_unit(&self, hash: &[u8; 32]) -> Result<Option<(StatedEncryption, Vec<u8>)>> {
        Ok(self.fetch_ciphertext(hash)?.map(|data| (None, data)))
    }

    /// Fetch one unit whose copy `check` accepts, returning the encryption
    /// `check` reports. A source holding several copies offers each in turn
    /// and moves on when `check` refuses one; the default offers the single
    /// copy [`Self::fetch_unit`] returns.
    fn fetch_unit_checked(
        &self,
        hash: &[u8; 32],
        check: &mut UnitCheck<'_>,
    ) -> Result<Option<(StatedEncryption, Vec<u8>)>> {
        match self.fetch_unit(hash)? {
            Some((stated, data)) => {
                let encryption = check(stated, &data)?;
                Ok(Some((encryption, data)))
            }
            None => Ok(None),
        }
    }

    /// Fetch the exact original from the named confirmed store, when supported.
    /// The callback must not acquire the vault lock.
    fn fetch_store_original(
        &self,
        _store: crate::core::StoreId,
        _reference: crate::core::index::SegmentRef,
    ) -> Result<Option<Vec<u8>>> {
        Ok(None)
    }

    /// Whether this source reads `store` and the store answers that it holds
    /// no pack `hash` is located in (`FORMAT.md` §5.4). `false` covers every
    /// other answer: another store, an unreachable one, a damaged copy.
    fn confirms_absent(&self, _store: crate::core::StoreId, _hash: &[u8; 32]) -> bool {
        false
    }

    /// Start fetching these units in the background when the source can,
    /// without waiting or returning anything; a later fetch reads them.
    fn hint_units(&self, _hashes: &[[u8; 32]]) {}

    /// Fetch several units in as few round trips as the source allows.
    /// Best effort: returns the units it found; absent or failing units are
    /// left out, and a later single fetch reports their error.
    fn fetch_units(&self, hashes: &[[u8; 32]]) -> Result<Vec<([u8; 32], Vec<u8>)>> {
        let mut found = Vec::new();
        for hash in hashes {
            if let Ok(Some((_, data))) = self.fetch_unit(hash) {
                found.push((*hash, data));
            }
        }
        Ok(found)
    }

    /// Deliver units one at a time, releasing their bodies after `accept` returns.
    /// The borrowed bytes need only remain valid during that call. Implementations
    /// must not accumulate a batch of bodies; the default holds just one unit.
    /// Missing or invalid units are best effort, while sink failures stop the read.
    fn fetch_units_to(
        &self,
        hashes: &[[u8; 32]],
        accept: &mut dyn FnMut([u8; 32], StatedEncryption, &[u8]) -> Result<()>,
    ) -> Result<()> {
        for hash in hashes {
            if let Ok(Some((encryption, data))) = self.fetch_unit(hash) {
                accept(*hash, encryption, &data)?;
            }
        }
        Ok(())
    }
}

#[derive(Default)]
pub(in crate::core) struct CacheEviction {
    pub report: EvictionReport,
    pub removed: Vec<([u8; 32], u32)>,
}

/// Device-local ciphertext addressed through staging metadata and shared locators.
pub(in crate::core) trait LocatedCiphertext: Send + Sync {
    /// Offer each locally held copy of `hash` to `check` in turn, with the
    /// encryption its location states, and return the first it accepts.
    fn read(
        &self,
        hash: &[u8],
        include_staging: bool,
        record_access: bool,
        check: &mut UnitCheck<'_>,
    ) -> Result<Option<(StatedEncryption, Vec<u8>)>>;
    fn read_pinned(&self, hash: &[u8; 32]) -> Result<Option<Vec<u8>>>;
    /// Whether `read(hash, true, false)` would find the unit, from location
    /// records and file lengths, without reading or verifying its bytes.
    fn holds(&self, hash: &[u8]) -> Result<bool>;
    /// The stores that must each confirm the absence of `hash` before a read
    /// reports it as expired (`FORMAT.md` §5.4). `None` when it cannot be
    /// reported so: the index does not expire it, a local copy is not
    /// confirmed absent, or this device knows no store.
    fn stores_to_confirm(&self, _hash: &[u8; 32]) -> Result<Option<Vec<crate::core::StoreId>>> {
        Ok(None)
    }
    fn evict(
        &self,
        budget_bytes: u64,
        protected: &std::collections::HashSet<[u8; 32]>,
    ) -> Result<CacheEviction>;
    fn allocated_cache_bytes(&self) -> Result<u64>;
    fn store_pack(&self, locator: &crate::core::index::PackLocator, data: &[u8]) -> Result<()>;
    fn promote_received(&self, locator: &crate::core::index::PackLocator) -> Result<()>;
    fn recover_received(&self) -> Result<()>;
    /// Keep fetched bytes verified as `encryption`: in a cache range of a pack
    /// using that encryption, or staged until such a locator arrives.
    fn store_fetched(
        &self,
        hash: &[u8],
        encryption: crate::core::index::UnitEncryption,
        data: &[u8],
    ) -> Result<bool>;
    fn release_unit(
        &self,
        hash: &[u8; 32],
        is_live: &dyn Fn(&[u8; 32]) -> Result<bool>,
    ) -> Result<u64>;
    fn remove_mirrored_pack(&self, locator: &crate::core::index::PackLocator) -> Result<()>;
    fn cached_pack_for_transfer(
        &self,
        locator: &crate::core::index::PackLocator,
    ) -> Result<Option<Vec<u8>>>;
    #[cfg(test)]
    fn remove_received_for_test(&self, hash: &[u8; 32]) -> Result<Option<Vec<u8>>>;
}

/// Checks that bytes are a ciphertext of a named unit. A unit is named by its
/// plaintext, so only a holder of its keys can check fetched bytes.
pub trait UnitVerifier: Send + Sync {
    /// Accept the bytes only when they decrypt to the named unit: under exactly
    /// the stated encryption, or under any held one when none is stated.
    /// Returns the encryption the bytes opened under; a standalone store's
    /// objects have none.
    fn verify(
        &self,
        unit: &[u8; 32],
        stated: StatedEncryption,
        ciphertext: &[u8],
    ) -> Result<StatedEncryption>;
}

/// A standalone store names each object by the BLAKE3 of its own bytes.
struct ObjectNames;

impl UnitVerifier for ObjectNames {
    fn verify(
        &self,
        unit: &[u8; 32],
        _stated: StatedEncryption,
        ciphertext: &[u8],
    ) -> Result<StatedEncryption> {
        if blake3::hash(ciphertext).as_bytes() != unit {
            return Err(Error::Corrupted("CAS object hash mismatch".into()));
        }
        Ok(None)
    }
}

struct CasState {
    /// Checks fetched units before they are kept or returned.
    verifier: Arc<dyn UnitVerifier>,
    sources: Vec<Arc<dyn CiphertextSource>>,
    located: Option<Arc<dyn LocatedCiphertext>>,
    /// Process-local access recency, reset on reopen.
    touched: std::collections::HashMap<[u8; 32], u64>,
    /// Unpublished writes protect ciphertext independently of durable references.
    staged: std::collections::BTreeMap<[u8; 32], u32>,
    temporary: staged_ciphertext::StagedCiphertext,
    /// Private handle ciphertext held by runtime pins after an internal seal.
    private_units: std::collections::HashSet<[u8; 32]>,
}

fn remove_staging_pin(state: &mut CasState, hash: &[u8; 32]) -> Result<()> {
    let count = state
        .staged
        .get_mut(hash)
        .ok_or_else(|| Error::Corrupted("Missing staging reference".into()))?;
    if *count == 1 {
        state.staged.remove(hash);
        if !state.private_units.contains(hash) {
            state.temporary.remove(hash)?;
        }
    } else {
        *count -= 1;
    }
    Ok(())
}

/// Release markers are empty; validate before any owner or count mutation.
fn validate_release_markers<'a>(
    transaction: impl Into<super::metadata_store::NativeWrite<'a>>,
    hash: &[u8],
) -> Result<()> {
    let transaction = transaction.into();
    for definition in [RETIRED_UNITS_TABLE, CACHE_DISCARD_TABLE] {
        let table = transaction
            .open_table(definition)
            .map_err(|e| Error::database(e.to_string()))?;
        let row = table
            .get(hash)
            .inspect(|row| crate::core::work_metrics::cas_point(row.is_some()))
            .map_err(|e| Error::database(e.to_string()))?;
        if row.is_some_and(|row| !row.value().is_empty()) {
            return Err(Error::Corrupted("Invalid unit release marker".into()));
        }
    }
    Ok(())
}

/// Apply local owner deltas in the coordinated metadata writer, validating all counts first.
pub(super) fn adjust_reference_counts(
    tx: &WriteTx<'_>,
    delta: &BTreeMap<[u8; 32], i64>,
) -> Result<()> {
    let transaction = tx.coordinated_transaction()?;
    let mut table = transaction
        .open_table(REF_COUNTS_TABLE)
        .map_err(|e| Error::database(e.to_string()))?;
    let mut protection = transaction
        .open_table(PROTECT_COUNTS_TABLE)
        .map_err(|e| Error::database(e.to_string()))?;
    let mut updates = Vec::new();
    for (hash, change) in delta {
        if *change == 0 {
            continue;
        }
        validate_release_markers(transaction, hash)?;
        let current = table
            .get(hash.as_slice())
            .inspect(|row| crate::core::work_metrics::cas_point(row.is_some()))
            .map_err(|e| Error::database(e.to_string()))?
            .map(|row| UnitRow::decode_wire(row.value()).map(|row| row.reference_count))
            .transpose()?
            .unwrap_or(0);
        let next = i64::from(current)
            .checked_add(*change)
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(|| {
                Error::Corrupted("Content reference count overflow or underflow".into())
            })?;
        let protected = protection
            .get(hash.as_slice())
            .inspect(|row| crate::core::work_metrics::cas_point(row.is_some()))
            .map_err(|e| Error::database(e.to_string()))?
            .map(|row| ProtectionCount::decode_wire(row.value()).map(|v| v.0))
            .transpose()?
            .unwrap_or(0);
        let next_protected = i64::from(protected)
            .checked_add(*change)
            .and_then(|n| u32::try_from(n).ok())
            .filter(|n| *n <= next)
            .ok_or_else(|| Error::Corrupted("Invalid local protection count delta".into()))?;
        updates.push((*hash, next, next_protected));
    }
    let mut fences = transaction
        .open_table(RETIRED_UNITS_TABLE)
        .map_err(|e| Error::database(e.to_string()))?;
    let mut discarded = transaction
        .open_table(CACHE_DISCARD_TABLE)
        .map_err(|e| Error::database(e.to_string()))?;
    for (hash, count, protected) in updates {
        if count == 0 {
            fences
                .insert(hash.as_slice(), &[][..])
                .map_err(|e| Error::database(e.to_string()))?;
            unit_index::write_count_native(transaction, &mut table, hash.as_slice(), 0)?;
            discarded
                .insert(hash.as_slice(), &[][..])
                .map_err(|e| Error::database(e.to_string()))?;
        } else {
            discarded
                .remove(hash.as_slice())
                .map_err(|e| Error::database(e.to_string()))?;
            fences
                .remove(hash.as_slice())
                .map_err(|e| Error::database(e.to_string()))?;
            unit_index::write_count_native(transaction, &mut table, hash.as_slice(), count)?;
        }
        if protected == 0 {
            protection
                .remove(hash.as_slice())
                .map_err(|e| Error::database(e.to_string()))?;
        } else {
            protection
                .insert(
                    hash.as_slice(),
                    ProtectionCount(protected).encode_wire()?.as_slice(),
                )
                .map_err(|e| Error::database(e.to_string()))?;
        }
    }
    Ok(())
}

/// Check a complete frozen occurrence group before the private reset can release anything.
pub(super) fn validate_reference_reset_group(
    tx: &WriteTx<'_>,
    hash: &[u8; 32],
    shared: u64,
    local: u64,
) -> Result<()> {
    let native = tx.coordinated_transaction()?;
    validate_release_markers(native, hash)?;
    let total = shared
        .checked_add(local)
        .and_then(|n| u32::try_from(n).ok())
        .ok_or_else(|| Error::Corrupted("Reference reset group count overflow".into()))?;
    let counts = native.open_table(REF_COUNTS_TABLE).map_err(db_error)?;
    let protection = native.open_table(PROTECT_COUNTS_TABLE).map_err(db_error)?;
    let current = counts
        .get(hash.as_slice())
        .inspect(|row| crate::core::work_metrics::cas_point(row.is_some()))
        .map_err(db_error)?
        .map(|v| UnitRow::decode_wire(v.value()).map(|row| row.reference_count))
        .transpose()?
        .unwrap_or(0);
    let protected = protection
        .get(hash.as_slice())
        .inspect(|row| crate::core::work_metrics::cas_point(row.is_some()))
        .map_err(db_error)?
        .map(|v| ProtectionCount::decode_wire(v.value()).map(|v| v.0))
        .transpose()?
        .unwrap_or(0);
    if current != total || u64::from(protected) != local {
        return Err(Error::Corrupted(
            "Reference reset counts disagree with complete occurrences".into(),
        ));
    }
    Ok(())
}

/// Validate shared deltas without changing local-only protection ownership.
pub(super) fn prepare_shared_reference_counts(
    tx: &WriteTx<'_>,
    delta: &BTreeMap<[u8; 32], i64>,
) -> Result<Vec<([u8; 32], u32)>> {
    let transaction = tx.coordinated_transaction()?;
    let counts = transaction
        .open_table(REF_COUNTS_TABLE)
        .map_err(|e| Error::database(e.to_string()))?;
    let protection = transaction
        .open_table(PROTECT_COUNTS_TABLE)
        .map_err(|e| Error::database(e.to_string()))?;
    let mut updates = Vec::new();
    for (hash, change) in delta {
        if *change == 0 {
            continue;
        }
        validate_release_markers(transaction, hash)?;
        let current = counts
            .get(hash.as_slice())
            .inspect(|row| crate::core::work_metrics::cas_point(row.is_some()))
            .map_err(|e| Error::database(e.to_string()))?
            .map(|row| UnitRow::decode_wire(row.value()).map(|row| row.reference_count))
            .transpose()?
            .unwrap_or(0);
        let next = i64::from(current)
            .checked_add(*change)
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(|| {
                Error::Corrupted("Shared reference count overflow or underflow".into())
            })?;
        let protected = protection
            .get(hash.as_slice())
            .inspect(|row| crate::core::work_metrics::cas_point(row.is_some()))
            .map_err(|e| Error::database(e.to_string()))?
            .map(|row| ProtectionCount::decode_wire(row.value()).map(|v| v.0))
            .transpose()?
            .unwrap_or(0);
        if protected > current || protected > next {
            return Err(Error::Corrupted(
                "Shared delta violates local protection".into(),
            ));
        }
        updates.push((*hash, next));
    }
    Ok(updates)
}

pub(super) fn apply_shared_reference_counts(
    tx: &WriteTx<'_>,
    updates: Vec<([u8; 32], u32)>,
) -> Result<()> {
    let transaction = tx.coordinated_transaction()?;
    let mut counts = transaction
        .open_table(REF_COUNTS_TABLE)
        .map_err(|e| Error::database(e.to_string()))?;
    let mut fences = transaction
        .open_table(RETIRED_UNITS_TABLE)
        .map_err(|e| Error::database(e.to_string()))?;
    let mut discarded = transaction
        .open_table(CACHE_DISCARD_TABLE)
        .map_err(|e| Error::database(e.to_string()))?;
    for (hash, next) in updates {
        if next == 0 {
            fences
                .insert(hash.as_slice(), &[][..])
                .map_err(|e| Error::database(e.to_string()))?;
            unit_index::write_count_native(transaction, &mut counts, hash.as_slice(), 0)?;
            discarded
                .insert(hash.as_slice(), &[][..])
                .map_err(|e| Error::database(e.to_string()))?;
        } else {
            discarded
                .remove(hash.as_slice())
                .map_err(|e| Error::database(e.to_string()))?;
            fences
                .remove(hash.as_slice())
                .map_err(|e| Error::database(e.to_string()))?;
            unit_index::write_count_native(transaction, &mut counts, hash.as_slice(), next)?;
        }
    }
    Ok(())
}

/// Outcome of evicting cached ciphertext.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct EvictionReport {
    /// Units whose local ciphertext was removed.
    pub evicted_units: u64,
    /// Ciphertext bytes removed.
    pub evicted_bytes: u64,
    /// Ciphertext bytes still cached afterwards.
    pub cached_bytes: u64,
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or_default()
}

fn touch(state: &mut CasState, hash: &[u8]) {
    if let Ok(hash) = <[u8; 32]>::try_from(hash) {
        state.touched.insert(hash, now_ms());
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ProtectionCount(u32);

impl WireValue for ProtectionCount {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        Ok(
            crate::core::wire::metadata_generated::LocalProtectionCount {
                local_only_count: self.0,
            }
            .encode_to_vec(),
        )
    }

    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        let row = crate::core::wire::decode_message::<
            crate::core::wire::metadata_generated::LocalProtectionCount,
        >(bytes)?;
        if row.local_only_count == 0 {
            return Err(Error::Corrupted("Zero persistent protection row".into()));
        }
        Ok(Self(row.local_only_count))
    }
}

pub(in crate::core) fn read_protection_count<'a>(
    tx: impl Into<super::metadata_store::NativeRead<'a>>,
    hash: &[u8],
) -> Result<u32> {
    let table = tx
        .into()
        .open_table(PROTECT_COUNTS_TABLE)
        .map_err(db_error)?;
    Ok(table
        .get(hash)
        .inspect(|row| crate::core::work_metrics::cas_point(row.is_some()))
        .map_err(db_error)?
        .map(|row| ProtectionCount::decode_wire(row.value()).map(|v| v.0))
        .transpose()?
        .unwrap_or(0))
}

/// Durable occurrences of `hash` in one metadata snapshot.
pub(in crate::core) fn read_reference_count<'a>(
    tx: impl Into<super::metadata_store::NativeRead<'a>>,
    hash: &[u8],
) -> Result<u32> {
    validate_hash(hash)?;
    let table = tx.into().open_table(REF_COUNTS_TABLE).map_err(db_error)?;
    ContentAddressedStorage::reference_count_in(&table, hash)
}

/// Totals of durable occurrences and local protections in one metadata snapshot.
pub(in crate::core) fn read_reference_totals<'a>(
    tx: impl Into<super::metadata_store::NativeRead<'a>>,
) -> Result<(u64, u64)> {
    let tx = tx.into();
    let mut totals = [0u64; 2];
    for (index, definition) in [REF_COUNTS_TABLE, PROTECT_COUNTS_TABLE]
        .into_iter()
        .enumerate()
    {
        let table = tx
            .open_table(definition)
            .map_err(|error| Error::database(error.to_string()))?;
        for row in table
            .iter()
            .map_err(|error| Error::database(error.to_string()))?
        {
            let (hash, value) = row.map_err(|error| Error::database(error.to_string()))?;
            crate::core::work_metrics::record(crate::core::work_metrics::Counter::CasScanRow, 1);
            validate_hash(hash.value())?;
            let count = if index == 0 {
                UnitRow::decode_wire(value.value())?.reference_count
            } else {
                ProtectionCount::decode_wire(value.value())?.0
            };
            totals[index] = totals[index]
                .checked_add(u64::from(count))
                .ok_or_else(|| Error::Corrupted("Content reference total overflow".into()))?;
        }
    }
    Ok((totals[0], totals[1]))
}

/// Ciphertext unit references and access across a device’s storage.
pub struct ContentAddressedStorage {
    staging: PathBuf,
    standalone: bool,

    /// The same database and mutation coordinator as the vault metadata owner.
    db: Arc<KvDatabase>,
    mutation: Arc<Mutex<()>>,

    /// Serializes local publication, physical reclamation and pack operations.
    state: Mutex<CasState>,
    /// Runtime references remain observable if physical cache state is poisoned.
    runtime_pins: Mutex<BTreeMap<[u8; 32], u32>>,

    #[cfg(test)]
    content_bytes_read: std::sync::atomic::AtomicU64,
}

impl ContentAddressedStorage {
    /// Create new CAS storage
    pub fn create(root: impl AsRef<std::path::Path>) -> Result<Self> {
        let root = root.as_ref().to_path_buf();

        std::fs::create_dir_all(&root).map_err(Error::Io)?;
        // Acquire a genuinely new file; redb's path-based create can reopen old databases.
        let db_path = root.join("metadata.redb");
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&db_path)
            .map_err(|error| {
                if error.kind() == std::io::ErrorKind::AlreadyExists {
                    Error::AlreadyExists("CAS database already exists".into())
                } else {
                    Error::Io(error)
                }
            })?;
        let db =
            Arc::new(KvDatabase::create_redb_file(file).map_err(|e| {
                Error::database(format!("Failed to create content database: {}", e))
            })?);

        // Initialize the table
        let write_txn = db
            .begin_write()
            .inspect(|_| {
                crate::core::work_metrics::record(
                    crate::core::work_metrics::Counter::CasWriteTransaction,
                    1,
                )
            })
            .map_err(|e| Error::database(format!("Failed to begin write: {}", e)))?;
        initialize_tables(&write_txn)?;
        schema::initialize(&write_txn, SETTINGS_TABLE, schema::CURRENT_SCHEMA)?;
        timed(RedbCommitDuration, || write_txn.commit())
            .inspect(|_| {
                crate::core::work_metrics::record(crate::core::work_metrics::Counter::CasCommit, 1)
            })
            .map_err(|e| Error::database(format!("Failed to commit: {}", e)))?;
        Self::from_database(root, db, Arc::default(), true)
    }

    /// Open existing CAS storage
    pub fn open(root: impl AsRef<std::path::Path>) -> Result<Self> {
        let root = root.as_ref().to_path_buf();
        let db_path = root.join("metadata.redb");
        let db = Arc::new(
            KvDatabase::open_redb(&db_path)
                .map_err(|e| Error::database(format!("Failed to open content database: {}", e)))?,
        );

        schema::require(&db, SETTINGS_TABLE, schema::CURRENT_SCHEMA)?;
        Self::from_database(root, db, Arc::default(), true)
    }

    pub(in crate::core) fn create_shared(
        root: impl AsRef<std::path::Path>,
        store: &MetadataStore,
    ) -> Result<Self> {
        Self::open_shared(root, store)
    }

    pub(in crate::core) fn open_shared(
        root: impl AsRef<std::path::Path>,
        store: &MetadataStore,
    ) -> Result<Self> {
        Self::from_database(
            root.as_ref().to_path_buf(),
            store.db.clone(),
            store.mutation.clone(),
            false,
        )
    }

    #[cfg(test)]
    pub(in crate::core) fn unlocated_fixture(
        root: impl AsRef<std::path::Path>,
        store: &MetadataStore,
    ) -> Result<Self> {
        Self::from_database(
            root.as_ref().to_path_buf(),
            store.db.clone(),
            store.mutation.clone(),
            true,
        )
    }

    fn from_database(
        root: PathBuf,
        db: Arc<KvDatabase>,
        mutation: Arc<Mutex<()>>,
        standalone: bool,
    ) -> Result<Self> {
        let transaction = db
            .begin_read()
            .inspect(|_| {
                crate::core::work_metrics::record(
                    crate::core::work_metrics::Counter::CasReadTransaction,
                    1,
                )
            })
            .map_err(|error| Error::database(error.to_string()))?;
        require_tables(&transaction)?;
        drop(transaction);
        Ok(Self {
            staging: root.join("staging"),
            standalone,
            db,
            mutation,
            runtime_pins: Mutex::new(BTreeMap::new()),
            state: Mutex::new(CasState {
                verifier: Arc::new(ObjectNames),
                sources: Vec::new(),
                located: None,
                touched: std::collections::HashMap::new(),
                staged: std::collections::BTreeMap::new(),
                temporary: Default::default(),
                private_units: Default::default(),
            }),
            #[cfg(test)]
            content_bytes_read: std::sync::atomic::AtomicU64::new(0),
        })
    }

    fn state(&self) -> Result<MutexGuard<'_, CasState>> {
        self.state
            .lock()
            .map_err(|_| Error::Locked("Failed to acquire CAS lock".into()))
    }

    // Enter before CasState whenever an operation may begin a database write.
    // Metadata writers use the same coordinator before acquiring redb's writer.
    fn mutation(&self) -> Result<MutexGuard<'_, ()>> {
        let guard = self.runtime_mutation()?;
        if self.checkpoint_fenced()? {
            return Err(Error::Locked(
                "Checkpoint materialization is in progress; resume or abort its shadow".into(),
            ));
        }
        Ok(guard)
    }

    fn checkpoint_fenced(&self) -> Result<bool> {
        let read = self
            .db
            .begin_read()
            .inspect(|_| {
                crate::core::work_metrics::record(
                    crate::core::work_metrics::Counter::CasReadTransaction,
                    1,
                )
            })
            .map_err(db_error)?;
        match super::checkpoint_fence::require_unfenced(&read) {
            Ok(()) => Ok(false),
            Err(Error::Locked(_)) => Ok(true),
            Err(error) => Err(error),
        }
    }

    fn runtime_mutation(&self) -> Result<MutexGuard<'_, ()>> {
        self.mutation
            .lock()
            .map_err(|_| Error::Locked("Local database mutation lock poisoned".into()))
    }

    /// Called under the owning metadata coordinator before committing a fence.
    pub(in crate::core) fn checkpoint_fence_barrier(&self, tx: &WriteTx<'_>) -> Result<()> {
        tx.content_transaction(&self.db)?;
        let state = self.state()?;
        if !state.staged.is_empty() || !state.private_units.is_empty() {
            return Err(Error::Locked(
                "Uncommitted staged ciphertext must finish before checkpoint materialization"
                    .into(),
            ));
        }
        Ok(())
    }

    /// Replace all sources with one source, or clear them with `None`.
    pub fn set_content_source(&self, source: Option<Arc<dyn CiphertextSource>>) -> Result<()> {
        self.state()?.sources = source.into_iter().collect();
        Ok(())
    }

    /// Add an available source, preserving previously registered peer sources.
    pub fn add_content_source(&self, source: Arc<dyn CiphertextSource>) -> Result<()> {
        let source_id = source.source_id();
        let mut state = self.state()?;
        if let Some(existing) = state.sources.iter_mut().find(|existing| {
            Arc::ptr_eq(existing, &source)
                || source_id
                    .as_ref()
                    .is_some_and(|identity| existing.source_id().as_ref() == Some(identity))
        }) {
            *existing = source;
        } else {
            state.sources.push(source);
        }
        Ok(())
    }

    /// Remove a specific runtime registration by identity.
    #[cfg(feature = "sync")]
    pub(in crate::core) fn remove_content_source(
        &self,
        source: &Arc<dyn CiphertextSource>,
    ) -> Result<()> {
        self.state()?
            .sources
            .retain(|entry| !Arc::ptr_eq(entry, source));
        Ok(())
    }

    /// Check fetched units with the keys of an unlocked vault.
    pub(in crate::core) fn set_unit_verifier(&self, verifier: Arc<dyn UnitVerifier>) -> Result<()> {
        self.state()?.verifier = verifier;
        Ok(())
    }

    /// Check `ciphertext` with the unit keys held now, as fetched units are,
    /// and return the encryption it opened under.
    pub(in crate::core) fn verify_unit(
        &self,
        unit: &[u8; 32],
        stated: StatedEncryption,
        ciphertext: &[u8],
    ) -> Result<StatedEncryption> {
        let verifier = self.state()?.verifier.clone();
        verifier.verify(unit, stated, ciphertext)
    }

    /// Drop the keys of a locked vault; fetched units are refused until unlock.
    pub(in crate::core) fn clear_unit_verifier(&self) {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .verifier = Arc::new(Refused);
    }

    pub(in crate::core) fn set_located_reader(
        &self,
        source: Arc<dyn LocatedCiphertext>,
    ) -> Result<()> {
        self.state()?.located = Some(source);
        Ok(())
    }

    pub(in crate::core) fn clear_located_reader(&self) {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .located = None;
    }

    /// Check local availability without consulting a remote source.
    pub fn has_cached_chunk(&self, hash: &[u8]) -> Result<bool> {
        validate_hash(hash)?;
        let state = self.state()?;
        if !self.standalone && self.retired_unit_blocks_fetch(hash)? {
            return Ok(false);
        }
        if let Some(reader) = &state.located {
            return reader.holds(hash);
        }
        Ok(self.standalone && self.standalone_unit_path(hash).is_file())
    }

    /// Acquire the fallible CAS lock before committing a metadata transition.
    /// Durable fences change inside that transaction; preserve the precommit
    /// lock barrier so a poisoned cache cannot turn success into failed cleanup.
    pub(in crate::core) fn allow_live_units_after_commit(
        &self,
        _live: &std::collections::HashSet<[u8; 32]>,
        commit: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        let _state = self.state()?;
        commit()
    }

    /// A released shared owner cannot refill the cache through a stale source.
    /// A live captured reader, or a newly acquired standalone CAS owner, can.
    fn retired_unit_blocks_fetch(&self, hash: &[u8]) -> Result<bool> {
        let tx = self
            .db
            .begin_read()
            .inspect(|_| {
                crate::core::work_metrics::record(
                    crate::core::work_metrics::Counter::CasReadTransaction,
                    1,
                )
            })
            .map_err(|e| Error::database(e.to_string()))?;
        let fence = tx
            .open_table(RETIRED_UNITS_TABLE)
            .map_err(|e| Error::database(e.to_string()))?;
        let row = fence
            .get(hash)
            .inspect(|row| crate::core::work_metrics::cas_point(row.is_some()))
            .map_err(|e| Error::database(e.to_string()))?;
        let Some(row) = row else {
            return Ok(false);
        };
        if !row.value().is_empty() {
            return Err(Error::Corrupted("Invalid retired unit fence".into()));
        }
        let counts = tx
            .open_table(REF_COUNTS_TABLE)
            .map_err(|e| Error::database(e.to_string()))?;
        let count = counts
            .get(hash)
            .inspect(|row| crate::core::work_metrics::cas_point(row.is_some()))
            .map_err(|e| Error::database(e.to_string()))?
            .map(|row| UnitRow::decode_wire(row.value()).map(|row| row.reference_count))
            .transpose()?
            .unwrap_or(0);
        let runtime = self.runtime_pins()?;
        let hash: [u8; 32] = crate::core::helpers::try_bytes_into(hash)?;
        Ok(count == 0 && runtime.get(&hash).copied().unwrap_or(0) == 0)
    }

    /// Store an object named by the BLAKE3 of its bytes in a standalone store
    /// and add one logical reference.
    pub fn put_chunk(&self, data: &[u8]) -> Result<Vec<u8>> {
        let hash = *blake3::hash(data).as_bytes();
        self.put_chunk_inner(&hash, data, false)?;
        Ok(hash.to_vec())
    }

    /// Stage a unit this device just sealed, under its identity.
    pub(in crate::core) fn put_staged_chunk(&self, unit: &[u8; 32], data: &[u8]) -> Result<()> {
        self.put_chunk_inner(unit, data, true)
    }

    fn put_chunk_inner(&self, unit: &[u8; 32], data: &[u8], staged: bool) -> Result<()> {
        let hash = *unit;
        let _mutation = self.mutation()?;
        let mut state = self.state()?;
        if !self.standalone && !staged {
            return Err(Error::InvalidConfig(
                "Vault writes require staging pack preparation".into(),
            ));
        }
        if self.standalone {
            self.write_unlocated(&hash, data)?;
        } else {
            state.temporary.put(&self.staging, hash, data)?;
        }
        if staged {
            let count = state.staged.entry(hash).or_default();
            *count = count
                .checked_add(1)
                .ok_or_else(|| Error::Corrupted("Staging reference count overflow".into()))?;
        }
        touch(&mut state, &hash);
        if !staged {
            // Metadata publication holds its database write transaction before
            // taking the state lock. Keep the mutation guard, but release state
            // before waiting for the shared database writer.
            drop(state);
            self.increment_reference_locked(&hash)?;
        }
        Ok(())
    }

    /// Whether a write in progress holds this unit's ciphertext in staging.
    pub(in crate::core) fn holds_staged_chunk(&self, hash: &[u8; 32]) -> Result<bool> {
        let state = self.state()?;
        Ok(state.staged.contains_key(hash) || state.private_units.contains(hash))
    }

    pub(in crate::core) fn pin_staged_ciphertext(&self, hash: [u8; 32]) -> Result<()> {
        self.retain_staged_chunks(&[hash])
    }

    /// Get one complete ciphertext object, fetching it only when absent locally.
    ///
    /// `None` means the object is unavailable, never an empty or successful read.
    pub fn get_chunk(&self, hash: &[u8]) -> Result<Option<Vec<u8>>> {
        self.get_chunk_inner(hash, CopyLength::Any, true, true, None)
    }

    /// Get one unit whose copy `check` accepts. Every locally held copy is
    /// offered first, then each source's copies; a refused copy moves the
    /// read on to the next, and only when every candidate is refused or
    /// absent does the read fail, with the last refusal.
    pub(in crate::core) fn get_unit(
        &self,
        hash: &[u8; 32],
        check: &mut UnitCheck<'_>,
    ) -> Result<Option<Vec<u8>>> {
        self.get_chunk_inner(hash, CopyLength::Any, true, true, Some(check))
    }

    /// Whether a unit no copy could supply has expired: the index expires it
    /// and every store this device reads from confirms that it is absent.
    pub(in crate::core) fn is_unit_expired(&self, hash: &[u8; 32]) -> Result<bool> {
        let (located, sources) = {
            let state = self.state()?;
            (state.located.clone(), state.sources.clone())
        };
        let Some(located) = located else {
            return Ok(false);
        };
        let Some(stores) = located.stores_to_confirm(hash)? else {
            return Ok(false);
        };
        // As for a fetch, sources are never called under the CAS lock.
        Ok(stores.iter().all(|store| {
            sources.iter().any(|source| {
                !source.is_closed()
                    && crate::core::audit::scope::reentrant(|| source.confirms_absent(*store, hash))
            })
        }))
    }

    /// A locally held copy the vault's keys open, with the encryption it
    /// opened under, for serving a peer. A held copy that does not open is
    /// passed over for the next one.
    pub(in crate::core) fn get_cached_unit(
        &self,
        hash: &[u8; 32],
    ) -> Result<Option<(StatedEncryption, Vec<u8>)>> {
        let verifier = Arc::clone(&self.state()?.verifier);
        let mut check = |stated: StatedEncryption, data: &[u8]| verifier.verify(hash, stated, data);
        let mut refused = None;
        match self.read_held_checked(hash, CopyLength::Any, true, true, &mut check, &mut refused)? {
            Some(found) => Ok(Some(found)),
            None => refused.map_or(Ok(None), Err),
        }
    }

    /// Offer held copies to `check` one at a time. Each copy is read under
    /// the CAS lock, as every held read is, and checked after the lock is
    /// released, so decryption never serializes other readers. A refused
    /// copy leaves its error in `refused` and the next copy is read.
    fn read_held_checked(
        &self,
        hash: &[u8],
        expected: CopyLength,
        include_staging: bool,
        record_access: bool,
        check: &mut UnitCheck<'_>,
        refused: &mut Option<Error>,
    ) -> Result<Option<(StatedEncryption, Vec<u8>)>> {
        // Copies already refused are passed over by their stated encryption
        // and bytes, so a copy that moves between places while it is read
        // (a received copy entering the cache) is neither lost nor retried.
        let mut passed: Vec<(StatedEncryption, [u8; 32])> = Vec::new();
        loop {
            let found = {
                let state = self.state()?;
                let mut fresh = |stated: StatedEncryption, data: &[u8]| {
                    if passed.contains(&(stated, *blake3::hash(data).as_bytes())) {
                        Err(Error::Aborted)
                    } else {
                        Ok(stated)
                    }
                };
                self.read_device_locked(
                    &state,
                    hash,
                    expected,
                    include_staging,
                    record_access,
                    &mut fresh,
                    refused,
                )?
            };
            let Some((stated, data)) = found else {
                return Ok(None);
            };
            match check(stated, &data) {
                Ok(encryption) => return Ok(Some((encryption, data))),
                Err(error) => {
                    keep_refusal(refused, error);
                    passed.push((stated, *blake3::hash(&data).as_bytes()));
                }
            }
        }
    }

    /// Read only local ciphertext for serving a peer, never consulting a source.
    ///
    /// Missing content returns `None`; locally present content is hash-verified.
    pub fn get_cached_chunk(&self, hash: &[u8]) -> Result<Option<Vec<u8>>> {
        validate_hash(hash)?;
        let state = self.state()?;
        self.read_held_locked(&state, hash, true)
    }

    /// The first locally held copy, unchecked except for a standalone
    /// store's object name; its opener checks it.
    fn read_held_locked(
        &self,
        state: &CasState,
        hash: &[u8],
        record_access: bool,
    ) -> Result<Option<Vec<u8>>> {
        let mut refused = None;
        match self.read_device_locked(
            state,
            hash,
            CopyLength::Any,
            true,
            record_access,
            &mut accept_any,
            &mut refused,
        )? {
            Some((_, data)) => Ok(Some(data)),
            None => refused.map_or(Ok(None), Err),
        }
    }

    pub(in crate::core) fn fetch_store_original(
        &self,
        store: crate::core::StoreId,
        reference: crate::core::index::SegmentRef,
    ) -> Result<Option<Vec<u8>>> {
        let sources = self.state()?.sources.clone();
        for source in sources {
            if !source.is_closed()
                && let Ok(Some(original)) = source.fetch_store_original(store, reference)
            {
                if crate::core::index::segment::segment_hash(&original) != reference.hash {
                    return Err(Error::Corrupted(
                        "Store original differs from its accepted hash".into(),
                    ));
                }
                return Ok(Some(original));
            }
        }
        Ok(None)
    }

    /// Get ciphertext still owned by an uncommitted writer so it can enter a pack.
    pub(in crate::core) fn get_staged_write_chunk(
        &self,
        hash: &[u8; 32],
    ) -> Result<Option<Vec<u8>>> {
        let mut state = self.state()?;
        if !state.staged.contains_key(hash) && !state.private_units.contains(hash) {
            return Ok(None);
        }
        match state.temporary.get(hash)? {
            Some(data) => Ok(Some(data)),
            None => match &state.located {
                Some(reader) => reader.read_pinned(hash),
                None => self.read_held_locked(&state, hash, false),
            },
        }
    }

    #[cfg(feature = "sync")]
    pub(in crate::core) fn get_chunk_for_pack_repair(
        &self,
        hash: &[u8; 32],
        length: u64,
    ) -> Result<Option<Vec<u8>>> {
        self.get_chunk_inner(hash, CopyLength::Exact(length), false, true, None)
    }

    pub(in crate::core) fn get_chunk_for_full_storage(
        &self,
        hash: &[u8; 32],
        length: u64,
    ) -> Result<Option<Vec<u8>>> {
        self.get_chunk_inner(hash, CopyLength::Exact(length), true, false, None)
    }

    pub(in crate::core) fn remove_mirrored_pack(
        &self,
        locator: &crate::core::index::PackLocator,
    ) -> Result<()> {
        if let Some(reader) = &self.state()?.located {
            reader.remove_mirrored_pack(locator)?;
        }
        Ok(())
    }

    pub(in crate::core) fn cached_pack_for_transfer(
        &self,
        locator: &crate::core::index::PackLocator,
    ) -> Result<Option<Vec<u8>>> {
        match &self.state()?.located {
            Some(reader) => reader.cached_pack_for_transfer(locator),
            None => Ok(None),
        }
    }

    /// Read or fetch one copy whose exact length is known, such as the
    /// range a locator states. Only a copy of exactly that length is
    /// accepted, and a fetched copy must also pass the verifier before it
    /// is published in the cache.
    pub fn get_chunk_with_length(&self, hash: &[u8], length_bytes: u64) -> Result<Option<Vec<u8>>> {
        self.get_chunk_inner(hash, CopyLength::Exact(length_bytes), true, true, None)
    }

    /// Without a `check`, the first local copy is returned as held (its
    /// opener checks it) and fetched copies pass the vault's verifier.
    fn get_chunk_inner(
        &self,
        hash: &[u8],
        expected: CopyLength,
        include_staging: bool,
        retain_fetched: bool,
        mut check: Option<&mut UnitCheck<'_>>,
    ) -> Result<Option<Vec<u8>>> {
        validate_hash(hash)?;
        if let CopyLength::Exact(size_bytes) = expected
            && size_bytes > SOURCE_MAX_SIZE_BYTES as u64
        {
            return Err(Error::Corrupted(
                "Requested CAS object exceeds the size limit".into(),
            ));
        }
        let unit: [u8; 32] = crate::core::helpers::try_bytes_into(hash)?;
        let mut tried: Vec<Arc<dyn CiphertextSource>> = Vec::new();
        let mut last_error = None;
        let verifier = Arc::clone(&self.state()?.verifier);
        // A source replaced while we fetch (a peer reconnecting) is tried on
        // a second pass, so a reconnect never fails an otherwise served read.
        for _ in 0..2 {
            // Held copies first. A reader's check decrypts, so it runs with
            // the CAS lock released.
            let mut local = match check.as_deref_mut() {
                Some(check) => self.read_held_checked(
                    hash,
                    expected,
                    include_staging,
                    true,
                    check,
                    &mut last_error,
                )?,
                None => {
                    let state = self.state()?;
                    self.read_device_locked(
                        &state,
                        hash,
                        expected,
                        include_staging,
                        true,
                        &mut accept_any,
                        &mut last_error,
                    )?
                }
            }
            .map(|(_, data)| data);
            // A captured reader or writer can still use its pinned ranges
            // after a released locator has disappeared from normal reads.
            if local.is_none() && include_staging {
                let pinned = {
                    let mut state = self.state()?;
                    match state.located.clone() {
                        Some(reader)
                            if state.staged.contains_key(&unit)
                                || self.runtime_pin_count(&unit)? != 0 =>
                        {
                            match state.temporary.get(&unit)? {
                                Some(bytes) => Some(bytes),
                                None => reader.read_pinned(&unit)?,
                            }
                        }
                        _ => None,
                    }
                };
                if let Some(bytes) = pinned {
                    let accepted =
                        check_length(&bytes, expected).and_then(|()| match check.as_deref_mut() {
                            Some(check) => check(None, &bytes).map(drop),
                            None => Ok(()),
                        });
                    match accepted {
                        Ok(()) => local = Some(bytes),
                        Err(error) => keep_refusal(&mut last_error, error),
                    }
                }
            }
            let sources: Vec<_> = {
                let mut state = self.state()?;
                if let Some(data) = local {
                    touch(&mut state, hash);
                    return Ok(Some(data));
                }
                if self.retired_unit_blocks_fetch(hash)? {
                    return Ok(None);
                }
                state.sources.retain(|source| !source.is_closed());
                state
                    .sources
                    .iter()
                    .filter(|source| !tried.iter().any(|done| Arc::ptr_eq(done, source)))
                    .cloned()
                    .collect()
            };
            if sources.is_empty() {
                break;
            }
            for source in sources {
                tried.push(Arc::clone(&source));
                // Each copy a source offers is checked as it arrives: by the
                // reader's check when there is one, else by the verifier.
                let mut fetched = |stated: StatedEncryption, data: &[u8]| {
                    if data.len() > SOURCE_MAX_SIZE_BYTES {
                        return Err(Error::Corrupted(
                            "Fetched CAS object exceeds the size limit".into(),
                        ));
                    }
                    check_length(data, expected)?;
                    match check.as_deref_mut() {
                        Some(check) => check(stated, data),
                        None => verifier.verify(&unit, stated, data),
                    }
                };
                // Sources can read peer CAS instances. Never call them under our lock.
                let (encryption, data) = match crate::core::audit::scope::reentrant(|| {
                    source.fetch_unit_checked(&unit, &mut fetched)
                }) {
                    Ok(Some(fetched)) => fetched,
                    Ok(None) => continue,
                    Err(error) => {
                        keep_refusal(
                            &mut last_error,
                            match error {
                                Error::NetworkError(_) | Error::Timeout(_) => {
                                    Error::ContentUnavailable
                                }
                                error => error,
                            },
                        );
                        continue;
                    }
                };
                let _mutation = self.runtime_mutation()?;
                let mut state = self.state()?;
                if self.retired_unit_blocks_fetch(hash)? {
                    return Ok(None);
                }
                if !retain_fetched || self.checkpoint_fenced()? {
                    return Ok(Some(data));
                }
                self.cache_fetched_locked(&state, hash, encryption, &data)?;
                touch(&mut state, hash);
                return Ok(Some(data));
            }
        }
        match last_error {
            Some(error) => Err(error),
            None => Ok(None),
        }
    }

    /// Ask every source to start fetching the units not held here, without
    /// waiting. Best effort: errors only mean nothing is fetched ahead.
    pub fn hint_chunks(&self, hashes: &[[u8; 32]]) {
        let Ok(false) = self.checkpoint_fenced() else {
            return;
        };
        let missing: Vec<[u8; 32]> = hashes
            .iter()
            .filter(|hash| matches!(self.has_cached_chunk(hash.as_slice()), Ok(false)))
            .copied()
            .collect();
        if missing.is_empty() {
            return;
        }
        let Ok(mut state) = self.state() else {
            return;
        };
        state.sources.retain(|source| !source.is_closed());
        let sources = state.sources.clone();
        drop(state);
        for source in sources {
            source.hint_units(&missing);
        }
    }

    /// Fetch locally missing units from sources in batches and cache them.
    /// Each unit comes with the most bytes a copy of it may have, a budget
    /// from its plaintext length: a copy's exact length depends on its
    /// scheme, so a shorter copy is admitted and its opener checks it.
    /// Best effort: units still missing afterwards are fetched (and their
    /// errors reported) one by one by the reader.
    pub fn prefetch_chunks(&self, units: &[([u8; 32], u64)]) -> Result<()> {
        if units.is_empty() || self.checkpoint_fenced()? {
            return Ok(());
        }
        let mut missing = Vec::new();
        for (hash, len) in units {
            if !self.has_cached_chunk(hash)? && !missing.iter().any(|(m, _)| m == hash) {
                missing.push((*hash, *len));
            }
        }
        if missing.is_empty() {
            return Ok(());
        }
        let (sources, verifier) = {
            let mut state = self.state()?;
            state.sources.retain(|source| !source.is_closed());
            (state.sources.clone(), Arc::clone(&state.verifier))
        };
        for source in sources {
            if missing.is_empty() {
                break;
            }
            let hashes: Vec<[u8; 32]> = missing.iter().map(|(hash, _)| *hash).collect();
            let mut sink_failed = false;
            let mut accept = |hash: [u8; 32], stated: StatedEncryption, data: &[u8]| {
                let result = (|| {
                    let Some(position) = missing.iter().position(|(wanted, _)| *wanted == hash)
                    else {
                        return Ok(());
                    };
                    if data.len() > SOURCE_MAX_SIZE_BYTES {
                        return Ok(());
                    }
                    let Ok(encryption) = verify_with(
                        verifier.as_ref(),
                        &hash,
                        stated,
                        data,
                        CopyLength::AtMost(missing[position].1),
                    ) else {
                        return Ok(());
                    };
                    let _mutation = self.runtime_mutation()?;
                    let mut state = self.state()?;
                    if self.retired_unit_blocks_fetch(&hash)? {
                        missing.swap_remove(position);
                        return Ok(());
                    }
                    if self.checkpoint_fenced()? {
                        missing.swap_remove(position);
                        return Ok(());
                    }
                    self.cache_fetched_locked(&state, &hash, encryption, data)?;
                    touch(&mut state, &hash);
                    missing.swap_remove(position);
                    Ok(())
                })();
                sink_failed |= result.is_err();
                result
            };
            // Each body is verified and published before requesting the next.
            // Call the source without the CAS lock; its callback only holds
            // that lock while publishing a verified unit.
            if let Err(error) =
                crate::core::audit::scope::reentrant(|| source.fetch_units_to(&hashes, &mut accept))
            {
                if sink_failed {
                    return Err(error);
                }
            }
        }
        Ok(())
    }

    /// The first locally held copy `check` accepts, with the encryption it
    /// reported. A refused copy leaves its error in `refused` and the next
    /// copy is tried.
    #[allow(clippy::too_many_arguments)]
    fn read_device_locked(
        &self,
        state: &CasState,
        hash: &[u8],
        expected: CopyLength,
        include_staging: bool,
        record_access: bool,
        check: &mut UnitCheck<'_>,
        refused: &mut Option<Error>,
    ) -> Result<Option<(StatedEncryption, Vec<u8>)>> {
        if !self.standalone && self.retired_unit_blocks_fetch(hash)? {
            return Ok(None);
        }
        let mut offered = |stated: StatedEncryption, data: &[u8]| {
            self.record_content_read(data.len() as u64);
            let accepted = check_length(data, expected).and_then(|()| {
                if self.standalone {
                    verify_with(state.verifier.as_ref(), hash, None, data, CopyLength::Any)?;
                }
                check(stated, data)
            });
            // The holder only learns that the copy was refused; the reason
            // stays here for when no candidate is left. A copy passed over
            // because it was refused before keeps the earlier reason.
            accepted.map_err(|error| {
                if !matches!(error, Error::Aborted) {
                    keep_refusal(refused, error);
                }
                Error::Corrupted("Held unit copy was refused".into())
            })
        };
        if let Some(reader) = &state.located {
            reader.read(hash, include_staging, record_access, &mut offered)
        } else if self.standalone {
            match self.read_unlocated(hash)? {
                Some(data) => Ok(offered(None, &data).ok().map(|stated| (stated, data))),
                None => Ok(None),
            }
        } else {
            Ok(None)
        }
    }

    fn standalone_unit_path(&self, hash: &[u8]) -> PathBuf {
        self.staging.join(format!(
            "unit-b3-{}",
            crate::core::crypto::encode_id_text(hash)
        ))
    }

    fn read_unlocated(&self, hash: &[u8]) -> Result<Option<Vec<u8>>> {
        use std::io::Read;
        let file = match std::fs::File::open(self.standalone_unit_path(hash)) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let mut bytes = Vec::new();
        file.take(SOURCE_MAX_SIZE_BYTES as u64 + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() > SOURCE_MAX_SIZE_BYTES {
            return Err(Error::Corrupted("Ciphertext exceeds the unit limit".into()));
        }
        Ok(Some(bytes))
    }

    fn write_unlocated(&self, hash: &[u8], data: &[u8]) -> Result<()> {
        use std::io::Write;
        if let Some(existing) = self.read_unlocated(hash)? {
            verify_with(
                &ObjectNames,
                hash,
                None,
                &existing,
                CopyLength::Exact(data.len() as u64),
            )?;
            return Ok(());
        }
        std::fs::create_dir_all(&self.staging)?;
        let mut file = tempfile::NamedTempFile::new_in(&self.staging)?;
        file.write_all(data)?;
        file.as_file().sync_all()?;
        crate::core::work_metrics::record(crate::core::work_metrics::Counter::ChunkFsync, 1);
        file.persist_noclobber(self.standalone_unit_path(hash))
            .map_err(|error| error.error)?;
        super::durability::sync_directory(&self.staging)?;
        if let Some(parent) = self.staging.parent() {
            super::durability::sync_directory(parent)?;
        }
        Ok(())
    }

    fn cache_fetched_locked(
        &self,
        state: &CasState,
        hash: &[u8],
        encryption: StatedEncryption,
        data: &[u8],
    ) -> Result<()> {
        let stored = if let Some(reader) = &state.located {
            // Verified bytes of a vault always opened under a known encryption.
            let encryption = encryption.ok_or_else(|| {
                Error::Corrupted("Fetched unit has no verified encryption".into())
            })?;
            reader.store_fetched(hash, encryption, data)?
        } else if self.standalone {
            self.write_unlocated(hash, data)?;
            true
        } else {
            false
        };
        if stored {
            self.record_cache_present(hash)?;
        }
        Ok(())
    }

    fn record_cache_present(&self, hash: &[u8]) -> Result<()> {
        let read = self.db.begin_read().map_err(db_error)?;
        crate::core::work_metrics::record(
            crate::core::work_metrics::Counter::CasReadTransaction,
            1,
        );
        let table = read.open_table(REF_COUNTS_TABLE).map_err(db_error)?;
        let row = unit_index::read_native(&table, hash)?;
        if row.reference_count == 0 || row.cache_present {
            return Ok(());
        }
        drop(table);
        drop(read);
        let tx = self.db.begin_write().map_err(db_error)?;
        crate::core::work_metrics::record(
            crate::core::work_metrics::Counter::CasWriteTransaction,
            1,
        );
        unit_index::write_cache_native(&tx, hash, true)?;
        timed(RedbCommitDuration, || tx.commit()).map_err(db_error)?;
        crate::core::work_metrics::record(crate::core::work_metrics::Counter::CasCommit, 1);
        Ok(())
    }

    pub(in crate::core) fn reconcile_missing_cached(&self) -> Result<()> {
        use std::ops::Bound::{Excluded, Included, Unbounded};
        const RECONCILE_UNIT_MAX_COUNT: usize = 512;
        let _mutation = self.mutation()?;
        let read = self
            .db
            .begin_read()
            .map_err(|error| Error::database(error.to_string()))?;
        crate::core::work_metrics::record(
            crate::core::work_metrics::Counter::CasReadTransaction,
            1,
        );
        let previous = read
            .open_table(SETTINGS_TABLE)
            .map_err(db_error)?
            .get(MISSING_RECONCILE_CURSOR_KEY)
            .inspect(|row| crate::core::work_metrics::cas_point(row.is_some()))?
            .map(|row| crate::core::helpers::try_bytes_into::<32>(row.value()))
            .transpose()?;
        let table = read
            .open_table(REF_COUNTS_TABLE)
            .map_err(|error| Error::database(error.to_string()))?;
        let mut queued = Vec::new();
        let lower = previous
            .as_ref()
            .map_or(Unbounded, |hash| Excluded(hash.as_slice()));
        let mut append = |row: Result<(KvBytes<'_>, KvBytes<'_>)>| -> Result<()> {
            let (hash, value) = row.map_err(|error| Error::database(error.to_string()))?;
            crate::core::work_metrics::record(crate::core::work_metrics::Counter::CasScanRow, 1);
            validate_hash(hash.value())?;
            let row = UnitRow::decode_wire(value.value())?;
            let hash = crate::core::helpers::try_bytes_into::<32>(hash.value())?;
            queued.push((hash, row.reference_count != 0, row.cache_present));
            Ok(())
        };
        let mut selected_count = 0;
        for row in table
            .range((lower, Unbounded))
            .map_err(db_error)?
            .take(RECONCILE_UNIT_MAX_COUNT)
        {
            append(row)?;
            selected_count += 1;
        }
        if let Some(previous) = &previous {
            for row in table
                .range((Unbounded, Included(previous.as_slice())))
                .map_err(db_error)?
                .take(RECONCILE_UNIT_MAX_COUNT - selected_count)
            {
                append(row)?;
            }
        }
        drop(table);
        drop(read);
        let next = queued.last().map(|(hash, _, _)| *hash);
        let mut changed = Vec::new();
        for (hash, referenced, recorded) in queued {
            if referenced {
                let present = self.has_cached_chunk(&hash)?;
                if present != recorded {
                    changed.push((hash, present));
                }
            }
        }
        if !changed.is_empty() || next.is_some() && next != previous {
            let tx = self.db.begin_write().map_err(db_error)?;
            crate::core::work_metrics::record(
                crate::core::work_metrics::Counter::CasWriteTransaction,
                1,
            );
            {
                for (hash, present) in changed {
                    unit_index::write_cache_native(&tx, &hash, present)?;
                }
                if let Some(next) = &next {
                    tx.open_table(SETTINGS_TABLE)
                        .map_err(db_error)?
                        .insert(MISSING_RECONCILE_CURSOR_KEY, next.as_slice())
                        .map_err(db_error)?;
                }
            }
            timed(RedbCommitDuration, || tx.commit()).map_err(db_error)?;
            crate::core::work_metrics::record(crate::core::work_metrics::Counter::CasCommit, 1);
        }
        Ok(())
    }

    fn increment_reference_locked(&self, hash: &[u8]) -> Result<()> {
        let transaction = self
            .db
            .begin_write()
            .inspect(|_| {
                crate::core::work_metrics::record(
                    crate::core::work_metrics::Counter::CasWriteTransaction,
                    1,
                )
            })
            .map_err(|error| Error::database(error.to_string()))?;
        {
            let mut table = transaction
                .open_table(REF_COUNTS_TABLE)
                .map_err(|error| Error::database(error.to_string()))?;
            let current = table
                .get(hash)
                .inspect(|row| crate::core::work_metrics::cas_point(row.is_some()))
                .map_err(|error| Error::database(error.to_string()))?
                .map(|count| UnitRow::decode_wire(count.value()).map(|row| row.reference_count))
                .transpose()?
                .unwrap_or(0);
            let count = current
                .checked_add(1)
                .ok_or_else(|| Error::Corrupted("CAS reference count overflow".into()))?;
            unit_index::write_count_native(&transaction, &mut table, hash, count)?;
        }
        timed(RedbCommitDuration, || transaction.commit())
            .inspect(|_| {
                crate::core::work_metrics::record(crate::core::work_metrics::Counter::CasCommit, 1)
            })
            .map_err(|error| Error::database(error.to_string()))
    }

    /// Retain locally present ciphertext only after complete physical hash validation.
    pub fn retain_chunk(&self, hash: &[u8]) -> Result<()> {
        validate_hash(hash)?;
        let _mutation = self.mutation()?;
        let state = self.state()?;
        if !self.validate_object_locked(&state, hash)? {
            return Err(Error::Corrupted("Referenced chunk is missing".into()));
        }
        self.increment_reference_locked(hash)
    }

    /// Retain an authenticated index reference without fetching its ciphertext.
    pub fn retain_logical_chunk(&self, hash: &[u8]) -> Result<()> {
        validate_hash(hash)?;
        let _mutation = self.mutation()?;
        let _state = self.state()?;
        self.increment_reference_locked(hash)
    }

    /// Retain several index references in one transaction without fetching.
    pub fn retain_logical_chunks(&self, hashes: &[[u8; 32]]) -> Result<()> {
        self.retain_logical_chunks_inner(hashes)
    }

    /// Pin authenticated runtime bodies without persisting transient ownership.
    /// Missing ciphertext stays lazy; the caller owns the authenticated body.
    pub(in crate::core) fn pin_runtime_chunks(&self, hashes: &[[u8; 32]]) -> Result<()> {
        if hashes.is_empty() {
            return Ok(());
        }
        let _mutation = self.runtime_mutation()?;
        let _state = self.state()?;
        let mut pins = self.runtime_pins()?;
        let mut increments = BTreeMap::<[u8; 32], u32>::new();
        for hash in hashes {
            let count = increments.entry(*hash).or_default();
            *count = count
                .checked_add(1)
                .ok_or_else(|| Error::Corrupted("Runtime pin count overflow".into()))?;
        }
        // Validate the batch against one durable snapshot under the mutation lock.
        // A range snapshot pins every unit in its file; opening a transaction
        // per unit multiplies that work for every small mounted read.
        let read = self
            .db
            .begin_read()
            .inspect(|_| {
                crate::core::work_metrics::record(
                    crate::core::work_metrics::Counter::CasReadTransaction,
                    1,
                )
            })
            .map_err(db_error)?;
        let counts = read.open_table(REF_COUNTS_TABLE).map_err(db_error)?;
        for (hash, increment) in &increments {
            let next = pins
                .get(hash)
                .copied()
                .unwrap_or(0)
                .checked_add(*increment)
                .ok_or_else(|| Error::Corrupted("Runtime pin count overflow".into()))?;
            Self::reference_count_in(&counts, hash)?
                .checked_add(next)
                .ok_or_else(|| Error::Corrupted("Effective reference count overflow".into()))?;
        }
        for (hash, increment) in increments {
            *pins.entry(hash).or_default() += increment;
        }
        Ok(())
    }

    pub(in crate::core) fn protect_private_units(&self, hashes: &[[u8; 32]]) -> Result<()> {
        self.state()?.private_units.extend(hashes);
        Ok(())
    }

    /// Release one runtime body's pins, keeping all other readers and stages alive.
    pub(in crate::core) fn unpin_runtime_chunks(&self, hashes: &[[u8; 32]]) -> Result<()> {
        if hashes.is_empty() {
            return Ok(());
        }
        let obsolete = {
            let _mutation = self.runtime_mutation()?;
            let mut state = self.state()?;
            let mut pins = self.runtime_pins()?;
            let mut decrements = BTreeMap::<[u8; 32], u32>::new();
            for hash in hashes {
                let count = decrements.entry(*hash).or_default();
                *count = count
                    .checked_add(1)
                    .ok_or_else(|| Error::Corrupted("Runtime pin count overflow".into()))?;
            }
            let mut updates = Vec::new();
            for (hash, decrement) in decrements {
                let next = pins
                    .get(&hash)
                    .copied()
                    .unwrap_or(0)
                    .checked_sub(decrement)
                    .ok_or_else(|| Error::Corrupted("Missing runtime pin".into()))?;
                let discard = next == 0
                    && !state.staged.contains_key(&hash)
                    && self.logical_ref_count(&hash)? == 0;
                updates.push((hash, next, discard));
            }
            let mut obsolete = Vec::new();
            for (hash, next, discard) in updates {
                if next == 0 {
                    pins.remove(&hash);
                    state.private_units.remove(&hash);
                    if !state.staged.contains_key(&hash) {
                        state.temporary.remove(&hash)?;
                    }
                } else {
                    pins.insert(hash, next);
                }
                if discard {
                    obsolete.push(hash);
                }
            }
            obsolete
        };
        // Recheck after reacquiring the coordinator: another owner may have appeared.
        if obsolete.is_empty() {
            return Ok(());
        }
        if self.checkpoint_fenced()? {
            return Ok(());
        }
        match self.discard_unreferenced_chunks(&obsolete) {
            Err(Error::Locked(_)) => Ok(()),
            result => result,
        }
    }

    pub(in crate::core) fn staged_reference_count(&self) -> Result<u64> {
        Ok(self
            .state()?
            .staged
            .values()
            .map(|count| u64::from(*count))
            .sum())
    }

    pub(in crate::core) fn retain_staged_chunks(&self, hashes: &[[u8; 32]]) -> Result<()> {
        let _mutation = self.mutation()?;
        let mut state = self.state()?;
        let mut increments = BTreeMap::<[u8; 32], u32>::new();
        for hash in hashes {
            let count = increments.entry(*hash).or_default();
            *count = count
                .checked_add(1)
                .ok_or_else(|| Error::Corrupted("Staging reference count overflow".into()))?;
        }
        for (hash, increment) in &increments {
            state
                .staged
                .get(hash)
                .copied()
                .unwrap_or(0)
                .checked_add(*increment)
                .ok_or_else(|| Error::Corrupted("Staging reference count overflow".into()))?;
        }
        for (hash, increment) in increments {
            *state.staged.entry(hash).or_default() += increment;
        }
        Ok(())
    }

    fn retain_logical_chunks_inner(&self, hashes: &[[u8; 32]]) -> Result<()> {
        if hashes.is_empty() {
            return Ok(());
        }
        let _mutation = self.mutation()?;
        let _state = self.state()?;
        let mut increments = std::collections::BTreeMap::<[u8; 32], u32>::new();
        for hash in hashes {
            let increment = increments.entry(*hash).or_default();
            *increment = increment
                .checked_add(1)
                .ok_or_else(|| Error::Corrupted("CAS reference increment overflow".into()))?;
        }
        let transaction = self
            .db
            .begin_write()
            .inspect(|_| {
                crate::core::work_metrics::record(
                    crate::core::work_metrics::Counter::CasWriteTransaction,
                    1,
                )
            })
            .map_err(|error| Error::database(error.to_string()))?;
        {
            let mut table = transaction
                .open_table(REF_COUNTS_TABLE)
                .map_err(|error| Error::database(error.to_string()))?;
            for (hash, increment) in &increments {
                let current = table
                    .get(hash.as_slice())
                    .inspect(|row| crate::core::work_metrics::cas_point(row.is_some()))
                    .map_err(|error| Error::database(error.to_string()))?
                    .map(|count| UnitRow::decode_wire(count.value()).map(|row| row.reference_count))
                    .transpose()?
                    .unwrap_or(0);
                let count = current
                    .checked_add(*increment)
                    .ok_or_else(|| Error::Corrupted("CAS reference count overflow".into()))?;
                unit_index::write_count_native(&transaction, &mut table, hash.as_slice(), count)?;
            }
        }
        timed(RedbCommitDuration, || transaction.commit())
            .inspect(|_| {
                crate::core::work_metrics::record(crate::core::work_metrics::Counter::CasCommit, 1)
            })
            .map_err(|error| Error::database(error.to_string()))?;
        Ok(())
    }

    /// Add journal references to unchanged units of a locked, validated snapshot.
    ///
    /// Callers must establish current-snapshot membership and unchanged ordinal,
    /// length, nonce and content ID. This never accepts a previously unreferenced
    /// hash, imports new objects, or replaces strict content authentication.
    /// All keys and counts validate before any increment commits.
    #[cfg(test)]
    pub(in crate::core) fn retain_snapshot_chunks<'a>(
        &self,
        hashes: impl IntoIterator<Item = &'a [u8]>,
    ) -> Result<()> {
        let _mutation = self.mutation()?;
        let _state = self.state()?;
        let mut increments = std::collections::BTreeMap::<Vec<u8>, u32>::new();
        for hash in hashes {
            if hash.len() != 32 {
                return Err(Error::Corrupted("Invalid Blake3 CAS hash length".into()));
            }
            let increment = increments.entry(hash.to_vec()).or_default();
            *increment = increment
                .checked_add(1)
                .ok_or_else(|| Error::Corrupted("CAS reference increment overflow".into()))?;
        }
        if increments.is_empty() {
            return Ok(());
        }
        let transaction = self
            .db
            .begin_write()
            .inspect(|_| {
                crate::core::work_metrics::record(
                    crate::core::work_metrics::Counter::CasWriteTransaction,
                    1,
                )
            })
            .map_err(|error| Error::database(format!("Failed to retain snapshot: {error}")))?;
        {
            let mut table = transaction.open_table(REF_COUNTS_TABLE).map_err(|error| {
                Error::database(format!("Failed to open reference counts: {error}"))
            })?;
            let mut updates = Vec::with_capacity(increments.len());
            for (hash, increment) in increments {
                let current = table
                    .get(hash.as_slice())
                    .inspect(|row| crate::core::work_metrics::cas_point(row.is_some()))
                    .map_err(|error| Error::database(error.to_string()))?
                    .map(|count| UnitRow::decode_wire(count.value()).map(|row| row.reference_count))
                    .transpose()?
                    .filter(|count| *count != 0)
                    .ok_or_else(|| Error::Corrupted("Snapshot chunk has no reference".into()))?;
                let next = current
                    .checked_add(increment)
                    .ok_or_else(|| Error::Corrupted("CAS reference count overflow".into()))?;
                updates.push((hash, next));
            }
            for (hash, count) in updates {
                unit_index::write_count_native(&transaction, &mut table, hash.as_slice(), count)?;
            }
        }
        timed(RedbCommitDuration, || transaction.commit())
            .inspect(|_| {
                crate::core::work_metrics::record(crate::core::work_metrics::Counter::CasCommit, 1)
            })
            .map_err(|error| {
                Error::database(format!("Failed to commit snapshot references: {error}"))
            })
    }

    #[cfg(test)]
    pub(in crate::core) fn content_bytes_read(&self) -> u64 {
        self.content_bytes_read
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    #[cfg(test)]
    pub(in crate::core) fn take_cached_chunk_for_test(
        &self,
        hash: &[u8; 32],
    ) -> Result<Option<Vec<u8>>> {
        let state = self.state()?;
        if let Some(reader) = &state.located {
            return reader.remove_received_for_test(hash);
        }
        let data = self.read_unlocated(hash)?;
        self.release_address(&state, hash)?;
        Ok(data)
    }

    #[cfg(all(test, feature = "work-metrics"))]
    pub(in crate::core) fn write_unlocated_for_test(
        &self,
        hash: &[u8; 32],
        bytes: &[u8],
    ) -> Result<()> {
        self.write_unlocated(hash, bytes)
    }

    fn record_content_read(&self, size_bytes: u64) {
        #[cfg(test)]
        self.content_bytes_read
            .fetch_add(size_bytes, std::sync::atomic::Ordering::Relaxed);
        #[cfg(not(test))]
        let _ = size_bytes;
    }

    fn validate_object_locked(&self, state: &CasState, hash: &[u8]) -> Result<bool> {
        Ok(self.read_held_locked(state, hash, false)?.is_some())
    }

    /// Release one local reference and return actual physical allocation released.
    pub fn delete_chunk_reclaimed_bytes(&self, hash: &[u8]) -> Result<u64> {
        validate_hash(hash)?;
        let _mutation = self.mutation()?;
        let mut state = self.state()?;
        self.delete_chunk_locked(&mut state, hash)
            .map(|(_, bytes)| bytes)
    }

    /// Reclaim unowned ciphertext. Vaults process the durable discard queue.
    pub fn reclaim_unreferenced_chunks(&self) -> Result<u64> {
        let _mutation = self.mutation()?;
        if !self.standalone {
            return Ok(0);
        }
        let mut state = self.state()?;
        let mut reclaimed = 0u64;
        for (hash, _) in self.cached_units_locked(&state)? {
            if self.unowned(&state, &hash)? {
                reclaimed = reclaimed.saturating_add(self.release_address(&state, &hash)?);
                state.touched.remove(&hash);
            }
        }
        Ok(reclaimed)
    }

    fn unowned(&self, state: &CasState, hash: &[u8; 32]) -> Result<bool> {
        Ok(!state.staged.contains_key(hash)
            && self.runtime_pin_count(hash)? == 0
            && self.logical_ref_count(hash)? == 0
            && self.local_protection_count(hash)? == 0)
    }

    fn release_address(&self, state: &CasState, hash: &[u8; 32]) -> Result<u64> {
        if let Some(reader) = &state.located {
            return reader.release_unit(hash, &|unit| {
                self.unowned(state, unit).map(|unowned| !unowned)
            });
        }
        if !self.standalone {
            return Ok(0);
        }
        let path = self.standalone_unit_path(hash);
        let allocated = match super::durability::allocated_bytes(&path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(0),
            Err(error) => return Err(error.into()),
        };
        std::fs::remove_file(path)?;
        super::durability::sync_directory(&self.staging)?;
        Ok(allocated)
    }

    /// Queue unowned ranges in the same transaction that removes their references.
    pub(in crate::core) fn stage_discard_unreferenced_chunks(
        &self,
        tx: &WriteTx<'_>,
        hashes: &[[u8; 32]],
    ) -> Result<Vec<[u8; 32]>> {
        let transaction = tx.content_transaction(&self.db)?;
        let state = self.state()?;
        let counts = transaction.open_table(REF_COUNTS_TABLE).map_err(db_error)?;
        let protection = transaction
            .open_table(PROTECT_COUNTS_TABLE)
            .map_err(db_error)?;
        let mut obsolete = Vec::new();
        for hash in hashes
            .iter()
            .copied()
            .collect::<std::collections::BTreeSet<_>>()
        {
            validate_release_markers(transaction, &hash)?;
            if state.staged.contains_key(&hash) || self.runtime_pin_count(&hash)? != 0 {
                continue;
            }
            let count = counts
                .get(hash.as_slice())
                .map_err(db_error)?
                .map(|row| UnitRow::decode_wire(row.value()).map(|row| row.reference_count))
                .transpose()?
                .unwrap_or(0);
            let protected = protection
                .get(hash.as_slice())
                .map_err(db_error)?
                .map(|row| ProtectionCount::decode_wire(row.value()).map(|count| count.0))
                .transpose()?
                .unwrap_or(0);
            if count == 0 && protected == 0 {
                obsolete.push(hash);
            }
        }
        let mut discarded = transaction
            .open_table(CACHE_DISCARD_TABLE)
            .map_err(db_error)?;
        for hash in &obsolete {
            discarded
                .insert(hash.as_slice(), &[][..])
                .map_err(db_error)?;
        }
        Ok(obsolete)
    }

    /// Complete physical release after owners are committed, unless another owner arrived.
    pub(in crate::core) fn finish_discarded_chunks(&self, hashes: &[[u8; 32]]) -> Result<()> {
        self.discard_unreferenced_chunks(hashes)
    }

    pub(in crate::core) fn discard_unreferenced_chunks(&self, hashes: &[[u8; 32]]) -> Result<()> {
        if hashes.is_empty() {
            return Ok(());
        }
        let _mutation = self.mutation()?;
        let mut state = self.state()?;
        for hash in hashes {
            if self.unowned(&state, hash)? {
                self.release_address(&state, hash)?;
                state.touched.remove(hash);
            }
        }
        Ok(())
    }

    /// Actual filesystem bytes occupied by the ciphertext cache.
    pub fn cached_size_bytes(&self) -> Result<u64> {
        if !self.standalone {
            return self.allocated_cache_bytes();
        }
        let state = self.state()?;
        let mut bytes = 0u64;
        for (hash, _) in self.cached_units_locked(&state)? {
            bytes = bytes.saturating_add(super::durability::allocated_bytes(
                &self.standalone_unit_path(&hash),
            )?);
        }
        Ok(bytes)
    }

    /// Replace counts from authenticated live, recovery and version records.
    ///
    /// Validate locally cached objects before starting the transaction. Missing
    /// ciphertext is normal for authenticated index references and is not fetched.
    /// It repairs excess counts after interrupted cross-database operations without
    /// deleting content or leaving a partially rebuilt index.
    pub fn rebuild_reference_counts(
        &self,
        counts: &std::collections::HashMap<Vec<u8>, u32>,
    ) -> Result<()> {
        let _mutation = self.mutation()?;
        let state = self.state()?;
        for (hash, count) in counts {
            if hash.len() != 32 || *count == 0 {
                return Err(Error::Corrupted(
                    "Invalid rebuilt CAS reference count".to_string(),
                ));
            }
            self.validate_object_locked(&state, hash)?;
        }
        self.replace_reference_counts_locked(counts)
    }

    /// Replace counts supplied by authenticated index records without reading
    /// every ciphertext again. The vault excludes concurrent mutations.
    #[cfg(test)]
    pub(in crate::core) fn rebuild_index_reference_counts(
        &self,
        counts: &std::collections::HashMap<Vec<u8>, u32>,
    ) -> Result<()> {
        let _mutation = self.mutation()?;
        let _state = self.state()?;
        if counts
            .iter()
            .any(|(hash, count)| hash.len() != 32 || *count == 0)
        {
            return Err(Error::Corrupted("Invalid authenticated CAS counts".into()));
        }
        self.replace_reference_counts_locked(counts)
    }

    /// Stream strictly ordered authenticated ownership groups into one atomic
    /// replacement. An invalid source rolls back both count projections.
    pub(in crate::core) fn rebuild_sorted_reference_counts(
        &self,
        produce: impl FnOnce(&mut dyn FnMut([u8; 32], u32, u32) -> Result<()>) -> Result<()>,
    ) -> Result<()> {
        let _mutation = self.mutation()?;
        let _state = self.state()?;
        let transaction = self.db.begin_write().map_err(db_error)?;
        crate::core::work_metrics::record(
            crate::core::work_metrics::Counter::CasWriteTransaction,
            1,
        );
        {
            let mut counts = transaction.open_table(REF_COUNTS_TABLE).map_err(db_error)?;
            let mut protection = transaction
                .open_table(PROTECT_COUNTS_TABLE)
                .map_err(db_error)?;
            protection
                .retain(|_, _| {
                    crate::core::work_metrics::record(
                        crate::core::work_metrics::Counter::CasScanRow,
                        1,
                    );
                    false
                })
                .map_err(db_error)?;
            let mut previous = None;
            produce(&mut |hash, total, local| {
                if total == 0 || local > total || previous.is_some_and(|previous| previous >= hash)
                {
                    return Err(Error::Corrupted(
                        "Invalid sorted reference repair group".into(),
                    ));
                }
                unit_index::clear_counts_between(&transaction, &mut counts, previous, Some(&hash))?;
                let mut row = unit_index::read_native(&counts, &hash)?;
                row.reference_count = total;
                unit_index::write_native(&transaction, &mut counts, &hash, &row)?;
                if local != 0 {
                    protection
                        .insert(
                            hash.as_slice(),
                            ProtectionCount(local).encode_wire()?.as_slice(),
                        )
                        .map_err(db_error)?;
                }
                previous = Some(hash);
                Ok(())
            })?;
            unit_index::clear_counts_between(&transaction, &mut counts, previous, None)?;
        }
        timed(RedbCommitDuration, || transaction.commit()).map_err(db_error)?;
        crate::core::work_metrics::record(crate::core::work_metrics::Counter::CasCommit, 1);
        Ok(())
    }

    fn replace_reference_counts_locked(
        &self,
        counts: &std::collections::HashMap<Vec<u8>, u32>,
    ) -> Result<()> {
        let transaction = self
            .db
            .begin_write()
            .inspect(|_| {
                crate::core::work_metrics::record(
                    crate::core::work_metrics::Counter::CasWriteTransaction,
                    1,
                )
            })
            .map_err(|error| {
                Error::database(format!("Failed to begin reference rebuild: {}", error))
            })?;
        {
            let mut table = transaction.open_table(REF_COUNTS_TABLE).map_err(|error| {
                Error::database(format!("Failed to open reference counts: {}", error))
            })?;
            let mut entries = counts.iter().collect::<Vec<_>>();
            entries.sort_unstable_by_key(|(hash, _)| *hash);
            let mut previous = None;
            for (hash, count) in entries {
                let hash = crate::core::helpers::try_bytes_into(hash)?;
                unit_index::clear_counts_between(&transaction, &mut table, previous, Some(&hash))?;
                unit_index::write_count_native(&transaction, &mut table, hash.as_slice(), *count)?;
                previous = Some(hash);
            }
            unit_index::clear_counts_between(&transaction, &mut table, previous, None)?;
        }
        timed(RedbCommitDuration, || transaction.commit())
            .inspect(|_| {
                crate::core::work_metrics::record(crate::core::work_metrics::Counter::CasCommit, 1)
            })
            .map_err(|error| {
                Error::database(format!("Failed to commit reference rebuild: {}", error))
            })?;
        Ok(())
    }

    /// Publish authenticated accepted index occurrences in the owning metadata writer.
    /// Missing ciphertext is allowed: this records logical ownership, not cache presence.
    pub(in crate::core) fn publish_logical_references(
        &self,
        tx: &WriteTx<'_>,
        hashes: &[[u8; 32]],
    ) -> Result<()> {
        let transaction = tx.content_transaction(&self.db)?;
        if hashes.is_empty() {
            return Ok(());
        }
        let mut increments = BTreeMap::<[u8; 32], u32>::new();
        for hash in hashes {
            let increment = increments.entry(*hash).or_default();
            *increment = increment
                .checked_add(1)
                .ok_or_else(|| Error::Corrupted("CAS reference increment overflow".into()))?;
        }
        let mut counts = transaction
            .open_table(REF_COUNTS_TABLE)
            .map_err(|error| Error::database(error.to_string()))?;
        // Validate the entire set before changing any row, even if a caller handles an error.
        let mut updates = Vec::with_capacity(increments.len());
        for (hash, increment) in increments {
            let current = counts
                .get(hash.as_slice())
                .inspect(|row| crate::core::work_metrics::cas_point(row.is_some()))
                .map_err(|error| Error::database(error.to_string()))?
                .map(|row| UnitRow::decode_wire(row.value()).map(|row| row.reference_count))
                .transpose()?
                .unwrap_or(0);
            let count = current
                .checked_add(increment)
                .ok_or_else(|| Error::Corrupted("CAS reference count overflow".into()))?;
            updates.push((hash, count));
        }
        for (hash, count) in updates {
            unit_index::write_count_native(transaction, &mut counts, hash.as_slice(), count)?;
        }
        Ok(())
    }

    /// Publish locations and one reference per occurrence in the metadata writer.
    /// The caller already holds the shared coordinator; never start a CAS writer.
    #[cfg(test)]
    pub(in crate::core) fn publish_staged_chunks(
        &self,
        tx: &WriteTx<'_>,
        hashes: &[[u8; 32]],
    ) -> Result<()> {
        self.publish_staged_chunks_inner(tx, hashes, true)
    }

    /// Publish staged locations; the common commit owns accepted version references.
    pub(in crate::core) fn publish_staged_locations(
        &self,
        tx: &WriteTx<'_>,
        hashes: &[[u8; 32]],
    ) -> Result<()> {
        self.publish_staged_chunks_inner(tx, hashes, false)
    }

    fn publish_staged_chunks_inner(
        &self,
        tx: &WriteTx<'_>,
        hashes: &[[u8; 32]],
        include_references: bool,
    ) -> Result<()> {
        let transaction = tx.content_transaction(&self.db)?;
        let state = self.state()?;
        let mut increments = BTreeMap::<[u8; 32], u32>::new();
        for hash in hashes {
            let count = increments.entry(*hash).or_default();
            *count = count
                .checked_add(1)
                .ok_or_else(|| Error::Corrupted("Staging reference count overflow".into()))?;
        }
        for (hash, increment) in &increments {
            if state.staged.get(hash).copied().unwrap_or(0) < *increment {
                return Err(Error::Corrupted("Missing staging reference".into()));
            }
            if self.standalone && !self.validate_object_locked(&state, hash)? {
                return Err(Error::Corrupted("Staged ciphertext is missing".into()));
            }
        }
        if include_references {
            self.publish_logical_references(tx, hashes)?;
        }
        for hash in increments.keys() {
            unit_index::write_cache_native(transaction, hash, true)?;
        }
        Ok(())
    }

    /// Release transient pins after their locations and references have committed.
    pub(in crate::core) fn promote_staged_chunks(&self, hashes: &[[u8; 32]]) -> Result<()> {
        let mut state = self.state()?;
        let mut decrements = std::collections::BTreeMap::<[u8; 32], u32>::new();
        for hash in hashes {
            let decrement = decrements.entry(*hash).or_default();
            *decrement = decrement
                .checked_add(1)
                .ok_or_else(|| Error::Corrupted("Staging reference count overflow".into()))?;
        }
        for (hash, decrement) in &decrements {
            if state.staged.get(hash).copied().unwrap_or(0) < *decrement {
                return Err(Error::Corrupted("Missing staging reference".into()));
            }
        }
        for hash in hashes {
            remove_staging_pin(&mut state, hash)?;
        }
        Ok(())
    }

    /// Drop an unpublished pin without subtracting any committed version's reference.
    #[cfg(test)]
    #[cfg(test)]
    pub(in crate::core) fn release_staged_chunk(&self, hash: &[u8; 32]) -> Result<()> {
        self.release_staged_chunks(std::slice::from_ref(hash))
    }

    /// Cancel one staging owner without changing committed references.
    pub(in crate::core) fn release_staged_chunks(&self, hashes: &[[u8; 32]]) -> Result<()> {
        if hashes.is_empty() {
            return Ok(());
        }
        let _mutation = self.mutation()?;
        let mut state = self.state()?;
        let mut failure = None;
        for hash in hashes {
            let result = remove_staging_pin(&mut state, hash).and_then(|()| {
                if self.standalone && self.unowned(&state, hash)? {
                    self.release_address(&state, hash)?;
                }
                Ok(())
            });
            if let Err(error) = result {
                failure.get_or_insert(error);
            }
        }
        failure.map_or(Ok(()), Err)
    }

    /// Release one logical reference, deleting cached content at the last reference.
    /// A packed unit can share an allocation block and release zero physical bytes.
    pub fn delete_chunk(&self, hash: &[u8]) -> Result<bool> {
        validate_hash(hash)?;
        let _mutation = self.mutation()?;
        let mut state = self.state()?;
        self.delete_chunk_locked(&mut state, hash)
            .map(|(deleted, _)| deleted)
    }

    fn delete_chunk_locked(&self, state: &mut CasState, hash: &[u8]) -> Result<(bool, u64)> {
        let transaction = self
            .db
            .begin_write()
            .inspect(|_| {
                crate::core::work_metrics::record(
                    crate::core::work_metrics::Counter::CasWriteTransaction,
                    1,
                )
            })
            .map_err(|error| Error::database(error.to_string()))?;
        let should_delete = {
            let mut table = transaction
                .open_table(REF_COUNTS_TABLE)
                .map_err(|error| Error::database(error.to_string()))?;
            let current = table
                .get(hash)
                .inspect(|row| crate::core::work_metrics::cas_point(row.is_some()))
                .map_err(|error| Error::database(error.to_string()))?
                .map(|count| UnitRow::decode_wire(count.value()).map(|row| row.reference_count))
                .transpose()?
                .unwrap_or(0);
            if current == 0 {
                return Ok((false, 0));
            }
            if current == 1 {
                let delete = !state.staged.contains_key(hash)
                    && self.runtime_pin_count(hash)? == 0
                    && self.local_protection_count(hash)? == 0;
                let mut row = unit_index::read_native(&table, hash)?;
                row.reference_count = 0;
                if delete {
                    row.cache_present = false;
                }
                unit_index::write_native(&transaction, &mut table, hash, &row)?;
                delete
            } else {
                unit_index::write_count_native(&transaction, &mut table, hash, current - 1)?;
                false
            }
        };
        timed(RedbCommitDuration, || transaction.commit()).map_err(db_error)?;
        crate::core::work_metrics::record(crate::core::work_metrics::Counter::CasCommit, 1);
        if !should_delete {
            return Ok((false, 0));
        }
        let hash = crate::core::helpers::try_bytes_into(hash)?;
        let reclaimed = self.release_address(state, &hash)?;
        state.touched.remove(&hash);
        Ok((true, reclaimed))
    }

    /// Effective retained and runtime references; staging is counted separately.
    pub fn get_ref_count(&self, hash: &[u8]) -> Result<u32> {
        validate_hash(hash)?;
        let pins = self.runtime_pins()?;
        self.logical_ref_count(hash)?
            .checked_add(pins.get(hash).copied().unwrap_or(0))
            .ok_or_else(|| Error::Corrupted("Effective reference count overflow".into()))
    }

    fn runtime_pins(&self) -> Result<MutexGuard<'_, BTreeMap<[u8; 32], u32>>> {
        self.runtime_pins
            .lock()
            .map_err(|_| Error::Corrupted("Runtime pin state is poisoned".into()))
    }

    fn runtime_pin_count(&self, hash: &[u8]) -> Result<u32> {
        Ok(self.runtime_pins()?.get(hash).copied().unwrap_or(0))
    }

    /// Durable authenticated occurrences, excluding every transient runtime pin.
    pub(in crate::core) fn logical_ref_count(&self, hash: &[u8]) -> Result<u32> {
        if hash.len() != 32 {
            return Err(Error::Corrupted(
                "Invalid Blake3 CAS hash length".to_string(),
            ));
        }
        let read_txn = self
            .db
            .begin_read()
            .inspect(|_| {
                crate::core::work_metrics::record(
                    crate::core::work_metrics::Counter::CasReadTransaction,
                    1,
                )
            })
            .map_err(|e| Error::database(format!("Failed to begin read: {}", e)))?;

        let table = read_txn
            .open_table(REF_COUNTS_TABLE)
            .map_err(|e| Error::database(format!("Failed to open table: {}", e)))?;

        Self::reference_count_in(&table, hash)
    }

    fn reference_count_in(table: &KvReadTable<'_>, hash: &[u8]) -> Result<u32> {
        let count = table
            .get(hash)
            .inspect(|row| crate::core::work_metrics::cas_point(row.is_some()))
            .map_err(|e| Error::database(format!("Failed to get ref count: {}", e)))?
            .map(|value| UnitRow::decode_wire(value.value()).map(|row| row.reference_count))
            .transpose()?
            .unwrap_or(0);

        Ok(count)
    }

    pub(in crate::core) fn local_protection_count(&self, hash: &[u8]) -> Result<u32> {
        let tx = self
            .db
            .begin_read()
            .inspect(|_| {
                crate::core::work_metrics::record(
                    crate::core::work_metrics::Counter::CasReadTransaction,
                    1,
                )
            })
            .map_err(|e| Error::database(e.to_string()))?;
        read_protection_count(&tx, hash)
    }

    /// Verify a locally held ciphertext unit without fetching or changing recency.
    pub(in crate::core) fn verify_cached_ciphertext(&self, hash: &[u8; 32]) -> Result<Option<u64>> {
        let state = self.state()?;
        Ok(self
            .read_held_locked(&state, hash, false)?
            .map(|bytes| bytes.len() as u64))
    }

    /// Count total chunks
    pub fn count_chunks(&self) -> Result<usize> {
        let read_txn = self
            .db
            .begin_read()
            .inspect(|_| {
                crate::core::work_metrics::record(
                    crate::core::work_metrics::Counter::CasReadTransaction,
                    1,
                )
            })
            .map_err(|e| Error::database(format!("Failed to begin read: {}", e)))?;

        let table = read_txn
            .open_table(REF_COUNTS_TABLE)
            .map_err(|e| Error::database(format!("Failed to open table: {}", e)))?;

        table
            .iter()
            .map_err(db_error)?
            .try_fold(0usize, |count, item| {
                let (_, value) = item.map_err(db_error)?;
                Ok(count + usize::from(UnitRow::decode_wire(value.value())?.reference_count != 0))
            })
    }

    /// Iterate over all chunk hashes
    pub fn iter_chunk_hashes(&self) -> Result<impl Iterator<Item = Result<Vec<u8>>> + '_> {
        let read_txn = self
            .db
            .begin_read()
            .inspect(|_| {
                crate::core::work_metrics::record(
                    crate::core::work_metrics::Counter::CasReadTransaction,
                    1,
                )
            })
            .map_err(|e| Error::database(format!("Failed to begin read: {}", e)))?;

        let table = read_txn
            .open_table(REF_COUNTS_TABLE)
            .map_err(|e| Error::database(format!("Failed to open table: {}", e)))?;

        let mut hashes = Vec::new();
        let iter = table
            .iter()
            .map_err(|e| Error::database(format!("Failed to create iterator: {}", e)))?;

        for item in iter {
            crate::core::work_metrics::record(crate::core::work_metrics::Counter::CasScanRow, 1);
            let (key, value) =
                item.map_err(|e| Error::database(format!("Failed to read item: {}", e)))?;
            if UnitRow::decode_wire(value.value())?.reference_count != 0 {
                hashes.push(Ok(key.value().to_vec()));
            }
        }

        Ok(hashes.into_iter())
    }

    /// Every locally cached unit and its ciphertext length.
    pub fn cached_units(&self) -> Result<Vec<([u8; 32], u64)>> {
        let state = self.state()?;
        self.cached_units_locked(&state)
    }

    fn cached_units_locked(&self, state: &CasState) -> Result<Vec<([u8; 32], u64)>> {
        if !self.standalone {
            let mut units = Vec::new();
            for key in self.iter_chunk_hashes()? {
                let hash = crate::core::helpers::try_bytes_into(&key?)?;
                if let Some(bytes) = self.read_held_locked(state, &hash, false)? {
                    units.push((hash, bytes.len() as u64));
                }
            }
            return Ok(units);
        }
        let mut units = Vec::new();
        let entries = match std::fs::read_dir(&self.staging) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(units),
            Err(error) => return Err(error.into()),
        };
        for entry in entries {
            let entry = entry?;
            if let Some(name) = entry.file_name().to_str()
                && let Some(encoded) = name.strip_prefix("unit-b3-")
                && let Ok(hash) = crate::core::crypto::decode_id_text(encoded, 32)
            {
                units.push((
                    crate::core::helpers::try_bytes_into(&hash)?,
                    entry.metadata()?.len(),
                ));
            }
        }
        units.sort_unstable();
        Ok(units)
    }

    pub(in crate::core) fn promote_received_units(
        &self,
        locator: &crate::core::index::PackLocator,
    ) -> Result<()> {
        if let Some(reader) = &self.state()?.located {
            reader.promote_received(locator)?;
        }
        Ok(())
    }

    pub(in crate::core) fn recover_received_units(&self) -> Result<()> {
        if let Some(reader) = &self.state()?.located {
            reader.recover_received()?;
        }
        Ok(())
    }

    pub(in crate::core) fn cache_confirmed_pack(
        &self,
        locator: &crate::core::index::PackLocator,
        data: &[u8],
    ) -> Result<()> {
        if let Some(reader) = &self.state()?.located {
            reader.store_pack(locator, data)?;
        }
        Ok(())
    }

    pub(in crate::core) fn evict_located_cache(
        &self,
        budget_bytes: u64,
        mut protected: std::collections::HashSet<[u8; 32]>,
    ) -> Result<EvictionReport> {
        let _mutation = self.mutation()?;
        let state = self.state()?;
        protected.extend(self.runtime_pins()?.keys().copied());
        protected.extend(state.staged.keys().copied());
        let Some(reader) = &state.located else {
            return Ok(EvictionReport::default());
        };
        let eviction = reader.evict(budget_bytes, &protected)?;
        let mut removed = Vec::new();
        for (hash, _) in eviction.removed {
            if !reader.holds(&hash)? {
                removed.push(hash);
            }
        }
        if !removed.is_empty() {
            let transaction = self.db.begin_write().map_err(db_error)?;
            for hash in removed {
                unit_index::write_cache_native(&transaction, &hash, false)?;
            }
            transaction.commit().map_err(db_error)?;
        }
        Ok(eviction.report)
    }

    pub(in crate::core) fn allocated_cache_bytes(&self) -> Result<u64> {
        let state = self.state()?;
        match &state.located {
            Some(reader) => reader.allocated_cache_bytes(),
            None => Ok(0),
        }
    }

    /// Evict least recently used cached ciphertext until at most
    /// `max_bytes` remain, never touching `protected` units. Reference
    /// counts are kept: an evicted unit is fetched again when read.
    pub fn evict_to_budget(
        &self,
        max_bytes: u64,
        protected: &std::collections::HashSet<[u8; 32]>,
    ) -> Result<EvictionReport> {
        if !self.standalone {
            return self.evict_located_cache(max_bytes, protected.clone());
        }
        let _mutation = self.mutation()?;
        let mut state = self.state()?;
        let units = self.cached_units_locked(&state)?;
        let mut report = EvictionReport {
            cached_bytes: units.iter().map(|(_, length)| *length).sum(),
            ..EvictionReport::default()
        };
        if report.cached_bytes <= max_bytes {
            return Ok(report);
        }
        let mut ordered = units;
        ordered.sort_unstable_by_key(|(hash, _)| {
            (state.touched.get(hash).copied().unwrap_or(0), *hash)
        });
        for (hash, length) in ordered {
            if report.cached_bytes <= max_bytes {
                break;
            }
            if protected.contains(&hash)
                || state.staged.contains_key(&hash)
                || self.runtime_pin_count(&hash)? != 0
                || self.local_protection_count(&hash)? != 0
            {
                continue;
            }
            self.release_address(&state, &hash)?;
            state.touched.remove(&hash);
            report.cached_bytes -= length;
            report.evicted_bytes += length;
            report.evicted_units += 1;
        }
        Ok(report)
    }
}

fn validate_hash(hash: &[u8]) -> Result<()> {
    if hash.len() != 32 {
        Err(Error::Corrupted("Invalid Blake3 CAS hash length".into()))
    } else {
        Ok(())
    }
}

/// What a reader knows of a copy's length before reading it. A locator
/// states an exact range; a unit reference gives only its plaintext length,
/// which bounds a copy under any scheme this build opens but does not fix it.
#[derive(Clone, Copy, Debug)]
enum CopyLength {
    Any,
    Exact(u64),
    AtMost(u64),
}

fn check_length(data: &[u8], expected: CopyLength) -> Result<()> {
    let length = data.len() as u64;
    let fits = match expected {
        CopyLength::Any => true,
        CopyLength::Exact(exact) => length == exact,
        CopyLength::AtMost(bound) => length <= bound,
    };
    if !fits {
        return Err(Error::Corrupted("CAS object length mismatch".into()));
    }
    Ok(())
}

fn verify_with(
    verifier: &dyn UnitVerifier,
    hash: &[u8],
    stated: StatedEncryption,
    data: &[u8],
    expected: CopyLength,
) -> Result<StatedEncryption> {
    check_length(data, expected)?;
    verifier.verify(&crate::core::helpers::try_bytes_into(hash)?, stated, data)
}

/// Keep the refusal a read reports when no candidate is left. A copy under a
/// scheme this build does not open outranks missing, timed-out and damaged
/// copies, so the reader learns that a newer version reads the content; a
/// locked or denied vault outranks both. Otherwise the latest refusal wins.
fn keep_refusal(slot: &mut Option<Error>, error: Error) {
    fn rank(error: &Error) -> u8 {
        match error {
            Error::Locked(_) | Error::Owned(_) | Error::Sealed | Error::PermissionDenied(_) => 2,
            Error::UnsupportedContentScheme(_) => 1,
            _ => 0,
        }
    }
    if slot.as_ref().is_none_or(|kept| rank(&error) >= rank(kept)) {
        *slot = Some(error);
    }
}

/// A check that takes the first copy as held; its opener checks it later.
fn accept_any(stated: StatedEncryption, _data: &[u8]) -> Result<StatedEncryption> {
    Ok(stated)
}

/// The verifier of a locked vault: no fetched unit is accepted.
struct Refused;

impl UnitVerifier for Refused {
    fn verify(
        &self,
        _unit: &[u8; 32],
        _stated: StatedEncryption,
        _ciphertext: &[u8],
    ) -> Result<StatedEncryption> {
        Err(Error::Locked("Vault is locked".into()))
    }
}

/// Stage bytes named by their own BLAKE3, as a standalone store names them.
#[cfg(test)]
fn stage_test_unit(cas: &ContentAddressedStorage, data: &[u8]) -> Result<[u8; 32]> {
    let unit = *blake3::hash(data).as_bytes();
    cas.put_staged_chunk(&unit, data)?;
    Ok(unit)
}

#[cfg(test)]
mod wire_tests {
    use super::*;

    #[test]
    fn local_protection_golden_row_is_canonical_and_nonzero() -> Result<()> {
        let bytes = include_bytes!("../../../tests/core/vectors/local-protection-count.pb");
        assert_eq!(ProtectionCount(300).encode_wire()?, bytes);
        assert_eq!(ProtectionCount::decode_wire(bytes)?, ProtectionCount(300));
        assert!(ProtectionCount::decode_wire(&[]).is_err());
        assert!(ProtectionCount::decode_wire(&[0x08]).is_err());
        Ok(())
    }
    use crate::core::storage::metadata_store::TxRead;

    type TestResult<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;
    type DatabaseRows = Vec<(String, Vec<(Vec<u8>, Vec<u8>)>)>;

    fn rows(db: &KvDatabase) -> TestResult<DatabaseRows> {
        let tx = db.begin_read()?;
        let mut output = Vec::new();
        for name in tx.list_tables()? {
            let table = tx.open_table_by_name(&name)?;
            let mut values = Vec::new();
            for row in table.iter()? {
                let (key, value) = row?;
                values.push((key.value().to_vec(), value.value().to_vec()));
            }
            output.push((name, values));
        }
        output.sort_by(|left, right| left.0.cmp(&right.0));
        Ok(output)
    }

    #[test]
    fn imported_logical_references_share_commit_rollback_and_validation() -> TestResult {
        use crate::core::storage::metadata_store::Table;
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("metadata.redb");
        let mut store = MetadataStore::create(&path)?;
        store.unlock(&[9; 32], false)?;
        let cas = ContentAddressedStorage::create_shared(directory.path().join("storage"), &store)?;
        let hash = [3; 32];
        {
            let tx = store.write()?;
            tx.put_sealed(Table::Settings, b"logical-import", &1u64)?;
            cas.publish_logical_references(&tx, &[hash, hash])?;
            assert_eq!(cas.get_ref_count(&hash)?, 0);
        }
        assert_eq!(cas.get_ref_count(&hash)?, 0);
        assert_eq!(
            store
                .read()?
                .get_sealed::<u64>(Table::Settings, b"logical-import")?,
            None
        );
        let mut other = MetadataStore::create(directory.path().join("other.redb"))?;
        other.unlock(&[8; 32], false)?;
        {
            let tx = other.write()?;
            assert!(matches!(
                cas.publish_logical_references(&tx, &[hash]),
                Err(Error::InvalidConfig(_))
            ));
        }
        {
            let tx = store.write()?;
            tx.put_sealed(Table::Settings, b"logical-import", &2u64)?;
            cas.publish_logical_references(&tx, &[hash, hash])?;
            tx.commit()?;
        }
        assert_eq!(cas.get_ref_count(&hash)?, 2);
        assert!(!cas.has_cached_chunk(&hash)?);
        drop(cas);
        drop(store);
        let mut store = MetadataStore::open(&path)?;
        store.unlock(&[9; 32], false)?;
        let cas = ContentAddressedStorage::open_shared(directory.path().join("storage"), &store)?;
        assert_eq!(
            store
                .read()?
                .get_sealed::<u64>(Table::Settings, b"logical-import")?,
            Some(2)
        );
        assert_eq!(cas.get_ref_count(&hash)?, 2);
        let malformed = [4; 32];
        {
            let tx = store.write()?;
            tx.content_transaction(&cas.db)?
                .open_table(REF_COUNTS_TABLE)?
                .insert(malformed.as_slice(), &[0x08][..])?;
            tx.commit()?;
        }
        {
            let tx = store.write()?;
            assert!(
                cas.publish_logical_references(&tx, &[hash, malformed])
                    .is_err()
            );
            // Handling a validation error cannot leave a partial count update.
            tx.commit()?;
        }
        assert_eq!(cas.get_ref_count(&hash)?, 2);
        assert!(cas.get_ref_count(&malformed).is_err());
        Ok(())
    }

    #[test]
    fn batch_staging_cancellation_keeps_committed_and_other_owner_bytes() -> TestResult {
        let directory = tempfile::tempdir()?;
        let cas = ContentAddressedStorage::create(directory.path())?;
        let committed: [u8; 32] =
            crate::core::helpers::try_bytes_into(&cas.put_chunk(b"committed")?)?;
        stage_test_unit(&cas, b"committed")?;
        let shared: [u8; 32] = stage_test_unit(&cas, b"shared staging")?;
        cas.retain_staged_chunks(&[shared, shared])?;
        let mut hashes = vec![committed, shared, shared];
        for index in 0u32..1024 {
            hashes.push(stage_test_unit(&cas, &index.to_le_bytes())?);
        }
        cas.release_staged_chunks(&hashes)?;
        assert_eq!(cas.staged_reference_count()?, 1);
        assert_eq!(cas.get_ref_count(&committed)?, 1);
        assert_eq!(cas.get_chunk(&committed)?, Some(b"committed".to_vec()));
        assert_eq!(cas.get_chunk(&shared)?, Some(b"shared staging".to_vec()));
        for hash in &hashes[3..] {
            assert!(!cas.has_cached_chunk(hash)?);
        }
        cas.release_staged_chunks(&[shared])?;
        assert_eq!(cas.staged_reference_count()?, 0);
        assert!(!cas.has_cached_chunk(&shared)?);
        assert_eq!(cas.get_chunk(&committed)?, Some(b"committed".to_vec()));
        Ok(())
    }

    #[test]
    fn staged_location_reference_and_metadata_share_commit_and_rollback() -> TestResult {
        use crate::core::storage::metadata_store::Table;
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("metadata.redb");
        let mut store = MetadataStore::create(&path)?;
        store.unlock(&[9; 32], false)?;
        let cas = ContentAddressedStorage::create_shared(directory.path(), &store)?;
        let data = b"fsynced staged ciphertext";
        let hash = stage_test_unit(&cas, data)?;
        assert_eq!(cas.get_staged_write_chunk(&hash)?, Some(data.to_vec()));
        assert_eq!(cas.get_ref_count(&hash)?, 0);
        {
            let tx = store.write()?;
            tx.put_sealed(Table::Settings, b"atomic-publication", &1u64)?;
            cas.publish_staged_chunks(&tx, &[hash])?;
            // Independent MVCC readers cannot observe either unfinished index.
            assert_eq!(cas.get_ref_count(&hash)?, 0);
        }
        assert_eq!(cas.get_ref_count(&hash)?, 0);
        assert_eq!(
            store
                .read()?
                .get_sealed::<u64>(Table::Settings, b"atomic-publication")?,
            None
        );

        let mut other = MetadataStore::create(directory.path().join("other.redb"))?;
        other.unlock(&[8; 32], false)?;
        {
            let foreign = other.write()?;
            assert!(matches!(
                cas.publish_staged_chunks(&foreign, &[hash]),
                Err(Error::InvalidConfig(_))
            ));
        }
        {
            let tx = store.write()?;
            tx.put_sealed(Table::Settings, b"atomic-publication", &2u64)?;
            cas.publish_staged_chunks(&tx, &[hash])?;
            tx.commit()?;
        }
        cas.promote_staged_chunks(&[hash])?;
        assert_eq!(cas.get_ref_count(&hash)?, 1);
        assert!(cas.get_staged_write_chunk(&hash)?.is_none());
        drop(cas);
        drop(store);
        let mut store = MetadataStore::open(&path)?;
        store.unlock(&[9; 32], false)?;
        let cas = ContentAddressedStorage::open_shared(directory.path(), &store)?;
        assert_eq!(
            store
                .read()?
                .get_sealed::<u64>(Table::Settings, b"atomic-publication")?,
            Some(2)
        );
        assert_eq!(cas.get_ref_count(&hash)?, 1);
        assert_eq!(cas.get_staged_write_chunk(&hash)?, None);
        Ok(())
    }

    #[test]
    fn shared_database_rejects_missing_content_tables_without_repair() -> TestResult {
        let directory = tempfile::tempdir()?;
        for (index, definition) in CONTENT_TABLES.into_iter().enumerate() {
            let root = directory.path().join(index.to_string());
            std::fs::create_dir(&root)?;
            let path = root.join("metadata.redb");
            let store = MetadataStore::create(&path)?;
            let cas = ContentAddressedStorage::unlocated_fixture(&root, &store)?;
            cas.put_chunk(b"durable ciphertext before table loss")?;
            drop(cas);
            std::fs::remove_dir_all(root.join("staging"))?;
            let transaction = store.db.begin_write()?;
            transaction.delete_table(definition.name())?;
            transaction.commit()?;
            let before = rows(&store.db)?;
            drop(store);
            assert!(matches!(
                MetadataStore::open(&path),
                Err(Error::Corrupted(_))
            ));
            assert!(!root.join("staging").exists());
            let database = KvDatabase::open_redb(&path)?;
            assert_eq!(rows(&database)?, before);
        }
        Ok(())
    }

    #[test]
    fn shared_database_concurrent_content_and_metadata_commits_survive_reopen() -> TestResult {
        // A deadline reports a lock-order cycle without hanging the test process.
        // The worker owns the temporary vault until all storage users finish.
        let (sender, receiver) = std::sync::mpsc::sync_channel(1);
        let worker = std::thread::spawn(move || {
            let result = (|| -> TestResult {
                let directory = tempfile::tempdir()?;
                let path = directory.path().join("metadata.redb");
                let mut store = MetadataStore::create(&path)?;
                store.unlock(&[9; 32], false)?;
                let cas = ContentAddressedStorage::unlocated_fixture(
                    directory.path().join("storage"),
                    &store,
                )?;
                let barrier = std::sync::Barrier::new(2);
                std::thread::scope(|scope| -> TestResult {
                    let content = scope.spawn(|| -> Result<()> {
                        barrier.wait();
                        for value in 0..32u8 {
                            cas.put_chunk(&[value; 32])?;
                        }
                        Ok(())
                    });
                    let metadata = scope.spawn(|| -> Result<()> {
                        barrier.wait();
                        for value in 0..32u64 {
                            let transaction = store.write()?;
                            transaction.put_sealed(
                                super::super::metadata_store::Table::Settings,
                                b"coordinated-write",
                                &value,
                            )?;
                            cas.allow_live_units_after_commit(&Default::default(), || {
                                transaction.commit()
                            })?;
                        }
                        Ok(())
                    });
                    content.join().map_err(|_| "content worker panicked")??;
                    metadata.join().map_err(|_| "metadata worker panicked")??;
                    Ok(())
                })?;
                drop(cas);
                drop(store);
                let mut store = MetadataStore::open(&path)?;
                store.unlock(&[9; 32], false)?;
                let cas = ContentAddressedStorage::unlocated_fixture(
                    directory.path().join("storage"),
                    &store,
                )?;
                for value in 0..32u8 {
                    let ciphertext = [value; 32];
                    let hash = blake3::hash(&ciphertext);
                    assert_eq!(cas.get_chunk(hash.as_bytes())?, Some(ciphertext.to_vec()));
                    assert_eq!(cas.get_ref_count(hash.as_bytes())?, 1);
                }
                assert_eq!(
                    store.read()?.get_sealed::<u64>(
                        super::super::metadata_store::Table::Settings,
                        b"coordinated-write",
                    )?,
                    Some(31)
                );
                assert!(!directory.path().join("storage/metadata.redb").exists());
                Ok(())
            })();
            let _ = sender.send(result.map_err(|error| error.to_string()));
        });
        receiver
            .recv_timeout(std::time::Duration::from_secs(20))?
            .map_err(|error| format!("Shared database worker failed: {error}"))?;
        worker
            .join()
            .map_err(|_| "shared database worker panicked")?;
        Ok(())
    }

    #[test]
    fn semantic_values_have_independent_protobuf_vectors_and_keep_range_validation() -> TestResult {
        let row = UnitRow {
            reference_count: 1,
            cache_present: true,
            ..Default::default()
        };
        assert_eq!(
            row.encode_wire()?,
            include_bytes!("../../../tests/core/vectors/local-unit-index.pb")
        );
        assert_eq!(UnitRow::decode_wire(&row.encode_wire()?)?, row);
        assert!(
            UnitRow {
                reference_count: 0,
                cache_present: false,
                ..row
            }
            .encode_wire()
            .is_err()
        );
        assert!(UnitRow::decode_wire(&[]).is_err());
        let count_only = UnitRow {
            reference_count: 300,
            ..Default::default()
        };
        let bytes = [0x08, 0xac, 0x02];
        assert_eq!(count_only.encode_wire()?, bytes);
        assert_eq!(UnitRow::decode_wire(&bytes)?, count_only);
        assert!(UnitRow::decode_wire(&[0x08]).is_err());
        Ok(())
    }

    #[test]
    fn genuinely_new_schema_and_semantic_values_survive_reopen() -> TestResult {
        let directory = tempfile::tempdir()?;
        let cas = ContentAddressedStorage::create(directory.path())?;
        let hash = cas.put_chunk(b"protobuf CAS ciphertext")?;
        cas.retain_logical_chunk(&hash)?;
        let hash_array = crate::core::helpers::try_bytes_into(&hash)?;
        cas.state()?.touched.insert(hash_array, 16384);
        cas.evict_to_budget(u64::MAX, &std::collections::HashSet::new())?;
        {
            let tx = cas.db.begin_read()?;
            assert_eq!(
                tx.open_table(SETTINGS_TABLE)?
                    .get(schema::SCHEMA_KEY)?
                    .ok_or_else(|| Error::Corrupted("Missing fixture schema".into()))?
                    .value(),
                [0x08, 0x01]
            );
            assert_eq!(
                tx.open_table(REF_COUNTS_TABLE)?
                    .get(hash.as_slice())?
                    .ok_or_else(|| Error::Corrupted("Missing fixture count".into()))?
                    .value(),
                [0x08, 0x02]
            );
        }
        let before = rows(&cas.db)?;
        assert!(matches!(
            ContentAddressedStorage::create(directory.path()),
            Err(Error::AlreadyExists(_))
        ));
        assert_eq!(rows(&cas.db)?, before);
        drop(cas);
        let cas = ContentAddressedStorage::open(directory.path())?;
        assert_eq!(rows(&cas.db)?, before);
        assert_eq!(cas.get_ref_count(&hash)?, 2);
        assert_eq!(
            cas.get_chunk(&hash)?
                .ok_or_else(|| Error::Corrupted("Missing fixture ciphertext".into()))?,
            b"protobuf CAS ciphertext"
        );
        Ok(())
    }

    #[test]
    fn invalid_existing_schema_or_missing_table_never_initializes_or_creates_packs() -> TestResult {
        let directory = tempfile::tempdir()?;
        for case in 0..7 {
            let root = directory.path().join(format!("invalid-{case}"));
            let cas = ContentAddressedStorage::create(&root)?;
            cas.retain_logical_chunk(&[7; 32])?;
            drop(cas);
            let db = KvDatabase::open_redb(root.join("metadata.redb"))?;
            let tx = db.begin_write()?;
            match case {
                0 => {
                    tx.delete_table(SETTINGS_TABLE.name())?;
                }
                1 => {
                    tx.open_table(SETTINGS_TABLE)?.remove(schema::SCHEMA_KEY)?;
                }
                2 => {
                    tx.open_table(SETTINGS_TABLE)?
                        .insert(schema::SCHEMA_KEY, &[][..])?;
                }
                3 => {
                    tx.open_table(SETTINGS_TABLE)?
                        .insert(schema::SCHEMA_KEY, &[0x08, 0x00][..])?;
                }
                4 => {
                    tx.open_table(SETTINGS_TABLE)?
                        .insert(schema::SCHEMA_KEY, &[0x08][..])?;
                }
                5 => {
                    tx.open_table(SETTINGS_TABLE)?
                        .insert(schema::SCHEMA_KEY, &[0x08, 0x02][..])?;
                }
                _ => {
                    tx.delete_table(PROTECT_COUNTS_TABLE.name())?;
                }
            }
            tx.commit()?;
            let before = rows(&db)?;
            drop(db);
            assert!(ContentAddressedStorage::open(&root).is_err());
            assert!(!root.join("staging").exists());
            let db = KvDatabase::open_redb(root.join("metadata.redb"))?;
            assert_eq!(rows(&db)?, before);
        }
        Ok(())
    }

    #[test]
    fn malformed_values_fail_without_zero_fallback_or_partial_reference_updates() -> TestResult {
        let directory = tempfile::tempdir()?;
        let cas = ContentAddressedStorage::create(directory.path())?;
        let hash = [8; 32];
        assert_eq!(cas.get_ref_count(&hash)?, 0);
        let tx = cas.db.begin_write()?;
        tx.open_table(REF_COUNTS_TABLE)?
            .insert(hash.as_slice(), &[0x08][..])?;
        tx.commit()?;
        let before = rows(&cas.db)?;
        assert!(matches!(cas.get_ref_count(&hash), Err(Error::Corrupted(_))));
        assert!(cas.retain_logical_chunk(&hash).is_err());
        assert!(cas.delete_chunk(&hash).is_err());
        assert!(cas.retain_snapshot_chunks([hash.as_slice()]).is_err());
        assert_eq!(rows(&cas.db)?, before);
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn runtime_pin_batch_keeps_duplicate_counts_and_rolls_back_on_overflow() -> Result<()> {
        let root = tempfile::tempdir()?;
        let cas = ContentAddressedStorage::create(root.path())?;
        let first = [1; 32];
        let second = [2; 32];
        cas.pin_runtime_chunks(&[first, first, second])?;
        assert_eq!(cas.runtime_pin_count(&first)?, 2);
        assert_eq!(cas.runtime_pin_count(&second)?, 1);
        let tx = cas.db.begin_write().map_err(db_error)?;
        {
            let mut table = tx.open_table(REF_COUNTS_TABLE).map_err(db_error)?;
            table
                .insert(
                    second.as_slice(),
                    UnitRow {
                        reference_count: u32::MAX,
                        ..Default::default()
                    }
                    .encode_wire()?
                    .as_slice(),
                )
                .map_err(db_error)?;
        }
        tx.commit().map_err(db_error)?;
        assert!(cas.pin_runtime_chunks(&[first, second]).is_err());
        assert_eq!(cas.runtime_pin_count(&first)?, 2);
        assert_eq!(cas.runtime_pin_count(&second)?, 1);
        cas.unpin_runtime_chunks(&[first, first, second])?;
        assert_eq!(cas.runtime_pin_count(&first)?, 0);
        assert_eq!(cas.runtime_pin_count(&second)?, 0);
        Ok(())
    }

    #[test]
    fn missing_cache_reconciliation_resumes_past_unavailable_units() -> Result<()> {
        let root = tempfile::tempdir()?;
        let path = root.path().join("cache");
        let cas = ContentAddressedStorage::create(&path)?;
        let hash = cas.put_chunk(b"retained-reconcile-cache")?;
        assert_ne!(hash[0], 0);
        let row = UnitRow {
            reference_count: 1,
            ..Default::default()
        };
        let tx = cas.db.begin_write().map_err(db_error)?;
        {
            let mut units = tx.open_table(REF_COUNTS_TABLE).map_err(db_error)?;
            for ordinal in 0..512u32 {
                let mut missing = [0; 32];
                missing[28..].copy_from_slice(&ordinal.to_be_bytes());
                unit_index::write_native(&tx, &mut units, &missing, &row)?;
            }
            // Model a durable cache write followed by interruption before its
            // newly cached state was recorded.
            unit_index::write_native(&tx, &mut units, &hash, &row)?;
        }
        tx.commit().map_err(db_error)?;
        let recorded = |cas: &ContentAddressedStorage| -> Result<UnitRow> {
            let tx = cas.db.begin_read().map_err(db_error)?;
            unit_index::read_native(&tx.open_table(REF_COUNTS_TABLE).map_err(db_error)?, &hash)
        };
        cas.reconcile_missing_cached()?;
        assert!(!recorded(&cas)?.cache_present);
        drop(cas);
        let cas = ContentAddressedStorage::open(&path)?;
        cas.reconcile_missing_cached()?;
        let row = recorded(&cas)?;
        assert!(row.cache_present);
        assert_eq!(row.reference_count, 1);
        assert_eq!(
            cas.get_cached_chunk(&hash)?.as_deref(),
            Some(b"retained-reconcile-cache".as_slice())
        );
        Ok(())
    }
    use tempfile::TempDir;

    struct TestSource {
        data: Vec<u8>,
        calls: std::sync::atomic::AtomicUsize,
    }

    impl TestSource {
        fn new(data: &[u8]) -> Self {
            Self {
                data: data.to_vec(),
                calls: std::sync::atomic::AtomicUsize::new(0),
            }
        }
    }

    impl CiphertextSource for TestSource {
        fn fetch_ciphertext(&self, _hash_bytes: &[u8]) -> Result<Option<Vec<u8>>> {
            self.calls
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Ok(Some(self.data.clone()))
        }
    }

    struct StreamingSource {
        cas: std::sync::Weak<ContentAddressedStorage>,
        hash: [u8; 32],
        data: Vec<u8>,
        expected_publication: bool,
    }

    impl CiphertextSource for StreamingSource {
        fn fetch_ciphertext(&self, _: &[u8]) -> Result<Option<Vec<u8>>> {
            Err(Error::Other(
                "prefetch must consume the streaming source".into(),
            ))
        }

        fn fetch_units_to(
            &self,
            hashes: &[[u8; 32]],
            accept: &mut dyn FnMut([u8; 32], StatedEncryption, &[u8]) -> Result<()>,
        ) -> Result<()> {
            assert_eq!(hashes, &[self.hash]);
            // Source work and the publication callback must each return the
            // CAS lock, so sources can inspect a CAS without a deadlock.
            let cas = self.cas.upgrade().unwrap();
            assert!(!cas.has_cached_chunk(&self.hash)?);
            accept([0; 32], None, &self.data)?;
            let mut bad = self.data.clone();
            bad[0] ^= 1;
            accept(self.hash, None, &bad)?;
            assert!(!cas.has_cached_chunk(&self.hash)?);
            accept(self.hash, None, &self.data)?;
            assert_eq!(cas.has_cached_chunk(&self.hash)?, self.expected_publication);
            Ok(())
        }
    }

    #[test]
    fn streaming_prefetch_checks_hash_and_length_before_immediate_publication() {
        // A prefetch budget bounds a copy from above: a copy at or below it
        // is published, a longer one is refused before verification.
        for (bound_delta_bytes, published) in [(0i64, true), (1, true), (-1, false)] {
            let root = tempfile::tempdir().unwrap();
            let cas = Arc::new(ContentAddressedStorage::create(root.path()).unwrap());
            let data = vec![0x83; 64 * 1024 + 16];
            let hash = *blake3::hash(&data).as_bytes();
            let length_bytes = data.len() as u64;
            cas.retain_logical_chunk(&hash).unwrap();
            cas.set_content_source(Some(Arc::new(StreamingSource {
                cas: Arc::downgrade(&cas),
                hash,
                data,
                expected_publication: published,
            })))
            .unwrap();
            cas.prefetch_chunks(&[(hash, length_bytes.saturating_add_signed(bound_delta_bytes))])
                .unwrap();
            assert_eq!(cas.has_cached_chunk(&hash).unwrap(), published);
            if published {
                let cached = cas.get_cached_chunk(&hash).unwrap().unwrap();
                assert_eq!(cached.len() as u64, length_bytes);
                assert_eq!(blake3::hash(&cached).as_bytes(), &hash);
            }
        }
    }

    #[test]
    fn metadata_queries_never_fetch_and_verified_reads_cache_without_extra_references() {
        let dir = TempDir::new().unwrap();
        let cas = ContentAddressedStorage::create(dir.path()).unwrap();
        let data = b"ciphertext fetched on demand";
        let hash = blake3::hash(data).as_bytes().to_vec();
        cas.retain_logical_chunk(&hash).unwrap();
        let source = Arc::new(TestSource::new(data));
        cas.set_content_source(Some(source.clone())).unwrap();
        assert!(!cas.has_cached_chunk(&hash).unwrap());
        assert!(cas.get_cached_chunk(&hash).unwrap().is_none());
        assert_eq!(cas.cached_size_bytes().unwrap(), 0);
        assert_eq!(cas.get_ref_count(&hash).unwrap(), 1);
        assert_eq!(source.calls.load(std::sync::atomic::Ordering::Relaxed), 0);
        assert_eq!(
            cas.get_chunk_with_length(&hash, data.len() as u64)
                .unwrap()
                .unwrap(),
            data
        );
        assert!(cas.has_cached_chunk(&hash).unwrap());
        assert_eq!(cas.reclaim_unreferenced_chunks().unwrap(), 0);
        assert_eq!(cas.get_cached_chunk(&hash).unwrap().unwrap(), data);
        assert_eq!(cas.get_ref_count(&hash).unwrap(), 1);
        assert_eq!(source.calls.load(std::sync::atomic::Ordering::Relaxed), 1);
        assert_eq!(cas.get_chunk(&hash).unwrap().unwrap(), data);
        assert_eq!(source.calls.load(std::sync::atomic::Ordering::Relaxed), 1);
        cas.set_content_source(None).unwrap();
        drop(cas);
        let cas = ContentAddressedStorage::open(dir.path()).unwrap();
        assert_eq!(cas.get_chunk(&hash).unwrap().unwrap(), data);
        assert_eq!(cas.get_ref_count(&hash).unwrap(), 1);
    }

    #[test]
    fn fetched_wrong_length_or_hash_is_rejected_without_cache_publication() {
        let dir = TempDir::new().unwrap();
        let cas = ContentAddressedStorage::create(dir.path()).unwrap();
        let wanted = b"correct ciphertext";
        let hash = blake3::hash(wanted).as_bytes().to_vec();
        let wrong_source = Arc::new(TestSource::new(b"wrong ciphertext"));
        cas.set_content_source(Some(wrong_source)).unwrap();
        assert!(matches!(cas.get_chunk(&hash), Err(Error::Corrupted(_))));
        assert!(!cas.has_cached_chunk(&hash).unwrap());
        assert_eq!(cas.cached_size_bytes().unwrap(), 0);
        let good_source = Arc::new(TestSource::new(wanted));
        cas.set_content_source(Some(good_source.clone())).unwrap();
        assert!(matches!(
            cas.get_chunk_with_length(&hash, wanted.len() as u64 + 1),
            Err(Error::Corrupted(_))
        ));
        assert!(!cas.has_cached_chunk(&hash).unwrap());
        assert!(matches!(
            cas.get_chunk_with_length(&hash, SOURCE_MAX_SIZE_BYTES as u64 + 1),
            Err(Error::Corrupted(_))
        ));
        assert_eq!(
            good_source.calls.load(std::sync::atomic::Ordering::Relaxed),
            1
        );
        cas.set_content_source(None).unwrap();
        assert!(cas.get_chunk(&hash).unwrap().is_none());
    }

    /// A test-only stand-in for two schemes: both bytes are valid copies of
    /// one unit, of different lengths. No production scheme number is used;
    /// the verifier accepts exactly these two copies.
    struct TwoCopies {
        unit: [u8; 32],
        copies: [Vec<u8>; 2],
    }

    impl UnitVerifier for TwoCopies {
        fn verify(
            &self,
            unit: &[u8; 32],
            _stated: StatedEncryption,
            ciphertext: &[u8],
        ) -> Result<StatedEncryption> {
            if *unit == self.unit && self.copies.iter().any(|copy| copy == ciphertext) {
                Ok(None)
            } else {
                Err(Error::Corrupted("Not a copy of the unit".into()))
            }
        }
    }

    struct OneCopy(Vec<u8>);

    impl CiphertextSource for OneCopy {
        fn fetch_ciphertext(&self, _hash_bytes: &[u8]) -> Result<Option<Vec<u8>>> {
            Ok(Some(self.0.clone()))
        }
    }

    #[test]
    fn copies_of_one_unit_with_different_lengths_read_by_bound_and_exact_range() {
        let unit = [0x5a; 32];
        let long = vec![0x11; 4096 + 40];
        let short = vec![0x22; 1000 + 40];
        let bound = long.len() as u64;
        for copy in [&long, &short] {
            let dir = TempDir::new().unwrap();
            let cas = ContentAddressedStorage::create(dir.path()).unwrap();
            cas.set_unit_verifier(Arc::new(TwoCopies {
                unit,
                copies: [long.clone(), short.clone()],
            }))
            .unwrap();
            cas.retain_logical_chunk(&unit).unwrap();
            cas.set_content_source(Some(Arc::new(OneCopy(copy.clone()))))
                .unwrap();
            // An exact range of another copy's length never admits this one.
            let other = if copy == &long { &short } else { &long };
            assert!(matches!(
                cas.get_chunk_with_length(&unit, other.len() as u64),
                Err(Error::Corrupted(_))
            ));
            assert!(!cas.has_cached_chunk(&unit).unwrap());
            // A budget from the plaintext length admits either copy.
            cas.prefetch_chunks(&[(unit, bound)]).unwrap();
            assert!(cas.has_cached_chunk(&unit).unwrap());
            let mut seen = None;
            let read = cas
                .get_unit(&unit, &mut |stated, data| {
                    seen = Some(data.len());
                    Ok(stated)
                })
                .unwrap();
            assert_eq!(read.as_ref(), Some(copy));
            assert_eq!(seen, Some(copy.len()));
            assert_eq!(
                cas.get_chunk_with_length(&unit, copy.len() as u64).unwrap(),
                Some(copy.clone())
            );
        }
        // A copy longer than the budget is refused before verification.
        let dir = TempDir::new().unwrap();
        let cas = ContentAddressedStorage::create(dir.path()).unwrap();
        cas.set_unit_verifier(Arc::new(TwoCopies {
            unit,
            copies: [long.clone(), short.clone()],
        }))
        .unwrap();
        cas.retain_logical_chunk(&unit).unwrap();
        cas.set_content_source(Some(Arc::new(OneCopy(long.clone()))))
            .unwrap();
        cas.prefetch_chunks(&[(unit, short.len() as u64)]).unwrap();
        assert!(!cas.has_cached_chunk(&unit).unwrap());
    }

    #[test]
    fn an_unopened_scheme_outranks_copy_errors_but_not_a_locked_vault() {
        let mut kept = None;
        keep_refusal(&mut kept, Error::ContentUnavailable);
        keep_refusal(&mut kept, Error::UnsupportedContentScheme(99));
        keep_refusal(&mut kept, Error::ContentUnavailable);
        keep_refusal(&mut kept, Error::Corrupted("damaged".into()));
        keep_refusal(&mut kept, Error::Timeout("slow".into()));
        assert!(matches!(kept, Some(Error::UnsupportedContentScheme(99))));
        keep_refusal(&mut kept, Error::Locked("locked".into()));
        keep_refusal(&mut kept, Error::UnsupportedContentScheme(7));
        assert!(matches!(kept, Some(Error::Locked(_))));
        let mut kept = None;
        keep_refusal(&mut kept, Error::Corrupted("first".into()));
        keep_refusal(&mut kept, Error::ContentUnavailable);
        assert!(matches!(kept, Some(Error::ContentUnavailable)));
    }

    /// Offers one copy that states a scheme this build does not open.
    struct FutureCopy;

    impl CiphertextSource for FutureCopy {
        fn fetch_ciphertext(&self, _hash_bytes: &[u8]) -> Result<Option<Vec<u8>>> {
            Ok(None)
        }

        fn fetch_unit_checked(
            &self,
            _hash: &[u8; 32],
            check: &mut UnitCheck<'_>,
        ) -> Result<Option<(StatedEncryption, Vec<u8>)>> {
            let stated = Some(crate::core::index::UnitEncryption {
                scheme: crate::core::index::ContentScheme::from_code(99)?,
                ..crate::core::index::UnitEncryption::TEST
            });
            check(stated, b"future")?;
            Ok(None)
        }
    }

    #[test]
    fn a_read_left_with_an_unopened_copy_asks_for_an_upgrade() {
        let dir = TempDir::new().unwrap();
        let cas = ContentAddressedStorage::create(dir.path()).unwrap();
        let unit = [0x42; 32];
        cas.add_content_source(Arc::new(FutureCopy)).unwrap();
        cas.add_content_source(Arc::new(UnavailableSource {
            error: true,
            identity: Some("later"),
        }))
        .unwrap();
        let refused = cas.get_unit(&unit, &mut |stated, _| match stated {
            Some(encryption) if !encryption.scheme.is_opened() => {
                Err(Error::UnsupportedContentScheme(encryption.scheme.code()))
            }
            _ => Ok(stated),
        });
        assert!(matches!(refused, Err(Error::UnsupportedContentScheme(99))));
    }

    struct UnavailableSource {
        error: bool,
        identity: Option<&'static str>,
    }

    #[test]
    fn unreachable_content_sources_report_content_unavailable() {
        let dir = TempDir::new().unwrap();
        let cas = ContentAddressedStorage::create(dir.path()).unwrap();
        cas.add_content_source(Arc::new(UnavailableSource {
            error: true,
            identity: None,
        }))
        .unwrap();
        let hash = *blake3::hash(b"missing").as_bytes();
        assert!(matches!(
            cas.get_chunk(&hash),
            Err(Error::ContentUnavailable)
        ));
    }

    impl CiphertextSource for UnavailableSource {
        fn source_id(&self) -> Option<String> {
            self.identity.map(str::to_owned)
        }

        fn fetch_ciphertext(&self, _hash_bytes: &[u8]) -> Result<Option<Vec<u8>>> {
            if self.error {
                Err(Error::NetworkError("Test peer is unavailable".into()))
            } else {
                Ok(None)
            }
        }
    }

    #[test]
    fn multiple_sources_continue_after_absence_network_and_integrity_failures() {
        let dir = TempDir::new().unwrap();
        let cas = ContentAddressedStorage::create(dir.path()).unwrap();
        let wanted = b"ciphertext from a later peer";
        let hash = blake3::hash(wanted).as_bytes().to_vec();
        cas.add_content_source(Arc::new(UnavailableSource {
            error: false,
            identity: None,
        }))
        .unwrap();
        cas.add_content_source(Arc::new(UnavailableSource {
            error: true,
            identity: None,
        }))
        .unwrap();
        let corrupt = Arc::new(TestSource::new(b"wrong ciphertext"));
        let healthy = Arc::new(TestSource::new(wanted));
        cas.add_content_source(corrupt.clone()).unwrap();
        cas.add_content_source(healthy.clone()).unwrap();
        assert!(cas.get_cached_chunk(&hash).unwrap().is_none());
        assert_eq!(healthy.calls.load(std::sync::atomic::Ordering::Relaxed), 0);
        assert_eq!(
            cas.get_chunk_with_length(&hash, wanted.len() as u64)
                .unwrap()
                .unwrap(),
            wanted
        );
        assert_eq!(corrupt.calls.load(std::sync::atomic::Ordering::Relaxed), 1);
        assert_eq!(healthy.calls.load(std::sync::atomic::Ordering::Relaxed), 1);
        cas.set_content_source(Some(Arc::new(UnavailableSource {
            error: true,
            identity: None,
        })))
        .unwrap();
        let absent_hash = blake3::hash(b"absent elsewhere").as_bytes().to_vec();
        assert!(matches!(
            cas.get_chunk(&absent_hash),
            Err(Error::ContentUnavailable)
        ));
        cas.set_content_source(None).unwrap();
        assert!(cas.get_chunk(&absent_hash).unwrap().is_none());
    }

    #[test]
    fn registering_the_same_source_identity_replaces_instead_of_accumulating() {
        let dir = TempDir::new().unwrap();
        let cas = ContentAddressedStorage::create(dir.path()).unwrap();
        let first: Arc<dyn CiphertextSource> = Arc::new(UnavailableSource {
            error: true,
            identity: Some("peer-one"),
        });
        cas.add_content_source(first.clone()).unwrap();
        cas.add_content_source(first).unwrap();
        assert_eq!(cas.state().unwrap().sources.len(), 1);
        cas.add_content_source(Arc::new(UnavailableSource {
            error: false,
            identity: Some("peer-one"),
        }))
        .unwrap();
        assert_eq!(cas.state().unwrap().sources.len(), 1);
        let hash = blake3::hash(b"not present").as_bytes().to_vec();
        assert!(cas.get_chunk(&hash).unwrap().is_none());
    }

    struct ClosableSource {
        closed: std::sync::atomic::AtomicBool,
        calls: std::sync::atomic::AtomicUsize,
    }

    impl CiphertextSource for ClosableSource {
        fn is_closed(&self) -> bool {
            self.closed.load(std::sync::atomic::Ordering::Relaxed)
        }

        fn fetch_ciphertext(&self, _hash_bytes: &[u8]) -> Result<Option<Vec<u8>>> {
            self.calls
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Err(Error::NetworkError("Test peer connection closed".into()))
        }
    }

    #[test]
    fn a_closed_source_is_dropped_before_the_next_fetch() {
        let dir = TempDir::new().unwrap();
        let cas = ContentAddressedStorage::create(dir.path()).unwrap();
        let stale = Arc::new(ClosableSource {
            closed: std::sync::atomic::AtomicBool::new(false),
            calls: std::sync::atomic::AtomicUsize::new(0),
        });
        cas.add_content_source(stale.clone()).unwrap();
        cas.add_content_source(Arc::new(UnavailableSource {
            error: false,
            identity: Some("live-peer"),
        }))
        .unwrap();
        let hash = blake3::hash(b"absent everywhere").as_bytes().to_vec();
        assert!(matches!(
            cas.get_chunk(&hash),
            Err(Error::ContentUnavailable)
        ));
        stale
            .closed
            .store(true, std::sync::atomic::Ordering::Relaxed);
        assert!(cas.get_chunk(&hash).unwrap().is_none());
        assert_eq!(stale.calls.load(std::sync::atomic::Ordering::Relaxed), 1);
        assert_eq!(cas.state().unwrap().sources.len(), 1);
    }

    #[test]
    fn missing_indexed_content_can_rebuild_and_retain_without_fetching() {
        let dir = TempDir::new().unwrap();
        let cas = ContentAddressedStorage::create(dir.path()).unwrap();
        let hash = blake3::hash(b"on another client").as_bytes().to_vec();
        let source = Arc::new(TestSource::new(b"on another client"));
        cas.set_content_source(Some(source.clone())).unwrap();
        cas.rebuild_reference_counts(&std::collections::HashMap::from([(hash.clone(), 2)]))
            .unwrap();
        cas.retain_logical_chunk(&hash).unwrap();
        cas.retain_snapshot_chunks([hash.as_slice()]).unwrap();
        assert_eq!(cas.get_ref_count(&hash).unwrap(), 4);
        assert!(!cas.has_cached_chunk(&hash).unwrap());
        assert!(cas.retain_chunk(&hash).is_err());
        assert_eq!(source.calls.load(std::sync::atomic::Ordering::Relaxed), 0);
    }

    #[test]
    fn unlocated_ciphertexts_survive_independent_collection()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let dir = TempDir::new()?;
        let cas = ContentAddressedStorage::create(dir.path())?;
        let first = cas.put_chunk(b"first packed ciphertext")?;
        let second = cas.put_chunk(b"second packed ciphertext")?;
        assert!(cas.standalone_unit_path(&first).is_file());
        assert!(cas.standalone_unit_path(&second).is_file());
        let before_bytes = cas.cached_size_bytes()?;
        let released_first_bytes = cas.delete_chunk_reclaimed_bytes(&first)?;
        assert_eq!(
            cas.get_chunk(&second)?
                .ok_or_else(|| Error::Corrupted("Missing second fixture ciphertext".into()))?,
            b"second packed ciphertext"
        );
        assert!(!cas.has_cached_chunk(&first)?);
        assert_eq!(cas.get_ref_count(&second)?, 1);
        let released_second_bytes = cas.delete_chunk_reclaimed_bytes(&second)?;
        assert_eq!(released_first_bytes + released_second_bytes, before_bytes);
        assert_eq!(cas.cached_size_bytes()?, 0);
        assert!(released_second_bytes > 0);
        assert_eq!(cas.reclaim_unreferenced_chunks()?, 0);
        Ok(())
    }

    #[test]
    fn concurrent_readers_publish_one_cached_location_and_keep_logical_counts() {
        let dir = TempDir::new().unwrap();
        let cas = Arc::new(ContentAddressedStorage::create(dir.path()).unwrap());
        let data = b"shared fetched ciphertext";
        let hash = blake3::hash(data).as_bytes().to_vec();
        cas.retain_logical_chunk(&hash).unwrap();
        cas.set_content_source(Some(Arc::new(TestSource::new(data))))
            .unwrap();
        let handles: Vec<_> = (0..4)
            .map(|_| {
                let cas = cas.clone();
                let hash = hash.clone();
                std::thread::spawn(move || cas.get_chunk(&hash).unwrap().unwrap())
            })
            .collect();
        for handle in handles {
            assert_eq!(handle.join().unwrap(), data);
        }
        assert_eq!(cas.get_ref_count(&hash).unwrap(), 1);
        assert_eq!(cas.cached_units().unwrap().len(), 1);
    }

    #[test]
    fn snapshot_retains_are_atomic_require_existing_counts_and_preserve_strict_retains()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let directory = TempDir::new()?;
        let cas = ContentAddressedStorage::create(directory.path())?;
        let first = cas.put_chunk(&vec![1; 100_000])?;
        let second = cas.put_chunk(b"second snapshot unit")?;
        let unknown = [0u8; 32];
        assert!(
            cas.retain_snapshot_chunks([first.as_slice(), unknown.as_slice()])
                .is_err()
        );
        assert_eq!(cas.get_ref_count(&first)?, 1);
        let transaction = cas.db.begin_write()?;
        {
            transaction.open_table(REF_COUNTS_TABLE)?.insert(
                second.as_slice(),
                UnitRow {
                    reference_count: u32::MAX,
                    ..Default::default()
                }
                .encode_wire()?
                .as_slice(),
            )?;
        }
        transaction.commit()?;
        assert!(
            cas.retain_snapshot_chunks([first.as_slice(), second.as_slice()])
                .is_err()
        );
        assert_eq!(cas.get_ref_count(&first)?, 1);
        assert_eq!(cas.get_ref_count(&second)?, u32::MAX);
        // Snapshot membership may retain without fetching untouched content;
        // public retain_chunk still requires complete physical hash validation.
        std::fs::remove_file(cas.standalone_unit_path(&first))?;
        cas.retain_snapshot_chunks([first.as_slice(), first.as_slice()])?;
        assert_eq!(cas.get_ref_count(&first)?, 3);
        assert!(cas.retain_chunk(&first).is_err());
        assert_eq!(cas.get_ref_count(&first)?, 3);
        Ok(())
    }

    #[test]
    fn test_put_and_get() {
        let dir = TempDir::new().unwrap();
        let cas = ContentAddressedStorage::create(dir.path()).unwrap();

        let data = b"Hello, World!";
        let hash = cas.put_chunk(data).unwrap();

        let retrieved = cas.get_chunk(&hash).unwrap();
        assert!(retrieved.is_some());
        assert_eq!(retrieved.unwrap(), data);
    }

    #[test]
    fn test_dedup() {
        let dir = TempDir::new().unwrap();
        let cas = ContentAddressedStorage::create(dir.path()).unwrap();

        let data = b"Same content";

        let hash1 = cas.put_chunk(data).unwrap();
        let hash2 = cas.put_chunk(data).unwrap();

        // Hashes should be the same
        assert_eq!(hash1, hash2);

        // Reference count should be 2
        assert_eq!(cas.get_ref_count(&hash1).unwrap(), 2);
    }

    #[test]
    fn test_delete_chunk() {
        let dir = TempDir::new().unwrap();
        let cas = ContentAddressedStorage::create(dir.path()).unwrap();

        let data = b"Test data";

        // Add twice (reference count is 2)
        let hash = cas.put_chunk(data).unwrap();
        cas.put_chunk(data).unwrap();

        assert_eq!(cas.get_ref_count(&hash).unwrap(), 2);

        // Delete once
        let deleted = cas.delete_chunk(&hash).unwrap();
        assert!(!deleted); // Not actually deleted
        assert_eq!(cas.get_ref_count(&hash).unwrap(), 1);

        // Delete again
        let deleted = cas.delete_chunk(&hash).unwrap();
        assert!(deleted); // Actually deleted
        assert_eq!(cas.get_ref_count(&hash).unwrap(), 0);

        // Chunk should not exist
        assert!(cas.get_chunk(&hash).unwrap().is_none());
    }

    #[test]
    fn test_ref_count_persistence() {
        let dir = TempDir::new().unwrap();

        // Create CAS and add a chunk
        let cas = ContentAddressedStorage::create(dir.path()).unwrap();
        let data = b"Persistent data";
        let hash = cas.put_chunk(data).unwrap();
        assert_eq!(cas.get_ref_count(&hash).unwrap(), 1);

        // Add another reference
        cas.put_chunk(data).unwrap();
        assert_eq!(cas.get_ref_count(&hash).unwrap(), 2);

        // Drop the CAS instance
        drop(cas);

        // Reopen and verify reference count persists
        let cas = ContentAddressedStorage::open(dir.path()).unwrap();
        assert_eq!(cas.get_ref_count(&hash).unwrap(), 2);

        // Delete one reference
        let deleted = cas.delete_chunk(&hash).unwrap();
        assert!(!deleted);
        assert_eq!(cas.get_ref_count(&hash).unwrap(), 1);

        // Drop and reopen again
        drop(cas);
        let cas = ContentAddressedStorage::open(dir.path()).unwrap();
        assert_eq!(cas.get_ref_count(&hash).unwrap(), 1);
    }

    #[test]
    fn test_corrupted_objects_and_invalid_hashes_are_rejected() {
        let dir = TempDir::new().unwrap();
        let cas = ContentAddressedStorage::create(dir.path()).unwrap();
        let original = vec![8; 100_000];
        let hash = cas.put_chunk(&original).unwrap();
        assert!(
            cas.get_chunk_with_length(&hash, original.len() as u64 + 1)
                .is_err()
        );
        assert_eq!(
            cas.get_chunk_with_length(&hash, original.len() as u64)
                .unwrap()
                .unwrap(),
            original
        );
        std::fs::write(cas.standalone_unit_path(&hash), b"tampered").unwrap();
        assert!(cas.get_chunk(&hash).is_err());
        assert!(cas.put_chunk(&original).is_err());
        assert!(cas.retain_chunk(&hash).is_err());
        assert_eq!(cas.get_ref_count(&hash).unwrap(), 1);
        for invalid in [&[][..], &[0u8; 31][..], &[0u8; 33][..]] {
            assert!(cas.get_chunk(invalid).is_err());
            assert!(cas.get_chunk_with_length(invalid, 0).is_err());
            assert!(cas.delete_chunk(invalid).is_err());
            assert!(cas.get_ref_count(invalid).is_err());
        }
    }

    #[test]
    fn test_retained_object_survives_original_reference_deletion() {
        let dir = TempDir::new().unwrap();
        let cas = ContentAddressedStorage::create(dir.path()).unwrap();
        let hash = cas.put_chunk(b"retained version").unwrap();
        cas.retain_chunk(&hash).unwrap();
        assert_eq!(cas.get_ref_count(&hash).unwrap(), 2);
        assert!(!cas.delete_chunk(&hash).unwrap());
        assert_eq!(cas.get_chunk(&hash).unwrap().unwrap(), b"retained version");
        assert!(cas.delete_chunk(&hash).unwrap());
        assert!(cas.retain_chunk(&hash).is_err());
    }

    #[test]
    fn test_reference_rebuild_is_atomic_and_orphan_scan_preserves_live_objects() {
        let dir = TempDir::new().unwrap();
        let cas = ContentAddressedStorage::create(dir.path()).unwrap();
        let live_data = vec![7; 100_000];
        let live = cas.put_chunk(&live_data).unwrap();
        cas.retain_chunk(&live).unwrap();
        let orphan = cas.put_chunk(b"unpublished object").unwrap();
        let mut counts = std::collections::HashMap::from([(live.clone(), 3u32)]);
        cas.rebuild_reference_counts(&counts).unwrap();
        assert_eq!(cas.get_ref_count(&live).unwrap(), 3);
        assert_eq!(cas.get_ref_count(&orphan).unwrap(), 0);
        assert!(cas.get_chunk(&orphan).unwrap().is_some());
        counts.insert(vec![99; 31], 1);
        assert!(cas.rebuild_reference_counts(&counts).is_err());
        assert_eq!(cas.get_ref_count(&live).unwrap(), 3);
        let before_bytes = cas.cached_size_bytes().unwrap();
        let released_bytes = cas.reclaim_unreferenced_chunks().unwrap();
        assert!(released_bytes > 0);
        assert_eq!(
            released_bytes,
            before_bytes - cas.cached_size_bytes().unwrap()
        );
        assert_eq!(cas.get_chunk(&live).unwrap().unwrap(), live_data);
        assert!(cas.get_chunk(&orphan).unwrap().is_none());
        assert_eq!(cas.reclaim_unreferenced_chunks().unwrap(), 0);
        drop(cas);
        let reopened = ContentAddressedStorage::open(dir.path()).unwrap();
        assert_eq!(reopened.get_ref_count(&live).unwrap(), 3);
    }
}
