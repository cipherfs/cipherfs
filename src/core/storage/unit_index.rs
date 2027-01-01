//! Device-local unit state and its first authenticated pack range.

use super::metadata_store::{PackLocatorValue, Table, TxRead, WriteTx, pack_locator_key};
use crate::core::wire::{WireValue, metadata_generated as pb};
use crate::core::{Error, Result};
use prost::Message;

pub(in crate::core) const FIRST_SHARED_REFERENCE_COUNT_KEY: &[u8] =
    b"unit-first-shared-reference-count/v1";
pub(super) type SharedReference = [u8; 36];

pub(super) const MAX_ROW_BYTES: usize = 640;
const MAX_INLINE_RANGE_BYTES: usize = 512;
pub(super) const LOCATOR_COUNT_KEY: &[u8] = b"unit-locator-count/v1";
pub(in crate::core) const STATS_KEY: &[u8] = b"unit-index-stats/v1";

#[derive(Default)]
pub(in crate::core) struct Stats {
    pub(in crate::core) reference_count_rows: u64,
    pub(in crate::core) revision: u64,
}

fn stats_from_bytes(bytes: &[u8]) -> Result<Stats> {
    if bytes.len() != 16 {
        return Err(invalid());
    }
    Ok(Stats {
        reference_count_rows: u64::from_be_bytes(crate::core::helpers::try_bytes_into(
            &bytes[..8],
        )?),
        revision: u64::from_be_bytes(crate::core::helpers::try_bytes_into(&bytes[8..])?),
    })
}

pub(in crate::core) fn stats(tx: &impl TxRead) -> Result<Stats> {
    tx.get_raw_bounded(Table::Settings, STATS_KEY, 16)?
        .map(|bytes| stats_from_bytes(&bytes))
        .transpose()
        .map(Option::unwrap_or_default)
}

pub(super) fn write_stats(tx: super::metadata_store::NativeWrite<'_>, stats: &Stats) -> Result<()> {
    use super::metadata_store::db_error;
    let bytes = [
        stats.reference_count_rows.to_be_bytes(),
        stats.revision.to_be_bytes(),
    ]
    .concat();
    tx.open_table(Table::Settings.definition())
        .map_err(db_error)?
        .insert(STATS_KEY, bytes.as_slice())
        .map_err(db_error)?;
    Ok(())
}

fn note_change(
    tx: super::metadata_store::NativeWrite<'_>,
    previous: &UnitRow,
    next: &UnitRow,
) -> Result<()> {
    use super::metadata_store::db_error;
    let mut stats = {
        let settings = tx
            .open_table(Table::Settings.definition())
            .map_err(db_error)?;
        settings
            .get(STATS_KEY)
            .map_err(db_error)?
            .map(|value| stats_from_bytes(value.value()))
            .transpose()?
            .unwrap_or_default()
    };
    let count_delta =
        i64::from(next.reference_count != 0) - i64::from(previous.reference_count != 0);
    stats.reference_count_rows = stats
        .reference_count_rows
        .checked_add_signed(count_delta)
        .ok_or_else(invalid)?;
    stats.revision = stats.revision.checked_add(1).ok_or_else(invalid)?;
    write_stats(tx, &stats)
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(in crate::core) struct UnitRow {
    pub(in crate::core) reference_count: u32,
    pub(in crate::core) cache_present: bool,
    pub(super) inline: Option<InlineRange>,
    pub(in crate::core) first_shared_reference: Option<SharedReference>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct InlineRange {
    pub(super) pack_intern: u64,
    pub(super) sealed_range: Vec<u8>,
}

fn invalid() -> Error {
    Error::Corrupted("Invalid local unit row".into())
}

impl UnitRow {
    pub(super) fn is_empty(&self) -> bool {
        self.reference_count == 0
            && !self.cache_present
            && self.inline.is_none()
            && self.first_shared_reference.is_none()
    }

    fn validate(&self) -> Result<()> {
        if self.is_empty()
            || self.inline.as_ref().is_some_and(|range| {
                range.pack_intern == 0
                    || range.sealed_range.is_empty()
                    || range.sealed_range.len() > MAX_INLINE_RANGE_BYTES
            })
        {
            return Err(invalid());
        }
        Ok(())
    }
}

impl WireValue for UnitRow {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let (inline_pack_intern, inline_pack_range) =
            self.inline.as_ref().map_or((0, Vec::new()), |range| {
                (range.pack_intern, range.sealed_range.clone())
            });
        Ok(pb::LocalUnitIndex {
            reference_count: self.reference_count,
            cache_present: self.cache_present,
            inline_pack_intern,
            inline_pack_range,
            first_shared_reference: self
                .first_shared_reference
                .map_or_else(Vec::new, |owner| owner.to_vec()),
        }
        .encode_to_vec())
    }

    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_ROW_BYTES {
            return Err(invalid());
        }
        let row: pb::LocalUnitIndex = crate::core::wire::decode_message(bytes)?;
        let inline = if row.inline_pack_intern == 0 && row.inline_pack_range.is_empty() {
            None
        } else {
            Some(InlineRange {
                pack_intern: row.inline_pack_intern,
                sealed_range: row.inline_pack_range,
            })
        };
        let row = Self {
            reference_count: row.reference_count,
            cache_present: row.cache_present,
            inline,
            first_shared_reference: if row.first_shared_reference.is_empty() {
                None
            } else {
                Some(crate::core::helpers::try_bytes_into(
                    &row.first_shared_reference,
                )?)
            },
        };
        row.validate()?;
        Ok(row)
    }
}

pub(in crate::core) fn read(tx: &impl TxRead, unit: &[u8; 32]) -> Result<UnitRow> {
    tx.get_raw_bounded(Table::UnitIndex, unit, MAX_ROW_BYTES)?
        .map(|bytes| UnitRow::decode_wire(&bytes))
        .transpose()
        .map(Option::unwrap_or_default)
}

pub(super) fn write(tx: &WriteTx<'_>, unit: &[u8; 32], row: &UnitRow) -> Result<()> {
    let previous = read(tx, unit)?;
    if &previous == row {
        return Ok(());
    }
    let encoded = (!row.is_empty()).then(|| row.encode_wire()).transpose()?;
    note_change(tx.coordinated_transaction()?, &previous, row)?;
    if let Some(bytes) = encoded {
        tx.put_raw(Table::UnitIndex, unit, &bytes)
    } else {
        tx.remove_raw(Table::UnitIndex, unit)
    }
}

pub(super) fn first_reference_count(tx: &impl TxRead) -> Result<u64> {
    Ok(tx
        .get_sealed(Table::Settings, FIRST_SHARED_REFERENCE_COUNT_KEY)?
        .unwrap_or(0))
}

pub(super) fn set_first_reference(
    tx: &WriteTx<'_>,
    hash: &[u8; 32],
    mut row: UnitRow,
    reference: Option<SharedReference>,
) -> Result<()> {
    let delta = i64::from(reference.is_some()) - i64::from(row.first_shared_reference.is_some());
    let next_count = (delta != 0)
        .then(|| {
            first_reference_count(tx)?
                .checked_add_signed(delta)
                .ok_or_else(invalid)
        })
        .transpose()?;
    row.first_shared_reference = reference;
    write(tx, hash, &row)?;
    if let Some(next_count) = next_count {
        if next_count == 0 {
            tx.remove_raw(Table::Settings, FIRST_SHARED_REFERENCE_COUNT_KEY)?;
        } else {
            tx.put_sealed(
                Table::Settings,
                FIRST_SHARED_REFERENCE_COUNT_KEY,
                &next_count,
            )?;
        }
    }
    Ok(())
}

fn open_range(tx: &impl TxRead, key: &[u8; 40], bytes: &[u8]) -> Result<PackLocatorValue> {
    if bytes.len() > MAX_INLINE_RANGE_BYTES {
        return Err(invalid());
    }
    let plain = tx.crypto().open(Table::PackLocators.name(), key, bytes)?;
    let index = u64::from_be_bytes(crate::core::helpers::try_bytes_into(&key[32..])?);
    let pack_length = super::pack_slots::identity(tx, index)?.length_bytes();
    PackLocatorValue::decode_range(&plain, pack_length)
}

/// An inline and an overflow range use the same authentication identity so
/// moving a range between the two layouts preserves its exact sealed bytes.
pub(in crate::core) fn sealed_range(
    tx: &impl TxRead,
    unit: &[u8; 32],
    pack_intern: u64,
) -> Result<Option<Vec<u8>>> {
    let row = read(tx, unit)?;
    if let Some(range) = row.inline.filter(|range| range.pack_intern == pack_intern) {
        return Ok(Some(range.sealed_range));
    }
    tx.get_raw_bounded(
        Table::PackLocators,
        &pack_locator_key(unit, pack_intern),
        MAX_INLINE_RANGE_BYTES,
    )
}

pub(in crate::core) fn range(
    tx: &impl TxRead,
    unit: &[u8; 32],
    pack_intern: u64,
) -> Result<Option<PackLocatorValue>> {
    let key = pack_locator_key(unit, pack_intern);
    sealed_range(tx, unit, pack_intern)?
        .map(|bytes| open_range(tx, &key, &bytes))
        .transpose()
}

/// One unit's range in one pack, with how it is encrypted.
pub(in crate::core) fn located(
    tx: &impl TxRead,
    pack: crate::core::index::PackId,
    unit: &[u8; 32],
) -> Result<Option<crate::core::index::CatalogueUnit>> {
    let Some(intern_id) = super::pack_slots::intern_id(tx, pack)? else {
        return Ok(None);
    };
    let Some(value) = range(tx, unit, intern_id)? else {
        return Ok(None);
    };
    let encryption = super::pack_slots::encryption_at(tx, intern_id, value.group)?;
    Ok(Some((
        *unit,
        value.offset_bytes,
        value.length_bytes,
        encryption,
    )))
}

pub(in crate::core) fn locator_count(tx: &impl TxRead) -> Result<u64> {
    Ok(tx
        .get_sealed(Table::Settings, LOCATOR_COUNT_KEY)?
        .unwrap_or(0))
}

pub(super) fn insert_range(
    tx: &WriteTx<'_>,
    unit: &[u8; 32],
    pack_intern: u64,
    value: &PackLocatorValue,
) -> Result<bool> {
    if pack_intern == 0 {
        return Err(invalid());
    }
    let key = pack_locator_key(unit, pack_intern);
    if let Some(previous) = range(tx, unit, pack_intern)? {
        if &previous != value {
            return Err(Error::Corrupted("Frozen pack catalogue changed".into()));
        }
        return Ok(false);
    }
    let count = locator_count(tx)?
        .checked_add(1)
        .ok_or_else(|| Error::Corrupted("Pack range count overflow".into()))?;
    let mut row = read(tx, unit)?;
    value.validate()?;
    if super::pack_slots::identity(tx, pack_intern)?.length_bytes() != value.pack_length_bytes {
        return Err(invalid());
    }
    let sealed_range =
        tx.crypto()
            .seal(Table::PackLocators.name(), &key, &value.encode_range()?)?;
    if row
        .inline
        .as_ref()
        .is_some_and(|old| old.pack_intern < pack_intern)
    {
        tx.put_raw(Table::PackLocators, &key, &sealed_range)?;
    } else {
        if let Some(previous) = row.inline.replace(InlineRange {
            pack_intern,
            sealed_range,
        }) {
            let old_key = pack_locator_key(unit, previous.pack_intern);
            if tx.get_raw(Table::PackLocators, &old_key)?.is_some() {
                return Err(Error::Corrupted("Duplicate inline pack range".into()));
            }
            open_range(tx, &old_key, &previous.sealed_range)?;
            tx.put_raw(Table::PackLocators, &old_key, &previous.sealed_range)?;
        }
        write(tx, unit, &row)?;
    }
    tx.put_sealed(Table::Settings, LOCATOR_COUNT_KEY, &count)?;
    Ok(true)
}

pub(in crate::core) fn visit_ranges(
    tx: &impl TxRead,
    unit: &[u8; 32],
    mut visit: impl FnMut(u64, PackLocatorValue) -> Result<()>,
) -> Result<()> {
    let inline = read(tx, unit)?.inline;
    if let Some(range) = &inline {
        let key = pack_locator_key(unit, range.pack_intern);
        visit(
            range.pack_intern,
            open_range(tx, &key, &range.sealed_range)?,
        )?;
    }
    let mut end = unit.to_vec();
    end.extend_from_slice(&[255; 9]);
    tx.visit_raw(Table::PackLocators, unit, Some(&end), |key, value| {
        let key: [u8; 40] = crate::core::helpers::try_bytes_into(key)?;
        let intern = u64::from_be_bytes(crate::core::helpers::try_bytes_into(&key[32..])?);
        if key[..32] != unit[..]
            || inline
                .as_ref()
                .is_none_or(|range| intern <= range.pack_intern)
        {
            return Err(Error::Corrupted("Invalid overflow pack range".into()));
        }
        visit(intern, open_range(tx, &key, value)?)
    })
}

/// Visit each authenticated logical range, regardless of its physical row.
/// A unit's inline range has the lowest pack intern assigned to that unit.
pub(in crate::core) fn visit_all_ranges(
    tx: &impl TxRead,
    mut visit: impl FnMut([u8; 32], u64, PackLocatorValue) -> Result<()>,
) -> Result<()> {
    tx.visit_raw(Table::UnitIndex, &[], None, |key, value| {
        let unit = crate::core::helpers::try_bytes_into(key)?;
        if let Some(range) = UnitRow::decode_wire(value)?.inline {
            let key = pack_locator_key(&unit, range.pack_intern);
            visit(
                unit,
                range.pack_intern,
                open_range(tx, &key, &range.sealed_range)?,
            )?;
        }
        Ok(())
    })?;
    tx.visit_raw(Table::PackLocators, &[], None, |key, value| {
        let key: [u8; 40] = crate::core::helpers::try_bytes_into(key)?;
        let unit = crate::core::helpers::try_bytes_into::<32>(&key[..32])?;
        let intern = u64::from_be_bytes(crate::core::helpers::try_bytes_into(&key[32..])?);
        if read(tx, &unit)?
            .inline
            .is_none_or(|range| range.pack_intern >= intern)
        {
            return Err(Error::Corrupted(
                "Pack overflow has no preceding inline range".into(),
            ));
        }
        visit(unit, intern, open_range(tx, &key, value)?)
    })
}

/// Point access for native CAS writers that already hold the unit table.
pub(super) fn read_native(table: &impl super::kv::KvReadableTable, unit: &[u8]) -> Result<UnitRow> {
    table
        .get(unit)
        .map_err(super::metadata_store::db_error)?
        .map(|row| UnitRow::decode_wire(row.value()))
        .transpose()
        .map(Option::unwrap_or_default)
}

/// Update a count without replacing the cache and pack fields.
pub(super) fn write_count_native<'a>(
    tx: impl Into<super::metadata_store::NativeWrite<'a>>,
    table: &mut super::kv::KvWriteTable<'_>,
    unit: &[u8],
    reference_count: u32,
) -> Result<()> {
    let mut row = read_native(table, unit)?;
    row.reference_count = reference_count;
    write_native_with_roots(tx.into(), table, unit, &row)
}

pub(super) fn write_native(
    tx: &super::kv::KvWriteTx,
    table: &mut super::kv::KvWriteTable<'_>,
    unit: &[u8],
    row: &UnitRow,
) -> Result<()> {
    write_native_with_roots(tx.into(), table, unit, row)
}

fn write_native_with_roots(
    tx: super::metadata_store::NativeWrite<'_>,
    table: &mut super::kv::KvWriteTable<'_>,
    unit: &[u8],
    row: &UnitRow,
) -> Result<()> {
    use super::metadata_store::db_error;
    if unit.len() != 32 {
        return Err(invalid());
    }
    let previous = read_native(table, unit)?;
    if &previous == row {
        return Ok(());
    }
    let encoded = (!row.is_empty()).then(|| row.encode_wire()).transpose()?;
    note_change(tx, &previous, row)?;
    if let Some(bytes) = encoded {
        table.insert(unit, bytes.as_slice()).map_err(db_error)?;
    } else {
        table.remove(unit).map_err(db_error)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::storage::metadata_store::MetadataStore;

    fn intern(tx: &WriteTx<'_>, slot: u64) -> Result<u64> {
        use crate::core::index::{DeviceId, PackId};
        let pack = PackId::new(DeviceId([9; 32]), slot, [7; 32], 128)?;
        super::super::pack_slots::intern(tx, pack)
    }

    #[test]
    fn unit_index_keeps_lowest_pack_inline_and_preserves_owned_fields() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let mut store = MetadataStore::create(directory.path().join("unit-index.redb"))?;
        store.unlock(&[9; 32], false)?;
        let unit = [7; 32];
        let value = PackLocatorValue {
            pack_length_bytes: 128,
            offset_bytes: 32,
            length_bytes: 64,
            group: 0,
        };
        let tx = store.write()?;
        let low = intern(&tx, 3)?;
        let high = intern(&tx, 8)?;
        write(
            &tx,
            &unit,
            &UnitRow {
                reference_count: 2,
                cache_present: true,
                ..Default::default()
            },
        )?;
        assert!(insert_range(&tx, &unit, high, &value)?);
        let before = sealed_range(&tx, &unit, high)?;
        assert!(before.is_some());
        assert!(insert_range(&tx, &unit, low, &value)?);
        assert!(!insert_range(&tx, &unit, high, &value)?);
        assert_eq!(sealed_range(&tx, &unit, high)?, before);
        assert_eq!(locator_count(&tx)?, 2);
        assert_eq!(tx.row_count(Table::PackLocators)?, 1);
        let mut interns = Vec::new();
        visit_ranges(&tx, &unit, |pack, range| {
            assert!(range == value);
            interns.push(pack);
            Ok(())
        })?;
        assert_eq!(interns, [low, high]);
        let row = read(&tx, &unit)?;
        assert_eq!(row.reference_count, 2);
        assert!(row.cache_present);
        assert_eq!(row.inline.map(|range| range.pack_intern), Some(low));
        tx.commit()?;
        let read = store.read()?;
        assert_eq!(read.row_count(Table::UnitIndex)?, 1);
        assert_eq!(read.row_count(Table::PackLocators)?, 1);
        Ok(())
    }

    #[test]
    fn replacing_reference_projection_preserves_other_unit_fields() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let mut store = MetadataStore::create(directory.path().join("unit-index.redb"))?;
        store.unlock(&[9; 32], false)?;
        let cas = crate::core::storage::ContentAddressedStorage::unlocated_fixture(
            directory.path(),
            &store,
        )?;
        let retained = [7; 32];
        let unowned = [8; 32];
        let value = PackLocatorValue {
            pack_length_bytes: 128,
            offset_bytes: 32,
            length_bytes: 64,
            group: 0,
        };
        let tx = store.write()?;
        let original_pack = intern(&tx, 3)?;
        for unit in [retained, unowned] {
            write(
                &tx,
                &unit,
                &UnitRow {
                    reference_count: 2,
                    cache_present: true,
                    ..Default::default()
                },
            )?;
            insert_range(&tx, &unit, original_pack, &value)?;
        }
        tx.commit()?;
        cas.rebuild_sorted_reference_counts(|emit| emit(retained, 1, 0))?;
        let tx = store.read()?;
        let row = read(&tx, &retained)?;
        assert_eq!(row.reference_count, 1);
        assert!(row.cache_present);
        assert!(range(&tx, &retained, original_pack)?.is_some_and(|observed| observed == value));
        let row = read(&tx, &unowned)?;
        assert_eq!(row.reference_count, 0);
        assert!(row.cache_present);
        assert!(range(&tx, &unowned, original_pack)?.is_some_and(|observed| observed == value));
        assert_eq!(stats(&tx)?.reference_count_rows, 1);
        Ok(())
    }

    #[test]
    fn inline_pack_range_cannot_be_rebound_to_another_unit_or_pack() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let mut store = MetadataStore::create(directory.path().join("unit-index.redb"))?;
        store.unlock(&[9; 32], false)?;
        let tx = store.write()?;
        let original_pack = intern(&tx, 3)?;
        let other_pack = intern(&tx, 9)?;
        let unit = [7; 32];
        let value = PackLocatorValue {
            pack_length_bytes: 128,
            offset_bytes: 32,
            length_bytes: 64,
            group: 0,
        };
        insert_range(&tx, &unit, original_pack, &value)?;
        let mut row = read(&tx, &unit)?;
        let other = [8; 32];
        write(&tx, &other, &row)?;
        assert!(range(&tx, &other, original_pack).is_err());
        if let Some(range) = &mut row.inline {
            range.pack_intern = other_pack;
        }
        write(&tx, &unit, &row)?;
        assert!(range(&tx, &unit, other_pack).is_err());
        Ok(())
    }
}

/// Clear count fields of active rows that have no authenticated owner group.
pub(super) fn clear_counts_between(
    tx: &super::kv::KvWriteTx,
    table: &mut super::kv::KvWriteTable<'_>,
    after: Option<[u8; 32]>,
    before: Option<&[u8; 32]>,
) -> Result<()> {
    use super::metadata_store::db_error;
    use std::ops::Bound::{Excluded, Unbounded};
    let upper = before.map_or(Unbounded, |hash| Excluded(hash.as_slice()));
    let mut cursor = after;
    while let Some((hash, mut row)) = {
        let lower = cursor
            .as_ref()
            .map_or(Unbounded, |hash| Excluded(hash.as_slice()));
        let entry = table
            .range((lower, upper))
            .map_err(db_error)?
            .next()
            .transpose()
            .map_err(db_error)?;
        entry
            .map(|(hash, row)| -> Result<_> {
                crate::core::work_metrics::record(
                    crate::core::work_metrics::Counter::CasScanRow,
                    1,
                );
                Ok((
                    crate::core::helpers::try_bytes_into(hash.value())?,
                    UnitRow::decode_wire(row.value())?,
                ))
            })
            .transpose()?
    } {
        if row.reference_count != 0 {
            row.reference_count = 0;
            write_native(tx, table, &hash, &row)?;
        }
        cursor = Some(hash);
    }
    Ok(())
}

pub(super) fn write_cache_native(
    tx: &super::kv::KvWriteTx,
    unit: &[u8],
    cache_present: bool,
) -> Result<()> {
    let mut table = tx
        .open_table(Table::UnitIndex.definition())
        .map_err(super::metadata_store::db_error)?;
    let mut row = read_native(&table, unit)?;
    if !row.is_empty() && row.cache_present != cache_present {
        row.cache_present = cache_present;
        write_native(tx, &mut table, unit, &row)?;
    }
    Ok(())
}

/// Compare mixed unit rows from independent replay without comparing random
/// locator nonces. All remaining fields must match exactly.
pub(in crate::core) fn equivalent(
    left: &impl TxRead,
    right: &impl TxRead,
    unit: &[u8],
    left_encoded: &[u8],
    right_encoded: &[u8],
) -> Result<bool> {
    let unit = crate::core::helpers::try_bytes_into::<32>(unit)?;
    let mut left_row = UnitRow::decode_wire(left_encoded)?;
    let mut right_row = UnitRow::decode_wire(right_encoded)?;
    let same_range = match (left_row.inline.take(), right_row.inline.take()) {
        (None, None) => true,
        (Some(a), Some(b)) if a.pack_intern == b.pack_intern => {
            let key = pack_locator_key(&unit, a.pack_intern);
            open_range(left, &key, &a.sealed_range)? == open_range(right, &key, &b.sealed_range)?
        }
        _ => false,
    };
    Ok(same_range && left_row == right_row)
}
