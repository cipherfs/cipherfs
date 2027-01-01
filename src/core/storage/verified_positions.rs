//! Positions this device wrote itself, or read back and checked.
//!
//! A whole pack is one row: every pack this device sealed, and every pack it
//! read and compared in full. A range checked on its own is a row of a
//! bounded table. Rows leave with their pack. Write deduplication and the
//! survivor declaration of an anchor vote read the same rows.
use crate::core::index::PackId;
use crate::core::storage::metadata_store::{Table, TxRead, WriteTx};
use crate::core::{Error, Result};

const PACK_PREFIX: &[u8] = b"verified-pack/v1/";
const RANGE_PREFIX: &[u8] = b"verified-range/v1/";
const RANGE_COUNT_KEY: &[u8] = b"verified-range-count/v1";
/// Most separately checked ranges kept at once. A check past the bound is
/// not recorded, so it is repeated when the position is needed again.
pub(in crate::core) const MAX_RANGES: u64 = 1 << 20;

fn pack_key(pack: PackId) -> Vec<u8> {
    [PACK_PREFIX, &pack.to_bytes()].concat()
}

fn range_prefix(pack: PackId) -> Vec<u8> {
    [RANGE_PREFIX, &pack.to_bytes()].concat()
}

fn range_key(pack: PackId, offset: u64, length: u64) -> Vec<u8> {
    [
        range_prefix(pack).as_slice(),
        &offset.to_be_bytes(),
        &length.to_be_bytes(),
    ]
    .concat()
}

fn prefix_end(prefix: &[u8]) -> Vec<u8> {
    [prefix, &[0xff; 17]].concat()
}

fn range_count(tx: &impl TxRead) -> Result<u64> {
    match tx.get_raw(Table::Settings, RANGE_COUNT_KEY)? {
        None => Ok(0),
        Some(bytes) => Ok(u64::from_be_bytes(
            crate::core::helpers::try_bytes_into(&bytes)
                .map_err(|_| Error::Corrupted("Invalid verified range count".into()))?,
        )),
    }
}

fn set_range_count(tx: &WriteTx<'_>, count: u64) -> Result<()> {
    if count == 0 {
        tx.remove_raw(Table::Settings, RANGE_COUNT_KEY)
    } else {
        tx.put_raw(Table::Settings, RANGE_COUNT_KEY, &count.to_be_bytes())
    }
}

/// Record a pack this device sealed, or read and compared in full.
pub(in crate::core) fn record_pack(tx: &WriteTx<'_>, pack: PackId) -> Result<()> {
    forget_ranges(tx, pack)?;
    tx.put_raw(Table::Settings, &pack_key(pack), &[])
}

/// Record one checked range. Returns whether it was recorded: past the
/// bound, or when its pack is already recorded whole, it is not.
pub(in crate::core) fn record_range(
    tx: &WriteTx<'_>,
    pack: PackId,
    offset: u64,
    length: u64,
) -> Result<bool> {
    if length == 0
        || offset
            .checked_add(length)
            .is_none_or(|end| end > pack.length_bytes())
    {
        return Err(Error::InvalidConfig(
            "A verified range lies outside its pack".into(),
        ));
    }
    if tx.get_raw(Table::Settings, &pack_key(pack))?.is_some() {
        return Ok(false);
    }
    let key = range_key(pack, offset, length);
    if tx.get_raw(Table::Settings, &key)?.is_some() {
        return Ok(true);
    }
    let count = range_count(tx)?;
    if count >= MAX_RANGES {
        return Ok(false);
    }
    tx.put_raw(Table::Settings, &key, &[])?;
    set_range_count(tx, count + 1)?;
    Ok(true)
}

/// Whether this device wrote or checked exactly this position.
pub(in crate::core) fn holds(
    tx: &impl TxRead,
    pack: PackId,
    offset: u64,
    length: u64,
) -> Result<bool> {
    Ok(tx.get_raw(Table::Settings, &pack_key(pack))?.is_some()
        || tx
            .get_raw(Table::Settings, &range_key(pack, offset, length))?
            .is_some())
}

/// Whether this device wrote or checked the whole pack.
#[cfg_attr(not(test), allow(dead_code))]
pub(in crate::core) fn holds_pack(tx: &impl TxRead, pack: PackId) -> Result<bool> {
    Ok(tx.get_raw(Table::Settings, &pack_key(pack))?.is_some())
}

fn forget_ranges(tx: &WriteTx<'_>, pack: PackId) -> Result<()> {
    let prefix = range_prefix(pack);
    let rows = tx.range_raw(
        Table::Settings,
        &prefix,
        Some(&prefix_end(&prefix)),
        usize::MAX,
    )?;
    if rows.is_empty() {
        return Ok(());
    }
    for (key, _) in &rows {
        tx.remove_raw(Table::Settings, key)?;
    }
    let count = range_count(tx)?;
    set_range_count(tx, count.saturating_sub(rows.len() as u64))
}

/// Drop every row of a released pack.
pub(in crate::core) fn forget_pack(tx: &WriteTx<'_>, pack: PackId) -> Result<()> {
    forget_ranges(tx, pack)?;
    tx.remove_raw(Table::Settings, &pack_key(pack))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::index::DeviceId;
    use crate::core::storage::MetadataStore;

    fn pack(slot: u64) -> Result<PackId> {
        PackId::new(DeviceId([3; 32]), slot, [slot as u8; 32], 1000)
    }

    #[test]
    fn packs_and_ranges_are_recorded_bounded_and_forgotten() -> Result<()> {
        let root = tempfile::tempdir()?;
        let mut db = MetadataStore::create(root.path().join("metadata.redb"))?;
        db.unlock(&[7; 32], false)?;
        let (whole, partial) = (pack(1)?, pack(2)?);
        let tx = db.write()?;
        assert!(!holds(&tx, whole, 0, 10)?);
        record_pack(&tx, whole)?;
        assert!(holds(&tx, whole, 0, 10)?);
        assert!(holds(&tx, whole, 990, 10)?);
        assert!(holds_pack(&tx, whole)?);
        // A range of a pack already held whole is not kept separately.
        assert!(!record_range(&tx, whole, 0, 10)?);
        assert!(record_range(&tx, partial, 10, 20)?);
        assert!(record_range(&tx, partial, 10, 20)?);
        assert_eq!(range_count(&tx)?, 1);
        assert!(holds(&tx, partial, 10, 20)?);
        assert!(!holds(&tx, partial, 10, 21)?);
        assert!(!holds_pack(&tx, partial)?);
        assert!(record_range(&tx, partial, 999, 2).is_err());
        assert!(record_range(&tx, partial, 0, 0).is_err());
        // Recording the whole pack replaces its ranges.
        record_pack(&tx, partial)?;
        assert_eq!(range_count(&tx)?, 0);
        assert!(holds(&tx, partial, 10, 21)?);
        forget_pack(&tx, partial)?;
        assert!(!holds(&tx, partial, 10, 20)?);
        assert!(record_range(&tx, partial, 30, 5)?);
        forget_pack(&tx, partial)?;
        assert!(!holds(&tx, partial, 30, 5)?);
        assert_eq!(range_count(&tx)?, 0);
        // Past the bound a range is not recorded.
        set_range_count(&tx, MAX_RANGES)?;
        assert!(!record_range(&tx, partial, 40, 5)?);
        assert!(!holds(&tx, partial, 40, 5)?);
        tx.commit()?;
        Ok(())
    }
}
