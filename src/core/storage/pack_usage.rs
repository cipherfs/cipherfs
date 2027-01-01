//! Optional derived pack liveness, bound to each store's admitted head.

use super::metadata_store::{Table, TxRead, WriteTx, db_error};
use crate::core::helpers::try_bytes_into;
use crate::core::index::{FileId, PackId, StoreId, VersionId};
use crate::core::wire::WireValue;
use crate::core::{Error, Result};
use std::collections::{BTreeMap, BTreeSet};

const SUMMARY: u8 = 0;
const PACK: u8 = 1;
const VERSION_IN_CUT: u8 = 2;
const SHORT_SUMMARY: u8 = 3;
const SHORT_PACK: u8 = 4;

#[derive(Clone, Debug, Eq, PartialEq)]
pub(in crate::core) struct Summary {
    pub anchor: [u8; 32],
    pub pack_bytes: u64,
    pub reclaimable_bytes: u64,
    pub planned: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(in crate::core) struct Pack {
    pub total_bytes: u64,
    pub live_bytes: u64,
    pub live_units: Vec<([u8; 32], u64, u64)>,
    pub dead_units: Vec<[u8; 32]>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(in crate::core) struct ShortPack {
    pub file: FileId,
    pub usage: Pack,
}

impl WireValue for ShortPack {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        if self.usage.live_bytes != self.usage.total_bytes || !self.usage.dead_units.is_empty() {
            return Err(invalid());
        }
        Ok([self.file.0.as_slice(), &self.usage.encode_wire()?].concat())
    }

    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        let (file, usage) = bytes.split_at_checked(16).ok_or_else(invalid)?;
        let usage = Pack::decode_wire(usage)?;
        if usage.live_bytes != usage.total_bytes || !usage.dead_units.is_empty() {
            return Err(invalid());
        }
        Ok(Self {
            file: FileId(try_bytes_into(file)?),
            usage,
        })
    }
}

fn invalid() -> Error {
    Error::Corrupted("Invalid local pack usage".into())
}

impl WireValue for Summary {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        if self.reclaimable_bytes > self.pack_bytes {
            return Err(invalid());
        }
        Ok([
            self.anchor.as_slice(),
            &self.pack_bytes.to_be_bytes(),
            &self.reclaimable_bytes.to_be_bytes(),
            &[u8::from(self.planned)],
        ]
        .concat())
    }

    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != 49 || bytes[48] > 1 {
            return Err(invalid());
        }
        let summary = Self {
            anchor: try_bytes_into(&bytes[..32])?,
            pack_bytes: u64::from_be_bytes(try_bytes_into(&bytes[32..40])?),
            reclaimable_bytes: u64::from_be_bytes(try_bytes_into(&bytes[40..48])?),
            planned: bytes[48] == 1,
        };
        if summary.reclaimable_bytes > summary.pack_bytes {
            return Err(invalid());
        }
        Ok(summary)
    }
}

impl WireValue for Pack {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        if self.live_bytes > self.total_bytes
            || (!self.live_units.is_empty()
                && !crate::core::index::finality::reclamation_pages::repacked_entry_fits(
                    self.live_units.len(),
                ))
        {
            return Err(invalid());
        }
        let count = u32::try_from(self.live_units.len()).map_err(|_| invalid())?;
        let mut bytes =
            Vec::with_capacity(20 + 48 * self.live_units.len() + 32 * self.dead_units.len());
        bytes.extend_from_slice(&self.total_bytes.to_be_bytes());
        bytes.extend_from_slice(&self.live_bytes.to_be_bytes());
        bytes.extend_from_slice(&count.to_be_bytes());
        for (hash, offset_bytes, length_bytes) in &self.live_units {
            bytes.extend_from_slice(hash);
            bytes.extend_from_slice(&offset_bytes.to_be_bytes());
            bytes.extend_from_slice(&length_bytes.to_be_bytes());
        }
        for unit in &self.dead_units {
            bytes.extend_from_slice(unit);
        }
        Ok(bytes)
    }

    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        let Some(units) = bytes.get(20..) else {
            return Err(invalid());
        };
        let count = u32::from_be_bytes(try_bytes_into(&bytes[16..20])?) as usize;
        if count != 0
            && !crate::core::index::finality::reclamation_pages::repacked_entry_fits(count)
        {
            return Err(invalid());
        }
        let (live, dead) = units.split_at_checked(count * 48).ok_or_else(invalid)?;
        if !dead.len().is_multiple_of(32) {
            return Err(invalid());
        }
        let live_units = live
            .chunks_exact(48)
            .map(|unit| {
                Ok((
                    try_bytes_into(&unit[..32])?,
                    u64::from_be_bytes(try_bytes_into(&unit[32..40])?),
                    u64::from_be_bytes(try_bytes_into(&unit[40..48])?),
                ))
            })
            .collect::<Result<_>>()?;
        let pack = Self {
            total_bytes: u64::from_be_bytes(try_bytes_into(&bytes[..8])?),
            live_bytes: u64::from_be_bytes(try_bytes_into(&bytes[8..16])?),
            live_units,
            dead_units: dead
                .chunks_exact(32)
                .map(try_bytes_into)
                .collect::<Result<_>>()?,
        };
        if pack.live_bytes > pack.total_bytes {
            return Err(invalid());
        }
        Ok(pack)
    }
}

fn store_key(store: StoreId, kind: u8) -> [u8; 17] {
    let mut key = [0; 17];
    key[..16].copy_from_slice(&store.0);
    key[16] = kind;
    key
}

fn row_key(store: StoreId, kind: u8, pack: PackId) -> [u8; 97] {
    let mut key = [0; 97];
    key[..17].copy_from_slice(&store_key(store, kind));
    key[17..].copy_from_slice(&pack.to_bytes());
    key
}

fn store_end(store: StoreId) -> [u8; 98] {
    let mut end = [u8::MAX; 98];
    end[..16].copy_from_slice(&store.0);
    end
}

pub(in crate::core) fn summary(tx: &impl TxRead, store: StoreId) -> Result<Option<Summary>> {
    if !tx.table_exists(Table::PackUsage)? {
        return Ok(None);
    }
    tx.get_sealed(Table::PackUsage, &store_key(store, SUMMARY))
}

pub(in crate::core) fn mark_planned(
    tx: &WriteTx<'_>,
    store: StoreId,
    anchor: [u8; 32],
) -> Result<()> {
    if let Some(mut summary) = summary(tx, store)?.filter(|summary| summary.anchor == anchor) {
        summary.planned = true;
        insert(tx, &store_key(store, SUMMARY), &summary)?;
    }
    Ok(())
}

pub(in crate::core) fn replace(
    tx: &WriteTx<'_>,
    store: StoreId,
    summary: &Summary,
    rows: &BTreeMap<PackId, Pack>,
    versions: &BTreeSet<VersionId>,
) -> Result<()> {
    let end = store_end(store);
    let mut keys = Vec::new();
    if tx.table_exists(Table::PackUsage)? {
        tx.visit_raw(Table::PackUsage, &store.0, Some(&end), |key, _| {
            keys.push(key.to_vec());
            Ok(())
        })?;
    }
    for key in keys {
        tx.delete_raw(Table::PackUsage, &key)?;
    }
    insert(tx, &store_key(store, SUMMARY), summary)?;
    for (&pack, row) in rows {
        insert(tx, &row_key(store, PACK, pack), row)?;
    }
    for version in versions {
        insert(tx, &version_key(store, *version), &1u64)?;
    }
    Ok(())
}

fn version_key(store: StoreId, version: VersionId) -> [u8; 49] {
    let mut key = [0; 49];
    key[..17].copy_from_slice(&store_key(store, VERSION_IN_CUT));
    key[17..].copy_from_slice(&version.0);
    key
}

pub(in crate::core) fn contains_version(
    tx: &impl TxRead,
    store: StoreId,
    version: VersionId,
) -> Result<bool> {
    Ok(tx.get_sealed::<u64>(Table::PackUsage, &version_key(store, version))? == Some(1))
}

fn insert(tx: &WriteTx<'_>, key: &[u8], value: &impl WireValue) -> Result<()> {
    // The optional table is dropped wholesale by index rebuilds. Keep the
    // authenticated values inline so it never owns shared local-value pages.
    let ciphertext = tx
        .crypto()
        .seal(Table::PackUsage.name(), key, &value.encode_wire()?)?;
    tx.insert_raw(Table::PackUsage, key, &ciphertext)
}

pub(in crate::core) fn remove(tx: &WriteTx<'_>, store: StoreId, pack: PackId) -> Result<()> {
    if tx.table_exists(Table::PackUsage)? {
        tx.delete_raw(Table::PackUsage, &row_key(store, PACK, pack))?;
        tx.delete_raw(Table::PackUsage, &row_key(store, SHORT_PACK, pack))?;
    }
    Ok(())
}

pub(in crate::core) fn reset(tx: &WriteTx<'_>) -> Result<()> {
    if tx.table_exists(Table::PackUsage)? {
        tx.coordinated_transaction()?
            .delete_table(Table::PackUsage.definition())
            .map_err(db_error)?;
    }
    Ok(())
}

pub(in crate::core) fn rows(tx: &impl TxRead, store: StoreId) -> Result<BTreeMap<PackId, Pack>> {
    if !tx.table_exists(Table::PackUsage)? {
        return Ok(BTreeMap::new());
    }
    let start = store_key(store, PACK);
    let end = store_key(store, VERSION_IN_CUT);
    tx.range_raw(Table::PackUsage, &start, Some(&end), usize::MAX)?
        .into_iter()
        .map(|(key, bytes)| {
            Ok((
                PackId::from_bytes(key.get(17..).ok_or_else(invalid)?)?,
                tx.open_sealed(Table::PackUsage, &key, &bytes)?,
            ))
        })
        .collect()
}

pub(in crate::core) fn short_available(tx: &impl TxRead, store: StoreId) -> Result<Option<bool>> {
    if !tx.table_exists(Table::PackUsage)? {
        return Ok(None);
    }
    tx.get_sealed::<u64>(Table::PackUsage, &store_key(store, SHORT_SUMMARY))?
        .map(|value| match value {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(invalid()),
        })
        .transpose()
}

pub(in crate::core) fn put_short_snapshot(
    tx: &WriteTx<'_>,
    store: StoreId,
    available: bool,
    packs: &BTreeMap<PackId, ShortPack>,
) -> Result<()> {
    insert(tx, &store_key(store, SHORT_SUMMARY), &u64::from(available))?;
    for (&pack, row) in packs {
        insert(tx, &row_key(store, SHORT_PACK, pack), row)?;
    }
    Ok(())
}

pub(in crate::core) fn short_rows(
    tx: &impl TxRead,
    store: StoreId,
) -> Result<BTreeMap<PackId, ShortPack>> {
    let start = store_key(store, SHORT_PACK);
    let end = store_key(store, SHORT_PACK + 1);
    tx.range_raw(Table::PackUsage, &start, Some(&end), usize::MAX)?
        .into_iter()
        .map(|(key, bytes)| {
            Ok((
                PackId::from_bytes(key.get(17..).ok_or_else(invalid)?)?,
                tx.open_sealed(Table::PackUsage, &key, &bytes)?,
            ))
        })
        .collect()
}
