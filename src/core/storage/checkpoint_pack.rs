//! Private bounded first-catalogue preflight over exact retained originals.
use super::checkpoint_merge::{self as originals, Original};
use super::kv::TableDef;
use super::metadata_store::{ReadTx, Table, TxRead, WriteTx, db_error};
use crate::core::index::{IndexRecord, MembershipView, PackId};
use crate::core::wire::{WireValue, metadata_generated as pb};
use crate::core::{Error, Result};
use prost::Message;
use std::ops::Bound::{Excluded, Included, Unbounded};

mod certified;
mod hash;
mod verify;
pub(in crate::core) use certified::last_installed_slot;
pub(in crate::core) use certified::{
    catalogue, catalogue_read, completed_count, next_catalogue, next_unit, visit_catalogues,
    visit_units,
};
pub(in crate::core) use hash::from_locator as locator_root;
pub(in crate::core) const KEY: &[u8] = b"checkpoint-pack-preflight/v1";
pub(in crate::core) const MAX_BYTES: usize = 8192;
const RESERVE_BYTES: usize = 32 * 1024;
const SMALL_BYTES: usize = 512;
type Definition = TableDef<'static>;
const PUBLICATIONS: Definition = TableDef::new("checkpoint_pack_publications");
const SLOTS: Definition = TableDef::new("checkpoint_pack_slots");
const HASHES: Definition = TableDef::new("checkpoint_pack_hash_units");
const RANGES: Definition = TableDef::new("checkpoint_pack_range_units");
const ROOTS: [Definition; 4] = [PUBLICATIONS, SLOTS, HASHES, RANGES];
fn invalid(message: &str) -> Error {
    Error::Corrupted(message.into())
}
fn bump(value: &mut u64) -> Result<()> {
    *value = value
        .checked_add(1)
        .ok_or_else(|| invalid("Pack preflight count overflow"))?;
    Ok(())
}
fn layout() -> [u8; 32] {
    let mut h =
        blake3::Hasher::new_derive_key(crate::core::format::labels::LOCAL_CHECKPOINT_SHADOW_LAYOUT);
    h.update(b"checkpoint pack preflight/v1\0");
    for table in ROOTS {
        h.update(&(table.name().len() as u32).to_be_bytes());
        h.update(table.name().as_bytes());
    }
    *h.finalize().as_bytes()
}
pub(in crate::core) fn initialize(tx: &WriteTx<'_>) -> Result<()> {
    for root in ROOTS {
        drop(
            tx.coordinated_transaction()?
                .open_table(root)
                .map_err(db_error)?,
        );
    }
    Ok(())
}
struct Publication(pb::LocalCheckpointPackPublication);
impl WireValue for Publication {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        let p = &self.0;
        if p.source_position.len() != 44
            || p.source_hash.len() != 32
            || p.units_root.len() != 32
            || !matches!(p.batch_id.len(), 0 | 16)
            || p.group_first_sequence == 0
            || (p.verified && !p.ranges_checked)
            || (p.ranges_checked && p.unit_count == 0)
        {
            return Err(invalid("Invalid private pack publication"));
        }
        Ok(p.encode_to_vec())
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > SMALL_BYTES {
            return Err(invalid("Pack publication exceeds bound"));
        }
        let v = Self(crate::core::wire::decode_message(bytes)?);
        if v.encode_wire()? != bytes {
            return Err(invalid("Noncanonical pack publication"));
        }
        Ok(v)
    }
}
struct Unit(pb::LocalCheckpointPackUnit);
impl WireValue for Unit {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        if self.0.unit_hash.len() != 32
            || self.0.source_position.len() != 44
            || self.0.length_bytes == 0
            || self
                .0
                .offset_bytes
                .checked_add(u64::from(self.0.length_bytes))
                .is_none()
        {
            return Err(invalid("Invalid private pack unit"));
        }
        Ok(self.0.encode_to_vec())
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > SMALL_BYTES {
            return Err(invalid("Pack unit exceeds bound"));
        }
        let v = Self(crate::core::wire::decode_message(bytes)?);
        if v.encode_wire()? != bytes {
            return Err(invalid("Noncanonical private pack unit"));
        }
        Ok(v)
    }
}
fn open<V: WireValue>(tx: &impl TxRead, table: Definition, key: &[u8], value: &[u8]) -> Result<V> {
    if value.len() > SMALL_BYTES + 128 {
        return Err(invalid("Pack preflight row exceeds bound"));
    }
    crate::core::work_metrics::metadata_value(value.len());
    V::decode_wire(&tx.crypto().open(table.name(), key, value)?)
}
fn get<V: WireValue>(tx: &WriteTx<'_>, table: Definition, key: &[u8]) -> Result<Option<V>> {
    let native = tx
        .coordinated_transaction()?
        .open_table(table)
        .map_err(db_error)?;
    let value = native.get(key).map_err(db_error)?;
    crate::core::work_metrics::metadata_point(value.is_some());
    value.map(|v| open(tx, table, key, v.value())).transpose()
}
fn put<V: WireValue>(tx: &WriteTx<'_>, table: Definition, key: &[u8], value: &V) -> Result<()> {
    let bytes = value.encode_wire()?;
    if bytes.len() > SMALL_BYTES || key.len() > 112 {
        return Err(invalid("Pack preflight row exceeds bound"));
    }
    let sealed = tx.crypto().seal(table.name(), key, &bytes)?;
    tx.coordinated_transaction()?
        .open_table(table)
        .map_err(db_error)?
        .insert(key, sealed.as_slice())
        .map_err(db_error)?;
    Ok(())
}
fn next(
    tx: &WriteTx<'_>,
    table: Definition,
    after: &[u8],
    prefix: &[u8],
) -> Result<Option<(Vec<u8>, usize)>> {
    let table = tx
        .coordinated_transaction()?
        .open_table(table)
        .map_err(db_error)?;
    let lower = if !after.is_empty() {
        Excluded(after)
    } else if !prefix.is_empty() {
        Included(prefix)
    } else {
        Unbounded
    };
    let Some(row) = table.range((lower, Unbounded)).map_err(db_error)?.next() else {
        return Ok(None);
    };
    let (key, value) = row.map_err(db_error)?;
    let key = key.value();
    if !key.starts_with(prefix) {
        return Ok(None);
    }
    if key.len() > 112 {
        return Err(invalid("Pack preflight key exceeds bound"));
    }
    crate::core::work_metrics::record(crate::core::work_metrics::Counter::MetadataScanRow, 1);
    Ok(Some((key.to_vec(), value.value().len())))
}
fn group(tx: &impl TxRead, original: &Original) -> Result<(u64, Vec<u8>)> {
    let batch = if let Some(meta) = tx.segment_meta(&original.source.device, original.source.seq)? {
        if meta.hash != original.source.hash || meta.epoch != original.epoch {
            return Err(invalid("Pack original source differs"));
        }
        meta.batch
    } else {
        let retained = super::source_clocks::anchored_source(tx, original.source)?
            .ok_or_else(|| invalid("Pack original source metadata is missing"))?;
        if retained.epoch != original.epoch {
            return Err(invalid("Retained pack original epoch differs"));
        }
        retained.batch
    };
    if let Some(batch) = batch {
        if batch.part == 0 || batch.part > batch.of {
            return Err(invalid("Pack batch position differs"));
        }
        Ok((
            original
                .source
                .seq
                .checked_sub(u64::from(batch.part - 1))
                .filter(|n| *n > 0)
                .ok_or_else(|| invalid("Pack batch first position differs"))?,
            Vec::new(),
        ))
    } else {
        Ok((original.source.seq, Vec::new()))
    }
}
fn accepted(original: &Original, membership: &MembershipView) -> bool {
    original.eligible && membership.can_write_at(&original.source.device, original.source.seq)
}
fn hash_key(identity: PackId, hash: &[u8]) -> Vec<u8> {
    [identity.to_bytes().as_slice(), hash].concat()
}
fn range_key(identity: PackId, offset: u64) -> Vec<u8> {
    [identity.to_bytes().as_slice(), &offset.to_be_bytes()].concat()
}

const PREFLIGHT_PUBLICATIONS: i32 = pb::LocalCheckpointPackPreflightPhase::Publications as i32;
const PREFLIGHT_FIRST_UNITS: i32 = pb::LocalCheckpointPackPreflightPhase::FirstUnits as i32;
const PREFLIGHT_RANGES: i32 = pb::LocalCheckpointPackPreflightPhase::Ranges as i32;
const PREFLIGHT_COMMITMENTS: i32 = pb::LocalCheckpointPackPreflightPhase::Commitments as i32;
const PREFLIGHT_LOCATORS: i32 = pb::LocalCheckpointPackPreflightPhase::AllLocators as i32;
const PREFLIGHT_COMPLETE: i32 = pb::LocalCheckpointPackPreflightPhase::Complete as i32;

pub(in crate::core) struct Progress(pub(in crate::core) pb::LocalCheckpointPackPreflight);
impl WireValue for Progress {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        let p = &self.0;
        if p.layout_hash != layout()
            || p.authority_fingerprint.len() != 32
            || !(PREFLIGHT_PUBLICATIONS..=PREFLIGHT_COMPLETE).contains(&p.phase)
            || p.after_original_key.as_ref().is_some_and(|v| v.len() != 44)
            || !matches!(p.pending_original_key.len(), 0 | 44)
            || p.after_pack_id.as_ref().is_some_and(|v| v.len() != 80)
            || !matches!(p.pending_pack_id.len(), 0 | 80)
            || p.verified_catalogue_count > p.publication_count
            || (p.phase < PREFLIGHT_COMMITMENTS && p.verified_catalogue_count != 0)
            || (p.phase > PREFLIGHT_COMMITMENTS
                && p.verified_catalogue_count != p.publication_count)
            || (p.phase != PREFLIGHT_LOCATORS
                && p.phase != PREFLIGHT_COMPLETE
                && p.checked_locator_unit_count != 0)
        {
            return Err(invalid("Invalid pack preflight progress"));
        }
        if matches!(
            p.phase,
            PREFLIGHT_PUBLICATIONS | PREFLIGHT_FIRST_UNITS | PREFLIGHT_LOCATORS
        ) {
            if p.after_pack_id.is_some()
                || !p.pending_pack_id.is_empty()
                || p.after_unit_key.is_some()
                || p.next_offset_bytes != 0
                || p.processed_unit_count != 0
                || p.catalogue_hash.is_some()
                || (p.pending_original_key.is_empty() && p.next_unit_ordinal != 0)
                || (!p.pending_original_key.is_empty() && p.next_unit_ordinal == 0)
                || (!p.pending_original_key.is_empty() && p.phase == PREFLIGHT_PUBLICATIONS)
                || (!p.pending_original_key.is_empty()
                    && p.pending_original_key.as_slice()
                        <= p.after_original_key.as_deref().unwrap_or_default())
            {
                return Err(invalid("Pack original traversal cursor differs"));
            }
        } else if matches!(p.phase, PREFLIGHT_RANGES | PREFLIGHT_COMMITMENTS) {
            if p.after_original_key.is_some()
                || !p.pending_original_key.is_empty()
                || p.next_unit_ordinal != 0
                || (p.pending_pack_id.is_empty()
                    && (p.after_unit_key.is_some()
                        || p.next_offset_bytes != 0
                        || p.processed_unit_count != 0
                        || p.catalogue_hash.is_some()))
                || (!p.pending_pack_id.is_empty()
                    && p.pending_pack_id.as_slice()
                        <= p.after_pack_id.as_deref().unwrap_or_default())
                || (p.after_unit_key.is_some()
                    && (p.after_unit_key.as_deref().unwrap_or_default().len()
                        != if p.phase == PREFLIGHT_RANGES { 88 } else { 112 }
                        || !p
                            .after_unit_key
                            .as_deref()
                            .unwrap_or_default()
                            .starts_with(&p.pending_pack_id)))
                || (p.catalogue_hash.is_some()
                    != (p.phase == PREFLIGHT_COMMITMENTS && !p.pending_pack_id.is_empty()))
                || (p.after_unit_key.is_none() != (p.processed_unit_count == 0))
                || (p.phase == PREFLIGHT_COMMITMENTS && p.next_offset_bytes != 0)
            {
                return Err(invalid("Pack ordering traversal cursor differs"));
            }
        } else if p.after_original_key.is_some()
            || !p.pending_original_key.is_empty()
            || p.next_unit_ordinal != 0
            || p.after_pack_id.is_some()
            || !p.pending_pack_id.is_empty()
            || p.after_unit_key.is_some()
            || p.next_offset_bytes != 0
            || p.processed_unit_count != 0
            || p.catalogue_hash.is_some()
        {
            return Err(invalid("Completed pack preflight has a pending cursor"));
        }
        let bytes = p.encode_to_vec();
        if bytes.len() > MAX_BYTES {
            return Err(invalid("Pack preflight progress exceeds bound"));
        }
        Ok(bytes)
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_BYTES {
            return Err(invalid("Pack preflight progress exceeds bound"));
        }
        let v = Self(crate::core::wire::decode_message(bytes)?);
        if v.encode_wire()? != bytes {
            return Err(invalid("Noncanonical pack preflight progress"));
        }
        Ok(v)
    }
}
impl Progress {
    pub(in crate::core) fn fresh(tx: &WriteTx<'_>, source_count: u64) -> Result<Self> {
        for root in ROOTS {
            if tx
                .coordinated_transaction()?
                .open_table(root)
                .map_err(db_error)?
                .len()
                .map_err(db_error)?
                != 0
            {
                return Err(invalid("Unstarted pack preflight has private rows"));
            }
        }
        Ok(Self(pb::LocalCheckpointPackPreflight {
            layout_hash: layout().to_vec(),
            phase: PREFLIGHT_PUBLICATIONS,
            authority_fingerprint: tx
                .policy_authority()
                .ok_or_else(|| invalid("Pack preflight authority is not verified"))?
                .to_vec(),
            source_original_count: source_count,
            ..Default::default()
        }))
    }
    pub(in crate::core) fn complete(&self) -> bool {
        self.0.phase == PREFLIGHT_COMPLETE
    }
    fn next_phase(&mut self) {
        self.0.phase = match self.0.phase {
            PREFLIGHT_PUBLICATIONS => PREFLIGHT_FIRST_UNITS,
            PREFLIGHT_FIRST_UNITS => PREFLIGHT_RANGES,
            PREFLIGHT_RANGES => PREFLIGHT_COMMITMENTS,
            PREFLIGHT_COMMITMENTS => PREFLIGHT_LOCATORS,
            PREFLIGHT_LOCATORS => PREFLIGHT_COMPLETE,
            other => other + 1,
        };
        self.0.after_original_key = None;
        self.0.pending_original_key.clear();
        self.0.next_unit_ordinal = 0;
        self.0.after_pack_id = None;
        self.clear_pack();
    }
    fn clear_pack(&mut self) {
        self.0.pending_pack_id.clear();
        self.0.after_unit_key = None;
        self.0.next_offset_bytes = 0;
        self.0.processed_unit_count = 0;
        self.0.catalogue_hash = None;
    }
    fn finish_original(&mut self, key: &[u8]) {
        self.0.after_original_key = Some(key.to_vec());
        self.0.pending_original_key.clear();
        self.0.next_unit_ordinal = 0;
    }
}
struct CachedOriginal {
    key: Vec<u8>,
    original: Original,
    record: IndexRecord,
    group: (u64, Vec<u8>),
}

fn provenance_cost(tx: &WriteTx<'_>, key: &[u8]) -> Result<usize> {
    if key.len() != 44 {
        return Err(invalid("Pack original position differs"));
    }
    let device = crate::core::index::DeviceId(crate::core::helpers::try_bytes_into(&key[..32])?);
    let sequence = u64::from_be_bytes(crate::core::helpers::try_bytes_into(&key[32..40])?);
    let clock = super::source_clocks::key(device, sequence);
    let mut total = 4096usize;
    let epoch_key = super::source_clocks::anchored_epoch_key(device, sequence);
    let source_cost = if tx
        .get_raw_prefix(Table::SegmentMeta, &key[..40], 0)?
        .is_some()
    {
        (Table::SegmentMeta, &key[..40], 2usize)
    } else {
        (Table::Settings, epoch_key.as_slice(), 2usize)
    };
    for (table, key, multiplier) in [
        source_cost,
        (Table::SegmentHashes, &key[..40], 2),
        (Table::Settings, clock.as_slice(), 1),
        (Table::Identity, b"device".as_slice(), 1),
    ] {
        let cost = super::local_value_pages::full_read_cost_bound(tx, table, key)?;
        total = cost
            .checked_mul(multiplier)
            .and_then(|n| total.checked_add(n))
            .ok_or_else(|| invalid("Pack provenance byte bound overflow"))?;
    }
    Ok(total)
}
pub(in crate::core) fn step(
    tx: &WriteTx<'_>,
    membership: &MembershipView,
    p: &mut Progress,
    count: usize,
    bytes: usize,
) -> Result<()> {
    p.encode_wire()?;
    if !(1..=4096).contains(&count) || bytes < 64 * 1024 {
        return Err(invalid("Invalid pack preflight bounds"));
    }
    if tx.policy_authority().as_ref().map(|v| v.as_slice())
        != Some(p.0.authority_fingerprint.as_slice())
    {
        return Err(invalid("Pack preflight final authority changed"));
    }
    let maximum = bytes - RESERVE_BYTES;
    let mut remaining = maximum;
    let mut cache: Option<CachedOriginal> = None;
    for _ in 0..count {
        if p.complete() {
            break;
        }
        if remaining < 4096 {
            break;
        }
        if matches!(p.0.phase, PREFLIGHT_RANGES | PREFLIGHT_COMMITMENTS) {
            remaining -= 4096;
            order_step(tx, p)?;
            continue;
        }
        let key = if !p.0.pending_original_key.is_empty() {
            p.0.pending_original_key.clone()
        } else if let Some(key) =
            tx.next_merged_original_key(p.0.after_original_key.as_deref().unwrap_or_default())?
        {
            key
        } else {
            p.next_phase();
            cache = None;
            continue;
        };
        if cache.as_ref().is_none_or(|v| v.key != key) {
            let row = tx
                .get_raw_bounded(
                    Table::CheckpointMergedOriginals,
                    &key,
                    super::local_value_pages::LOCAL_VALUE_PAGE_BYTES + 128,
                )?
                .ok_or_else(|| invalid("Missing pack original"))?;
            let cost = originals::read_cost(tx, &key, &row)?
                .checked_add(provenance_cost(tx, &key)?)
                .ok_or_else(|| invalid("Pack original byte cost overflow"))?;
            if cost > maximum {
                return Err(invalid(
                    "Pack original cannot fit captured preflight byte bound",
                ));
            }
            if cost > remaining {
                break;
            }
            remaining -= cost;
            let original = originals::reader::read(tx, &key, &row)?;
            original.check_source(tx)?;
            let group = group(tx, &original)?;
            let record = original.record(
                tx.crypto().version_file(),
                &crate::core::storage::manifest_pages::TxPages(tx),
            )?;
            cache = Some(CachedOriginal {
                key: key.clone(),
                original,
                record,
                group,
            });
        } else {
            remaining -= 4096;
        }
        let value = cache
            .as_ref()
            .ok_or_else(|| invalid("Missing pack original cache"))?;
        if !accepted(&value.original, membership) {
            p.finish_original(&key);
            continue;
        }
        match (&value.record, p.0.phase) {
            (IndexRecord::PackLocator(locator), PREFLIGHT_PUBLICATIONS) => {
                let pack_id = locator
                    .pack
                    .pack_id()
                    .ok_or_else(|| invalid("Locator has no complete pack identity"))?;
                if pack_id.owner() != value.original.source.device {
                    return Err(invalid("Pack publication original owner differs"));
                }
                if !locator.is_well_formed() {
                    return Err(invalid("Original pack locator ranges differ"));
                }
                let identity = pack_id.to_bytes();
                let slot_key = &identity[..40];
                if get::<Vec<u8>>(tx, SLOTS, slot_key)?.is_some()
                    || get::<Publication>(tx, PUBLICATIONS, &identity)?.is_some()
                {
                    return Err(invalid(
                        "Pack owner slot has multiple original publications",
                    ));
                }
                let units_root = hash::from_locator(pack_id, locator)?;
                let (first, batch) = &value.group;
                put(
                    tx,
                    PUBLICATIONS,
                    &identity,
                    &Publication(pb::LocalCheckpointPackPublication {
                        source_position: key.clone(),
                        source_hash: value.original.source.hash.to_vec(),
                        group_first_sequence: *first,
                        batch_id: batch.clone(),
                        units_root: units_root.to_vec(),
                        ..Default::default()
                    }),
                )?;
                put(tx, SLOTS, slot_key, &identity.to_vec())?;
                bump(&mut p.0.publication_count)?;
                p.finish_original(&key);
            }
            (IndexRecord::PackLocator(locator), PREFLIGHT_FIRST_UNITS | PREFLIGHT_LOCATORS) => {
                let identity = locator
                    .pack
                    .pack_id()
                    .ok_or_else(|| invalid("Locator has no complete pack identity"))?;
                let mut publication = get::<Publication>(tx, PUBLICATIONS, &identity.to_bytes())?
                    .ok_or_else(|| {
                    invalid("Authorized locator has no original owner publication")
                })?;
                let (first, batch) = &value.group;
                let first_group = identity.owner() == value.original.source.device
                    && *first == publication.0.group_first_sequence
                    && *batch == publication.0.batch_id;
                if p.0.phase == PREFLIGHT_FIRST_UNITS && !first_group {
                    p.finish_original(&key);
                    continue;
                }
                if !locator.is_well_formed() {
                    return Err(invalid("Original pack locator ranges differ"));
                }
                let index = usize::try_from(p.0.next_unit_ordinal).map_err(db_error)?;
                let (unit_hash, offset_bytes, length_bytes, encryption) = locator
                    .unit_at(index)
                    .ok_or_else(|| invalid("Pack locator unit cursor differs"))?;
                let unit = Unit(pb::LocalCheckpointPackUnit {
                    unit_hash: unit_hash.to_vec(),
                    offset_bytes,
                    length_bytes: u32::try_from(length_bytes)
                        .map_err(|_| invalid("Pack unit length exceeds uint32"))?,
                    source_position: key.clone(),
                    encryption: Some(crate::core::storage::pack_slots::encryption_to_row(
                        encryption,
                    )),
                });
                let hk = hash_key(identity, &unit_hash);
                if p.0.phase == PREFLIGHT_FIRST_UNITS {
                    let rk = range_key(identity, offset_bytes);
                    if get::<Unit>(tx, HASHES, &hk)?.is_some()
                        || get::<Unit>(tx, RANGES, &rk)?.is_some()
                    {
                        return Err(invalid(
                            "First pack catalogue repeats a hash or range offset",
                        ));
                    }
                    put(tx, HASHES, &hk, &unit)?;
                    put(tx, RANGES, &rk, &unit)?;
                    bump(&mut publication.0.unit_count)?;
                    put(tx, PUBLICATIONS, &identity.to_bytes(), &publication)?;
                    bump(&mut p.0.unit_count)?;
                } else {
                    if !publication.0.verified {
                        return Err(invalid("Locator precedes complete private catalogue proof"));
                    }
                    let frozen = get::<Unit>(tx, HASHES, &hk)?
                        .ok_or_else(|| invalid("Later locator adds a first-catalogue unit"))?;
                    if frozen.0.offset_bytes != offset_bytes
                        || u64::from(frozen.0.length_bytes) != length_bytes
                        || frozen.0.encryption != unit.0.encryption
                    {
                        return Err(invalid("Later locator changes a frozen pack range"));
                    }
                    bump(&mut p.0.checked_locator_unit_count)?;
                }
                p.0.next_unit_ordinal += 1;
                if p.0.next_unit_ordinal == locator.unit_count() as u64 {
                    p.finish_original(&key);
                } else {
                    p.0.pending_original_key = key;
                }
            }
            _ => p.finish_original(&key),
        }
    }
    p.encode_wire()?;
    Ok(())
}
fn order_step(tx: &WriteTx<'_>, p: &mut Progress) -> Result<()> {
    if p.0.pending_pack_id.is_empty() {
        let Some((key, _)) = next(
            tx,
            PUBLICATIONS,
            p.0.after_pack_id.as_deref().unwrap_or_default(),
            &[],
        )?
        else {
            p.next_phase();
            return Ok(());
        };
        let identity = PackId::from_bytes(&key)?;
        let publication = get::<Publication>(tx, PUBLICATIONS, &key)?
            .ok_or_else(|| invalid("Missing private publication"))?;
        if publication.0.unit_count == 0 {
            return Err(invalid("Pack publication has no complete first catalogue"));
        }
        if p.0.phase == PREFLIGHT_COMMITMENTS {
            if !publication.0.ranges_checked {
                return Err(invalid("Catalogue hash precedes range closure"));
            }
            p.0.catalogue_hash = Some(hash::fresh(identity, publication.0.unit_count)?);
        }
        p.0.pending_pack_id = key;
        return Ok(());
    }
    let identity = PackId::from_bytes(&p.0.pending_pack_id)?;
    let mut publication = get::<Publication>(tx, PUBLICATIONS, &p.0.pending_pack_id)?
        .ok_or_else(|| invalid("Missing private publication"))?;
    let table = if p.0.phase == PREFLIGHT_RANGES {
        RANGES
    } else {
        HASHES
    };
    if let Some((key, _)) = next(
        tx,
        table,
        p.0.after_unit_key.as_deref().unwrap_or_default(),
        &p.0.pending_pack_id,
    )? {
        let unit =
            get::<Unit>(tx, table, &key)?.ok_or_else(|| invalid("Missing private pack unit"))?;
        if p.0.phase == PREFLIGHT_RANGES {
            if key != range_key(identity, unit.0.offset_bytes)
                || unit.0.offset_bytes != p.0.next_offset_bytes
            {
                return Err(invalid(
                    "Pack catalogue does not cover exact disjoint ranges",
                ));
            }
            p.0.next_offset_bytes = unit
                .0
                .offset_bytes
                .checked_add(u64::from(unit.0.length_bytes))
                .filter(|n| *n <= identity.length_bytes())
                .ok_or_else(|| invalid("Pack range exceeds exact identity"))?;
        } else {
            if key != hash_key(identity, &unit.0.unit_hash) {
                return Err(invalid("Pack catalogue hash key differs"));
            }
            hash::unit(
                p.0.catalogue_hash
                    .as_mut()
                    .ok_or_else(|| invalid("Missing catalogue hash state"))?,
                publication.0.unit_count,
                &unit,
            )?;
        }
        bump(&mut p.0.processed_unit_count)?;
        if p.0.processed_unit_count > publication.0.unit_count {
            return Err(invalid("Catalogue contains extra units"));
        }
        p.0.after_unit_key = Some(key);
        return Ok(());
    }
    if p.0.processed_unit_count != publication.0.unit_count {
        return Err(invalid("Catalogue unit count differs"));
    }
    if p.0.phase == PREFLIGHT_RANGES {
        if p.0.next_offset_bytes != identity.length_bytes() {
            return Err(invalid("Pack catalogue has an uncovered suffix"));
        }
        publication.0.ranges_checked = true;
    } else {
        if hash::finish(
            p.0.catalogue_hash
                .as_ref()
                .ok_or_else(|| invalid("Missing catalogue hash state"))?,
            publication.0.unit_count,
        )?
        .as_slice()
            != publication.0.units_root
        {
            return Err(invalid("Complete pack catalogue commitment differs"));
        }
        publication.0.verified = true;
        bump(&mut p.0.verified_catalogue_count)?;
    }
    put(tx, PUBLICATIONS, &p.0.pending_pack_id, &publication)?;
    p.0.after_pack_id = Some(p.0.pending_pack_id.clone());
    p.clear_pack();
    Ok(())
}

pub(in crate::core) use verify::{check, check_data};

#[cfg(test)]
mod tests;
