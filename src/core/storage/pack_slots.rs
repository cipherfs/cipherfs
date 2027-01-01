//! Durable local allocation and preparation of immutable remote pack slots.

use super::metadata_store::{Table, TxRead, WriteTx};
use crate::core::index::{DeviceId, PackId, SegmentRef};
use crate::core::wire::{WireValue, metadata_generated as pb};
use crate::core::{Error, Result};
use prost::Message;

pub(in crate::core) const SLOT_COUNTER_PREFIX: &[u8] = b"pack-slot-last-allocated/v1/";
pub(in crate::core) const INTERN_COUNTER_KEY: &[u8] = b"pack-intern-last-allocated/v1";
const LOCAL_ROW_MAX_BYTES: usize = 8192;

/// A slot whose allocation has committed before any ciphertext is prepared.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PackSlotReservation {
    owner: DeviceId,
    slot: u64,
}
impl PackSlotReservation {
    /// Device-local owner of this reservation.
    pub fn owner(self) -> DeviceId {
        self.owner
    }
    /// Durable allocation number within this owner.
    pub fn slot(self) -> u64 {
        self.slot
    }
}

/// Frozen local preparation; signed publication is still required for sharing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PreparedPackSlot {
    /// Complete immutable owner/slot/hash/length identity.
    pub pack_id: PackId,
    /// Nonzero local intern identity; never a remote object name.
    pub intern_id: u64,
    /// Frozen canonical unit catalogue root.
    pub units_root: [u8; 32],
}

fn invalid(message: &str) -> Error {
    Error::Corrupted(message.into())
}

fn key(owner: DeviceId, slot: u64) -> [u8; 40] {
    let mut key = [0; 40];
    key[..32].copy_from_slice(&owner.0);
    key[32..].copy_from_slice(&slot.to_be_bytes());
    key
}
pub(in crate::core) fn counter_key(owner: DeviceId) -> Vec<u8> {
    [SLOT_COUNTER_PREFIX, owner.0.as_slice()].concat()
}

macro_rules! counter {
    ($name:ident, $message:ident, $field:ident) => {
        struct $name(u64);
        impl WireValue for $name {
            fn encode_wire(&self) -> Result<Vec<u8>> {
                if self.0 == 0 {
                    return Err(invalid("Pack allocation counter is zero"));
                }
                Ok(pb::$message { $field: self.0 }.encode_to_vec())
            }
            fn decode_wire(bytes: &[u8]) -> Result<Self> {
                let value: pb::$message = crate::core::wire::decode_message(bytes)?;
                if value.$field == 0 {
                    return Err(invalid("Pack allocation counter is zero"));
                }
                Ok(Self(value.$field))
            }
        }
    };
}
counter!(SlotCounter, LocalCounter, last_allocated);
counter!(InternCounter, LocalCounter, last_allocated);
counter!(InternRef, LocalPackInternRef, intern_id);

#[cfg(test)]
mod counter_tests {
    use super::*;

    #[test]
    fn allocation_counters_use_nonzero_varints() -> Result<()> {
        for value in [1, 128, u64::MAX] {
            let slot = SlotCounter(value).encode_wire()?;
            let intern = InternCounter(value).encode_wire()?;
            assert_eq!(slot, intern);
            assert_eq!(slot[0], 0x08);
            assert_eq!(SlotCounter::decode_wire(&slot)?.0, value);
            assert_eq!(InternCounter::decode_wire(&intern)?.0, value);
        }
        assert!(SlotCounter::decode_wire(&[]).is_err());
        assert!(InternCounter::decode_wire(&[0x09, 1, 0, 0, 0, 0, 0, 0, 0]).is_err());
        Ok(())
    }
}

impl WireValue for PackId {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        Ok(pb::LocalPackIdentity {
            identity: self.to_bytes().to_vec(),
        }
        .encode_to_vec())
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        let value: pb::LocalPackIdentity = crate::core::wire::decode_message(bytes)?;
        Self::from_bytes(&value.identity)
    }
}

struct Slot(pb::LocalPackSlot);
impl WireValue for Slot {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        validate_slot(&self.0)?;
        Ok(self.0.encode_to_vec())
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        let value = crate::core::wire::decode_message(bytes)?;
        validate_slot(&value)?;
        Ok(Self(value))
    }
}
fn validate_slot(value: &pb::LocalPackSlot) -> Result<()> {
    let prepared = value.prepared_pack_intern_id.is_some();
    if !matches!(
        pb::LocalPackSlotState::try_from(value.state),
        Ok(pb::LocalPackSlotState::Open
            | pb::LocalPackSlotState::Published
            | pb::LocalPackSlotState::Abandoned)
    ) || value.prepared_pack_intern_id == Some(0)
        || value.units_root.len() != if prepared { 32 } else { 0 }
        || value.pack_identity.len() != if prepared { 80 } else { 0 }
        || (value.state == pb::LocalPackSlotState::Published as i32 && !prepared)
        || (value.active && value.state != pb::LocalPackSlotState::Published as i32)
        || if value.state == pb::LocalPackSlotState::Open as i32
            || value.state == pb::LocalPackSlotState::Abandoned as i32
        {
            value.publication_sequence != 0
                || value.publication_ordinal != 0
                || !value.publication_hash.is_empty()
        } else {
            value.publication_sequence == 0
                || value.publication_hash.len() != 32
                || value.publication_ordinal as usize >= super::unpublished::SOURCE_RECORD_MAX_COUNT
        }
    {
        return Err(invalid("Invalid pack slot state"));
    }
    if prepared {
        PackId::from_bytes(&value.pack_identity)?;
    }
    Ok(())
}

fn read<T: WireValue>(tx: &impl TxRead, table: Table, key: &[u8]) -> Result<Option<T>> {
    tx.get_raw_bounded(table, key, LOCAL_ROW_MAX_BYTES)?
        .map(|sealed| T::decode_wire(&tx.crypto().open(table.name(), key, &sealed)?))
        .transpose()
}
fn inverse(tx: &impl TxRead, identity: &PackId) -> Result<Option<u64>> {
    tx.get_raw_bounded(Table::PackIds, &identity.to_bytes(), 16)?
        .map(|bytes| InternRef::decode_wire(&bytes).map(|value| value.0))
        .transpose()
}

pub(in crate::core) fn reserve(tx: &WriteTx<'_>, owner: DeviceId) -> Result<PackSlotReservation> {
    let counter_key = counter_key(owner);
    let previous =
        read::<SlotCounter>(tx, Table::Settings, &counter_key)?.map_or(0, |value| value.0);
    if let Some((last, value)) =
        tx.last_raw(Table::PackSlots, &key(owner, 0), &key(owner, u64::MAX))?
    {
        if last.len() != 40 || value.len() > LOCAL_ROW_MAX_BYTES {
            return Err(invalid("Invalid last pack slot"));
        }
        let slot = u64::from_be_bytes(crate::core::helpers::try_bytes_into(&last[32..])?);
        if slot == 0 || slot > previous {
            return Err(invalid("Pack slot allocation boundary is behind its rows"));
        }
        Slot::decode_wire(&tx.crypto().open(Table::PackSlots.name(), &last, &value)?)?;
    }
    let mut slot = previous
        .checked_add(1)
        .ok_or_else(|| invalid("Pack slot allocation exhausted"))?;
    while super::anchor_archive::head_compacted_pack_slot(tx, owner, slot)?.is_some() {
        slot = slot
            .checked_add(1)
            .ok_or_else(|| invalid("Pack slot allocation exhausted"))?;
    }
    if tx.get_raw(Table::PackSlots, &key(owner, slot))?.is_some() {
        return Err(invalid("Pack slot would be reused"));
    }
    tx.put_sealed(
        Table::PackSlots,
        &key(owner, slot),
        &Slot(pb::LocalPackSlot {
            state: pb::LocalPackSlotState::Open as i32,
            prepared_pack_intern_id: None,
            units_root: Vec::new(),
            ..Default::default()
        }),
    )?;
    tx.put_sealed(Table::Settings, &counter_key, &SlotCounter(slot))?;
    Ok(PackSlotReservation { owner, slot })
}

pub(in crate::core) fn reservation(
    tx: &impl TxRead,
    owner: DeviceId,
    slot: u64,
) -> Result<PackSlotReservation> {
    if slot == 0 || read::<Slot>(tx, Table::PackSlots, &key(owner, slot))?.is_none() {
        return Err(Error::not_found("Pack slot is not allocated"));
    }
    Ok(PackSlotReservation { owner, slot })
}

pub(in crate::core) fn state(tx: &impl TxRead, reservation: PackSlotReservation) -> Result<i32> {
    Ok(read::<Slot>(
        tx,
        Table::PackSlots,
        &key(reservation.owner, reservation.slot),
    )?
    .ok_or_else(|| invalid("Pack reservation is missing"))?
    .0
    .state)
}

pub(in crate::core) fn prepared(
    tx: &impl TxRead,
    reservation: PackSlotReservation,
) -> Result<Option<PreparedPackSlot>> {
    let value = read::<Slot>(
        tx,
        Table::PackSlots,
        &key(reservation.owner, reservation.slot),
    )?
    .ok_or_else(|| invalid("Prepared pack slot disappeared"))?
    .0;
    let Some(intern_id) = value.prepared_pack_intern_id else {
        return Ok(None);
    };
    let identity = read::<PackId>(tx, Table::Packs, &intern_id.to_be_bytes())?
        .ok_or_else(|| invalid("Prepared pack identity is missing"))?;
    if identity.owner() != reservation.owner
        || identity.slot() != reservation.slot
        || identity.to_bytes().as_slice() != value.pack_identity
        || inverse(tx, &identity)? != Some(intern_id)
    {
        return Err(invalid("Prepared pack registry identity differs"));
    }
    Ok(Some(PreparedPackSlot {
        pack_id: identity,
        intern_id,
        units_root: crate::core::helpers::try_bytes_into(&value.units_root)?,
    }))
}

pub(in crate::core) fn prepare(
    tx: &WriteTx<'_>,
    reservation: PackSlotReservation,
    hash: [u8; 32],
    length_bytes: u64,
    units_root: [u8; 32],
) -> Result<PreparedPackSlot> {
    let identity = PackId::new(reservation.owner, reservation.slot, hash, length_bytes)?;
    let slot = read::<Slot>(
        tx,
        Table::PackSlots,
        &key(reservation.owner, reservation.slot),
    )?
    .ok_or_else(|| invalid("Pack reservation is missing"))?
    .0;
    if slot.state != pb::LocalPackSlotState::Open as i32 {
        return Err(Error::InvalidConfig(
            "Only an open slot can be prepared".into(),
        ));
    }
    if let Some(existing) = prepared(tx, reservation)? {
        if existing.pack_id != identity || existing.units_root != units_root {
            return Err(Error::InvalidConfig(
                "Prepared pack bytes and unit catalogue cannot change".into(),
            ));
        }
        return Ok(existing);
    }
    let intern_id = intern(tx, identity)?;
    tx.put_sealed(
        Table::PackSlots,
        &key(reservation.owner, reservation.slot),
        &Slot(pb::LocalPackSlot {
            state: pb::LocalPackSlotState::Open as i32,
            prepared_pack_intern_id: Some(intern_id),
            units_root: units_root.to_vec(),
            pack_identity: identity.to_bytes().to_vec(),
            ..Default::default()
        }),
    )?;
    Ok(PreparedPackSlot {
        pack_id: identity,
        intern_id,
        units_root,
    })
}

pub(in crate::core) fn intern(tx: &WriteTx<'_>, identity: PackId) -> Result<u64> {
    if let Some(intern_id) = inverse(tx, &identity)? {
        if read::<PackId>(tx, Table::Packs, &intern_id.to_be_bytes())? != Some(identity) {
            return Err(invalid("Pack inverse does not match its identity"));
        }
        return Ok(intern_id);
    }
    let previous =
        read::<InternCounter>(tx, Table::Settings, INTERN_COUNTER_KEY)?.map_or(0, |value| value.0);
    if let Some((last, _)) = tx.last_raw(Table::Packs, &[], &[255; 8])? {
        if last.len() != 8
            || u64::from_be_bytes(crate::core::helpers::try_bytes_into(&last)?) > previous
        {
            return Err(invalid(
                "Pack intern allocation boundary is behind its rows",
            ));
        }
    }
    let intern_id = previous
        .checked_add(1)
        .ok_or_else(|| invalid("Pack intern allocation exhausted"))?;
    tx.put_sealed(Table::Packs, &intern_id.to_be_bytes(), &identity)?;
    tx.put_plain(Table::PackIds, &identity.to_bytes(), &InternRef(intern_id))?;
    tx.put_sealed(
        Table::Settings,
        INTERN_COUNTER_KEY,
        &InternCounter(intern_id),
    )?;
    Ok(intern_id)
}

/// One group row of a pack: intern u64be ‖ group position u32be.
fn group_key(intern_id: u64, position: u32) -> [u8; 12] {
    let mut key = [0; 12];
    key[..8].copy_from_slice(&intern_id.to_be_bytes());
    key[8..].copy_from_slice(&position.to_be_bytes());
    key
}

/// One group row; it decodes only to a valid encryption.
struct GroupRow(crate::core::index::UnitEncryption);

impl WireValue for GroupRow {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        Ok(encryption_to_row(self.0).encode_to_vec())
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        let row: pb::LocalUnitEncryption = crate::core::wire::decode_message(bytes)?;
        encryption_from_row(&row).map(Self)
    }
}

fn read_group(
    tx: &impl TxRead,
    intern_id: u64,
    position: u32,
) -> Result<Option<crate::core::index::UnitEncryption>> {
    Ok(
        read::<GroupRow>(tx, Table::PackEncryptions, &group_key(intern_id, position))?
            .map(|row| row.0),
    )
}

/// The local row of one encryption.
pub(in crate::core) fn encryption_to_row(
    value: crate::core::index::UnitEncryption,
) -> pb::LocalUnitEncryption {
    pb::LocalUnitEncryption {
        scheme: value.scheme.code(),
        key_epoch: value.epoch.0.to_vec(),
        subtree_id: value.subtree.0.to_vec(),
    }
}

/// The encryption one local row names.
pub(in crate::core) fn encryption_from_row(
    value: &pb::LocalUnitEncryption,
) -> Result<crate::core::index::UnitEncryption> {
    Ok(crate::core::index::UnitEncryption {
        scheme: crate::core::index::ContentScheme::from_code(value.scheme)?,
        epoch: crate::core::index::KeyEpoch(crate::core::helpers::try_bytes_into(
            &value.key_epoch,
        )?),
        subtree: crate::core::index::SubtreeId(crate::core::helpers::try_bytes_into(
            &value.subtree_id,
        )?),
    })
}

/// How the units of one pack are encrypted, in group order.
pub(in crate::core) fn encryptions(
    tx: &impl TxRead,
    intern_id: u64,
) -> Result<Vec<crate::core::index::UnitEncryption>> {
    let mut groups = Vec::new();
    tx.visit_raw(
        Table::PackEncryptions,
        &group_key(intern_id, 0),
        Some(&group_key(intern_id, u32::MAX)),
        |key, sealed| {
            if key != group_key(intern_id, groups.len() as u32)
                || groups.len() >= crate::core::index::MAX_PACK_ENCRYPTION_GROUPS
            {
                return Err(invalid("Pack encryption groups are not dense"));
            }
            let row: GroupRow = tx.open_sealed(Table::PackEncryptions, key, sealed)?;
            groups.push(row.0);
            Ok(())
        },
    )?;
    Ok(groups)
}

/// How the units of one group of one pack are encrypted.
pub(in crate::core) fn encryption_at(
    tx: &impl TxRead,
    intern_id: u64,
    group: u32,
) -> Result<crate::core::index::UnitEncryption> {
    read_group(tx, intern_id, group)?
        .ok_or_else(|| invalid("Pack range names an unknown encryption"))
}

/// The encryption groups of one pack while its catalogue is installed.
///
/// Loaded once, then each unit finds its group in memory and only a new group
/// writes one small row, so installing a catalogue of `n` units in `g` groups
/// costs O(n + g) instead of rewriting every group per new group.
pub(in crate::core) struct PackGroups {
    intern_id: u64,
    identity: PackId,
    positions: std::collections::HashMap<crate::core::index::UnitEncryption, u32>,
}

impl PackGroups {
    pub(in crate::core) fn load(tx: &impl TxRead, intern_id: u64) -> Result<Self> {
        let positions = encryptions(tx, intern_id)?
            .into_iter()
            .enumerate()
            .map(|(position, encryption)| (encryption, position as u32))
            .collect::<std::collections::HashMap<_, _>>();
        Ok(Self {
            intern_id,
            identity: identity(tx, intern_id)?,
            positions,
        })
    }

    pub(in crate::core) fn intern_id(&self) -> u64 {
        self.intern_id
    }

    pub(in crate::core) fn identity(&self) -> PackId {
        self.identity
    }

    /// The group position of an encryption, added when first seen.
    pub(in crate::core) fn position(
        &mut self,
        tx: &WriteTx<'_>,
        encryption: crate::core::index::UnitEncryption,
    ) -> Result<u32> {
        if let Some(position) = self.positions.get(&encryption) {
            return Ok(*position);
        }
        if self.positions.len() >= crate::core::index::MAX_PACK_ENCRYPTION_GROUPS {
            return Err(invalid("Pack uses too many encryptions"));
        }
        let position =
            u32::try_from(self.positions.len()).map_err(|_| invalid("Pack encryption overflow"))?;
        tx.put_sealed(
            Table::PackEncryptions,
            &group_key(self.intern_id, position),
            &GroupRow(encryption),
        )?;
        self.positions.insert(encryption, position);
        Ok(position)
    }
}

pub(in crate::core) fn identity(tx: &impl TxRead, intern_id: u64) -> Result<PackId> {
    read(tx, Table::Packs, &intern_id.to_be_bytes())?
        .ok_or_else(|| invalid("Pack intern identity is missing"))
}

pub(in crate::core) fn intern_id(tx: &impl TxRead, identity: PackId) -> Result<Option<u64>> {
    let Some(intern_id) = inverse(tx, &identity)? else {
        return Ok(None);
    };
    if read::<PackId>(tx, Table::Packs, &intern_id.to_be_bytes())? != Some(identity) {
        return Err(invalid(
            "Pack inverse differs from the complete physical identity",
        ));
    }
    Ok(Some(intern_id))
}

pub(in crate::core) fn publication(
    tx: &impl TxRead,
    identity: PackId,
) -> Result<Option<(PreparedPackSlot, SegmentRef, u32, bool)>> {
    let Some(value) = read::<Slot>(
        tx,
        Table::PackSlots,
        &key(identity.owner(), identity.slot()),
    )?
    else {
        return Ok(None);
    };
    if value.0.state != pb::LocalPackSlotState::Published as i32 {
        return Ok(None);
    }
    let prepared = prepared(
        tx,
        PackSlotReservation {
            owner: identity.owner(),
            slot: identity.slot(),
        },
    )?
    .ok_or_else(|| invalid("Published slot has no identity"))?;
    if prepared.pack_id != identity {
        return Err(invalid("Published slot identity differs"));
    }
    Ok(Some((
        prepared,
        SegmentRef {
            device: identity.owner(),
            seq: value.0.publication_sequence,
            hash: crate::core::helpers::try_bytes_into(&value.0.publication_hash)?,
        },
        value.0.publication_ordinal,
        value.0.active,
    )))
}

fn advance_owner(tx: &WriteTx<'_>, owner: DeviceId, slot: u64) -> Result<()> {
    let counter_key = counter_key(owner);
    let previous = read::<SlotCounter>(tx, Table::Settings, &counter_key)?.map_or(0, |v| v.0);
    if slot > previous {
        tx.put_sealed(Table::Settings, &counter_key, &SlotCounter(slot))?;
    }
    Ok(())
}

pub(in crate::core) fn publish(
    tx: &WriteTx<'_>,
    identity: PackId,
    units_root: [u8; 32],
    proof: SegmentRef,
    ordinal: u32,
) -> Result<u64> {
    if proof.device != identity.owner()
        || proof.seq == 0
        || ordinal as usize >= super::unpublished::SOURCE_RECORD_MAX_COUNT
    {
        return Err(invalid("Pack publication requires its exact owner proof"));
    }
    if let Some(compacted) =
        super::anchor_archive::head_compacted_pack_slot(tx, identity.owner(), identity.slot())?
    {
        if compacted != identity {
            return Err(invalid(
                "Pack slot is already occupied in compacted_packs_pages",
            ));
        }
        let in_head_cut = super::anchor_archive::head(tx)?.is_some_and(|head| {
            head.proof
                .candidate
                .frontier
                .binary_search_by_key(&proof.device, |tip| tip.device)
                .ok()
                .is_some_and(|index| proof.seq <= head.proof.candidate.frontier[index].seq)
        });
        if !in_head_cut {
            return Err(invalid(
                "Pack slot is already occupied in compacted_packs_pages",
            ));
        }
    }
    let row_key = key(identity.owner(), identity.slot());
    let old = read::<Slot>(tx, Table::PackSlots, &row_key)?;
    if let Some(old) = old.as_ref() {
        if old.0.state == pb::LocalPackSlotState::Abandoned as i32 {
            return Err(invalid("An abandoned pack slot cannot publish"));
        }
        if old.0.prepared_pack_intern_id.is_some()
            && (old.0.pack_identity != identity.to_bytes() || old.0.units_root != units_root)
        {
            return Err(invalid(
                "Pack publication differs from its frozen preparation",
            ));
        }
        if old.0.state == pb::LocalPackSlotState::Published as i32 {
            if old.0.publication_sequence != proof.seq
                || old.0.publication_hash != proof.hash
                || old.0.publication_ordinal != ordinal
            {
                return Err(invalid(
                    "A terminal pack requires its original publication proof",
                ));
            }
            let mut value = old.0.clone();
            value.active = true;
            tx.put_sealed(Table::PackSlots, &row_key, &Slot(value))?;
            return old
                .0
                .prepared_pack_intern_id
                .ok_or_else(|| invalid("Published pack intern is missing"));
        }
    }
    let intern_id = intern(tx, identity)?;
    advance_owner(tx, identity.owner(), identity.slot())?;
    tx.put_sealed(
        Table::PackSlots,
        &row_key,
        &Slot(pb::LocalPackSlot {
            state: pb::LocalPackSlotState::Published as i32,
            prepared_pack_intern_id: Some(intern_id),
            units_root: units_root.to_vec(),
            pack_identity: identity.to_bytes().to_vec(),
            publication_sequence: proof.seq,
            publication_ordinal: ordinal,
            publication_hash: proof.hash.to_vec(),
            active: true,
        }),
    )?;
    Ok(intern_id)
}

pub(in crate::core) fn abandon_local(
    tx: &WriteTx<'_>,
    reservation: PackSlotReservation,
) -> Result<()> {
    let row_key = key(reservation.owner, reservation.slot);
    let mut value =
        read::<Slot>(tx, Table::PackSlots, &row_key)?.map_or_else(Default::default, |v| v.0);
    if value.state == pb::LocalPackSlotState::Published as i32 {
        return Err(Error::InvalidConfig(
            "A published pack slot cannot be abandoned".into(),
        ));
    }
    if value.state == pb::LocalPackSlotState::Abandoned as i32 {
        return Ok(());
    }
    value.state = pb::LocalPackSlotState::Abandoned as i32;
    value.publication_sequence = 0;
    value.publication_ordinal = 0;
    value.publication_hash.clear();
    value.active = false;
    advance_owner(tx, reservation.owner, reservation.slot)?;
    tx.put_sealed(Table::PackSlots, &row_key, &Slot(value))
}

pub(in crate::core) fn deactivate_all(tx: &WriteTx<'_>) -> Result<()> {
    let mut after = None;
    loop {
        let start = after
            .as_ref()
            .map_or(&[][..], |key: &Vec<u8>| key.as_slice());
        let page = tx.range_raw(Table::PackSlots, start, None, 129)?;
        let mut advanced = false;
        for (key, sealed) in page {
            if after.as_ref().is_some_and(|previous| key <= *previous) {
                continue;
            }
            let mut value =
                Slot::decode_wire(&tx.crypto().open(Table::PackSlots.name(), &key, &sealed)?)?.0;
            if value.active {
                value.active = false;
                tx.put_sealed(Table::PackSlots, &key, &Slot(value))?;
            }
            after = Some(key);
            advanced = true;
        }
        if !advanced {
            break;
        }
    }
    Ok(())
}

/// One private reconstruction step; published identity and preparation survive.
pub(in crate::core) fn deactivate_one(tx: &WriteTx<'_>, key: &[u8]) -> Result<bool> {
    if key.len() != 40 {
        return Err(invalid("Invalid pack slot key"));
    }
    let mut value = read::<Slot>(tx, Table::PackSlots, key)?
        .ok_or_else(|| invalid("Missing pack slot"))?
        .0;
    let changed = value.active;
    if changed {
        value.active = false;
        tx.put_sealed(Table::PackSlots, key, &Slot(value))?;
    }
    Ok(changed)
}

pub(in crate::core) fn check_deactivation(
    source: &impl TxRead,
    target: &impl TxRead,
    key: &[u8],
    processed: bool,
) -> Result<bool> {
    let mut expected = read::<Slot>(source, Table::PackSlots, key)?
        .ok_or_else(|| invalid("Missing frozen pack slot"))?;
    let changed = processed && expected.0.active;
    if processed {
        expected.0.active = false;
    }
    let actual = read::<Slot>(target, Table::PackSlots, key)?
        .ok_or_else(|| invalid("Missing copied pack slot"))?;
    if expected.encode_wire()? != actual.encode_wire()? {
        return Err(invalid("Prepared pack slot differs from frozen source"));
    }
    Ok(changed)
}

pub(in crate::core) fn intern_highwater(tx: &impl TxRead) -> Result<u64> {
    Ok(read::<InternCounter>(tx, Table::Settings, INTERN_COUNTER_KEY)?.map_or(0, |v| v.0))
}
pub(in crate::core) fn slot_highwater(tx: &impl TxRead, owner: DeviceId) -> Result<u64> {
    Ok(read::<SlotCounter>(tx, Table::Settings, &counter_key(owner))?.map_or(0, |v| v.0))
}
pub(in crate::core) fn slot_identity(tx: &impl TxRead, row_key: &[u8]) -> Result<Option<PackId>> {
    if row_key.len() != 40 {
        return Err(invalid("Invalid pack slot key"));
    }
    let value = read::<Slot>(tx, Table::PackSlots, row_key)?
        .ok_or_else(|| invalid("Pack slot is missing"))?;
    if value.0.prepared_pack_intern_id.is_none() {
        return Ok(None);
    }
    let identity = PackId::from_bytes(&value.0.pack_identity)?;
    if key(identity.owner(), identity.slot()) != row_key {
        return Err(invalid("Pack slot identity key differs"));
    }
    Ok(Some(identity))
}

/// Check the exact immutable terminal transformation against a frozen baseline.
pub(in crate::core) fn check_installation(
    source: &impl TxRead,
    target: &impl TxRead,
    identity: PackId,
    proof: SegmentRef,
    ordinal: u32,
    intern_id: u64,
) -> Result<bool> {
    let row_key = key(identity.owner(), identity.slot());
    let old = read::<Slot>(source, Table::PackSlots, &row_key)?;
    let mut expected_units_root = vec![0u8; 32];
    if let Some(old) = &old {
        if old.0.state == pb::LocalPackSlotState::Abandoned as i32
            || (old.0.prepared_pack_intern_id.is_some()
                && (old.0.pack_identity != identity.to_bytes()
                    || old.0.prepared_pack_intern_id != Some(intern_id)))
            || (old.0.state == pb::LocalPackSlotState::Published as i32
                && (old.0.publication_sequence != proof.seq
                    || old.0.publication_hash != proof.hash
                    || old.0.publication_ordinal != ordinal))
        {
            return Err(invalid(
                "Installed catalogue differs from frozen terminal/preparation",
            ));
        }
        if old.0.prepared_pack_intern_id.is_some() {
            expected_units_root = old.0.units_root.clone();
        }
    }
    let expected = Slot(pb::LocalPackSlot {
        state: pb::LocalPackSlotState::Published as i32,
        prepared_pack_intern_id: Some(intern_id),
        units_root: expected_units_root,
        pack_identity: identity.to_bytes().to_vec(),
        publication_sequence: proof.seq,
        publication_ordinal: ordinal,
        publication_hash: proof.hash.to_vec(),
        active: true,
    });
    let actual = read::<Slot>(target, Table::PackSlots, &row_key)?
        .ok_or_else(|| invalid("Installed catalogue slot is missing"))?;
    if actual.encode_wire()? != expected.encode_wire()? {
        return Err(invalid("Installed catalogue terminal differs"));
    }
    Ok(old.is_some_and(|v| v.0.active))
}

pub(in crate::core) fn check(tx: &impl TxRead) -> Result<()> {
    let last_intern =
        read::<InternCounter>(tx, Table::Settings, INTERN_COUNTER_KEY)?.map_or(0, |value| value.0);
    tx.visit_raw(Table::PackSlots, &[], None, |row_key, _| {
        if row_key.len() != 40 {
            return Err(invalid("Invalid pack slot key"));
        }
        let owner = DeviceId(crate::core::helpers::try_bytes_into(&row_key[..32])?);
        let slot = u64::from_be_bytes(crate::core::helpers::try_bytes_into(&row_key[32..])?);
        let reservation = reservation(tx, owner, slot)?;
        prepared(tx, reservation)?;
        let value = read::<Slot>(tx, Table::PackSlots, row_key)?
            .ok_or_else(|| invalid("Pack slot disappeared"))?
            .0;
        if value.state == pb::LocalPackSlotState::Published as i32 {
            if tx.segment_hash(&owner, value.publication_sequence)?
                != Some(crate::core::helpers::try_bytes_into(
                    &value.publication_hash,
                )?)
            {
                return Err(invalid("Pack terminal proof hash differs"));
            }
        } else if value.state == pb::LocalPackSlotState::Abandoned as i32
            && (value.publication_sequence != 0 || !value.publication_hash.is_empty())
        {
            return Err(invalid("Abandoned pack slot carries a publication proof"));
        }
        if read::<SlotCounter>(tx, Table::Settings, &counter_key(owner))?
            .is_none_or(|counter| counter.0 < slot)
        {
            return Err(invalid("Pack slot counter omits an allocated slot"));
        }
        Ok(())
    })?;
    let mut count = 0u64;
    tx.visit_raw(Table::Packs, &[], None, |row_key, _| {
        if row_key.len() != 8 {
            return Err(invalid("Invalid pack intern key"));
        }
        let intern_id = u64::from_be_bytes(crate::core::helpers::try_bytes_into(row_key)?);
        let identity = read::<PackId>(tx, Table::Packs, row_key)?
            .ok_or_else(|| invalid("Pack identity disappeared"))?;
        let reservation = reservation(tx, identity.owner(), identity.slot())?;
        if intern_id == 0
            || intern_id > last_intern
            || prepared(tx, reservation)?
                .is_none_or(|pack| pack.intern_id != intern_id || pack.pack_id != identity)
        {
            return Err(invalid("Pack registry has no matching prepared slot"));
        }
        count = count
            .checked_add(1)
            .ok_or_else(|| invalid("Pack registry count overflow"))?;
        Ok(())
    })?;
    if tx.row_count(Table::PackIds)? != count {
        return Err(invalid("Pack registry inverse cardinality differs"));
    }
    Ok(())
}

#[cfg(test)]
mod group_tests {
    use super::super::metadata_store::MetadataStore;
    use super::*;
    use crate::core::index::{
        ContentScheme, KeyEpoch, MAX_PACK_ENCRYPTION_GROUPS, MAX_PACK_UNITS, ObjectName,
        PackLocator, SubtreeId, UnitEncryption,
    };

    fn encryption(group: u64) -> UnitEncryption {
        let mut epoch = [0x3c; 32];
        epoch[..8].copy_from_slice(&group.to_be_bytes());
        UnitEncryption {
            scheme: ContentScheme::V1,
            epoch: KeyEpoch(epoch),
            subtree: SubtreeId::ROOT,
        }
    }

    #[test]
    fn a_pack_with_a_group_per_unit_at_the_limit_installs_once_and_reads_back() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let mut store = MetadataStore::create(directory.path().join("metadata.redb"))?;
        store.unlock(&[9; 32], false)?;
        let count = MAX_PACK_UNITS as u64;
        let identity = PackId::new(DeviceId([7; 32]), 1, [4; 32], count * 41)?;
        let locator = PackLocator::from_units(
            ObjectName::pack_slot(identity),
            (0..count).map(|index| {
                let mut unit = [0xa5; 32];
                unit[..8].copy_from_slice(&index.to_be_bytes());
                (unit, index * 41, 41, encryption(index))
            }),
        );
        assert_eq!(locator.groups.len(), MAX_PACK_ENCRYPTION_GROUPS);
        assert!(locator.is_well_formed());
        let tx = store.write()?;
        let intern_id = intern(&tx, identity)?;
        let row = tx.get_raw(Table::Packs, &intern_id.to_be_bytes())?;
        tx.install_pack_catalogue(intern_id, &locator)?;
        // The identity row is never rewritten; each group is one small row.
        assert_eq!(tx.get_raw(Table::Packs, &intern_id.to_be_bytes())?, row);
        assert_eq!(tx.row_count(Table::PackEncryptions)?, count);
        tx.commit()?;
        let tx = store.read()?;
        let groups = encryptions(&tx, intern_id)?;
        assert_eq!(groups.len(), MAX_PACK_ENCRYPTION_GROUPS);
        for (unit, offset, length, stated) in locator.located_units() {
            assert_eq!(
                super::super::unit_index::located(&tx, identity, &unit)?,
                Some((unit, offset, length, stated))
            );
        }
        Ok(())
    }

    #[test]
    fn a_pack_refuses_one_group_beyond_the_limit() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let mut store = MetadataStore::create(directory.path().join("metadata.redb"))?;
        store.unlock(&[9; 32], false)?;
        let tx = store.write()?;
        let intern_id = intern(&tx, PackId::new(DeviceId([7; 32]), 1, [4; 32], 1)?)?;
        let mut groups = PackGroups::load(&tx, intern_id)?;
        for group in 0..MAX_PACK_ENCRYPTION_GROUPS as u64 {
            assert_eq!(u64::from(groups.position(&tx, encryption(group))?), group);
        }
        assert_eq!(groups.position(&tx, encryption(0))?, 0);
        assert!(
            groups
                .position(&tx, encryption(MAX_PACK_ENCRYPTION_GROUPS as u64))
                .is_err()
        );
        // A later step reloads the same dense positions.
        let mut reloaded = PackGroups::load(&tx, intern_id)?;
        assert_eq!(reloaded.position(&tx, encryption(7))?, 7);
        Ok(())
    }
}
