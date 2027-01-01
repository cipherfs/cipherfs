//! Reconstruct exact scratch facts and every completed/pending proof from originals.
use super::*;
use crate::core::index::DeviceId;

pub(super) fn read<V: WireValue>(
    tx: &ReadTx<'_>,
    table: Definition,
    key: &[u8],
) -> Result<Option<V>> {
    tx.native()
        .open_table(table)
        .map_err(db_error)?
        .get(key)
        .map_err(db_error)?
        .map(|v| open(tx, table, key, v.value()))
        .transpose()
}
fn require<V: WireValue>(tx: &ReadTx<'_>, table: Definition, key: &[u8]) -> Result<V> {
    read(tx, table, key)?.ok_or_else(|| invalid("Private pack proof row is missing"))
}
fn original(tx: &ReadTx<'_>, key: &[u8]) -> Result<Original> {
    if key.len() != 44 {
        return Err(invalid("Pack proof original position differs"));
    }
    originals::original(
        tx,
        DeviceId(crate::core::helpers::try_bytes_into(&key[..32])?),
        u64::from_be_bytes(crate::core::helpers::try_bytes_into(&key[32..40])?),
        u32::from_be_bytes(crate::core::helpers::try_bytes_into(&key[40..])?),
    )
}
pub(in crate::core) fn check(tx: &ReadTx<'_>, p: Option<&Progress>) -> Result<()> {
    if let Some(p) = p {
        p.encode_wire()?;
        if tx.policy_authority().as_ref().map(|v| v.as_slice())
            != Some(p.0.authority_fingerprint.as_slice())
            || originals::count(tx)? != p.0.source_original_count
        {
            return Err(invalid(
                "Pack preflight frozen authority or original count differs",
            ));
        }
        if !p.0.pending_pack_id.is_empty() {
            let publication: Publication = require(tx, PUBLICATIONS, &p.0.pending_pack_id)?;
            if let Some(h) = &p.0.catalogue_hash {
                hash::validate(h, hash::length(publication.0.unit_count)?)?;
            }
            if p.0.processed_unit_count > publication.0.unit_count {
                return Err(invalid("Pending pack proof count exceeds catalogue"));
            }
        }
    }
    if let Some(p) = p {
        for key in [
            p.0.after_original_key.as_deref().unwrap_or_default(),
            &p.0.pending_original_key,
        ] {
            if !key.is_empty()
                && tx
                    .get_raw_prefix(Table::CheckpointMergedOriginals, key, 0)?
                    .is_none()
            {
                return Err(invalid("Pack original cursor position is missing"));
            }
        }
        if p.0.after_pack_id.is_some() {
            let _: Publication = require(
                tx,
                PUBLICATIONS,
                p.0.after_pack_id.as_deref().unwrap_or_default(),
            )?;
        }
        if p.0.after_unit_key.is_some() {
            let _: Unit = require(
                tx,
                if p.0.phase == PREFLIGHT_RANGES {
                    RANGES
                } else {
                    HASHES
                },
                p.0.after_unit_key.as_deref().unwrap_or_default(),
            )?;
        }
    }
    let expected = p.map_or([0; 4], |p| {
        [
            p.0.publication_count,
            p.0.publication_count,
            p.0.unit_count,
            p.0.unit_count,
        ]
    });
    for (table, expected) in ROOTS.iter().zip(expected) {
        if tx
            .native()
            .open_table(*table)
            .map_err(db_error)?
            .len()
            .map_err(db_error)?
            != expected
        {
            return Err(invalid("Pack preflight root cardinality differs"));
        }
    }
    Ok(())
}
fn consumed(p: &Progress, phase: i32, key: &[u8], index: usize) -> bool {
    p.0.phase > phase
        || (p.0.phase == phase
            && ((p.0.after_original_key.is_some()
                && key <= p.0.after_original_key.as_deref().unwrap_or_default())
                || (key == p.0.pending_original_key && (index as u64) < p.0.next_unit_ordinal)))
}
pub(in crate::core) fn check_data(
    tx: &ReadTx<'_>,
    membership: &MembershipView,
    p: &Progress,
) -> Result<()> {
    check(tx, Some(p))?;
    if !p.0.pending_original_key.is_empty() {
        let pending = original(tx, &p.0.pending_original_key)?;
        let IndexRecord::PackLocator(locator) = pending.record(
            tx.crypto().version_file(),
            &crate::core::storage::manifest_pages::TxPages(tx),
        )?
        else {
            return Err(invalid("Pending unit cursor does not name a locator"));
        };
        if !accepted(&pending, membership) || p.0.next_unit_ordinal >= locator.unit_count() as u64 {
            return Err(invalid("Pending locator prefix differs from its original"));
        }
        if p.0.phase == PREFLIGHT_FIRST_UNITS {
            let identity = locator
                .pack
                .pack_id()
                .ok_or_else(|| invalid("Pending locator pack identity differs"))?;
            let publication: Publication = require(tx, PUBLICATIONS, &identity.to_bytes())?;
            let (first, batch) = group(tx, &pending)?;
            if identity.owner() != pending.source.device
                || first != publication.0.group_first_sequence
                || batch != publication.0.batch_id
            {
                return Err(invalid(
                    "Pending first catalogue differs from its atomic group",
                ));
            }
        }
    }
    let mut publications = 0;
    let mut units = 0;
    let mut locators = 0;
    tx.visit_raw(Table::CheckpointMergedOriginals, &[], None, |key, _| {
        let value = original(tx, key)?;
        if !accepted(&value, membership) {
            return Ok(());
        }
        match value.record(
            tx.crypto().version_file(),
            &crate::core::storage::manifest_pages::TxPages(tx),
        )? {
            IndexRecord::PackLocator(locator) => {
                let pack_id = locator
                    .pack
                    .pack_id()
                    .ok_or_else(|| invalid("Original locator identity differs"))?;
                if consumed(p, PREFLIGHT_PUBLICATIONS, key, 0) {
                    if pack_id.owner() != value.source.device {
                        return Err(invalid("Pack proof owner differs from original"));
                    }
                    let publication: Publication = require(tx, PUBLICATIONS, &pack_id.to_bytes())?;
                    let (first, batch) = group(tx, &value)?;
                    let units_root = hash::from_locator(pack_id, &locator)?;
                    if publication.0.source_position != key
                        || publication.0.source_hash != value.source.hash
                        || publication.0.units_root != units_root
                        || publication.0.group_first_sequence != first
                        || publication.0.batch_id != batch
                    {
                        return Err(invalid("Private pack publication differs from original"));
                    }
                    let identity = pack_id.to_bytes();
                    let slot: Vec<u8> = require(tx, SLOTS, &identity[..40])?;
                    if slot != identity {
                        return Err(invalid("Private pack slot identity differs"));
                    }
                    bump(&mut publications)?;
                }
                if p.0.phase <= PREFLIGHT_PUBLICATIONS {
                    return Ok(());
                }
                let identity = pack_id;
                let publication: Publication = require(tx, PUBLICATIONS, &identity.to_bytes())?;
                let (first, batch) = group(tx, &value)?;
                let first_group = identity.owner() == value.source.device
                    && first == publication.0.group_first_sequence
                    && batch == publication.0.batch_id;
                if !locator.is_well_formed() {
                    return Err(invalid("Original locator ranges differ"));
                }
                for (index, (unit_hash, offset_bytes, length_bytes, encryption)) in
                    locator.located_units().enumerate()
                {
                    let encryption = Some(crate::core::storage::pack_slots::encryption_to_row(
                        encryption,
                    ));
                    if first_group && consumed(p, PREFLIGHT_FIRST_UNITS, key, index) {
                        let expected = Unit(pb::LocalCheckpointPackUnit {
                            unit_hash: unit_hash.to_vec(),
                            offset_bytes,
                            length_bytes: u32::try_from(length_bytes)
                                .map_err(|_| invalid("Pack unit length exceeds uint32"))?,
                            source_position: key.to_vec(),
                            encryption: encryption.clone(),
                        });
                        let a: Unit = require(tx, HASHES, &hash_key(identity, &unit_hash))?;
                        let b: Unit = require(tx, RANGES, &range_key(identity, offset_bytes))?;
                        if a.encode_wire()? != expected.encode_wire()?
                            || b.encode_wire()? != expected.encode_wire()?
                        {
                            return Err(invalid(
                                "Private first-catalogue unit differs from original",
                            ));
                        }
                        bump(&mut units)?;
                    }
                    if consumed(p, PREFLIGHT_LOCATORS, key, index) {
                        let frozen: Unit = require(tx, HASHES, &hash_key(identity, &unit_hash))?;
                        if !publication.0.verified
                            || frozen.0.offset_bytes != offset_bytes
                            || u64::from(frozen.0.length_bytes) != length_bytes
                            || frozen.0.encryption != encryption
                        {
                            return Err(invalid(
                                "Checked locator differs from verified first catalogue",
                            ));
                        }
                        bump(&mut locators)?;
                    }
                }
            }
            _ => {}
        }
        Ok(())
    })?;
    if publications != p.0.publication_count
        || units != p.0.unit_count
        || locators != p.0.checked_locator_unit_count
    {
        return Err(invalid("Original pack preflight prefix counts differ"));
    }
    let mut verified = 0;
    let rows = tx.native().open_table(PUBLICATIONS).map_err(db_error)?;
    for row in rows.iter().map_err(db_error)? {
        let (key, value) = row.map_err(db_error)?;
        let key = key.value();
        let identity = PackId::from_bytes(key)?;
        let publication: Publication = open(tx, PUBLICATIONS, key, value.value())?;
        let ranges_done = p.0.phase > PREFLIGHT_RANGES
            || (p.0.phase == PREFLIGHT_RANGES
                && key <= p.0.after_pack_id.as_deref().unwrap_or_default());
        let hash_done = p.0.phase > PREFLIGHT_COMMITMENTS
            || (p.0.phase == PREFLIGHT_COMMITMENTS
                && key <= p.0.after_pack_id.as_deref().unwrap_or_default());
        if publication.0.ranges_checked != ranges_done || publication.0.verified != hash_done {
            return Err(invalid(
                "Catalogue proof flags differ from exact completed prefix",
            ));
        }
        if hash_done {
            bump(&mut verified)?;
        }
        let hash_table = tx.native().open_table(HASHES).map_err(db_error)?;
        let mut count = 0;
        let mut h = hash::fresh(identity, publication.0.unit_count)?;
        let pending_hash = p.0.phase == PREFLIGHT_COMMITMENTS && p.0.pending_pack_id == key;
        let mut hash_prefix = 0;
        let mut last_hash_key = Vec::new();
        for row in hash_table.range(key..).map_err(db_error)? {
            let (unit_key, value) = row.map_err(db_error)?;
            let unit_key = unit_key.value();
            if !unit_key.starts_with(key) {
                break;
            }
            let unit: Unit = open(tx, HASHES, unit_key, value.value())?;
            if unit_key != hash_key(identity, &unit.0.unit_hash) {
                return Err(invalid("Private hash ordering key differs"));
            }
            bump(&mut count)?;
            if hash_done
                || (pending_hash && unit_key <= p.0.after_unit_key.as_deref().unwrap_or_default())
            {
                hash::unit(&mut h, publication.0.unit_count, &unit)?;
                bump(&mut hash_prefix)?;
                last_hash_key = unit_key.to_vec();
            }
        }
        if count != publication.0.unit_count {
            return Err(invalid(
                "Publication unit total differs from exact hash prefix",
            ));
        }
        if hash_done && hash::finish(&h, count)?.as_slice() != publication.0.units_root {
            return Err(invalid(
                "Verified catalogue root differs from complete units",
            ));
        }
        if pending_hash
            && (p.0.catalogue_hash.as_ref() != Some(&h)
                || p.0.processed_unit_count != hash_prefix
                || p.0.after_unit_key.as_deref().unwrap_or_default() != last_hash_key.as_slice())
        {
            return Err(invalid("Pending catalogue hash prefix differs"));
        }
        let pending_range = p.0.phase == PREFLIGHT_RANGES && p.0.pending_pack_id == key;
        if ranges_done || pending_range {
            let range_table = tx.native().open_table(RANGES).map_err(db_error)?;
            let mut end = 0;
            let mut count = 0;
            let mut last = Vec::new();
            for row in range_table.range(key..).map_err(db_error)? {
                let (unit_key, value) = row.map_err(db_error)?;
                let unit_key = unit_key.value();
                if !unit_key.starts_with(key)
                    || (pending_range
                        && unit_key > p.0.after_unit_key.as_deref().unwrap_or_default())
                {
                    break;
                }
                let unit: Unit = open(tx, RANGES, unit_key, value.value())?;
                if unit_key != range_key(identity, unit.0.offset_bytes)
                    || unit.0.offset_bytes != end
                {
                    return Err(invalid("Pack range proof has a gap or overlap"));
                }
                end = end
                    .checked_add(u64::from(unit.0.length_bytes))
                    .filter(|n| *n <= identity.length_bytes())
                    .ok_or_else(|| invalid("Pack range proof exceeds identity"))?;
                bump(&mut count)?;
                last = unit_key.to_vec();
            }
            if ranges_done && (end != identity.length_bytes() || count != publication.0.unit_count)
            {
                return Err(invalid("Completed pack range coverage differs"));
            }
            if pending_range
                && (end != p.0.next_offset_bytes
                    || count != p.0.processed_unit_count
                    || last.as_slice() != p.0.after_unit_key.as_deref().unwrap_or_default())
            {
                return Err(invalid("Pending pack range prefix differs"));
            }
        }
    }
    if verified != p.0.verified_catalogue_count {
        return Err(invalid("Verified catalogue prefix count differs"));
    }
    Ok(())
}
