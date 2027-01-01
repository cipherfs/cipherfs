//! Small authenticated views of closed preflight facts; originals remain in the pool.
use super::*;
use crate::core::index::{DeviceId, SegmentRef};

#[derive(Clone, Copy)]
pub(in crate::core) struct Catalogue {
    pub(in crate::core) identity: PackId,
    pub(in crate::core) source: SegmentRef,
    pub(in crate::core) ordinal: u32,
    pub(in crate::core) units_root: [u8; 32],
    pub(in crate::core) unit_count: u64,
}
#[derive(Clone, Copy)]
pub(in crate::core) struct CatalogueUnit {
    pub(in crate::core) hash: [u8; 32],
    pub(in crate::core) offset_bytes: u64,
    pub(in crate::core) length_bytes: u64,
    pub(in crate::core) encryption: crate::core::index::UnitEncryption,
}
pub(in crate::core) fn completed_count(tx: &impl TxRead) -> Result<u64> {
    let p = tx
        .get_sealed_bounded::<Progress>(Table::Settings, KEY, MAX_BYTES + 128)?
        .ok_or_else(|| invalid("Complete catalogue preflight is missing"))?;
    if !p.complete()
        || tx.policy_authority().as_ref().map(|v| v.as_slice())
            != Some(p.0.authority_fingerprint.as_slice())
    {
        return Err(invalid(
            "Catalogue certificate has no complete verified authority context",
        ));
    }
    Ok(p.0.publication_count)
}
fn certificate(tx: &impl TxRead, identity: PackId, publication: Publication) -> Result<Catalogue> {
    if !publication.0.verified || !publication.0.ranges_checked || publication.0.unit_count == 0 {
        return Err(invalid("Catalogue certificate is incomplete"));
    }
    let position = &publication.0.source_position;
    let source = SegmentRef {
        device: DeviceId(crate::core::helpers::try_bytes_into(&position[..32])?),
        seq: u64::from_be_bytes(crate::core::helpers::try_bytes_into(&position[32..40])?),
        hash: crate::core::helpers::try_bytes_into(&publication.0.source_hash)?,
    };
    let ordinal = u32::from_be_bytes(crate::core::helpers::try_bytes_into(&position[40..])?);
    if source.device != identity.owner()
        || source.seq == 0
        || ordinal as usize >= crate::core::storage::unpublished::SOURCE_RECORD_MAX_COUNT
        || tx.segment_hash(&source.device, source.seq)? != Some(source.hash)
    {
        return Err(invalid(
            "Catalogue certificate differs from permanent original position",
        ));
    }
    Ok(Catalogue {
        identity,
        source,
        ordinal,
        units_root: crate::core::helpers::try_bytes_into(&publication.0.units_root)?,
        unit_count: publication.0.unit_count,
    })
}
pub(in crate::core) fn catalogue(tx: &WriteTx<'_>, identity: PackId) -> Result<Catalogue> {
    completed_count(tx)?;
    certificate(
        tx,
        identity,
        get(tx, PUBLICATIONS, &identity.to_bytes())?
            .ok_or_else(|| invalid("Verified catalogue is missing"))?,
    )
}
pub(in crate::core) fn catalogue_read(
    tx: &ReadTx<'_>,
    identity: PackId,
) -> Result<Option<Catalogue>> {
    completed_count(tx)?;
    verify::read(tx, PUBLICATIONS, &identity.to_bytes())?
        .map(|v| certificate(tx, identity, v))
        .transpose()
}
pub(in crate::core) fn next_catalogue(tx: &WriteTx<'_>, after: &[u8]) -> Result<Option<Catalogue>> {
    completed_count(tx)?;
    next(tx, PUBLICATIONS, after, &[])?
        .map(|(key, _)| catalogue(tx, PackId::from_bytes(&key)?))
        .transpose()
}
fn unit(key: &[u8], identity: PackId, value: Unit) -> Result<CatalogueUnit> {
    let hash = crate::core::helpers::try_bytes_into(&value.0.unit_hash)?;
    if key != hash_key(identity, &hash)
        || value
            .0
            .offset_bytes
            .checked_add(u64::from(value.0.length_bytes))
            .is_none_or(|n| n > identity.length_bytes())
    {
        return Err(invalid(
            "Verified catalogue unit differs from its exact identity",
        ));
    }
    Ok(CatalogueUnit {
        hash,
        offset_bytes: value.0.offset_bytes,
        length_bytes: u64::from(value.0.length_bytes),
        encryption: crate::core::storage::pack_slots::encryption_from_row(
            value
                .0
                .encryption
                .as_ref()
                .ok_or_else(|| invalid("Verified catalogue unit has no encryption"))?,
        )?,
    })
}
pub(in crate::core) fn next_unit(
    tx: &WriteTx<'_>,
    identity: PackId,
    after: &[u8],
) -> Result<Option<CatalogueUnit>> {
    let prefix = identity.to_bytes();
    let key = if after.is_empty() {
        Vec::new()
    } else {
        hash_key(identity, after)
    };
    next(tx, HASHES, &key, &prefix)?
        .map(|(key, _)| {
            unit(
                &key,
                identity,
                get(tx, HASHES, &key)?
                    .ok_or_else(|| invalid("Verified catalogue unit is missing"))?,
            )
        })
        .transpose()
}
pub(in crate::core) fn visit_catalogues(
    tx: &ReadTx<'_>,
    mut visit: impl FnMut(Catalogue) -> Result<()>,
) -> Result<()> {
    completed_count(tx)?;
    let table = tx.native().open_table(PUBLICATIONS).map_err(db_error)?;
    for row in table.iter().map_err(db_error)? {
        let (key, value) = row.map_err(db_error)?;
        visit(certificate(
            tx,
            PackId::from_bytes(key.value())?,
            open(tx, PUBLICATIONS, key.value(), value.value())?,
        )?)?;
    }
    Ok(())
}
pub(in crate::core) fn visit_units(
    tx: &ReadTx<'_>,
    identity: PackId,
    mut visit: impl FnMut(CatalogueUnit) -> Result<()>,
) -> Result<()> {
    let prefix = identity.to_bytes();
    let table = tx.native().open_table(HASHES).map_err(db_error)?;
    for row in table.range(prefix.as_slice()..).map_err(db_error)? {
        let (key, value) = row.map_err(db_error)?;
        if !key.value().starts_with(&prefix) {
            break;
        }
        visit(unit(
            key.value(),
            identity,
            open(tx, HASHES, key.value(), value.value())?,
        )?)?;
    }
    Ok(())
}

pub(in crate::core) fn last_installed_slot(
    tx: &ReadTx<'_>,
    owner: DeviceId,
    through: &[u8],
) -> Result<u64> {
    if through.is_empty() || through < owner.0.as_slice() {
        return Ok(0);
    }
    let mut end = owner.0.to_vec();
    end.extend_from_slice(&[255; 48]);
    let end = if through < end.as_slice() {
        through
    } else {
        end.as_slice()
    };
    let table = tx.native().open_table(PUBLICATIONS).map_err(db_error)?;
    let row = table
        .range((Included(owner.0.as_slice()), Included(end)))
        .map_err(db_error)?
        .next_back()
        .transpose()
        .map_err(db_error)?;
    row.map_or(Ok(0), |(key, _)| {
        let id = PackId::from_bytes(key.value())?;
        if id.owner() != owner {
            return Err(invalid("Installed owner counter range differs"));
        }
        Ok(id.slot())
    })
}
