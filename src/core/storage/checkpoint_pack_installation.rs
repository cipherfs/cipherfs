//! Bounded native projection of complete original catalogue certificates.
use super::checkpoint_pack as proof;
use super::metadata_store::{ReadTx, Table, TxRead, WriteTx};
use super::{pack_slots, unit_index};
use crate::core::index::PackId;
use crate::core::wire::{WireValue, metadata_generated as pb};
use crate::core::{Error, Result};
use prost::Message;

mod verify;
pub(in crate::core) use verify::{check_data, check_source_slot};
pub(in crate::core) const KEY: &[u8] = b"checkpoint-pack-installation/v1";
pub(in crate::core) const MAX_BYTES: usize = 4096;
const RESERVE_BYTES: usize = 32 * 1024;
const OP_BYTES: usize = 8192;
pub(in crate::core) const TABLES: [Table; 4] = [
    Table::Packs,
    Table::PackIds,
    Table::PackSlots,
    Table::PackLocators,
];
fn row_count(tx: &impl TxRead, table: Table) -> Result<u64> {
    if table == Table::PackLocators {
        unit_index::locator_count(tx)
    } else {
        tx.row_count(table)
    }
}

fn invalid(s: &str) -> Error {
    Error::Corrupted(s.into())
}
fn bump(n: &mut u64) -> Result<()> {
    *n = n
        .checked_add(1)
        .ok_or_else(|| invalid("Pack installation count overflow"))?;
    Ok(())
}
fn layout() -> [u8; 32] {
    let mut h =
        blake3::Hasher::new_derive_key(crate::core::format::labels::LOCAL_CHECKPOINT_SHADOW_LAYOUT);
    h.update(b"checkpoint pack installation/v1\0");
    for t in TABLES {
        h.update(&(t.name().len() as u32).to_be_bytes());
        h.update(t.name().as_bytes());
    }
    for k in [
        pack_slots::INTERN_COUNTER_KEY,
        pack_slots::SLOT_COUNTER_PREFIX,
        unit_index::LOCATOR_COUNT_KEY,
    ] {
        h.update(&(k.len() as u32).to_be_bytes());
        h.update(k);
    }
    *h.finalize().as_bytes()
}
pub(in crate::core) struct Progress(pub(in crate::core) pb::LocalCheckpointPackInstallation);
impl WireValue for Progress {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        let p = &self.0;
        if p.layout_hash != layout()
            || p.authority_fingerprint.len() != 32
            || p.phase == pb::LocalCheckpointPackInstallationPhase::Unspecified as i32
            || pb::LocalCheckpointPackInstallationPhase::try_from(p.phase).is_err()
            || p.source_row_counts.len() != TABLES.len()
            || p.after_pack_id.as_ref().is_some_and(|v| v.len() != 80)
            || !matches!(p.pending_pack_id.len(), 0 | 80)
            || p.after_unit_hash.as_ref().is_some_and(|v| v.len() != 32)
            || (p.pending_pack_id.is_empty() != (p.pending_intern_id == 0))
            || (p.after_unit_hash.is_none() != (p.pending_unit_count == 0))
            || (p.pending_pack_id.is_empty() && p.pending_unit_count != 0)
            || (!p.pending_pack_id.is_empty()
                && p.pending_pack_id.as_slice() <= p.after_pack_id.as_deref().unwrap_or_default())
            || (p.phase == pb::LocalCheckpointPackInstallationPhase::Complete as i32
                && (!p.pending_pack_id.is_empty()
                    || p.installed_catalogue_count != p.publication_count))
            || p.installed_catalogue_count > p.publication_count
            || p.allocated_intern_count
                > p.installed_catalogue_count
                    .saturating_add(u64::from(!p.pending_pack_id.is_empty()))
            || (!p.pending_pack_id.is_empty() && p.installed_catalogue_count >= p.publication_count)
            || p.created_slot_count > p.installed_catalogue_count
            || p.created_locator_count > p.visited_unit_count
            || p.pending_unit_count > p.visited_unit_count
            || p.source_intern_highwater
                .checked_add(p.allocated_intern_count)
                .is_none()
        {
            return Err(invalid("Invalid native catalogue installation cursor"));
        }
        for key in [
            p.after_pack_id.as_deref().unwrap_or_default(),
            &p.pending_pack_id,
        ] {
            if !key.is_empty() {
                PackId::from_bytes(key)?;
            }
        }
        let bytes = p.encode_to_vec();
        if bytes.len() > MAX_BYTES {
            return Err(invalid("Catalogue installation cursor exceeds bound"));
        }
        Ok(bytes)
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_BYTES {
            return Err(invalid("Catalogue installation cursor exceeds bound"));
        }
        let p = Self(crate::core::wire::decode_message(bytes)?);
        if p.encode_wire()? != bytes {
            return Err(invalid("Noncanonical catalogue installation cursor"));
        }
        Ok(p)
    }
}
impl Progress {
    pub(in crate::core) fn fresh(tx: &WriteTx<'_>) -> Result<Self> {
        Ok(Self(pb::LocalCheckpointPackInstallation {
            phase: pb::LocalCheckpointPackInstallationPhase::Installing as i32,
            layout_hash: layout().to_vec(),
            authority_fingerprint: tx
                .policy_authority()
                .ok_or_else(|| invalid("Catalogue installation authority is not verified"))?
                .to_vec(),
            source_row_counts: TABLES
                .iter()
                .map(|t| row_count(tx, *t))
                .collect::<Result<_>>()?,
            source_intern_highwater: pack_slots::intern_highwater(tx)?,
            publication_count: proof::completed_count(tx)?,
            ..Default::default()
        }))
    }
    pub(in crate::core) fn complete(&self) -> bool {
        self.0.phase == pb::LocalCheckpointPackInstallationPhase::Complete as i32
    }
    pub(in crate::core) fn installed(&self, identity: PackId) -> bool {
        self.0.after_pack_id.is_some()
            && identity.to_bytes().as_slice() <= self.0.after_pack_id.as_deref().unwrap_or_default()
    }
    fn interned(&self, identity: PackId) -> bool {
        self.installed(identity) || identity.to_bytes().as_slice() == self.0.pending_pack_id
    }
    fn unit_installed(&self, identity: PackId, hash: &[u8; 32]) -> bool {
        self.installed(identity)
            || (identity.to_bytes().as_slice() == self.0.pending_pack_id
                && self.0.after_unit_hash.is_some()
                && hash.as_slice() <= self.0.after_unit_hash.as_deref().unwrap_or_default())
    }
}
pub(in crate::core) fn step(
    tx: &WriteTx<'_>,
    p: &mut Progress,
    count: usize,
    bytes: usize,
) -> Result<()> {
    p.encode_wire()?;
    if !(1..=4096).contains(&count) || bytes < 64 * 1024 {
        return Err(invalid("Invalid catalogue installation bounds"));
    }
    if tx.policy_authority().as_ref().map(|v| v.as_slice())
        != Some(p.0.authority_fingerprint.as_slice())
        || proof::completed_count(tx)? != p.0.publication_count
    {
        return Err(invalid("Catalogue installation proof context changed"));
    }
    // Each catalogue's groups are loaded once per step, not once per unit.
    let mut groups: Option<pack_slots::PackGroups> = None;
    for _ in 0..count.min((bytes - RESERVE_BYTES) / OP_BYTES) {
        if p.complete() {
            break;
        }
        if p.0.pending_pack_id.is_empty() {
            let Some(catalogue) =
                proof::next_catalogue(tx, p.0.after_pack_id.as_deref().unwrap_or_default())?
            else {
                if p.0.installed_catalogue_count != p.0.publication_count {
                    return Err(invalid("Installed catalogue prefix is incomplete"));
                }
                p.0.phase = pb::LocalCheckpointPackInstallationPhase::Complete as i32;
                break;
            };
            let old = pack_slots::intern_id(tx, catalogue.identity)?;
            p.0.pending_intern_id = pack_slots::intern(tx, catalogue.identity)?;
            if old.is_none() {
                bump(&mut p.0.allocated_intern_count)?;
            }
            p.0.pending_pack_id = catalogue.identity.to_bytes().to_vec();
            continue;
        }
        let identity = PackId::from_bytes(&p.0.pending_pack_id)?;
        let catalogue = proof::catalogue(tx, identity)?;
        if let Some(unit) = proof::next_unit(
            tx,
            identity,
            p.0.after_unit_hash.as_deref().unwrap_or_default(),
        )? {
            if p.0.pending_unit_count >= catalogue.unit_count {
                return Err(invalid("Installed catalogue has extra units"));
            }
            if groups
                .as_ref()
                .is_none_or(|groups| groups.intern_id() != p.0.pending_intern_id)
            {
                groups = Some(pack_slots::PackGroups::load(tx, p.0.pending_intern_id)?);
            }
            let pack_groups = groups
                .as_mut()
                .ok_or_else(|| invalid("Catalogue groups are not loaded"))?;
            if tx.install_pack_catalogue_unit(
                pack_groups,
                &unit.hash,
                unit.offset_bytes,
                unit.length_bytes,
                unit.encryption,
            )? {
                bump(&mut p.0.created_locator_count)?;
            }
            bump(&mut p.0.pending_unit_count)?;
            bump(&mut p.0.visited_unit_count)?;
            p.0.after_unit_hash = Some(unit.hash.to_vec());
            continue;
        }
        if p.0.pending_unit_count != catalogue.unit_count {
            return Err(invalid("Installed catalogue is missing original units"));
        }
        let id = identity.to_bytes();
        let missing = tx.get_raw_prefix(Table::PackSlots, &id[..40], 1)?.is_none();
        let intern = pack_slots::publish(
            tx,
            identity,
            catalogue.units_root,
            catalogue.source,
            catalogue.ordinal,
        )?;
        if intern != p.0.pending_intern_id {
            return Err(invalid(
                "Installed terminal intern differs from original catalogue",
            ));
        }
        if missing {
            bump(&mut p.0.created_slot_count)?;
        }
        bump(&mut p.0.installed_catalogue_count)?;
        p.0.after_pack_id = Some(p.0.pending_pack_id.clone());
        p.0.pending_pack_id.clear();
        p.0.pending_intern_id = 0;
        p.0.after_unit_hash = None;
        p.0.pending_unit_count = 0;
    }
    p.encode_wire()?;
    Ok(())
}
pub(in crate::core) fn check(tx: &ReadTx<'_>, p: &Progress) -> Result<()> {
    p.encode_wire()?;
    if tx.policy_authority().as_ref().map(|v| v.as_slice())
        != Some(p.0.authority_fingerprint.as_slice())
        || proof::completed_count(tx)? != p.0.publication_count
        || pack_slots::intern_highwater(tx)?
            != p.0.source_intern_highwater + p.0.allocated_intern_count
    {
        return Err(invalid(
            "Catalogue installation authority/counter context differs",
        ));
    }
    for (i, table) in TABLES.iter().enumerate() {
        let delta = match i {
            0 | 1 => p.0.allocated_intern_count,
            2 => p.0.created_slot_count,
            _ => p.0.created_locator_count,
        };
        if p.0.source_row_counts[i].checked_add(delta) != Some(row_count(tx, *table)?) {
            return Err(invalid("Catalogue installation native cardinality differs"));
        }
    }
    if !p.0.pending_pack_id.is_empty() {
        let id = PackId::from_bytes(&p.0.pending_pack_id)?;
        if pack_slots::intern_id(tx, id)? != Some(p.0.pending_intern_id)
            || pack_slots::identity(tx, p.0.pending_intern_id)? != id
        {
            return Err(invalid("Pending catalogue intern identity differs"));
        }
        let catalogue = proof::catalogue_read(tx, id)?
            .ok_or_else(|| invalid("Pending catalogue proof is missing"))?;
        if p.0.pending_unit_count > catalogue.unit_count {
            return Err(invalid("Pending catalogue unit prefix exceeds proof"));
        }
    }
    Ok(())
}
pub(in crate::core) fn may_update(table: &str, key: &[u8]) -> bool {
    table == Table::UnitIndex.name()
        || table == Table::PackEncryptions.name()
        || TABLES.iter().any(|t| t.name() == table)
        || (table == Table::Settings.name()
            && (key == unit_index::STATS_KEY
                || key == unit_index::LOCATOR_COUNT_KEY
                || key == pack_slots::INTERN_COUNTER_KEY
                || key.starts_with(pack_slots::SLOT_COUNTER_PREFIX)))
}

/// Reconstruct native catalogue projections directly from an authenticated read view.
pub(in crate::core) fn install_all_from(
    sources: &ReadTx<'_>,
    tx: &WriteTx<'_>,
) -> Result<Progress> {
    let authority = tx
        .policy_authority()
        .ok_or_else(|| invalid("Catalogue installation authority is not verified"))?;
    if sources.policy_authority() != Some(authority) {
        return Err(invalid(
            "Catalogue installation source authority context differs",
        ));
    }
    let mut p = Progress(pb::LocalCheckpointPackInstallation {
        phase: pb::LocalCheckpointPackInstallationPhase::Installing as i32,
        layout_hash: layout().to_vec(),
        authority_fingerprint: authority.to_vec(),
        source_row_counts: TABLES
            .iter()
            .map(|t| row_count(tx, *t))
            .collect::<Result<_>>()?,
        source_intern_highwater: pack_slots::intern_highwater(tx)?,
        publication_count: proof::completed_count(sources)?,
        ..Default::default()
    });
    proof::visit_catalogues(sources, |catalogue| {
        let old = pack_slots::intern_id(tx, catalogue.identity)?;
        let intern_id = pack_slots::intern(tx, catalogue.identity)?;
        if old.is_none() {
            bump(&mut p.0.allocated_intern_count)?;
        }
        let mut units = 0u64;
        let mut groups = pack_slots::PackGroups::load(tx, intern_id)?;
        proof::visit_units(sources, catalogue.identity, |unit| {
            if tx.install_pack_catalogue_unit(
                &mut groups,
                &unit.hash,
                unit.offset_bytes,
                unit.length_bytes,
                unit.encryption,
            )? {
                bump(&mut p.0.created_locator_count)?;
            }
            bump(&mut units)?;
            bump(&mut p.0.visited_unit_count)?;
            Ok(())
        })?;
        if units != catalogue.unit_count {
            return Err(invalid("Installed catalogue is missing original units"));
        }
        let id = catalogue.identity.to_bytes();
        let missing = tx.get_raw_prefix(Table::PackSlots, &id[..40], 1)?.is_none();
        let published = pack_slots::publish(
            tx,
            catalogue.identity,
            catalogue.units_root,
            catalogue.source,
            catalogue.ordinal,
        )?;
        if published != intern_id {
            return Err(invalid(
                "Installed terminal intern differs from original catalogue",
            ));
        }
        if missing {
            bump(&mut p.0.created_slot_count)?;
        }
        bump(&mut p.0.installed_catalogue_count)?;
        p.0.after_pack_id = Some(id.to_vec());
        Ok(())
    })?;
    if p.0.installed_catalogue_count != p.0.publication_count {
        return Err(invalid("Installed catalogue prefix is incomplete"));
    }
    p.0.phase = pb::LocalCheckpointPackInstallationPhase::Complete as i32;
    p.encode_wire()?;
    Ok(p)
}

#[cfg(test)]
mod phase_zero_tests {
    use super::*;

    #[test]
    fn pack_installation_rejects_unspecified_phase() -> Result<()> {
        let mut row = pb::LocalCheckpointPackInstallation {
            layout_hash: layout().to_vec(),
            authority_fingerprint: vec![1; 32],
            phase: pb::LocalCheckpointPackInstallationPhase::Installing as i32,
            source_row_counts: vec![0; TABLES.len()],
            ..Default::default()
        };
        Progress(row.clone()).encode_wire()?;
        row.phase = 0;
        assert!(Progress(row).encode_wire().is_err());
        Ok(())
    }
}
