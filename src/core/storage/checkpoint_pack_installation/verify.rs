//! Exact frozen-baseline plus certified-prefix reconstruction for native pack rows.
use super::*;
use crate::core::index::DeviceId;
use crate::core::storage::metadata_store::PackLocatorValue;

pub(in crate::core) fn check_source_slot(
    source: &ReadTx<'_>,
    target: &ReadTx<'_>,
    key: &[u8],
    p: &Progress,
) -> Result<bool> {
    if let Some(id) = pack_slots::slot_identity(target, key)? {
        if p.installed(id) {
            if let Some(c) = proof::catalogue_read(target, id)? {
                let intern = pack_slots::intern_id(target, id)?
                    .ok_or_else(|| invalid("Installed slot intern is missing"))?;
                return pack_slots::check_installation(
                    source, target, id, c.source, c.ordinal, intern,
                );
            }
        }
    }
    pack_slots::check_deactivation(source, target, key, true)
}
fn counter_end() -> Vec<u8> {
    let mut end = pack_slots::SLOT_COUNTER_PREFIX.to_vec();
    if let Some(last) = end.last_mut() {
        *last += 1;
    }
    end
}
fn owner(key: &[u8]) -> Result<DeviceId> {
    let prefix = pack_slots::SLOT_COUNTER_PREFIX;
    if !key.starts_with(prefix) || key.len() != prefix.len() + 32 {
        return Err(invalid("Pack owner counter key differs"));
    }
    Ok(DeviceId(crate::core::helpers::try_bytes_into(
        &key[prefix.len()..],
    )?))
}
pub(in crate::core) fn check_data(
    source: &ReadTx<'_>,
    target: &ReadTx<'_>,
    p: &Progress,
) -> Result<()> {
    check(target, p)?;
    for (i, table) in TABLES.iter().enumerate() {
        if row_count(source, *table)? != p.0.source_row_counts[i] {
            return Err(invalid("Frozen catalogue source count changed"));
        }
    }
    if pack_slots::intern_highwater(source)? != p.0.source_intern_highwater {
        return Err(invalid("Frozen intern highwater changed"));
    }
    for table in [Table::Packs, Table::PackIds, Table::PackEncryptions] {
        source.visit_raw(table, &[], None, |key, value| {
            if target.get_raw_bounded(table, key, 1024)?.as_deref() != Some(value) {
                return Err(invalid(
                    "Catalogue installation changed a frozen immutable physical fact",
                ));
            }
            Ok(())
        })?;
    }
    let mut old_locations = 0;
    unit_index::visit_all_ranges(source, |unit, pack, _| {
        if unit_index::sealed_range(source, &unit, pack)?
            != unit_index::sealed_range(target, &unit, pack)?
        {
            return Err(invalid("Catalogue installation changed a frozen range"));
        }
        bump(&mut old_locations)
    })?;
    let mut target_locations = 0;
    unit_index::visit_all_ranges(target, |_, _, _| bump(&mut target_locations))?;
    if old_locations != unit_index::locator_count(source)?
        || target_locations != unit_index::locator_count(target)?
    {
        return Err(invalid("Pack range count differs from native rows"));
    }
    source.visit_raw(Table::PackSlots, &[], None, |key, _| {
        check_source_slot(source, target, key, p).map(|_| ())
    })?;
    let mut allocated = 0;
    let mut created_slots = 0;
    let mut created_locators = 0;
    let mut visited = 0;
    let mut completed = 0;
    let mut pending_seen = false;
    let mut after_seen = p.0.after_pack_id.is_none();
    proof::visit_catalogues(target, |catalogue| {
        let id = catalogue.identity;
        let key = id.to_bytes();
        if key.as_slice() == p.0.after_pack_id.as_deref().unwrap_or_default() {
            after_seen = true;
        }
        if !p.installed(id)
            && !pending_seen
            && !p.0.pending_pack_id.is_empty()
            && key.as_slice() != p.0.pending_pack_id
        {
            return Err(invalid("Pending catalogue skipped an original publication"));
        }
        if !p.interned(id) {
            return Ok(());
        }
        let expected_intern = if let Some(old) = pack_slots::intern_id(source, id)? {
            old
        } else {
            bump(&mut allocated)?;
            p.0.source_intern_highwater
                .checked_add(allocated)
                .ok_or_else(|| invalid("Expected intern allocation overflow"))?
        };
        if pack_slots::intern_id(target, id)? != Some(expected_intern)
            || pack_slots::identity(target, expected_intern)? != id
        {
            return Err(invalid(
                "Native catalogue allocation differs from exact original prefix",
            ));
        }
        let mut current_units = 0;
        let mut last = Vec::new();
        proof::visit_units(target, id, |unit| {
            if !p.unit_installed(id, &unit.hash) {
                return Ok(());
            }
            let actual = unit_index::range(target, &unit.hash, expected_intern)?
                .ok_or_else(|| invalid("Installed original catalogue range is missing"))?;
            let expected = PackLocatorValue {
                pack_length_bytes: id.length_bytes(),
                offset_bytes: unit.offset_bytes,
                length_bytes: unit.length_bytes,
                group: actual.group,
            };
            if actual != expected
                || crate::core::storage::pack_slots::encryption_at(
                    target,
                    expected_intern,
                    actual.group,
                )? != unit.encryption
            {
                return Err(invalid(
                    "Installed original range differs from its complete certificate",
                ));
            }
            if unit_index::sealed_range(source, &unit.hash, expected_intern)?.is_none() {
                bump(&mut created_locators)?;
            }
            bump(&mut current_units)?;
            bump(&mut visited)?;
            last = unit.hash.to_vec();
            Ok(())
        })?;
        if p.installed(id) {
            if current_units != catalogue.unit_count {
                return Err(invalid("Installed terminal lacks its complete catalogue"));
            }
            pack_slots::check_installation(
                source,
                target,
                id,
                catalogue.source,
                catalogue.ordinal,
                expected_intern,
            )?;
            if source
                .get_raw_prefix(Table::PackSlots, &key[..40], 1)?
                .is_none()
            {
                bump(&mut created_slots)?;
            }
            bump(&mut completed)?;
        } else {
            pending_seen = true;
            if p.0.pending_intern_id != expected_intern
                || p.0.pending_unit_count != current_units
                || p.0.after_unit_hash.as_deref().unwrap_or_default() != last.as_slice()
            {
                return Err(invalid("Pending installed unit prefix differs"));
            }
            if source
                .get_raw_prefix(Table::PackSlots, &key[..40], 1)?
                .is_none()
                && target
                    .get_raw_prefix(Table::PackSlots, &key[..40], 1)?
                    .is_some()
            {
                return Err(invalid(
                    "Pending catalogue activated its slot before closure",
                ));
            }
        }
        Ok(())
    })?;
    if !after_seen
        || pending_seen != !p.0.pending_pack_id.is_empty()
        || allocated != p.0.allocated_intern_count
        || created_slots != p.0.created_slot_count
        || created_locators != p.0.created_locator_count
        || visited != p.0.visited_unit_count
        || completed != p.0.installed_catalogue_count
    {
        return Err(invalid("Native catalogue projection prefix counts differ"));
    }
    let end = counter_end();
    let check_owner = |key: &[u8]| -> Result<()> {
        let owner = owner(key)?;
        let expected = pack_slots::slot_highwater(source, owner)?.max(proof::last_installed_slot(
            target,
            owner,
            p.0.after_pack_id.as_deref().unwrap_or_default(),
        )?);
        if pack_slots::slot_highwater(target, owner)? != expected {
            return Err(invalid("Installed owner slot highwater differs"));
        }
        Ok(())
    };
    source.visit_raw(
        Table::Settings,
        pack_slots::SLOT_COUNTER_PREFIX,
        Some(&end),
        |key, _| check_owner(key),
    )?;
    target.visit_raw(
        Table::Settings,
        pack_slots::SLOT_COUNTER_PREFIX,
        Some(&end),
        |key, _| check_owner(key),
    )?;
    Ok(())
}
