//! Coordinate a durable private reference reset with native shadow progress.
use super::*;
use crate::core::storage::{
    cas, checkpoint_reset as work, entry_store,
    metadata_store::{ReadTx, Table, TxRead},
    reference_repair, reference_store, version_location_group,
};

pub(super) fn start(
    row: &Registration,
    shadow: &Shadow,
    mut state: State,
) -> Result<CheckpointShadowProgress> {
    if state.0.phase >= SHADOW_RESETTING_SHARED_REFERENCES {
        return report(row, &state);
    }
    let tx = shadow.db.write()?;
    if tx.get_raw(Table::Settings, work::KEY)?.is_some() {
        return Err(invalid("Unstarted projection reset already has progress"));
    }
    tx.put_sealed(Table::Settings, work::KEY, &work::Progress::fresh(&tx)?)?;
    state.0.phase = SHADOW_RESETTING_SHARED_REFERENCES;
    inputs::capture_counts(&tx, &mut state)?;
    tx.put_sealed(Table::Settings, PROGRESS, &state)?;
    tx.commit()?;
    shadow_exit("after-reference-reset-start");
    report(row, &shadow.state(row)?)
}
pub(super) fn step(
    row: &Registration,
    shadow: &Shadow,
    mut state: State,
) -> Result<CheckpointShadowProgress> {
    if state.0.phase == SHADOW_REFERENCES_RESET {
        return report(row, &state);
    }
    let tx = shadow.db.write()?;
    let mut p = tx
        .get_sealed_bounded::<work::Progress>(Table::Settings, work::KEY, work::MAX_BYTES + 128)?
        .ok_or_else(|| invalid("Checkpoint reference reset progress is missing"))?;
    let old = (
        p.0.phase,
        p.0.validated_version_count,
        p.0.released_shared_reference_count,
        p.0.cleared_version_count,
    );
    let options = row.options()?;
    work::step(&tx, &mut p, options.step_max_count, options.step_max_bytes)?;
    state.0.phase = if p.0.phase == work::COMPLETE {
        SHADOW_REFERENCES_RESET
    } else {
        SHADOW_RESETTING_SHARED_REFERENCES
    };
    state.0.released_shared_reference_count = p.0.released_shared_reference_count;
    tx.put_sealed(Table::Settings, work::KEY, &p)?;
    inputs::capture_counts(&tx, &mut state)?;
    tx.put_sealed(Table::Settings, PROGRESS, &state)?;
    tx.commit()?;
    if p.0.validated_version_count > old.1 {
        shadow_exit("after-reference-input-validated");
    }
    if old.0 < work::RELEASE && p.0.phase >= work::RELEASE {
        shadow_exit("after-reference-counts-validated");
    }
    if p.0.released_shared_reference_count > old.2 {
        shadow_exit("after-reference-released");
    }
    if p.0.cleared_version_count > old.3 {
        shadow_exit("after-reference-flags-cleared");
    }
    if p.0.phase == work::COMPLETE {
        shadow_exit("after-references-reset");
    }
    report(row, &shadow.state(row)?)
}
fn progress(tx: &ReadTx<'_>, state: &State) -> Result<Option<work::Progress>> {
    let p =
        tx.get_sealed_bounded::<work::Progress>(Table::Settings, work::KEY, work::MAX_BYTES + 128)?;
    if state.0.phase < SHADOW_RESETTING_SHARED_REFERENCES {
        if p.is_some() || state.0.released_shared_reference_count != 0 {
            return Err(invalid(
                "Checkpoint reference reset precedes its source order",
            ));
        }
        return Ok(None);
    }
    let p = p.ok_or_else(|| invalid("Checkpoint reference reset cursor is missing"))?;
    let count = if views::read(tx, state)?.is_some() {
        // Projection clearing removes complete physical groups. The reset
        // retains its authenticated logical count until final source verification.
        p.0.validated_version_count
    } else {
        version_location_group::count(tx)?
    };
    let occurrences = reference_store::count(tx)?;
    let r#gen = tx
        .get_sealed::<reference_repair::Generation>(
            Table::Settings,
            reference_repair::SOURCE_GENERATION_KEY,
        )?
        .map_or(0, |g| g.0);
    if (p.0.phase == work::COMPLETE) != (state.0.phase >= SHADOW_REFERENCES_RESET)
        || p.0.released_shared_reference_count != state.0.released_shared_reference_count
        || p.0.validated_version_count > count
        || (p.0.phase > work::AUTHENTICATE && p.0.validated_version_count != count)
        || (p.0.phase == work::VALIDATE_GROUPS && p.0.validated_occurrence_count > occurrences)
        || (p.0.phase >= work::RELEASE
            && p.0
                .validated_occurrence_count
                .checked_sub(p.0.released_shared_reference_count)
                != Some(occurrences))
        || p.0
            .initial_source_generation
            .checked_add(p.0.released_shared_reference_count)
            != Some(r#gen)
        || (p.0.phase == work::COMPLETE && p.0.cleared_version_count != count)
    {
        return Err(invalid(
            "Checkpoint reference reset roots differ from committed coverage",
        ));
    }
    Ok(Some(p))
}
pub(super) fn check(tx: &ReadTx<'_>, state: &State) -> Result<()> {
    progress(tx, state)?;
    Ok(())
}
pub(super) fn may_update_baseline(state: &State, table: &str, key: &[u8]) -> bool {
    state.0.phase >= SHADOW_RESETTING_SHARED_REFERENCES
        && (table == Table::UnitRefs.name()
            || table == Table::VersionIndex.name()
            || table == cas::REF_COUNTS_TABLE.name()
            || table == cas::RETIRED_UNITS_TABLE.name()
            || table == cas::CACHE_DISCARD_TABLE.name()
            || (table == Table::Settings.name()
                && matches!(
                    key,
                    reference_repair::SOURCE_GENERATION_KEY
                        | crate::core::storage::unit_index::STATS_KEY
                        | crate::core::storage::unit_index::FIRST_SHARED_REFERENCE_COUNT_KEY
                )))
}
fn released(p: &pb::LocalCheckpointReferenceReset, key: &[u8]) -> bool {
    key.len() == 69
        && key[32] == 1
        && (p.phase > work::RELEASE
            || (p.phase == work::RELEASE
                && p.after_key.is_some()
                && key <= p.after_key.as_deref().unwrap_or_default()))
}
fn removed_for_hash(
    primary: &ReadTx<'_>,
    p: &pb::LocalCheckpointReferenceReset,
    hash: &[u8],
) -> Result<u32> {
    if hash.len() != 32 {
        return Err(invalid("Reference reset count key length differs"));
    }
    if p.phase < work::RELEASE {
        return Ok(0);
    }
    let end = crate::core::helpers::prefix_end(hash);
    let mut removed = 0u32;
    reference_store::visit_occurrences(
        primary,
        hash,
        (!end.is_empty()).then_some(end.as_slice()),
        |key, _| {
            if released(p, key) {
                removed = removed
                    .checked_add(1)
                    .ok_or_else(|| invalid("Reference reset group delta overflow"))?;
            }
            Ok(())
        },
    )?;
    Ok(removed)
}
fn count(tx: &ReadTx<'_>, hash: &[u8]) -> Result<u32> {
    let hash = crate::core::helpers::try_bytes_into(hash)?;
    Ok(crate::core::storage::unit_index::read(tx, &hash)?.reference_count)
}
fn markers(
    primary: &ReadTx<'_>,
    copy: &ReadTx<'_>,
    p: &pb::LocalCheckpointReferenceReset,
    table: crate::core::storage::kv::TableDef<'static>,
) -> Result<()> {
    let source = primary.native().open_table(table).map_err(db_error)?;
    let target = copy.native().open_table(table).map_err(db_error)?;
    for entry in source.iter().map_err(db_error)? {
        let (key, value) = entry.map_err(db_error)?;
        let key = key.value();
        let removed = removed_for_hash(primary, p, key)?;
        let expected = if removed == 0 {
            Some(value.value())
        } else if count(primary, key)?.checked_sub(removed) == Some(0) {
            Some(&[][..])
        } else {
            None
        };
        if target
            .get(key)
            .map_err(db_error)?
            .map(|v| v.value().to_vec())
            .as_deref()
            != expected
        {
            return Err(invalid("Checkpoint reference reset release marker differs"));
        }
    }
    for entry in target.iter().map_err(db_error)? {
        let (key, value) = entry.map_err(db_error)?;
        let key = key.value();
        if source.get(key).map_err(db_error)?.is_none()
            && (!value.value().is_empty()
                || removed_for_hash(primary, p, key)? == 0
                || count(copy, key)? != 0)
        {
            return Err(invalid(
                "Checkpoint reference reset introduced an unrelated release marker",
            ));
        }
    }
    Ok(())
}
pub(super) fn check_data(primary: &ReadTx<'_>, copy: &ReadTx<'_>, state: &State) -> Result<()> {
    let Some(p) = progress(copy, state)? else {
        return Ok(());
    };
    let p = &p.0;
    if primary
        .get_sealed::<reference_repair::Generation>(
            Table::Settings,
            reference_repair::SOURCE_GENERATION_KEY,
        )?
        .map_or(0, |g| g.0)
        != p.initial_source_generation
    {
        return Err(invalid(
            "Checkpoint reference reset baseline generation differs",
        ));
    }
    let mut removed = 0u64;
    reference_store::visit_occurrences(primary, &[], None, |key, row| {
        reference_store::decode(key, &row)?;
        let actual = reference_store::occurrence(copy, key)?;
        if released(p, key) {
            if actual.is_some() {
                return Err(invalid(
                    "Released checkpoint shared occurrence remains present",
                ));
            }
            removed += 1;
        } else if actual.as_ref() != Some(&row) {
            return Err(invalid(
                "Checkpoint reset changed an unreleased/local occurrence",
            ));
        }
        Ok(())
    })?;
    if removed != p.released_shared_reference_count
        || reference_store::count(primary)?.checked_sub(removed)
            != Some(reference_store::count(copy)?)
    {
        return Err(invalid(
            "Checkpoint reference reset removed-occurrence coverage differs",
        ));
    }
    let clearing = views::read(copy, state)?;
    let mut source_versions = 0u64;
    let mut removed_versions = 0u64;
    let mut cleared = 0;
    entry_store::visit_locations(primary, |first, key, mut expected, fence| {
        source_versions += 1;
        let clear = p.phase > work::FLAGS
            || (p.phase == work::FLAGS
                && p.after_key.is_some()
                && key.as_slice() <= p.after_key.as_deref().unwrap_or_default());
        let changes = clear
            && (expected.shared_references_held || expected.shared_release_next_ordinal.is_some());
        if clear {
            cleared += 1;
            expected.shared_references_held = false;
            expected.shared_release_next_ordinal = None;
        }
        let actual = entry_store::location_with_fence(copy, &VersionId(*key))?;
        if clearing
            .as_ref()
            .is_some_and(|clear| clear.row_cleared(Table::VersionIndex, first))
        {
            removed_versions += 1;
            if actual.is_some() {
                return Err(invalid("Cleared version projection remains present"));
            }
        } else if actual.is_none_or(|(row, actual_fence)| {
            row != expected || (!changes && actual_fence != fence)
        }) {
            return Err(invalid(
                "Checkpoint reset changed unrelated version ownership metadata",
            ));
        }
        Ok(())
    })?;
    let mut target_versions = 0u64;
    entry_store::visit_locations(copy, |_, _, _, _| {
        target_versions += 1;
        Ok(())
    })?;
    if cleared != p.cleared_version_count
        || source_versions != version_location_group::count(primary)?
        || (p.phase > work::AUTHENTICATE && source_versions != p.validated_version_count)
        || target_versions.checked_add(removed_versions) != Some(source_versions)
    {
        return Err(invalid("Checkpoint reset flag coverage differs"));
    }
    // Catalogue installation proves every existing and newly installed pack
    // range separately. The reference reset still owns counts and cache facts.
    let installing_ranges = state.0.phase >= SHADOW_INSTALLING_VERIFIED_CATALOGUE_PROJECTIONS;
    let source = primary
        .native()
        .open_table(cas::REF_COUNTS_TABLE)
        .map_err(db_error)?;
    let target = copy
        .native()
        .open_table(cas::REF_COUNTS_TABLE)
        .map_err(db_error)?;
    for entry in source.iter().map_err(db_error)? {
        let (key, old) = entry.map_err(db_error)?;
        let key = key.value();
        let removed = removed_for_hash(primary, p, key)?;
        let mut expected = crate::core::storage::unit_index::UnitRow::decode_wire(old.value())?;
        expected.reference_count = expected
            .reference_count
            .checked_sub(removed)
            .ok_or_else(|| invalid("Checkpoint reset baseline count underflow"))?;
        let hash = crate::core::helpers::try_bytes_into(key)?;
        let actual = crate::core::storage::unit_index::read(copy, &hash)?;
        // The exact logical occurrence comparison above covers owner promotion.
        expected.first_shared_reference = actual.first_shared_reference;
        if actual.reference_count != expected.reference_count
            || actual.cache_present != expected.cache_present
            || (!installing_ranges && actual != expected)
        {
            return Err(invalid(
                "Checkpoint reset changed unrelated unit state or released an incorrect count",
            ));
        }
        if removed != 0 {
            for table in [cas::RETIRED_UNITS_TABLE, cas::CACHE_DISCARD_TABLE] {
                let opened = copy.native().open_table(table).map_err(db_error)?;
                let marker = opened.get(key).map_err(db_error)?;
                if marker.is_some() != (expected.reference_count == 0)
                    || marker.is_some_and(|v| !v.value().is_empty())
                {
                    return Err(invalid(
                        "Checkpoint reset final release marker is missing or invalid",
                    ));
                }
            }
        }
    }
    for entry in target.iter().map_err(db_error)? {
        let (key, value) = entry.map_err(db_error)?;
        if source.get(key.value()).map_err(db_error)?.is_none() {
            let row = crate::core::storage::unit_index::UnitRow::decode_wire(value.value())?;
            if !installing_ranges
                || row.reference_count != 0
                || row.cache_present
                || row.first_shared_reference.is_some()
            {
                return Err(invalid("Checkpoint reset introduced unrelated unit state"));
            }
        }
    }
    markers(primary, copy, p, cas::RETIRED_UNITS_TABLE)?;
    markers(primary, copy, p, cas::CACHE_DISCARD_TABLE)?;
    Ok(())
}
