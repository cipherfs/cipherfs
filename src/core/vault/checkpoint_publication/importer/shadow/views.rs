//! Durable old shared projection removal, before control/pack preparation and selection.
use super::*;
use crate::core::storage::{
    checkpoint_views as work,
    metadata_store::{ReadTx, TxRead},
};

pub(super) fn step(
    row: &Registration,
    shadow: &Shadow,
    mut state: State,
) -> Result<CheckpointShadowProgress> {
    if state.0.phase == crate::core::wire::metadata_generated::LocalCheckpointShadowProgressPhase::RegisteredRowsCleared as i32 {
        return report(row, &state);
    }
    let tx = shadow.db.write()?;
    let mut p = if state.0.phase == crate::core::wire::metadata_generated::LocalCheckpointShadowProgressPhase::ReferencesReset as i32 {
        if tx.get_raw(Table::Settings, work::KEY)?.is_some() {
            return Err(invalid(
                "Unstarted projection clearing already has progress",
            ));
        }
        work::Progress::fresh(&tx)?
    } else {
        tx.get_sealed_bounded::<work::Progress>(Table::Settings, work::KEY, work::MAX_BYTES + 128)?
            .ok_or_else(|| invalid("Projection clearing progress is missing"))?
    };
    let before = (p.0.cleared_row_count, p.0.cleared_page_count);
    let options = row.options()?;
    work::step(&tx, &mut p, options.step_max_count, options.step_max_bytes)?;
    state.0.phase = if p.complete() {
        crate::core::wire::metadata_generated::LocalCheckpointShadowProgressPhase::RegisteredRowsCleared as i32
    } else {
        crate::core::wire::metadata_generated::LocalCheckpointShadowProgressPhase::ClearingRegisteredSharedProjectionRows as i32
    };
    state.0.cleared_projection_row_count = p.0.cleared_row_count;
    state.0.cleared_projection_page_count = p.0.cleared_page_count;
    tx.put_sealed(Table::Settings, work::KEY, &p)?;
    inputs::capture_counts(&tx, &mut state)?;
    tx.put_sealed(Table::Settings, PROGRESS, &state)?;
    tx.commit()?;
    if p.0.cleared_page_count > before.1 {
        shadow_exit("after-projection-page-cleared");
    }
    if p.0.cleared_row_count > before.0 {
        shadow_exit("after-projection-row-cleared");
    }
    if p.complete() {
        shadow_exit("after-projection-rows-cleared");
    }
    report(row, &shadow.state(row)?)
}
pub(super) fn read(tx: &ReadTx<'_>, state: &State) -> Result<Option<work::Progress>> {
    let p =
        tx.get_sealed_bounded::<work::Progress>(Table::Settings, work::KEY, work::MAX_BYTES + 128)?;
    if state.0.phase < crate::core::wire::metadata_generated::LocalCheckpointShadowProgressPhase::ClearingRegisteredSharedProjectionRows as i32 {
        if p.is_some()
            || state.0.cleared_projection_row_count != 0
            || state.0.cleared_projection_page_count != 0
        {
            return Err(invalid(
                "Projection clearing precedes the shared-reference reset",
            ));
        }
        return Ok(None);
    }
    let p = p.ok_or_else(|| invalid("Projection clearing progress is missing"))?;
    if p.complete() != (state.0.phase >= crate::core::wire::metadata_generated::LocalCheckpointShadowProgressPhase::RegisteredRowsCleared as i32)
        || p.0.cleared_row_count != state.0.cleared_projection_row_count
        || p.0.cleared_page_count != state.0.cleared_projection_page_count
    {
        return Err(invalid("Projection clearing outer coverage differs"));
    }
    Ok(Some(p))
}
pub(super) fn check(tx: &ReadTx<'_>, state: &State) -> Result<()> {
    if let Some(p) = read(tx, state)? {
        let members = super::members::read(tx, state)?;
        work::check_with_members(tx, &p, members.as_ref())?;
    }
    Ok(())
}
pub(super) fn check_data(primary: &ReadTx<'_>, target: &ReadTx<'_>, state: &State) -> Result<()> {
    if let Some(p) = read(target, state)? {
        let members = super::members::read(target, state)?;
        work::check_data_with_members(primary, target, &p, members.as_ref())?;
    }
    Ok(())
}
pub(super) fn may_update_baseline(state: &State, table: &str) -> bool {
    state.0.phase >= crate::core::wire::metadata_generated::LocalCheckpointShadowProgressPhase::ClearingRegisteredSharedProjectionRows as i32
        && (table == Table::LocalValuePages.name()
            || work::TABLES.iter().any(|t| t.name() == table))
}
