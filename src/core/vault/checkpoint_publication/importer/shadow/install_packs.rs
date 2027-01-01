//! Native installation consumes complete original catalogue certificates.
use super::*;
use crate::core::storage::{checkpoint_pack_installation as work, metadata_store::ReadTx};

pub(super) fn step(
    row: &Registration,
    shadow: &Shadow,
    mut state: State,
) -> Result<CheckpointShadowProgress> {
    if state.0.phase >= SHADOW_CATALOGUES_INSTALLED_PRIVATELY {
        return report(row, &state);
    }
    let tx = shadow.db.write()?;
    let mut p = if state.0.phase == SHADOW_CATALOGUES_AND_LATER_LOCATORS_CHECKED {
        if tx.get_raw(Table::Settings, work::KEY)?.is_some() {
            return Err(invalid("Unstarted catalogue installation has progress"));
        }
        work::Progress::fresh(&tx)?
    } else {
        tx.get_sealed_bounded::<work::Progress>(Table::Settings, work::KEY, work::MAX_BYTES + 128)?
            .ok_or_else(|| invalid("Native catalogue installation progress is missing"))?
    };
    let old = (
        p.0.allocated_intern_count,
        p.0.visited_unit_count,
        p.0.installed_catalogue_count,
    );
    let old_pending = p.0.pending_intern_id;
    let options = row.options()?;
    work::step(&tx, &mut p, options.step_max_count, options.step_max_bytes)?;
    state.0.phase = if p.complete() {
        SHADOW_CATALOGUES_INSTALLED_PRIVATELY
    } else {
        SHADOW_INSTALLING_VERIFIED_CATALOGUE_PROJECTIONS
    };
    tx.put_sealed(Table::Settings, work::KEY, &p)?;
    inputs::capture_counts(&tx, &mut state)?;
    tx.put_sealed(Table::Settings, PROGRESS, &state)?;
    tx.commit()?;
    if p.0.allocated_intern_count > old.0 || (old_pending == 0 && p.0.pending_intern_id != 0) {
        shadow_exit("after-catalogue-intern-installed");
    }
    if p.0.visited_unit_count > old.1 {
        shadow_exit("after-catalogue-range-installed");
    }
    if p.0.installed_catalogue_count > old.2 {
        shadow_exit("after-catalogue-slot-activated");
    }
    if p.complete() {
        shadow_exit("after-catalogues-installed");
    }
    report(row, &shadow.state(row)?)
}
pub(super) fn read(tx: &ReadTx<'_>, state: &State) -> Result<Option<work::Progress>> {
    let p =
        tx.get_sealed_bounded::<work::Progress>(Table::Settings, work::KEY, work::MAX_BYTES + 128)?;
    if state.0.phase < SHADOW_INSTALLING_VERIFIED_CATALOGUE_PROJECTIONS {
        if p.is_some() {
            return Err(invalid(
                "Catalogue installation precedes complete preflight",
            ));
        }
    } else if p
        .as_ref()
        .is_none_or(|p| p.complete() != (state.0.phase >= SHADOW_CATALOGUES_INSTALLED_PRIVATELY))
    {
        return Err(invalid("Catalogue installation outer phase differs"));
    }
    Ok(p)
}
pub(super) fn check(tx: &ReadTx<'_>, state: &State) -> Result<()> {
    if let Some(p) = read(tx, state)? {
        work::check(tx, &p)?;
    }
    Ok(())
}
pub(super) fn check_data(source: &ReadTx<'_>, target: &ReadTx<'_>, state: &State) -> Result<()> {
    if let Some(p) = read(target, state)? {
        work::check_data(source, target, &p)?;
    }
    Ok(())
}
pub(super) fn may_update_baseline(state: &State, table: &str, key: &[u8]) -> bool {
    state.0.phase >= SHADOW_INSTALLING_VERIFIED_CATALOGUE_PROJECTIONS
        && work::may_update(table, key)
}
