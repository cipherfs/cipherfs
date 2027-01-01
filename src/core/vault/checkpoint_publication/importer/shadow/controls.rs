//! Inactive policy/cache/own/pack reset after obsolete shared projections are gone.
use super::*;
use crate::core::storage::{
    checkpoint_controls as work,
    metadata_store::{ReadTx, TxRead},
};

pub(super) fn step(
    inner: &VaultInner,
    name: ObjectName,
    row: &Registration,
    shadow: &Shadow,
    mut state: State,
) -> Result<CheckpointShadowProgress> {
    if state.0.phase >= SHADOW_CONTROL_STATE_PREPARED {
        return report(row, &state);
    }
    let mut tx = shadow.db.write()?;
    let starting = state.0.phase == SHADOW_REGISTERED_ROWS_CLEARED;
    let mut p = if state.0.phase == SHADOW_REGISTERED_ROWS_CLEARED {
        if tx.get_raw(Table::Settings, work::KEY)?.is_some() {
            return Err(invalid(
                "Unstarted control preparation already has progress",
            ));
        }
        work::Progress::fresh(&tx)?
    } else {
        tx.get_sealed_bounded::<work::Progress>(Table::Settings, work::KEY, work::MAX_BYTES + 128)?
            .ok_or_else(|| invalid("Control preparation progress is missing"))?
    };
    if starting {
        tx.bind_checkpoint_policy_authority(&execution_policy_authority(
            inner,
            name,
            &shadow.execution,
        )?);
    }
    let own_before = p.0.deactivated_own_source_count;
    let options = row.options()?;
    work::step(&tx, &mut p, options.step_max_count, options.step_max_bytes)?;
    state.0.phase = if p.complete() {
        SHADOW_CONTROL_STATE_PREPARED
    } else {
        SHADOW_PREPARING_CONTROL_STATE
    };
    tx.put_sealed(Table::Settings, work::KEY, &p)?;
    inputs::capture_counts(&tx, &mut state)?;
    tx.put_sealed(Table::Settings, PROGRESS, &state)?;
    tx.commit()?;
    if starting {
        shadow_exit("after-control-policy-reset");
    }
    if p.0.deactivated_own_source_count > own_before {
        shadow_exit("after-control-own-deactivated");
    }
    shadow_exit("after-control-preparation-step");
    if p.complete() {
        shadow_exit("after-controls-prepared");
    }
    report(row, &shadow.state(row)?)
}
fn read(tx: &ReadTx<'_>, state: &State) -> Result<Option<work::Progress>> {
    let p =
        tx.get_sealed_bounded::<work::Progress>(Table::Settings, work::KEY, work::MAX_BYTES + 128)?;
    if state.0.phase < SHADOW_PREPARING_CONTROL_STATE {
        if p.is_some() {
            return Err(invalid("Control preparation precedes projection clearing"));
        }
    } else if p
        .as_ref()
        .is_none_or(|p| p.complete() != (state.0.phase >= SHADOW_CONTROL_STATE_PREPARED))
    {
        return Err(invalid("Control preparation outer phase differs"));
    }
    Ok(p)
}
pub(super) fn check(tx: &ReadTx<'_>, state: &State) -> Result<()> {
    let p = read(tx, state)?;
    work::check(tx, p.as_ref())
}
pub(super) fn check_data(source: &ReadTx<'_>, target: &ReadTx<'_>, state: &State) -> Result<()> {
    if let Some(p) = read(target, state)? {
        let installation = super::install_packs::read(target, state)?;
        work::check_data(source, target, &p, installation.as_ref())?;
    }
    Ok(())
}
pub(super) fn may_update_baseline(state: &State, table: &str, key: &[u8]) -> bool {
    state.0.phase >= SHADOW_PREPARING_CONTROL_STATE && work::may_update(table, key)
}
