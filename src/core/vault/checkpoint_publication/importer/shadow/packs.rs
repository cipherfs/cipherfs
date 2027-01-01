//! Complete private pack catalogue certificates before any original effects.
use super::*;
use crate::core::storage::{checkpoint_pack as work, metadata_store::ReadTx};

pub(super) fn step(
    _inner: &VaultInner,
    row: &Registration,
    shadow: &Shadow,
    mut state: State,
) -> Result<CheckpointShadowProgress> {
    if state.0.phase >= SHADOW_CATALOGUES_AND_LATER_LOCATORS_CHECKED {
        return report(row, &state);
    }
    let tx = shadow.db.write()?;
    let mut p = if state.0.phase == SHADOW_CONTROL_STATE_PREPARED {
        if tx.get_raw(Table::Settings, work::KEY)?.is_some() {
            return Err(invalid("Unstarted pack preflight has progress"));
        }
        work::Progress::fresh(&tx, state.0.merged_original_record_count)?
    } else {
        tx.get_sealed_bounded::<work::Progress>(Table::Settings, work::KEY, work::MAX_BYTES + 128)?
            .ok_or_else(|| invalid("Pack preflight progress is missing"))?
    };
    let old = (
        p.0.publication_count,
        p.0.unit_count,
        p.0.verified_catalogue_count,
    );
    let options = row.options()?;
    work::step(
        &tx,
        &shadow.execution.membership,
        &mut p,
        options.step_max_count,
        options.step_max_bytes,
    )?;
    state.0.phase = if p.complete() {
        SHADOW_CATALOGUES_AND_LATER_LOCATORS_CHECKED
    } else {
        SHADOW_COMPLETE_CATALOGUE_PREFLIGHT
    };
    tx.put_sealed(Table::Settings, work::KEY, &p)?;
    inputs::capture_counts(&tx, &mut state)?;
    tx.put_sealed(Table::Settings, PROGRESS, &state)?;
    tx.commit()?;
    if p.0.publication_count > old.0 {
        shadow_exit("after-pack-preflight-publication");
    }
    if p.0.unit_count > old.1 {
        shadow_exit("after-pack-preflight-unit");
    }
    if p.0.verified_catalogue_count > old.2 {
        shadow_exit("after-pack-preflight-verified");
    }
    if p.complete() {
        shadow_exit("after-pack-preflight-complete");
    }
    report(row, &shadow.state(row)?)
}
fn read(tx: &ReadTx<'_>, state: &State) -> Result<Option<work::Progress>> {
    let p =
        tx.get_sealed_bounded::<work::Progress>(Table::Settings, work::KEY, work::MAX_BYTES + 128)?;
    if state.0.phase < SHADOW_COMPLETE_CATALOGUE_PREFLIGHT {
        if p.is_some() {
            return Err(invalid(
                "Pack preflight precedes complete control preparation",
            ));
        }
    } else if p.as_ref().is_none_or(|p| {
        p.complete() != (state.0.phase >= SHADOW_CATALOGUES_AND_LATER_LOCATORS_CHECKED)
            || p.0.source_original_count != state.0.merged_original_record_count
    }) {
        return Err(invalid("Pack preflight outer coverage differs"));
    }
    Ok(p)
}
pub(super) fn check(tx: &ReadTx<'_>, state: &State) -> Result<()> {
    let p = read(tx, state)?;
    work::check(tx, p.as_ref())
}
pub(super) fn check_data(
    tx: &ReadTx<'_>,
    membership: &crate::core::index::MembershipView,
    state: &State,
) -> Result<()> {
    if let Some(p) = read(tx, state)? {
        work::check_data(tx, membership, &p)?;
    }
    Ok(())
}
