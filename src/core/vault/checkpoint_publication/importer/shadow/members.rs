//! Final member presentation is projected from independently reconstructed originals.
use super::*;
use crate::core::storage::{checkpoint_members as work, metadata_store::ReadTx};

pub(super) fn step(
    _inner: &VaultInner,
    row: &Registration,
    shadow: &Shadow,
    mut state: State,
) -> Result<CheckpointShadowProgress> {
    if state.0.phase >= crate::core::wire::metadata_generated::LocalCheckpointShadowProgressPhase::MembersProjectedPrivately as i32 {
        return report(row, &state);
    }
    let tx = shadow.db.write()?;
    let mut p = if state.0.phase == crate::core::wire::metadata_generated::LocalCheckpointShadowProgressPhase::CataloguesInstalledPrivately as i32 {
        if tx.get_raw(Table::Settings, work::KEY)?.is_some() {
            return Err(invalid("Unstarted member projection has progress"));
        }
        work::Progress::fresh(&tx, &shadow.execution.membership)?
    } else {
        tx.get_sealed_bounded::<work::Progress>(Table::Settings, work::KEY, work::MAX_BYTES + 128)?
            .ok_or_else(|| invalid("Member projection progress is missing"))?
    };
    let old = p.0.installed_member_count;
    let options = row.options()?;
    work::step(
        &tx,
        &shadow.execution.membership,
        &mut p,
        options.step_max_count,
        options.step_max_bytes,
    )?;
    state.0.phase = if p.complete() {
        crate::core::wire::metadata_generated::LocalCheckpointShadowProgressPhase::MembersProjectedPrivately as i32
    } else {
        crate::core::wire::metadata_generated::LocalCheckpointShadowProgressPhase::ProjectingIndependentlyVerifiedMembers as i32
    };
    tx.put_sealed(Table::Settings, work::KEY, &p)?;
    inputs::capture_counts(&tx, &mut state)?;
    tx.put_sealed(Table::Settings, PROGRESS, &state)?;
    tx.commit()?;
    if p.0.installed_member_count > old {
        shadow_exit("after-member-projected");
    }
    if p.complete() {
        shadow_exit("after-members-projected");
    }
    report(row, &shadow.state(row)?)
}
pub(super) fn read(tx: &ReadTx<'_>, state: &State) -> Result<Option<work::Progress>> {
    let p =
        tx.get_sealed_bounded::<work::Progress>(Table::Settings, work::KEY, work::MAX_BYTES + 128)?;
    if state.0.phase < crate::core::wire::metadata_generated::LocalCheckpointShadowProgressPhase::ProjectingIndependentlyVerifiedMembers as i32 {
        if p.is_some() {
            return Err(invalid("Member projection precedes installed catalogues"));
        }
    } else if p
        .as_ref()
        .is_none_or(|p| p.complete() != (state.0.phase >= crate::core::wire::metadata_generated::LocalCheckpointShadowProgressPhase::MembersProjectedPrivately as i32))
    {
        return Err(invalid("Member projection outer phase differs"));
    }
    Ok(p)
}
pub(super) fn check(tx: &ReadTx<'_>, state: &State) -> Result<()> {
    if let Some(p) = read(tx, state)? {
        work::check(tx, &p)?;
    }
    Ok(())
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
