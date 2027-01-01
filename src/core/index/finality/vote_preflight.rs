//! Read-only preflight of anchor chain and applied-cut vote requirements.
use super::*;
use crate::core::index::membership::{AuthorityEvent, is_membership_input};
use crate::core::storage::metadata_store::TxRead;

/// Check the first four vote conditions against one committed local snapshot.
/// The caller must flush pending publications before taking that snapshot.
#[allow(dead_code)]
pub(in crate::core) fn check(
    tx: &impl TxRead,
    candidate: &AnchorCandidate,
    own: DeviceId,
    previous_signers: &[DeviceId],
    required_signers: &[DeviceId],
    events: &[AuthorityEvent],
    finality_only: impl FnMut(DeviceId, u64) -> Result<bool>,
) -> Result<()> {
    check_with_readers(
        tx,
        candidate,
        own,
        previous_signers,
        required_signers,
        &[],
        events,
        finality_only,
    )
}

/// As [`check`], for a cut with active read-only members.
#[allow(clippy::too_many_arguments)]
pub(in crate::core) fn check_with_readers(
    tx: &impl TxRead,
    candidate: &AnchorCandidate,
    own: DeviceId,
    previous_signers: &[DeviceId],
    required_signers: &[DeviceId],
    read_only: &[DeviceId],
    events: &[AuthorityEvent],
    finality_only: impl FnMut(DeviceId, u64) -> Result<bool>,
) -> Result<()> {
    check_preliminary(tx, candidate, own, events, finality_only)?;
    check_required_with_readers(
        tx,
        candidate,
        own,
        previous_signers,
        required_signers,
        read_only,
    )
}

/// Check chain, complete applied cut and membership-band exclusions first.
pub(in crate::core) fn check_preliminary(
    tx: &impl TxRead,
    candidate: &AnchorCandidate,
    own: DeviceId,
    events: &[AuthorityEvent],
    mut finality_only: impl FnMut(DeviceId, u64) -> Result<bool>,
) -> Result<()> {
    let admitted_head = match crate::core::storage::anchor_archive::head(tx)? {
        Some(row) => row.proof.candidate.hash()?,
        None => tx.identity()?.trust_anchor.genesis_hash,
    };
    if candidate.previous_anchor != admitted_head {
        return Err(Error::Locked(
            "Anchor candidate does not extend the admitted head".into(),
        ));
    }
    candidate.canonical_bytes()?;
    let pending = crate::core::storage::pending::load(tx, own)?;
    if !pending.records.is_empty() {
        return Err(Error::Locked(
            "Pending records must be flushed before an anchor vote".into(),
        ));
    }
    if !cut_is_applied(tx, candidate)? {
        return Err(Error::Locked("Anchor cut is not completely applied".into()));
    }
    for (device, state) in tx.all_frontiers()? {
        if device != own {
            continue;
        }
        let included = candidate
            .frontier
            .iter()
            .find(|tip| tip.device == device)
            .map_or(0, |tip| tip.seq);
        if included >= state.applied_seq {
            continue;
        }
        for seq in included + 1..=state.applied_seq {
            if !finality_only(device, seq)? {
                return Err(Error::Locked(
                    "Anchor cut omits an applied non-finality source".into(),
                ));
            }
        }
    }
    for event in events {
        let included = candidate
            .frontier
            .iter()
            .any(|tip| tip.device == event.device && event.seq <= tip.seq);
        if !included
            && is_membership_input(&event.record)
            && tx
                .frontier(&event.device)?
                .is_some_and(|state| event.seq <= state.applied_seq)
        {
            return Err(Error::Locked(
                "Applied membership record lies outside the anchor cut".into(),
            ));
        }
    }
    Ok(())
}

pub(in crate::core) fn cut_is_applied(
    tx: &impl TxRead,
    candidate: &AnchorCandidate,
) -> Result<bool> {
    for tip in &candidate.frontier {
        let Some(state) = tx.frontier(&tip.device)? else {
            return Ok(false);
        };
        // A checkpoint omits the position row of a base tip of which nothing survived.
        let same = match tx.segment_hash(&tip.device, tip.seq)? {
            Some(hash) => hash == tip.hash,
            None if state.seq == tip.seq => state.hash == tip.hash,
            None => crate::core::storage::anchor_archive::has_anchored_tip(tx, *tip)?,
        };
        if !same || state.applied_seq < tip.seq {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Check excluded authors and the independently derived required signer set.
pub(in crate::core) fn check_required(
    tx: &impl TxRead,
    candidate: &AnchorCandidate,
    own: DeviceId,
    previous_signers: &[DeviceId],
    required_signers: &[DeviceId],
) -> Result<()> {
    check_required_with_readers(tx, candidate, own, previous_signers, required_signers, &[])
}

/// As [`check_required`]. An active read-only member of the cut is not
/// required and is not excluded: it keeps publishing, and records it
/// published after the cut are not a reason to refuse the vote.
pub(in crate::core) fn check_required_with_readers(
    tx: &impl TxRead,
    candidate: &AnchorCandidate,
    own: DeviceId,
    previous_signers: &[DeviceId],
    required_signers: &[DeviceId],
    read_only: &[DeviceId],
) -> Result<()> {
    if previous_signers.is_empty() || previous_signers.windows(2).any(|p| p[0] >= p[1]) {
        return Err(Error::Locked(
            "Previous signer configuration is invalid".into(),
        ));
    }
    for (excluded, state) in tx.all_frontiers()? {
        if required_signers.contains(&excluded) || read_only.contains(&excluded) {
            continue;
        }
        let applied = state.applied_seq;
        let included = candidate
            .frontier
            .iter()
            .find(|tip| tip.device == excluded)
            .map_or(0, |tip| tip.seq);
        if applied > included {
            return Err(Error::Locked(
                "Applied excluded-member record lies outside the anchor cut".into(),
            ));
        }
    }
    if required_signers.is_empty()
        || required_signers.windows(2).any(|pair| pair[0] >= pair[1])
        || !required_signers.contains(&own)
    {
        return Err(Error::Locked(
            "Device is not in a valid required signer set".into(),
        ));
    }
    Ok(())
}
