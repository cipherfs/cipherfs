//! Sealed retirement selections belonging to an admitted anchor.
use super::metadata_store::{Table, TxRead, WriteTx};
use crate::core::index::{
    RetirementId, VersionId, retirement::RetiredVersion,
    retirement_finalization::FinalizedRetirement,
};
use crate::core::wire::WireValue;
use crate::core::{Error, Result};
use std::collections::{BTreeMap, BTreeSet};

const PREFIX: &[u8] = b"anchor-retirement-selection/v1/";

fn key(anchor: [u8; 32], proposal: RetirementId) -> Vec<u8> {
    [PREFIX, anchor.as_slice(), proposal.0.as_slice()].concat()
}

/// Persist a selection after independent cut and policy validation. The caller
/// must insert the matching anchor and all effects in the same transaction.
pub(in crate::core) fn insert_verified(
    tx: &WriteTx<'_>,
    anchor: [u8; 32],
    selection: &FinalizedRetirement,
) -> Result<()> {
    let head = super::anchor_archive::head(tx)?
        .ok_or_else(|| Error::Corrupted("Retirement selection anchor is missing".into()))?;
    insert_for_candidate(tx, &head.proof.candidate, anchor, selection)
}

/// Restore a selection at its own height in an independently verified archive.
pub(in crate::core) fn insert_verified_at_height(
    tx: &WriteTx<'_>,
    height: u64,
    anchor: [u8; 32],
    selection: &FinalizedRetirement,
) -> Result<()> {
    let head = super::anchor_archive::head_header(tx)?
        .ok_or_else(|| Error::Corrupted("Retirement selection anchor is missing".into()))?;
    if height == 0 || height > head.height {
        return Err(Error::Corrupted(
            "Retirement selection is outside the admitted archive".into(),
        ));
    }
    let row = super::anchor_archive::at_height(tx, height)?
        .ok_or_else(|| Error::Corrupted("Retirement selection anchor is missing".into()))?;
    insert_for_candidate(tx, &row.proof.candidate, anchor, selection)
}

fn insert_for_candidate(
    tx: &WriteTx<'_>,
    candidate: &crate::core::index::finality::AnchorCandidate,
    anchor: [u8; 32],
    selection: &FinalizedRetirement,
) -> Result<()> {
    if candidate.hash()? != anchor {
        return Err(Error::Corrupted(
            "Retirement selection anchor differs".into(),
        ));
    }
    if selection.targets.windows(2).any(|pair| pair[0] >= pair[1])
        || (selection.cancelled && !selection.targets.is_empty())
        || selection.deadlines.effect_epoch_ms > candidate.finalized_epoch_ms
        || selection.deadlines.local_drop_epoch_ms
            < super::anchor_archive::admitted_epoch_ms(tx, anchor)?
        || selection.deadlines.local_drop_epoch_ms < selection.deadlines.effect_epoch_ms
        || selection.deadlines.store_gc_epoch_ms < selection.deadlines.local_drop_epoch_ms
    {
        return Err(Error::Corrupted(
            "Invalid anchor retirement selection".into(),
        ));
    }
    if let Some(prior) = find_from(tx, selection.proposal, candidate.previous_anchor)? {
        if prior.cancelled
            || selection.cancelled
            || selection
                .targets
                .iter()
                .any(|target| prior.targets.binary_search(target).is_ok())
        {
            return Err(Error::Corrupted(
                "Retirement target was already selected by an earlier anchor".into(),
            ));
        }
    }
    let prefix = key(anchor, selection.proposal);
    if tx.get_raw(Table::Settings, &prefix)?.is_some() {
        return Err(Error::Corrupted(
            "Duplicate anchor retirement selection".into(),
        ));
    }
    tx.put_sealed(Table::Settings, &prefix, &selection.deadlines)?;
    tx.put_sealed(
        Table::Settings,
        &[prefix.as_slice(), &[0]].concat(),
        &u32::from(selection.cancelled),
    )?;
    for target in &selection.targets {
        let target_key = [prefix.as_slice(), target.0.as_slice()].concat();
        if tx.get_raw(Table::Settings, &target_key)?.is_some() {
            return Err(Error::Corrupted(
                "Duplicate anchor retirement target".into(),
            ));
        }
        tx.put_sealed(Table::Settings, &target_key, &())?;
    }
    Ok(())
}

/// Read the first selection in the complete, sealed chain ending at the head.
pub(in crate::core) fn find(
    tx: &impl TxRead,
    proposal: RetirementId,
) -> Result<Option<FinalizedRetirement>> {
    let Some(head) = super::anchor_archive::head(tx)? else {
        return Ok(None);
    };
    find_from(tx, proposal, head.proof.candidate.hash()?)
}

/// Read a selection only from the given predecessor's authenticated history.
pub(in crate::core) fn find_from(
    tx: &impl TxRead,
    proposal: RetirementId,
    previous: [u8; 32],
) -> Result<Option<FinalizedRetirement>> {
    let identity = tx.identity()?;
    let Some(head) = super::anchor_archive::head(tx)? else {
        return if previous == identity.trust_anchor.genesis_hash {
            Ok(None)
        } else {
            Err(Error::Corrupted("Anchor predecessor is missing".into()))
        };
    };
    let mut expected = head.proof.candidate.hash()?;
    let mut height = head.proof.candidate.height;
    let mut found = None;
    let mut within_history = false;
    while height != 0 {
        let row = super::anchor_archive::at_height(tx, height)?
            .ok_or_else(|| Error::Corrupted("Anchor chain archive is missing".into()))?;
        if row.proof.candidate.hash()? != expected {
            return Err(Error::Corrupted("Anchor chain identity differs".into()));
        }
        within_history |= expected == previous;
        if within_history {
            if let Some(selection) = find_at(tx, expected, proposal)? {
                match &mut found {
                    Some(aggregate) => merge_selection(aggregate, selection)?,
                    None => found = Some(selection),
                }
            }
        }
        expected = row.proof.candidate.previous_anchor;
        height -= 1;
    }
    if expected != identity.trust_anchor.genesis_hash {
        return Err(Error::Corrupted(
            "Anchor chain does not reach genesis".into(),
        ));
    }
    if !within_history && previous != expected {
        return Err(Error::Corrupted(
            "Anchor predecessor is outside the chain".into(),
        ));
    }
    Ok(found)
}

/// Read the selection of the proposal that the anchor at `confirmed` covered first.
/// An earlier submission of the identical body may have one of its own.
pub(in crate::core) fn find_after(
    tx: &impl TxRead,
    proposal: RetirementId,
    confirmed: u64,
) -> Result<Option<FinalizedRetirement>> {
    let head = super::anchor_archive::head_header(tx)?.map_or(0, |head| head.height);
    for height in confirmed.saturating_add(1)..=head {
        let row = super::anchor_archive::at_height(tx, height)?
            .ok_or_else(|| Error::Corrupted("Anchor chain archive is missing".into()))?;
        if let Some(selection) = find_at(tx, row.proof.candidate.hash()?, proposal)? {
            return Ok(Some(selection));
        }
    }
    Ok(None)
}

/// Read all first-anchor selections from the authenticated format-1 chain.
pub(in crate::core) fn all(
    tx: &impl TxRead,
) -> Result<BTreeMap<RetirementId, FinalizedRetirement>> {
    let Some(head) = super::anchor_archive::head(tx)? else {
        return Ok(BTreeMap::new());
    };
    all_from(tx, head.proof.candidate.hash()?)
}

/// Read first-anchor selections through one authenticated predecessor only.
pub(in crate::core) fn all_from(
    tx: &impl TxRead,
    previous: [u8; 32],
) -> Result<BTreeMap<RetirementId, FinalizedRetirement>> {
    let mut selections = BTreeMap::new();
    for selection in batches_from(tx, previous)? {
        match selections.get_mut(&selection.proposal) {
            Some(aggregate) => merge_selection(aggregate, selection)?,
            None => {
                selections.insert(selection.proposal, selection);
            }
        }
    }
    Ok(selections)
}

/// Read every per-anchor batch in reverse chronological order.
pub(in crate::core) fn batches_from(
    tx: &impl TxRead,
    previous: [u8; 32],
) -> Result<Vec<FinalizedRetirement>> {
    let identity = tx.identity()?;
    let Some(head) = super::anchor_archive::head(tx)? else {
        return if previous == identity.trust_anchor.genesis_hash {
            Ok(Vec::new())
        } else {
            Err(Error::Corrupted("Anchor predecessor is missing".into()))
        };
    };
    let mut expected = head.proof.candidate.hash()?;
    let mut height = head.proof.candidate.height;
    let mut selections = Vec::new();
    let mut within_history = false;
    while height != 0 {
        let row = super::anchor_archive::at_height(tx, height)?
            .ok_or_else(|| Error::Corrupted("Anchor chain archive is missing".into()))?;
        if row.proof.candidate.hash()? != expected {
            return Err(Error::Corrupted("Anchor chain identity differs".into()));
        }
        within_history |= expected == previous;
        if within_history {
            for proposal in proposals_at(tx, expected)? {
                let selection = find_at(tx, expected, proposal)?.ok_or_else(|| {
                    Error::Corrupted("Anchor retirement selection is missing".into())
                })?;
                selections.push(selection);
            }
        }
        expected = row.proof.candidate.previous_anchor;
        height -= 1;
    }
    if expected != identity.trust_anchor.genesis_hash {
        return Err(Error::Corrupted(
            "Anchor chain does not reach genesis".into(),
        ));
    }
    if !within_history && previous != expected {
        return Err(Error::Corrupted(
            "Anchor predecessor is outside the chain".into(),
        ));
    }
    Ok(selections)
}

fn merge_selection(
    aggregate: &mut FinalizedRetirement,
    earlier: FinalizedRetirement,
) -> Result<()> {
    if aggregate.proposal != earlier.proposal || aggregate.cancelled || earlier.cancelled {
        return Err(Error::Corrupted(
            "Conflicting anchor retirement selections".into(),
        ));
    }
    for target in earlier.targets {
        match aggregate.targets.binary_search(&target) {
            Ok(_) => {
                return Err(Error::Corrupted(
                    "Retirement target occurs in multiple anchors".into(),
                ));
            }
            Err(position) => aggregate.targets.insert(position, target),
        }
    }
    aggregate.deadlines = earlier.deadlines;
    Ok(())
}

fn proposals_at(tx: &impl TxRead, anchor: [u8; 32]) -> Result<BTreeSet<RetirementId>> {
    let prefix = [PREFIX, anchor.as_slice()].concat();
    let mut proposals = BTreeSet::new();
    tx.visit_raw(
        Table::Settings,
        &prefix,
        Some(&crate::core::helpers::prefix_end(&prefix)),
        |row_key, _| {
            let suffix = &row_key[prefix.len()..];
            if !(suffix.len() == 32 || suffix.len() == 33 && suffix[32] == 0 || suffix.len() == 64)
            {
                return Err(Error::Corrupted("Invalid anchor retirement row key".into()));
            }
            proposals.insert(RetirementId(crate::core::helpers::try_bytes_into(
                &suffix[..32],
            )?));
            Ok(())
        },
    )?;
    Ok(proposals)
}

/// Advance local waits before the admitting transaction commits.
pub(in crate::core) fn advance_admission(
    tx: &WriteTx<'_>,
    anchor: [u8; 32],
    prior_epoch_ms: u64,
    admitted_epoch_ms: u64,
    release_deferred: bool,
) -> Result<()> {
    let delta = admitted_epoch_ms.saturating_sub(prior_epoch_ms);
    if delta == 0 {
        return Ok(());
    }
    let mut updates = Vec::new();
    for proposal in proposals_at(tx, anchor)? {
        let selection = find_at(tx, anchor, proposal)?
            .ok_or_else(|| Error::Corrupted("Anchor retirement selection is missing".into()))?;
        if !release_deferred
            && !selection.targets.is_empty()
            && selection.deadlines.local_drop_epoch_ms <= admitted_epoch_ms
        {
            return Err(Error::Locked(
                "Retirement wait elapsed during anchor admission".into(),
            ));
        }
        let mut deadlines = selection.deadlines;
        deadlines.local_drop_epoch_ms = deadlines.local_drop_epoch_ms.saturating_add(delta);
        deadlines.store_gc_epoch_ms = deadlines.store_gc_epoch_ms.saturating_add(delta);
        updates.push((proposal, deadlines));
    }
    for (proposal, deadlines) in updates {
        tx.put_sealed(Table::Settings, &key(anchor, proposal), &deadlines)?;
    }
    Ok(())
}

fn find_at(
    tx: &impl TxRead,
    anchor: [u8; 32],
    proposal: RetirementId,
) -> Result<Option<FinalizedRetirement>> {
    let prefix = key(anchor, proposal);
    let Some(deadlines) = tx.get_sealed::<RetiredVersion>(Table::Settings, &prefix)? else {
        return Ok(None);
    };
    let flag_key = [prefix.as_slice(), &[0]].concat();
    let cancelled = match tx.get_sealed::<u32>(Table::Settings, &flag_key)? {
        Some(0) => false,
        Some(1) => true,
        _ => {
            return Err(Error::Corrupted(
                "Invalid anchor retirement cancellation flag".into(),
            ));
        }
    };
    if deadlines.local_drop_epoch_ms < deadlines.effect_epoch_ms
        || deadlines.store_gc_epoch_ms < deadlines.local_drop_epoch_ms
    {
        return Err(Error::Corrupted(
            "Invalid anchor retirement deadlines".into(),
        ));
    }
    let mut targets = Vec::new();
    tx.visit_raw(
        Table::Settings,
        &prefix,
        Some(&crate::core::helpers::prefix_end(&prefix)),
        |key, sealed| {
            if key == prefix || key == flag_key {
                return Ok(());
            }
            if key.len() != prefix.len() + 32 {
                return Err(Error::Corrupted("Invalid anchor retirement target".into()));
            }
            <()>::decode_wire(&tx.crypto().open(Table::Settings.name(), key, sealed)?)?;
            targets.push(VersionId(crate::core::helpers::try_bytes_into(
                &key[prefix.len()..],
            )?));
            Ok(())
        },
    )?;
    if cancelled && !targets.is_empty() {
        return Err(Error::Corrupted(
            "Cancelled anchor retirement has targets".into(),
        ));
    }
    Ok(Some(FinalizedRetirement {
        proposal,
        cancelled,
        deadlines,
        targets,
    }))
}
