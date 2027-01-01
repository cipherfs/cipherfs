//! Authenticated retirement selections recorded by admitted anchors.
use crate::core::Result;
use crate::core::index::{
    RetirementId, VersionId, retirement::RetiredVersion,
    retirement_finalization::FinalizedRetirement,
};
use crate::core::storage::metadata_store::TxRead;
use std::collections::BTreeMap;

pub(in crate::core) fn find(
    tx: &impl TxRead,
    proposal: RetirementId,
) -> Result<Option<FinalizedRetirement>> {
    crate::core::storage::anchor_retirements::find(tx, proposal)
}

pub(in crate::core) fn all_retired(
    tx: &impl TxRead,
) -> Result<BTreeMap<VersionId, RetiredVersion>> {
    let mut retired = BTreeMap::new();
    let mut batches = match crate::core::storage::anchor_archive::head(tx)? {
        Some(head) => crate::core::storage::anchor_retirements::batches_from(
            tx,
            head.proof.candidate.hash()?,
        )?,
        None => Vec::new(),
    };
    batches.reverse();
    for selection in batches {
        for target in selection.targets {
            retired.entry(target).or_insert(selection.deadlines);
        }
    }
    Ok(retired)
}
pub(in crate::core) fn retired(
    tx: &impl TxRead,
    target: &VersionId,
) -> Result<Option<RetiredVersion>> {
    Ok(all_retired(tx)?.remove(target))
}
