//! Deterministic authenticated-cut single-shot retirement evaluation.

use super::{RetirementId, VersionId};

mod cut;
pub(in crate::core) use cut::{
    ArchivedOriginal, pending_retirements_at_anchor, selections_at_anchor_with_archive,
    unit_retention_at_anchor,
};
pub(in crate::core) use cut::{
    compaction_at_anchor, compaction_delta_at_anchor, finalizations_from_verified_selections,
};
mod dead_packs;
mod plans;
#[cfg(test)]
pub(in crate::core) use cut::check_cut_source_completeness;
pub(in crate::core) use cut::{Cut, current_proposal, first_confirmation};
#[allow(unused_imports)]
pub(in crate::core) use cut::{
    deadlines_at_anchor, decision_at_anchor, decision_at_anchor_with_archive, evaluate_anchor,
    finalizations_at_anchor, retained_retired_parent_edges_at_anchor,
    retained_version_ids_at_anchor, selections_at_anchor,
};
#[allow(unused_imports)]
pub(in crate::core) use dead_packs::{
    PackClass, check_repacked, classify_packs, pack_units_at_cut, published_in_cut,
};
pub(in crate::core) use plans::{plans_in_cut, select_plans};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::core) struct FinalizedRetirement {
    pub(in crate::core) proposal: RetirementId,
    pub(in crate::core) cancelled: bool,
    pub(in crate::core) deadlines: super::retirement::RetiredVersion,
    pub(in crate::core) targets: Vec<VersionId>,
}
