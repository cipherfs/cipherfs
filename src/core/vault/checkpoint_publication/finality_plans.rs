//! Verdicts on the reclamation plans of a candidate, and the pages they need.
use super::*;
use crate::core::index::finality::{
    AnchorCandidate, CANDIDATE_MAX_PLANS, PlanDecision, ReclamationPlan, reclamation_pages,
};
use crate::core::index::retirement_finalization::{
    PackClass, check_repacked, classify_packs, plans_in_cut, select_plans,
};
use crate::core::index::{KeyEpoch, PackId, SegmentRef, StoreId};
use crate::core::storage::reclamation_plans::{self, AnchorPlanRow};
use std::collections::{BTreeMap, BTreeSet};

const ANCHOR_SURVIVOR_LIMIT_BYTES: u64 = 8 << 30;

struct AnchorSurvivorBudget(u64);

impl AnchorSurvivorBudget {
    fn new() -> Self {
        Self(ANCHOR_SURVIVOR_LIMIT_BYTES)
    }

    fn fits(&self, bytes: u64) -> bool {
        bytes <= self.0
    }

    fn charge(&mut self, bytes: u64) -> Result<()> {
        self.0 = self.0.checked_sub(bytes).ok_or_else(|| {
            Error::Corrupted("Accepted plan survivor bytes exceed the anchor limit".into())
        })?;
        Ok(())
    }
}

#[cfg(test)]
#[test]
fn accepted_plan_survivors_share_an_exact_anchor_byte_budget() -> Result<()> {
    let mut budget = AnchorSurvivorBudget::new();
    budget.charge(4 << 30)?;
    assert!(!budget.fits((4 << 30) + 1));
    assert!(budget.charge((4 << 30) + 1).is_err());
    budget.charge(4 << 30)?;
    assert!(budget.fits(0));
    assert!(!budget.fits(1));
    Ok(())
}

#[derive(Default)]
struct AcceptedPacks {
    deletes: BTreeSet<PackId>,
    survivors: BTreeSet<PackId>,
}

fn page_key(inner: &VaultInner, epoch: KeyEpoch) -> Option<[u8; 32]> {
    inner.index_keys.get(&epoch).map(|key| {
        let key: &[u8; 32] = key;
        *key
    })
}

fn anchored_manifest(
    inner: &VaultInner,
    path: &std::path::Path,
    candidate: &AnchorCandidate,
) -> Result<crate::core::index::checkpoint_manifest::OpenedManifest> {
    let manifest_bytes = super::bootstrap::read_manifest(inner, path, candidate.checkpoint)?
        .ok_or_else(|| Error::not_found("Anchored checkpoint manifest is unavailable"))?;
    let claim = super::manifest::inspect(
        inner,
        candidate.checkpoint,
        &manifest_bytes,
        Default::default(),
    )?
    .ok_or_else(|| Error::not_found("Anchored checkpoint manifest epoch is unavailable"))?;
    if claim.manifest.frontier != candidate.frontier
        || claim.manifest.base_anchor != candidate.previous_anchor
        || claim.manifest.authority_tips != candidate.authority_tips
    {
        return Err(Error::Corrupted(
            "Anchored checkpoint claims a different cut".into(),
        ));
    }
    Ok(claim)
}

fn plan_roots(plan: &ReclamationPlan) -> Vec<ObjectName> {
    plan.dead_packs
        .top
        .into_iter()
        .chain(plan.repacked_packs.top)
        .chain(plan.superseded_objects.top)
        .collect()
}

fn row_roots(row: &AnchorPlanRow) -> impl Iterator<Item = ObjectName> + use<> {
    [
        &row.dead_packs,
        &row.repacked_packs,
        &row.superseded_objects,
    ]
    .map(|list| list.top)
    .into_iter()
    .flatten()
}

pub(in crate::core::vault) fn anchored_checkpoint_objects(
    inner: &VaultInner,
    path: &std::path::Path,
    candidate: &AnchorCandidate,
) -> Result<BTreeSet<ObjectName>> {
    use crate::core::index::finality::retained_state;
    let opened = anchored_manifest(inner, path, candidate)?;
    let base_anchor = opened.manifest.base_anchor;
    let mut names = super::manifest::data_names(
        inner.vault_id,
        opened,
        &mut |name| super::bootstrap::read(path, *name),
        |epoch| Ok(page_key(inner, epoch)),
    )?;
    names.insert(candidate.checkpoint);
    let lookup = |epoch: KeyEpoch| page_key(inner, epoch);
    for generation in candidate
        .compacted_versions
        .iter()
        .chain(&candidate.compacted_packs)
    {
        names.extend(retained_state::page_list_names_with_keys(
            inner.vault_id,
            &lookup,
            &generation.pages,
            &mut |name| super::bootstrap::read(path, name),
            false,
        )?);
    }
    for list in [
        &candidate.head_bitmap_pages,
        &candidate.retired_bitmap_pages,
        &candidate.released_bitmap_pages,
    ] {
        names.extend(retained_state::page_list_names_with_keys(
            inner.vault_id,
            &lookup,
            list,
            &mut |name| super::bootstrap::read(path, name),
            false,
        )?);
    }
    // A checkpoint may omit pages/locators of originals compacted at its signed
    // base. Keep both compaction proofs for as long as this checkpoint is protected.
    if base_anchor != inner.trust_anchor.genesis_hash {
        let base = crate::core::storage::anchor_archive::candidate_for_identity(
            &inner.db.read()?,
            base_anchor,
        )?;
        for generation in base.compacted_versions.iter().chain(&base.compacted_packs) {
            names.extend(retained_state::page_list_names_with_keys(
                inner.vault_id,
                &lookup,
                &generation.pages,
                &mut |name| super::bootstrap::read(path, name),
                false,
            )?);
        }
    }
    Ok(names)
}

const UPGRADE_GUARDRAIL_PREFIX: &[u8] = b"upgrade-guardrail-anchor/v1/";
const UPGRADE_GUARDRAIL_SEALING_PREFIX: &[u8] = b"upgrade-guardrail-sealing/v1/";

/// Persist a cross-format upgrade boundary anchor whose `CFSSTOP\n` was verified
/// against an archived chain this device has not installed. An upgrade anchor on
/// the admitted chain needs no record: `upgrade_guardrail_anchors` reads it from
/// the chain. While either is present, reclamation plans must not delete its
/// certifying `CFSCMAN\n`, sealing manifest `M_seal`, their
/// `authority_archive_pages` & `anchor_archive_pages` (leaves + branches), or the
/// last covering Format-1 `CFSRCVR\n` on that store (`FORMAT.md §10`).
pub(in crate::core) fn record_upgrade_guardrail_anchor(
    tx: &WriteTx<'_>,
    anchor: [u8; 32],
) -> Result<()> {
    let key = [UPGRADE_GUARDRAIL_PREFIX, anchor.as_slice()].concat();
    tx.put_sealed(Table::Settings, &key, &Vec::<u8>::new())
}

/// Record a Format-1 sealing checkpoint manifest `M_seal` whose `base_anchor`
/// is an upgrade boundary anchor so its manifest and archive pages remain
/// protected by the upgrade reclamation guardrail (`FORMAT.md §10`).
pub(in crate::core) fn record_upgrade_guardrail_sealing_manifest(
    tx: &WriteTx<'_>,
    anchor: [u8; 32],
    manifest: ObjectName,
) -> Result<()> {
    if !matches!(manifest, ObjectName::Checkpoint { .. }) {
        return Err(Error::Corrupted(
            "Upgrade sealing manifest is not a checkpoint manifest object".into(),
        ));
    }
    let name = manifest.to_string();
    let key = [
        UPGRADE_GUARDRAIL_SEALING_PREFIX,
        anchor.as_slice(),
        name.as_bytes(),
    ]
    .concat();
    tx.put_sealed(Table::Settings, &key, &name)
}

pub(in crate::core) fn is_upgrade_guardrail_anchor(
    tx: &impl TxRead,
    anchor: [u8; 32],
) -> Result<bool> {
    let key = [UPGRADE_GUARDRAIL_PREFIX, anchor.as_slice()].concat();
    if tx.get_raw(Table::Settings, &key)?.is_some() {
        return Ok(true);
    }
    Ok(crate::core::storage::anchor_archive::approved_upgrade(tx)?
        .is_some_and(|(_, admitted)| admitted == anchor))
}

/// Every upgrade boundary anchor this device knows: the admitted head when it
/// approved a later format, read from the chain, and any recorded from a notice.
fn upgrade_guardrail_anchors(tx: &impl TxRead) -> Result<BTreeSet<[u8; 32]>> {
    let end = crate::core::helpers::prefix_end(UPGRADE_GUARDRAIL_PREFIX);
    let mut anchors = BTreeSet::new();
    if let Some((_, admitted)) = crate::core::storage::anchor_archive::approved_upgrade(tx)? {
        anchors.insert(admitted);
    }
    tx.visit_raw(
        Table::Settings,
        UPGRADE_GUARDRAIL_PREFIX,
        Some(&end),
        |key, _| {
            let hash = key
                .strip_prefix(UPGRADE_GUARDRAIL_PREFIX)
                .ok_or_else(|| Error::Corrupted("Invalid upgrade guardrail anchor key".into()))?;
            anchors.insert(crate::core::helpers::try_bytes_into(hash)?);
            Ok(())
        },
    )?;
    Ok(anchors)
}

fn upgrade_guardrail_sealing_manifests(
    tx: &impl TxRead,
    anchor: [u8; 32],
) -> Result<BTreeSet<ObjectName>> {
    let prefix = [UPGRADE_GUARDRAIL_SEALING_PREFIX, anchor.as_slice()].concat();
    let end = crate::core::helpers::prefix_end(&prefix);
    let mut manifests = BTreeSet::new();
    tx.visit_raw(Table::Settings, &prefix, Some(&end), |key, value| {
        let name: String = tx.open_sealed(Table::Settings, key, value)?;
        manifests.insert(ObjectName::parse_checked(&name)?);
        Ok(())
    })?;
    Ok(manifests)
}

fn read_guardrail_manifest(
    inner: &VaultInner,
    path: &std::path::Path,
    name: ObjectName,
) -> Result<(KeyEpoch, crate::core::index::checkpoint_manifest::Manifest)> {
    let manifest_bytes = super::bootstrap::read_manifest(inner, path, name)?
        .ok_or_else(|| Error::not_found("Upgrade guardrail checkpoint manifest is unavailable"))?;
    let claim = super::manifest::inspect(inner, name, &manifest_bytes, Default::default())?
        .ok_or_else(|| {
            Error::not_found("Upgrade guardrail checkpoint manifest epoch is unavailable")
        })?;
    Ok((claim.key_epoch, claim.manifest))
}

/// Checkpoint and archive objects protected by Format-`N -> N+1` upgrade boundary
/// guardrails (`FORMAT.md §10`). Missing boundary objects propagate `NotFound`
/// so reclamation defers instead of treating the protected set as empty.
pub(in crate::core::vault) fn upgrade_guardrail_checkpoint_objects(
    inner: &VaultInner,
    path: &std::path::Path,
    tx: &impl TxRead,
) -> Result<BTreeSet<ObjectName>> {
    use crate::core::index::finality::retained_state;
    let anchors = upgrade_guardrail_anchors(tx)?;
    if anchors.is_empty() {
        return Ok(BTreeSet::new());
    }
    let mut protected = BTreeSet::new();
    let lookup = |epoch: KeyEpoch| page_key(inner, epoch);
    for anchor in anchors {
        let candidate = crate::core::storage::anchor_archive::candidate_for_identity(tx, anchor)
            .map_err(|error| match error {
                Error::Corrupted(_) => {
                    Error::not_found("Upgrade guardrail anchor candidate is not locally available")
                }
                other => other,
            })?;
        let mut manifests = upgrade_guardrail_sealing_manifests(tx, anchor)?;
        manifests.insert(candidate.checkpoint);
        for manifest_name in manifests {
            protected.insert(manifest_name);
            let (_, manifest) = read_guardrail_manifest(inner, path, manifest_name)?;
            for list in [
                &manifest.authority_archive_pages,
                &manifest.anchor_archive_pages,
            ] {
                let names = retained_state::page_list_names_with_keys(
                    inner.vault_id,
                    &lookup,
                    list,
                    &mut |name| super::bootstrap::read(path, name),
                    false,
                )?;
                protected.extend(names);
            }
        }
    }
    Ok(protected)
}

/// Exact `KeyEpoch` set required to open every Format-1 upgrade guardrail object
/// (genesis `epoch_0`, manifests, archive pages, and archived authority segments).
fn upgrade_guardrail_required_epochs(
    inner: &VaultInner,
    path: &std::path::Path,
    tx: &impl TxRead,
    anchors: &BTreeSet<[u8; 32]>,
) -> Result<BTreeSet<KeyEpoch>> {
    use crate::core::index::finality::retained_state::{self, ArchiveKind};
    let mut epochs = BTreeSet::new();
    epochs.insert(inner.genesis_key_epoch);
    let lookup = |epoch: KeyEpoch| page_key(inner, epoch);
    for &anchor in anchors {
        let candidate = crate::core::storage::anchor_archive::candidate_for_identity(tx, anchor)
            .map_err(|error| match error {
                Error::Corrupted(_) => {
                    Error::not_found("Upgrade guardrail anchor candidate is not locally available")
                }
                other => other,
            })?;
        let mut manifests = upgrade_guardrail_sealing_manifests(tx, anchor)?;
        manifests.insert(candidate.checkpoint);
        for manifest_name in manifests {
            let (manifest_epoch, manifest) = read_guardrail_manifest(inner, path, manifest_name)?;
            epochs.insert(manifest_epoch);
            for list in [
                &manifest.authority_archive_pages,
                &manifest.anchor_archive_pages,
            ] {
                let names = retained_state::page_list_names_with_keys(
                    inner.vault_id,
                    &lookup,
                    list,
                    &mut |name| super::bootstrap::read(path, name),
                    false,
                )?;
                for page_name in names {
                    let wire = super::bootstrap::read(path, page_name)?.ok_or_else(|| {
                        Error::not_found("Upgrade guardrail archive page is unavailable")
                    })?;
                    epochs.insert(crate::core::format::page_frame::peek_header(&wire)?.key_epoch);
                }
            }
            retained_state::visit_archive_pages_with_keys(
                inner.vault_id,
                Some(manifest_epoch),
                &lookup,
                ArchiveKind::Authority,
                &manifest.authority_archive_pages,
                &mut |name| super::bootstrap::read(path, name),
                |segment_wire| {
                    let header = crate::core::index::segment::verify_signature(segment_wire)?;
                    epochs.insert(header.epoch);
                    Ok(())
                },
            )?;
        }
    }
    Ok(epochs)
}

/// Exact set of epochs reachable from `start` over `EpochKeys.{parents, historical_key_epochs}`
/// plus `genesis_epoch` (`FORMAT.md §10` per-store concurrent-branch guardrail coverage).
fn covered_epochs_from(
    membership: &MembershipView,
    genesis_epoch: KeyEpoch,
    start: KeyEpoch,
) -> BTreeSet<KeyEpoch> {
    let mut covered = BTreeSet::new();
    covered.insert(genesis_epoch);
    let mut queue = std::collections::VecDeque::new();
    if membership.epochs.contains_key(&start) {
        queue.push_back(start);
    }
    while let Some(epoch) = queue.pop_front() {
        if !covered.insert(epoch) {
            continue;
        }
        if let Some(entry) = membership.epochs.get(&epoch)
            && let crate::core::index::IndexRecord::EpochKeys {
                parents,
                historical_key_epochs,
                ..
            } = &entry.record
        {
            for &parent in parents.iter().chain(historical_key_epochs) {
                if !covered.contains(&parent) {
                    queue.push_back(parent);
                }
            }
        }
    }
    covered
}

/// The newest authorized envelope of `observed` that covers every required epoch.
fn covering_recovery_envelope(
    inner: &VaultInner,
    membership: &MembershipView,
    observed: &BTreeMap<ObjectName, crate::core::vault::recovery::RecoveryFacts>,
    required_epochs: &BTreeSet<KeyEpoch>,
) -> Option<ObjectName> {
    observed
        .iter()
        .filter(|(_, facts)| {
            membership.is_authorized(&facts.publisher, u64::MAX)
                && membership.epochs.get(&facts.epoch).is_some_and(|entry| {
                    entry.generation == facts.generation
                        && entry.recovery_pk == Some(facts.recovery_pk)
                })
                && required_epochs.is_subset(&covered_epochs_from(
                    membership,
                    inner.genesis_key_epoch,
                    facts.epoch,
                ))
        })
        .max_by(|(name_a, facts_a), (name_b, facts_b)| {
            facts_a
                .generation
                .cmp(&facts_b.generation)
                .then_with(|| name_b.cmp(name_a))
        })
        .map(|(name, _)| *name)
}

/// The last covering Format-1 `CFSRCVR\n` objects protected by upgrade boundary
/// guardrails on `store`. Defers deletion of all prior `r/` objects on `store`
/// until at least one retained `CFSRCVR\n` on that store provably covers every
/// required `KeyEpoch` (including genesis `epoch_0` and any concurrent epoch
/// branches) via exact DAG reachability.
fn upgrade_guardrail_recovery_objects(
    inner: &VaultInner,
    path: &std::path::Path,
    tx: &impl TxRead,
    membership: &MembershipView,
    store: StoreId,
) -> Result<BTreeSet<ObjectName>> {
    let anchors = upgrade_guardrail_anchors(tx)?;
    if anchors.is_empty() {
        return Ok(BTreeSet::new());
    }
    let observed = inner
        .recovery_reclamation_observations
        .get(&store)
        .ok_or_else(|| {
            Error::not_found("Upgrade guardrail store recovery objects have not been inspected")
        })?;
    let required_epochs = upgrade_guardrail_required_epochs(inner, path, tx, &anchors)?;
    let mut protected = BTreeSet::new();
    if let Some(best_name) =
        covering_recovery_envelope(inner, membership, observed, &required_epochs)
    {
        protected.insert(best_name);
    } else {
        // No single observed `r/` object on this store provably covers every
        // required epoch branch yet: defer deleting any prior `r/` object on this store.
        protected.extend(observed.keys().copied());
    }
    Ok(protected)
}

fn checkpoint_objects_superseded(
    inner: &VaultInner,
    path: &std::path::Path,
    tx: &impl TxRead,
    candidate: &AnchorCandidate,
    membership: &MembershipView,
    store: StoreId,
    selected: &[ObjectName],
    names: &[ObjectName],
) -> Result<bool> {
    use crate::core::storage::anchor_archive;
    let (recovery, checkpoint): (Vec<_>, Vec<_>) = names
        .iter()
        .copied()
        .partition(|name| matches!(name, ObjectName::Recovery { .. }));
    if !recovery.is_empty() {
        let observed = inner
            .recovery_reclamation_observations
            .get(&store)
            .ok_or_else(|| Error::not_found("Recovery reclamation store has not been inspected"))?;
        if recovery.iter().any(|name| !observed.contains_key(name)) {
            return Err(Error::not_found(
                "Recovery reclamation target has not been verified",
            ));
        }
        let superseded =
            superseded_recovery_objects(inner, membership, store).ok_or_else(|| {
                Error::not_found("Current recovery replacement has not been verified")
            })?;
        let protected_recovery =
            upgrade_guardrail_recovery_objects(inner, path, tx, membership, store)?;
        if recovery
            .iter()
            .any(|name| !superseded.contains(name) || protected_recovery.contains(name))
        {
            return Ok(false);
        }
    }
    if checkpoint.is_empty() {
        return Ok(true);
    }
    let guardrail_checkpoint = upgrade_guardrail_checkpoint_objects(inner, path, tx)?;
    if checkpoint
        .iter()
        .any(|name| guardrail_checkpoint.contains(name))
    {
        return Ok(false);
    }
    let Some(base) = anchor_archive::at_height(tx, candidate.height.saturating_sub(1))? else {
        return Ok(false);
    };
    let base = base.proof.candidate;
    if base.hash()? != candidate.previous_anchor {
        return Ok(false);
    }
    let replaced = superseded_checkpoint_objects(inner, path, tx, &base)?;
    let proposed = anchored_checkpoint_objects(inner, path, candidate)?;
    if checkpoint.iter().any(|name| proposed.contains(name)) {
        return Ok(false);
    }
    let pages: Vec<_> = checkpoint
        .into_iter()
        .filter(|name| !replaced.contains(name))
        .collect();
    if pages.is_empty() {
        return Ok(true);
    }
    if pages
        .iter()
        .any(|name| !matches!(name, ObjectName::CheckpointData { .. }))
    {
        return Ok(false);
    }
    plan_pages_spent(inner, path, tx, &base, selected, pages)
}

fn superseded_recovery_objects(
    inner: &VaultInner,
    membership: &MembershipView,
    store: StoreId,
) -> Option<BTreeSet<ObjectName>> {
    let observed = inner.recovery_reclamation_observations.get(&store)?;
    let epoch = membership.current_epoch()?;
    let survivor = observed
        .values()
        .find(|facts| facts.matches_membership(membership, epoch))?;
    Some(
        observed
            .iter()
            .filter_map(|(name, target)| {
                survivor
                    .supersedes(*target, membership, epoch)
                    .then_some(*name)
            })
            .collect(),
    )
}

pub(in crate::core::vault) fn superseded_recovery_objects_at_anchor(
    inner: &VaultInner,
    path: &std::path::Path,
    anchor: &AnchorCandidate,
    store: StoreId,
) -> Result<BTreeSet<ObjectName>> {
    let Some(observed) = inner.recovery_reclamation_observations.get(&store) else {
        return Ok(BTreeSet::new());
    };
    let mut epochs = observed.values().map(|facts| facts.epoch);
    let Some(first) = epochs.next() else {
        return Ok(BTreeSet::new());
    };
    if !epochs.any(|epoch| epoch != first) {
        return Ok(BTreeSet::new());
    }
    let (_, membership, _) = super::importer::finality_claim(inner, path, anchor.checkpoint)?;
    let mut superseded = superseded_recovery_objects(inner, &membership, store).unwrap_or_default();
    let tx = inner.db.read()?;
    for protected in upgrade_guardrail_recovery_objects(inner, path, &tx, &membership, store)? {
        superseded.remove(&protected);
    }
    Ok(superseded)
}

/// Whether a completion of an accepted plan lies inside the cut of `anchor`.
pub(in crate::core::vault) fn completed_at(
    tx: &impl TxRead,
    row: &AnchorPlanRow,
    anchor: &AnchorCandidate,
) -> Result<bool> {
    Ok(reclamation_plans::completions(tx, &row.plan)?
        .iter()
        .any(|event| {
            reclamation_plans::counts(row, &event.completed)
                && anchor
                    .frontier
                    .binary_search_by_key(&event.position.author, |tip| tip.device)
                    .is_ok_and(|index| anchor.frontier[index].seq >= event.position.seq)
        }))
}

/// The top pages of the plans that an anchor up to `previous` accepted and whose
/// completion does not lie inside its cut.
fn open_plan_roots(tx: &impl TxRead, previous: &AnchorCandidate) -> Result<Vec<ObjectName>> {
    use crate::core::storage::anchor_archive::candidate_for_identity;
    let mut roots = Vec::new();
    for (anchor, row) in reclamation_plans::all_anchor_plans(tx)? {
        if row.accepted
            && candidate_for_identity(tx, anchor)?.height <= previous.height
            && !completed_at(tx, &row, previous)?
        {
            roots.extend(row_roots(&row));
        }
    }
    Ok(roots)
}

/// Whether the record of a plan lies past the cut of `anchor`.
pub(in crate::core::vault) fn past_cut(
    anchor: &AnchorCandidate,
    stored: &reclamation_plans::StoredPlan,
) -> bool {
    let position = &stored.position;
    anchor
        .frontier
        .binary_search_by_key(&position.author, |tip| tip.device)
        .map_or(true, |index| anchor.frontier[index].seq < position.seq)
}

/// Whether every name is a page of a plan that no longer needs it.
///
/// The bytes of each page decide, because a device that joined after a plan was
/// completed never held that plan. `selected` names the top pages of the plans the
/// candidate lists. `Error::NotFound` means that a page is not held.
fn plan_pages_spent(
    inner: &VaultInner,
    path: &std::path::Path,
    tx: &impl TxRead,
    previous: &AnchorCandidate,
    selected: &[ObjectName],
    names: Vec<ObjectName>,
) -> Result<bool> {
    let mut roots = open_plan_roots(tx, previous)?;
    roots.extend(selected);
    let in_force = walk_pages(inner, path, roots)?;
    if names.iter().any(|name| in_force.names.contains(name)) {
        return Ok(false);
    }
    let listed = walk_pages(inner, path, names)?;
    if listed.foreign {
        return Ok(false);
    }
    if !in_force.complete() || !listed.complete() {
        return Err(Error::not_found("Superseded plan page is unavailable"));
    }
    Ok(true)
}

/// The pages a verdict on `plans` reads besides their own: the listed plan pages, and
/// the pages of the plans in force. Empty while the replaced checkpoint is not held,
/// because its objects cannot be told from plan pages without it.
fn superseded_page_roots(
    inner: &VaultInner,
    path: &std::path::Path,
    tx: &impl TxRead,
    previous: &AnchorCandidate,
    plans: &[ReclamationPlan],
) -> Result<Vec<ObjectName>> {
    let anchor = previous.hash()?;
    let mut listed = BTreeSet::new();
    for plan in plans.iter().filter(|plan| plan.previous_anchor == anchor) {
        listed.extend(
            held_superseded(inner, path, plan)?
                .into_iter()
                .filter(|name| matches!(name, ObjectName::CheckpointData { .. })),
        );
    }
    if listed.is_empty() {
        return Ok(Vec::new());
    }
    let replaced = match superseded_checkpoint_objects(inner, path, tx, previous) {
        Ok(replaced) => replaced,
        Err(Error::NotFound(_)) => return Ok(Vec::new()),
        Err(error) => return Err(error),
    };
    let mut roots: Vec<_> = listed.difference(&replaced).copied().collect();
    if !roots.is_empty() {
        roots.extend(open_plan_roots(tx, previous)?);
        roots.extend(plans.iter().flat_map(plan_roots));
    }
    Ok(roots)
}

/// The objects a plan lists as superseded; none while its pages are not held or invalid.
fn held_superseded(
    inner: &VaultInner,
    path: &std::path::Path,
    plan: &ReclamationPlan,
) -> Result<Vec<ObjectName>> {
    match reclamation_pages::verify(
        inner.vault_id,
        &|epoch| page_key(inner, epoch),
        plan,
        &mut |name| super::bootstrap::read(path, *name),
    ) {
        Ok(verified) => Ok(verified.superseded),
        Err(Error::NotFound(_) | Error::Corrupted(_)) => Ok(Vec::new()),
        Err(error) => Err(error),
    }
}

/// The objects of the checkpoint before `base` that `base` does not retain.
pub(in crate::core::vault) fn superseded_checkpoint_objects(
    inner: &VaultInner,
    path: &std::path::Path,
    tx: &impl TxRead,
    base: &AnchorCandidate,
) -> Result<BTreeSet<ObjectName>> {
    use crate::core::storage::anchor_archive;
    let Some(old) = anchor_archive::at_height(tx, base.height.saturating_sub(1))? else {
        return Ok(BTreeSet::new());
    };
    let old = old.proof.candidate;
    if old.hash()? != base.previous_anchor {
        return Err(Error::Corrupted(
            "Checkpoint predecessor differs from the anchor chain".into(),
        ));
    }
    let prior = anchored_checkpoint_objects(inner, path, &old)?;
    let retained = anchored_checkpoint_objects(inner, path, base)?;
    let guardrail = upgrade_guardrail_checkpoint_objects(inner, path, tx)?;
    Ok(prior
        .into_iter()
        .filter(|name| !retained.contains(name) && !guardrail.contains(name))
        .collect())
}

/// Same-epoch bitmap pages belonging to `base`'s predecessor (`base.height - 1`)
/// that the successor anchor (`base.height + 1`) may deterministically re-emit
/// after `FORMAT.md §6.4` pre-base pruning (e.g., `RetiredBitmap` / `ReleasedBitmap`
/// reverting to all-zero, or `HeadBitmap` reverting after newly retired entries
/// are pruned). Excluding them from `superseded_objects` prevents a re-emitted
/// deterministic bitmap from causing voters to reject reclaiming the superseded
/// checkpoint manifest and data shards.
pub(in crate::core::vault) fn reusable_superseded_bitmap_pages(
    inner: &VaultInner,
    path: &std::path::Path,
    tx: &impl TxRead,
    base: &AnchorCandidate,
) -> Result<BTreeSet<ObjectName>> {
    use crate::core::index::finality::retained_state;
    use crate::core::storage::anchor_archive;
    let Some(old) = anchor_archive::at_height(tx, base.height.saturating_sub(1))? else {
        return Ok(BTreeSet::new());
    };
    let old = old.proof.candidate;
    if old.hash()? != base.previous_anchor {
        return Ok(BTreeSet::new());
    }
    let manifest_epoch = |cand: &AnchorCandidate| -> Result<KeyEpoch> {
        let bytes = super::bootstrap::read_manifest(inner, path, cand.checkpoint)?
            .ok_or_else(|| Error::not_found("Anchored checkpoint manifest is unavailable"))?;
        let claim = super::manifest::inspect(inner, cand.checkpoint, &bytes, Default::default())?
            .ok_or_else(|| {
            Error::not_found("Anchored checkpoint manifest epoch is unavailable")
        })?;
        Ok(claim.key_epoch)
    };
    if manifest_epoch(&old)? != manifest_epoch(base)? {
        return Ok(BTreeSet::new());
    }
    let lookup = |epoch: KeyEpoch| page_key(inner, epoch);
    let mut names = BTreeSet::new();
    let mut lists = vec![&old.retired_bitmap_pages, &old.released_bitmap_pages];
    if old.compacted_versions != base.compacted_versions {
        lists.push(&old.head_bitmap_pages);
    }
    for list in lists {
        names.extend(retained_state::page_list_names_with_keys(
            inner.vault_id,
            &lookup,
            list,
            &mut |name| super::bootstrap::read(path, name),
            false,
        )?);
    }
    Ok(names)
}

/// The verdict of this device on one plan at the candidate's cut.
///
/// `Error::NotFound` and `Error::Locked` mean this device cannot give a
/// verdict yet and must not vote; a plan is never rejected for that reason.
fn accepted(
    inner: &VaultInner,
    path: &std::path::Path,
    tx: &impl TxRead,
    candidate: &AnchorCandidate,
    membership: &MembershipView,
    plan: &ReclamationPlan,
    selected: &[ObjectName],
    store_earlier: &mut AcceptedPacks,
    vault_earlier: &mut AcceptedPacks,
    budget: &mut AnchorSurvivorBudget,
) -> Result<bool> {
    if plan.previous_anchor != candidate.previous_anchor {
        return Ok(false);
    }
    let verified = match reclamation_pages::verify(
        inner.vault_id,
        &|epoch| page_key(inner, epoch),
        plan,
        &mut |name| super::bootstrap::read(path, *name),
    ) {
        Ok(verified) => verified,
        Err(Error::Corrupted(_)) => return Ok(false),
        Err(error) => return Err(error),
    };
    if verified.count() != plan.delete_count || verified.bytes != plan.delete_bytes {
        return Ok(false);
    }
    if !checkpoint_objects_superseded(
        inner,
        path,
        tx,
        candidate,
        membership,
        plan.store,
        selected,
        &verified.superseded,
    )? {
        return Ok(false);
    }
    let survivors = || {
        verified
            .repacked
            .iter()
            .flat_map(|entry| entry.units.iter().map(|unit| unit.pack))
    };
    if verified.pack_ids().any(|pack| {
        store_earlier.deletes.contains(&pack) || vault_earlier.survivors.contains(&pack)
    }) || survivors().any(|pack| vault_earlier.deletes.contains(&pack))
    {
        return Ok(false);
    }
    let archive = |reference: crate::core::index::SegmentRef| {
        inner.archived_original_at(tx, reference.device, reference.seq)
    };
    let classes = match classify_packs(tx, candidate, &verified.packs, Some(&archive)) {
        Ok(classes) => classes,
        Err(Error::InvalidConfig(_)) => return Ok(false),
        Err(error) => return Err(error),
    };
    if classes.iter().any(|(_, class)| *class == PackClass::Live) {
        return Ok(false);
    }
    if classes
        .iter()
        .any(|(_, class)| *class == PackClass::Unclassifiable)
    {
        return Err(Error::Locked(
            "A unit of a planned pack cannot be classified at this cut".into(),
        ));
    }
    // The survivor bytes are the lengths the authorized locators give.
    let Some(survivor_bytes) = check_repacked(tx, candidate, &verified, Some(&archive))? else {
        return Ok(false);
    };
    if !budget.fits(survivor_bytes) {
        return Ok(false);
    }
    budget.charge(survivor_bytes)?;
    store_earlier.deletes.extend(verified.pack_ids());
    store_earlier.survivors.extend(survivors());
    vault_earlier.deletes.extend(verified.pack_ids());
    vault_earlier.survivors.extend(survivors());
    Ok(true)
}

/// The plans the candidate judges among those inside its cut and outside the
/// previous anchor's, with this device's verdict, by plan identity.
///
/// The plans are selected before any is judged, so a signer that cannot judge
/// one still agrees on the list.
pub(super) fn decisions(
    inner: &VaultInner,
    path: &std::path::Path,
    tx: &impl TxRead,
    candidate: &AnchorCandidate,
    membership: &MembershipView,
    previous_frontier: &[SegmentRef],
) -> Result<Vec<PlanDecision>> {
    let mut store_earlier = BTreeMap::<StoreId, AcceptedPacks>::new();
    let mut vault_earlier = AcceptedPacks::default();
    let mut verdicts = Vec::new();
    let mut budget = AnchorSurvivorBudget::new();
    let plans = select_plans(
        plans_in_cut(tx, candidate, previous_frontier)?,
        &candidate.previous_anchor,
        CANDIDATE_MAX_PLANS,
    );
    let selected: Vec<_> = plans
        .iter()
        .flat_map(|(_, _, plan)| plan_roots(plan))
        .collect();
    for (identity, author, plan) in plans {
        verdicts.push(PlanDecision {
            plan: identity,
            author,
            accepted: accepted(
                inner,
                path,
                tx,
                candidate,
                membership,
                &plan,
                &selected,
                store_earlier.entry(plan.store).or_default(),
                &mut vault_earlier,
                &mut budget,
            )?,
        });
    }
    verdicts.sort_unstable_by_key(|verdict| verdict.plan);
    Ok(verdicts)
}

/// What a candidate's accepted plans fence on this device, and what waits for pages.
pub(in crate::core) struct Fences {
    /// Packs of the plans whose pages are held, by name.
    pub(in crate::core) packs: Vec<ObjectName>,
    /// Accepted plans whose pages are not all held.
    pub(in crate::core) pending: Vec<crate::core::storage::anchor_locks::PendingFence>,
}

/// The fences of the plans a candidate lists as accepted.
///
/// A plan whose pages are not all held yields a pending fence, never a guess.
pub(in crate::core) fn fences(
    inner: &VaultInner,
    path: &std::path::Path,
    tx: &impl TxRead,
    candidate: &AnchorCandidate,
) -> Result<Fences> {
    let identity = candidate.hash()?;
    let mut packs = std::collections::BTreeSet::new();
    let mut pending = Vec::new();
    for decision in candidate.plans.iter().filter(|decision| decision.accepted) {
        let Some(stored) = reclamation_plans::plan(tx, &decision.plan)? else {
            // A candidate handed to a new writer can precede its plan record.
            pending.push(crate::core::storage::anchor_locks::PendingFence {
                candidate: identity,
                previous: candidate.previous_anchor,
                plan: decision.plan,
                pages: Vec::new(),
            });
            continue;
        };
        match reclamation_pages::verify(
            inner.vault_id,
            &|epoch| page_key(inner, epoch),
            &stored.plan,
            &mut |name| super::bootstrap::read(path, *name),
        ) {
            Ok(verified) => {
                packs.extend(verified.pack_ids().map(ObjectName::pack_slot));
            }
            Err(Error::NotFound(_)) => {
                pending.push(crate::core::storage::anchor_locks::PendingFence {
                    candidate: identity,
                    previous: candidate.previous_anchor,
                    plan: decision.plan,
                    pages: plan_roots(&stored.plan),
                })
            }
            Err(error) => return Err(error),
        }
    }
    Ok(Fences {
        packs: packs.into_iter().collect(),
        pending,
    })
}

/// The survivors of every plan a candidate lists as accepted, with the store
/// each plan reclaims. A plan whose record or pages are not held is
/// `Error::NotFound`.
pub(in crate::core) fn accepted_survivors(
    inner: &VaultInner,
    path: &std::path::Path,
    tx: &impl TxRead,
    candidate: &AnchorCandidate,
) -> Result<Vec<(StoreId, reclamation_pages::Survivor)>> {
    let mut survivors = Vec::new();
    for decision in candidate.plans.iter().filter(|decision| decision.accepted) {
        let stored = reclamation_plans::plan(tx, &decision.plan)?
            .ok_or_else(|| Error::NotFound("Accepted plan record is not held".into()))?;
        let verified = reclamation_pages::verify(
            inner.vault_id,
            &|epoch| page_key(inner, epoch),
            &stored.plan,
            &mut |name| super::bootstrap::read(path, *name),
        )?;
        survivors.extend(
            verified
                .repacked
                .into_iter()
                .flat_map(|entry| entry.units)
                .map(|survivor| (stored.plan.store, survivor)),
        );
    }
    Ok(survivors)
}

/// The packs of the plans a candidate lists as accepted, by name.
///
/// `Error::NotFound` means a page is not held. A signer holds the pages of
/// every plan it accepted, so it cannot meet that case after giving a verdict.
pub(super) fn fenced_packs(
    inner: &VaultInner,
    path: &std::path::Path,
    tx: &impl TxRead,
    candidate: &AnchorCandidate,
) -> Result<Vec<ObjectName>> {
    let held = fences(inner, path, tx, candidate)?;
    if !held.pending.is_empty() {
        return Err(Error::NotFound("Plan page is unavailable".into()));
    }
    Ok(held.packs)
}

/// What is reachable from some plan pages through the pages this device holds.
#[derive(Default)]
struct PageWalk {
    /// Every page reached, held or not.
    names: BTreeSet<ObjectName>,
    /// The pages reached and not held.
    wanted: Vec<ObjectName>,
    /// A page was reached whose index key this device lacks.
    locked: bool,
    /// Something was reached that is neither a plan page nor a valid branch.
    foreign: bool,
}

impl PageWalk {
    fn complete(&self) -> bool {
        self.wanted.is_empty() && !self.locked
    }
}

fn walk_pages(
    inner: &VaultInner,
    path: &std::path::Path,
    roots: Vec<ObjectName>,
) -> Result<PageWalk> {
    use crate::core::format::page_frame::{self, PageKind};
    use crate::core::index::finality::retained_state::decode_page_list_branch;
    let mut walk = PageWalk::default();
    let mut pending = roots;
    while let Some(name) = pending.pop() {
        if !walk.names.insert(name) {
            continue;
        }
        let Some(bytes) = super::bootstrap::read(path, name)? else {
            walk.wanted.push(name);
            continue;
        };
        let header = match page_frame::peek_header(&bytes) {
            Ok(header) => header,
            Err(error @ Error::Unsupported(_)) => return Err(error),
            Err(_) => {
                walk.foreign = true;
                continue;
            }
        };
        let Some(key) = page_key(inner, header.key_epoch) else {
            walk.locked = true;
            continue;
        };
        let opened = page_frame::open_kind(inner.vault_id, header.kind, &bytes, &key);
        match (header.kind, opened) {
            (
                PageKind::DeadPacks | PageKind::RepackedPacks | PageKind::SupersededObjects,
                Ok(_),
            ) => {}
            (PageKind::PageListBranch, Ok(opened)) => {
                match decode_page_list_branch(&opened.plaintext) {
                    Ok((_, children)) => pending.extend(children),
                    Err(_) => walk.foreign = true,
                }
            }
            _ => walk.foreign = true,
        }
    }
    walk.wanted.sort();
    Ok(walk)
}

/// Pages not held, among those reachable from `roots` through held pages.
pub(in crate::core) fn pages_wanted(
    inner: &VaultInner,
    path: &std::path::Path,
    roots: Vec<ObjectName>,
) -> Result<Vec<ObjectName>> {
    Ok(walk_pages(inner, path, roots)?.wanted)
}

/// The upgrade guardrail item of `FORMAT.md §10` that a store lacks, and why.
#[cfg(feature = "sync")]
#[derive(Debug)]
pub(crate) struct UpgradeGuardrailGap {
    pub(crate) item: &'static str,
    pub(crate) detail: String,
}

/// The archive pages of a verified sealing manifest, and the epochs that open them.
#[cfg(feature = "sync")]
#[derive(Default)]
pub(crate) struct UpgradeSeal {
    pub(crate) pages: BTreeSet<ObjectName>,
    epochs: BTreeSet<KeyEpoch>,
}

#[cfg(feature = "sync")]
impl Vault {
    /// Whether `bytes` is a manifest that seals `anchor`: its base is the anchor and
    /// its cut is exactly the cut of the anchor (`FORMAT.md §6.5`).
    pub(crate) fn seals_upgrade(
        &self,
        anchor: &AnchorCandidate,
        name: ObjectName,
        bytes: &[u8],
    ) -> Result<bool> {
        let inner = self.lock_inner()?;
        let claim = match super::manifest::inspect(&inner, name, bytes, Default::default()) {
            Ok(Some(claim)) => claim.manifest,
            // Not a readable manifest of this vault, so not the sealing one.
            Ok(None) | Err(Error::Corrupted(_) | Error::Unsupported(_)) => return Ok(false),
            Err(error) => return Err(error),
        };
        Ok(claim.base_anchor == anchor.hash()? && claim.frontier == anchor.frontier)
    }

    /// Read both archives of a sealing manifest through `fetch` and verify the whole
    /// anchor chain they carry, votes included.
    pub(crate) fn verify_upgrade_seal(
        &self,
        name: ObjectName,
        bytes: &[u8],
        fetch: &mut dyn FnMut(ObjectName) -> Result<Option<Vec<u8>>>,
    ) -> std::result::Result<UpgradeSeal, UpgradeGuardrailGap> {
        use crate::core::index::finality::retained_state::{
            ArchiveKind, visit_archive_pages_with_keys,
        };
        let gap = |item| {
            move |error: Error| UpgradeGuardrailGap {
                item,
                detail: error.to_string(),
            }
        };
        let mut seal = UpgradeSeal::default();
        let mut recorded = |page| {
            let bytes = fetch(page)?;
            if let Some(bytes) = &bytes {
                let header = crate::core::format::page_frame::peek_header(bytes)?;
                seal.epochs.insert(header.key_epoch);
                seal.pages.insert(page);
            }
            Ok(bytes)
        };
        let mut epochs = BTreeSet::new();
        {
            let inner = self.lock_inner().map_err(gap("sealing_manifest"))?;
            let claim = super::manifest::inspect(&inner, name, bytes, Default::default())
                .and_then(|claim| claim.ok_or(Error::ContentUnavailable))
                .map_err(gap("sealing_manifest"))?;
            epochs.insert(claim.key_epoch);
            visit_archive_pages_with_keys(
                inner.vault_id,
                Some(claim.key_epoch),
                &|epoch| page_key(&inner, epoch),
                ArchiveKind::Authority,
                &claim.manifest.authority_archive_pages,
                &mut recorded,
                |segment| {
                    epochs.insert(crate::core::index::segment::verify_signature(segment)?.epoch);
                    Ok(())
                },
            )
            .map_err(gap("authority_archive"))?;
        }
        self.verify_store_archive_only_chain(name, bytes, &mut recorded)
            .and_then(|chain| chain.ok_or(Error::ContentUnavailable))
            .map_err(gap("anchor_archive"))?;
        seal.epochs.extend(epochs);
        Ok(seal)
    }

    /// The recovery object last observed on `store` that covers every epoch of `seal`
    /// and the genesis epoch.
    pub(crate) fn upgrade_seal_recovery_object(
        &self,
        store: StoreId,
        seal: &UpgradeSeal,
    ) -> Result<Option<ObjectName>> {
        let inner = self.lock_inner()?;
        let mut required = seal.epochs.clone();
        required.insert(inner.genesis_key_epoch);
        Ok(inner
            .recovery_reclamation_observations
            .get(&store)
            .and_then(|observed| {
                covering_recovery_envelope(&inner, &inner.membership, observed, &required)
            }))
    }
}

impl Vault {
    /// Whether the candidate lists a plan that needs checkpoint replacement evidence.
    pub fn finality_plans_need_checkpoint_objects(
        &self,
        candidate: &AnchorCandidate,
    ) -> Result<bool> {
        let (checkpoint, recovery) = self.finality_plan_replacement_evidence(candidate, None)?;
        Ok(checkpoint || recovery)
    }

    /// Store-specific evidence needed by the candidate's supersession plans.
    pub(crate) fn finality_plan_replacement_evidence(
        &self,
        candidate: &AnchorCandidate,
        store: Option<StoreId>,
    ) -> Result<(bool, bool)> {
        let inner = self.lock_inner()?;
        let tx = inner.db.read()?;
        let (mut checkpoint, mut recovery) = (false, false);
        for decision in &candidate.plans {
            let Some(stored) = reclamation_plans::plan(&tx, &decision.plan)? else {
                continue;
            };
            for name in held_superseded(&inner, &self.path, &stored.plan)? {
                if matches!(name, ObjectName::Recovery { .. }) {
                    recovery |= store.is_none_or(|store| stored.plan.store == store);
                } else {
                    checkpoint = true;
                }
            }
        }
        Ok((checkpoint, recovery))
    }

    /// As `finality_plan_replacement_evidence`, for the plans against the head anchor.
    #[cfg(feature = "sync")]
    pub(crate) fn head_plan_replacement_evidence(&self, store: StoreId) -> Result<(bool, bool)> {
        let inner = self.lock_inner()?;
        let tx = inner.db.read()?;
        let (mut checkpoint, mut recovery) = (false, false);
        let Some(head) = crate::core::storage::anchor_archive::head_header(&tx)? else {
            return Ok((checkpoint, recovery));
        };
        for (_, stored) in reclamation_plans::all_plans(&tx)? {
            if stored.plan.previous_anchor != head.hash {
                continue;
            }
            for name in held_superseded(&inner, &self.path, &stored.plan)? {
                if matches!(name, ObjectName::Recovery { .. }) {
                    recovery |= stored.plan.store == store;
                } else {
                    checkpoint = true;
                }
            }
        }
        Ok((checkpoint, recovery))
    }

    /// Page objects this device does not hold of the candidate's plans, and of the plan
    /// pages those plans delete.
    ///
    /// Only pages reachable through held pages are named, so a caller fetches
    /// what is named, caches it, and asks again.
    pub fn finality_plan_pages_wanted(&self, candidate: &[u8]) -> Result<Vec<ObjectName>> {
        let inner = self.lock_inner()?;
        let tx = inner.db.read()?;
        let candidate = crate::core::storage::anchor_archive::resolve_candidate(
            &tx,
            &crate::core::index::finality::SignedCandidate::from_canonical_bytes(candidate)?,
        )?;
        let mut plans = Vec::new();
        for decision in &candidate.plans {
            plans.extend(reclamation_plans::plan(&tx, &decision.plan)?.map(|stored| stored.plan));
        }
        let mut roots: Vec<_> = plans
            .iter()
            .filter(|plan| plan.previous_anchor == candidate.previous_anchor)
            .flat_map(plan_roots)
            .collect();
        let previous = candidate.height.saturating_sub(1);
        if let Some(row) = crate::core::storage::anchor_archive::at_height(&tx, previous)?
            && row.proof.candidate.hash()? == candidate.previous_anchor
        {
            let previous = &row.proof.candidate;
            roots.extend(superseded_page_roots(
                &inner, &self.path, &tx, previous, &plans,
            )?);
        }
        pages_wanted(&inner, &self.path, roots)
    }

    /// Page objects this device does not hold of the plans it must be able to
    /// read: accepted plans of admitted anchors, and plans against the head
    /// anchor that a coming candidate will list, with the plan pages they delete.
    pub fn plan_pages_wanted(&self) -> Result<Vec<ObjectName>> {
        let inner = self.lock_inner()?;
        let tx = inner.db.read()?;
        let mut roots = reclamation_plans::all_anchor_plans(&tx)?
            .into_iter()
            .filter(|(_, row)| row.accepted)
            .flat_map(|(_, row)| row_roots(&row))
            .collect::<Vec<_>>();
        let head = crate::core::storage::anchor_archive::head(&tx)?.map(|row| row.proof.candidate);
        let anchor = head
            .as_ref()
            .map(AnchorCandidate::hash)
            .transpose()?
            .unwrap_or(inner.trust_anchor.genesis_hash);
        for fence in crate::core::storage::anchor_locks::pending_fences(&tx)? {
            // The plan record may have arrived after the fence was marked.
            if !fence.pages.is_empty() {
                roots.extend(fence.pages);
            } else if let Some(stored) = reclamation_plans::plan(&tx, &fence.plan)? {
                roots.extend(plan_roots(&stored.plan));
            }
        }
        let mut plans = reclamation_plans::all_plans(&tx)?;
        roots.extend(
            plans
                .iter()
                .filter(|(_, stored)| stored.plan.previous_anchor == anchor)
                .flat_map(|(_, stored)| plan_roots(&stored.plan)),
        );
        if let Some(head) = head {
            // The next candidate lists plans past this cut, whatever anchor they name.
            plans.retain(|(_, stored)| past_cut(&head, stored));
            let plans: Vec<_> = plans.into_iter().map(|(_, stored)| stored.plan).collect();
            roots.extend(superseded_page_roots(
                &inner, &self.path, &tx, &head, &plans,
            )?);
        }
        pages_wanted(&inner, &self.path, roots)
    }

    /// Keep a fetched plan page after checking that it is the named object.
    pub fn cache_finality_plan_page(&self, name: ObjectName, bytes: &[u8]) -> Result<()> {
        if !matches!(name, ObjectName::CheckpointData { .. }) {
            return Err(Error::Corrupted(
                "Plan page name is not a page object".into(),
            ));
        }
        super::bootstrap::retain(&self.path, name, bytes)
    }
}
