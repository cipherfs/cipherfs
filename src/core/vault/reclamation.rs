//! Reclamation plans as recorded by admitted anchors.
use super::*;
use crate::core::index::finality::retained_state::PageList;
use crate::core::index::finality::{ReclamationPlan, reclamation_pages};
use crate::core::index::retirement_finalization::{published_in_cut, unit_retention_at_anchor};
use crate::core::index::{KeyEpoch, PackId, VersionId};
use crate::core::storage::pack_usage;
pub use crate::core::storage::reclaim_tasks::ReclaimPhase;
use crate::core::{StoreId, index::ObjectName};
use std::collections::{BTreeMap, BTreeSet};

fn plan_root_pages(
    dead_packs: &PageList,
    repacked_packs: &PageList,
    superseded_objects: &PageList,
) -> Vec<ObjectName> {
    dead_packs
        .top
        .into_iter()
        .chain(repacked_packs.top)
        .chain(superseded_objects.top)
        .collect()
}

/// Reclaimable share of a store's pack bytes that makes a plan due.
const PLAN_SHARE_PERCENT: u64 = 5;
/// Reclaimable bytes that make a plan due at any store size.
const PLAN_BYTES: u64 = 1 << 30;
const REPACK_READ_LIMIT_BYTES: u64 = 64 * 1024 * 1024;
/// Survivor bytes one plan may repack. Every survivor is read back by a
/// voter before the plan is admitted, so this bounds that verification.
const PLAN_SURVIVOR_LIMIT_BYTES: u64 = 4 << 30;

/// One reclamation plan with the verdict an admitted anchor gave it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnchorPlan {
    /// Identity of the plan record.
    pub plan: [u8; 32],
    /// Store the plan applies to.
    pub store: StoreId,
    /// Whether the anchor accepted the plan.
    pub accepted: bool,
    /// Dead-pack `PageList` (`PageKind = 64`).
    pub dead_packs: PageList,
    /// Repacked-pack `PageList` (`PageKind = 65`).
    pub repacked_packs: PageList,
    /// Superseded-objects `PageList` (`PageKind = 66`).
    pub superseded_objects: PageList,
    /// Number of names in the pages.
    pub delete_count: u64,
    /// Sum of the lengths of those names.
    pub delete_bytes: u64,
    /// The planner's clock at planning.
    pub not_before_epoch_ms: u64,
}

impl AnchorPlan {
    /// Top-level `k/` pages named by this plan's three `PageList`s.
    pub fn root_pages(&self) -> Vec<ObjectName> {
        plan_root_pages(
            &self.dead_packs,
            &self.repacked_packs,
            &self.superseded_objects,
        )
    }
}

/// A fence this device cannot install yet because it lacks a page of the plan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingFence {
    /// Identity of the accepted plan.
    pub plan: [u8; 32],
    /// The page it waits for: the first one not held, or the first root. `None`
    /// while the plan record itself has not been applied here.
    pub page: Option<ObjectName>,
}

impl Vault {
    /// Fences waiting for plan pages. While any exists this device publishes
    /// no version.
    pub fn pending_reclamation_fences(&self) -> Result<Vec<PendingFence>> {
        let inner = self.lock_inner()?;
        let pending = crate::core::storage::anchor_locks::pending_fences(&inner.db.read()?)?;
        pending
            .into_iter()
            .map(|fence| {
                let stored =
                    crate::core::storage::reclamation_plans::plan(&inner.db.read()?, &fence.plan)?;
                let roots = if !fence.pages.is_empty() {
                    fence.pages
                } else {
                    stored
                        .map(|stored| {
                            plan_root_pages(
                                &stored.plan.dead_packs,
                                &stored.plan.repacked_packs,
                                &stored.plan.superseded_objects,
                            )
                        })
                        .unwrap_or_default()
                };
                let page = if roots.is_empty() {
                    None
                } else {
                    let first = roots[0];
                    let wanted = super::checkpoint_publication::finality_plans::pages_wanted(
                        &inner, &self.path, roots,
                    )?;
                    Some(wanted.first().copied().unwrap_or(first))
                };
                Ok(PendingFence {
                    plan: fence.plan,
                    page,
                })
            })
            .collect()
    }

    /// Install the fences whose pages are now held; the number still pending.
    pub fn resolve_pending_reclamation_fences(&self) -> Result<usize> {
        let inner = self.lock_inner()?;
        use crate::core::storage::{anchor_archive, anchor_events, anchor_locks};

        let mut groups = BTreeMap::<[u8; 32], Vec<_>>::new();
        for fence in anchor_locks::pending_fences(&inner.db.read()?)? {
            groups.entry(fence.candidate).or_default().push(fence);
        }
        let mut remaining = 0;
        for (identity, pending) in groups {
            let tx = inner.db.read()?;
            let candidate = if let Some(event) = anchor_events::any_candidate(&tx, identity)? {
                let IndexRecord::AnchorCandidate(candidate) = event.record else {
                    return Err(Error::Corrupted(
                        "Pending fence has a non-candidate carrier".into(),
                    ));
                };
                match anchor_archive::resolve_candidate(&tx, &candidate) {
                    Ok(candidate) => candidate,
                    Err(Error::Corrupted(reason))
                        if reason == "Anchor predecessor is outside the chain" =>
                    {
                        remaining += pending.len();
                        continue;
                    }
                    Err(error) => return Err(error),
                }
            } else {
                match anchor_archive::candidate_for_identity(&tx, identity) {
                    Ok(candidate) => candidate,
                    Err(Error::Corrupted(reason))
                        if reason == "Checkpoint anchor chain is missing"
                            || reason
                                == "Retained checkpoint anchor is outside the admitted chain" =>
                    {
                        remaining += pending.len();
                        continue;
                    }
                    Err(error) => return Err(error),
                }
            };
            let held = super::checkpoint_publication::finality_plans::fences(
                &inner, &self.path, &tx, &candidate,
            )?;
            drop(tx);
            if !held.pending.is_empty() {
                remaining += pending.len();
                continue;
            }
            let tx = inner.db.write()?;
            anchor_locks::put_fences(&tx, identity, &held.packs)?;
            for fence in pending {
                anchor_locks::resolve_pending(&tx, &fence, &[])?;
            }
            // Admission recomputed the files before these packs were released.
            let changed = crate::core::index::apply::refresh_released(&tx, &held.packs)?;
            let discarded = inner.stage_shadowed_local(&tx, &changed)?;
            tx.commit()?;
            inner.finish_shadowed_local(&discarded);
        }
        Ok(remaining)
    }

    /// Plans listed by an admitted anchor, ordered by plan identity.
    pub fn reclamation_plans(&self, anchor: &[u8; 32]) -> Result<Vec<AnchorPlan>> {
        let inner = self.lock_inner()?;
        Ok(
            crate::core::storage::reclamation_plans::anchor_plans(&inner.db.read()?, anchor)?
                .into_iter()
                .map(|row| AnchorPlan {
                    plan: row.plan,
                    store: row.store,
                    accepted: row.accepted,
                    dead_packs: row.dead_packs,
                    repacked_packs: row.repacked_packs,
                    superseded_objects: row.superseded_objects,
                    delete_count: row.delete_count,
                    delete_bytes: row.delete_bytes,
                    not_before_epoch_ms: row.not_before_epoch_ms,
                })
                .collect(),
        )
    }

    /// Exact names a plan lists, read from its verified pages, in page order.
    ///
    /// The pages come from this device's copies, which the synchronization
    /// round keeps for every plan it has to read; `Error::NotFound` means a
    /// page is not held yet.
    pub fn reclamation_plan_names(&self, plan: &[u8; 32]) -> Result<Vec<ObjectName>> {
        Ok(self
            .reclamation_plan_targets(plan)?
            .into_iter()
            .map(|(name, _)| name)
            .collect())
    }

    /// Exact deletion targets and the survivor ranges each needs, in page order.
    pub(crate) fn reclamation_plan_targets(
        &self,
        plan: &[u8; 32],
    ) -> Result<Vec<(ObjectName, Vec<super::SurvivorCheck>)>> {
        let inner = self.lock_inner()?;
        let stored = crate::core::storage::reclamation_plans::plan(&inner.db.read()?, plan)?
            .ok_or_else(|| Error::NotFound("The reclamation plan is not known".into()))?;
        let verified = reclamation_pages::verify(
            inner.vault_id,
            &|epoch| index_key(&inner, epoch),
            &stored.plan,
            &mut |name| super::checkpoint_publication::bootstrap::read(&self.path, *name),
        )?;
        if verified.count() != stored.plan.delete_count
            || verified.bytes != stored.plan.delete_bytes
        {
            return Err(Error::Corrupted(
                "Plan pages differ from the counts of the plan".into(),
            ));
        }
        let tx = inner.db.read()?;
        let mut repacked = Vec::with_capacity(verified.repacked.len());
        for entry in verified.repacked {
            let survivors = entry
                .units
                .iter()
                .map(|unit| super::SurvivorCheck::of(&tx, stored.plan.store, unit))
                .collect::<Result<Vec<_>>>()?;
            repacked.push((ObjectName::pack_slot(entry.pack), survivors));
        }
        Ok(verified
            .packs
            .into_iter()
            .map(|pack| (ObjectName::pack_slot(pack), Vec::new()))
            .chain(repacked)
            .chain(
                verified
                    .superseded
                    .into_iter()
                    .map(|name| (name, Vec::new())),
            )
            .collect())
    }

    /// The active anchor's checkpoint objects that must survive store collection.
    #[cfg(feature = "sync")]
    pub(crate) fn anchored_reclamation_survivors(
        &self,
    ) -> Result<([u8; 32], BTreeSet<ObjectName>)> {
        let inner = self.lock_inner()?;
        let tx = inner.db.read()?;
        let head = crate::core::storage::anchor_archive::head(&tx)?
            .ok_or_else(|| Error::not_found("Reclamation requires an admitted anchor"))?;
        let candidate = head.proof.candidate;
        let objects = super::checkpoint_publication::finality_plans::anchored_checkpoint_objects(
            &inner, &self.path, &candidate,
        )?;
        Ok((candidate.hash()?, objects))
    }

    /// Keep the verified head stable during one exact checkpoint-object delete.
    #[cfg(feature = "sync")]
    pub(crate) fn reclaim_at_anchor<T>(
        &self,
        expected: [u8; 32],
        delete: impl FnOnce() -> T,
    ) -> Result<T> {
        let inner = self.lock_inner()?;
        let tx = inner.db.read()?;
        if crate::core::storage::anchor_archive::head_header(&tx)?
            .is_none_or(|head| head.hash != expected)
        {
            return Err(Error::Locked(
                "Anchor changed before checkpoint reclamation".into(),
            ));
        }
        Ok(delete())
    }

    /// The accepted plans of the head anchor, for status output.
    ///
    /// Nothing is deleted under them yet.
    pub fn head_reclamation_plans(&self) -> Result<Vec<AnchorPlan>> {
        let Some(head) = self.finality_head()? else {
            return Ok(Vec::new());
        };
        Ok(self
            .reclamation_plans(&head.hash()?)?
            .into_iter()
            .filter(|plan| plan.accepted)
            .collect())
    }
}

/// A plan of dead and repacked packs, built and not yet published.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlannedReclamation {
    /// The head anchor the plan is built against.
    pub previous_anchor: [u8; 32],
    /// The store whose packs the plan lists.
    pub store: StoreId,
    /// Sealed pages in upload order; they must reach the store before the plan is published.
    pub pages: Vec<(ObjectName, Vec<u8>)>,
    /// Dead-pack `PageList` (`PageKind = 64`).
    pub dead_packs: PageList,
    /// Repacked-pack `PageList` (`PageKind = 65`).
    pub repacked_packs: PageList,
    /// Superseded-objects `PageList` (`PageKind = 66`).
    pub superseded_objects: PageList,
    /// Number of packs listed.
    pub pack_count: u64,
    /// Sum of the lengths of those packs.
    pub pack_bytes: u64,
}

/// Work needed before a reclamation plan can be published.
pub enum ReclamationDraft {
    /// Read the given ranges into the ordinary pack producer.
    Prepare(Vec<crate::core::index::PackLocator>),
    /// Confirm the survivors in the store before publishing these pages.
    Ready {
        /// The plan to publish.
        plan: PlannedReclamation,
        /// Every survivor the plan requires.
        survivors: BTreeSet<ObjectName>,
        /// Number of the plan's packs that keep live units in survivors.
        repacked_packs: u64,
    },
}

/// A plan or preparation together with file placement requirements for its objects.
pub struct StoreReclamationDraft {
    /// Work needed for this store at the current admitted head.
    pub draft: ReclamationDraft,
    /// Source files in a preparation or survivor files in a ready plan.
    pub files: BTreeMap<ObjectName, BTreeSet<FileId>>,
}

fn index_key(inner: &VaultInner, epoch: KeyEpoch) -> Option<[u8; 32]> {
    inner.index_keys.get(&epoch).map(|key| {
        let key: &[u8; 32] = key;
        *key
    })
}

/// Packs this device knows to be in the store.
pub(in crate::core::vault) fn store_packs(
    tx: &impl TxRead,
    store: &StoreId,
) -> Result<Vec<PackId>> {
    let end = crate::core::helpers::prefix_end(&store.0);
    tx.range_raw(Table::StorePacks, &store.0, Some(&end), usize::MAX)?
        .into_iter()
        .map(|(key, sealed)| {
            let intern = u64::from_be_bytes(crate::core::helpers::try_bytes_into(
                key.get(16..)
                    .ok_or_else(|| Error::Corrupted("Invalid store pack key".into()))?,
            )?);
            let length = tx.open_sealed::<u64>(Table::StorePacks, &key, &sealed)?;
            let pack = crate::core::storage::pack_slots::identity(tx, intern)?;
            if pack.length_bytes() != length {
                return Err(Error::Corrupted("Store pack length differs".into()));
            }
            Ok(pack)
        })
        .collect()
}

/// Packs in the order a plan takes them: the largest dead share first, then
/// by identity.
fn by_dead_share(
    rows: BTreeMap<PackId, pack_usage::Pack>,
) -> impl Iterator<Item = (PackId, pack_usage::Pack)> {
    let mut rows: Vec<_> = rows.into_iter().collect();
    // live_a / total_a < live_b / total_b, compared without division.
    rows.sort_by(|(a_pack, a), (b_pack, b)| {
        (u128::from(a.live_bytes) * u128::from(b.total_bytes))
            .cmp(&(u128::from(b.live_bytes) * u128::from(a.total_bytes)))
            .then(a_pack.cmp(b_pack))
    });
    rows.into_iter()
}

/// Whether a pack with `next` survivor bytes still fits a plan that already
/// repacks `used`.
fn fits_survivor_limit(used: u64, next: u64) -> bool {
    next <= PLAN_SURVIVOR_LIMIT_BYTES.saturating_sub(used)
}

/// The ciphertext length of each candidate survivor, from the location it was
/// chosen from: a unit appears at most once in a pack.
type SurvivorLengths = BTreeMap<(PackId, [u8; 32]), u64>;

fn survivor_range_bytes(entries: &[reclamation_pages::Survivor], lengths: &SurvivorLengths) -> u64 {
    entries.iter().fold(0u64, |sum, entry| {
        sum.saturating_add(
            lengths
                .get(&(entry.pack, entry.hash))
                .copied()
                .unwrap_or(u64::MAX),
        )
    })
}

/// Keep complete short-pack merges and charge what the final locators name.
fn retain_repacked_within_budget(
    repacked: &mut Vec<reclamation_pages::RepackedPack>,
    short_sources: &BTreeSet<PackId>,
    files: &BTreeMap<PackId, FileId>,
    lengths: &SurvivorLengths,
) {
    let mut merge_bytes = BTreeMap::<FileId, u64>::new();
    for entry in repacked
        .iter()
        .filter(|entry| short_sources.contains(&entry.pack))
    {
        let bytes = merge_bytes.entry(files[&entry.pack]).or_default();
        *bytes = bytes.saturating_add(survivor_range_bytes(&entry.units, lengths));
    }
    let mut merge_included = BTreeMap::new();
    let mut used = 0u64;
    let mut reserve = |bytes| {
        if !fits_survivor_limit(used, bytes) {
            return false;
        }
        used += bytes;
        true
    };
    repacked.retain(|entry| {
        if !short_sources.contains(&entry.pack) {
            return reserve(survivor_range_bytes(&entry.units, lengths));
        }
        let file = files[&entry.pack];
        *merge_included
            .entry(file)
            .or_insert_with(|| reserve(merge_bytes[&file]))
    });
}

fn meets_plan_threshold(summary: &pack_usage::Summary) -> bool {
    let dead = summary.reclaimable_bytes;
    dead != 0
        && (dead >= PLAN_BYTES
            || dead.saturating_mul(100) >= summary.pack_bytes.saturating_mul(PLAN_SHARE_PERCENT))
}

struct UsageSnapshot {
    summary: pack_usage::Summary,
    rows: BTreeMap<PackId, pack_usage::Pack>,
    short_rows: BTreeMap<PackId, pack_usage::ShortPack>,
    covered_versions: BTreeSet<VersionId>,
}

fn derive_pack_usage(
    tx: &impl TxRead,
    candidate: &crate::core::index::finality::AnchorCandidate,
    known: &[PackId],
    catalogues: &[crate::core::index::PackLocator],
    listed: &BTreeSet<PackId>,
    planned: bool,
    archive: crate::core::index::retirement_finalization::ArchivedOriginal<'_>,
) -> Result<UsageSnapshot> {
    let eligible: BTreeSet<_> = published_in_cut(tx, candidate, known)?
        .into_iter()
        .collect();
    let (versions, retained) = unit_retention_at_anchor(
        tx,
        &candidate.frontier,
        candidate.finalized_epoch_ms,
        candidate.previous_anchor,
        Some(archive),
    )?;
    let live: BTreeSet<_> = retained
        .iter()
        .filter_map(|id| versions.get(id))
        .flat_map(|(_, units)| units)
        .copied()
        .collect();
    let mut summary = pack_usage::Summary {
        anchor: candidate.hash()?,
        pack_bytes: eligible.iter().map(|pack| pack.length_bytes()).sum(),
        reclaimable_bytes: 0,
        planned,
    };
    let mut rows = BTreeMap::new();
    let mut short_rows = BTreeMap::new();
    let mut short_units = BTreeSet::new();
    let mut candidate_dead_units = BTreeSet::new();
    let mut seen_catalogues = BTreeSet::new();
    for locator in catalogues {
        let pack = locator.pack.pack_id().ok_or(Error::Aborted)?;
        if !eligible.contains(&pack) {
            continue;
        }
        seen_catalogues.insert(pack);
        // A live unit under a scheme this build does not open cannot be
        // verified as a survivor, so its pack is never planned here.
        if locator.groups.iter().any(|group| {
            !group.scheme.is_opened() && group.units.iter().any(|(hash, _, _)| live.contains(hash))
        }) {
            continue;
        }
        let mut live_units = locator
            .unit_ranges()
            .filter(|(hash, _, _)| live.contains(hash))
            .collect::<Vec<_>>();
        let total_bytes = pack.length_bytes();
        let live_bytes = live_units.iter().map(|(_, _, length)| length).sum::<u64>();
        if live_units.len() == locator.units().len() {
            if total_bytes < super::remote_packs::MIN_PACK_BYTES
                && !live_units.is_empty()
                && !listed.contains(&pack)
                && reclamation_pages::repacked_entry_fits(live_units.len())
            {
                short_units.extend(live_units.iter().map(|unit| unit.0));
                short_rows.insert(
                    pack,
                    pack_usage::Pack {
                        total_bytes,
                        live_bytes,
                        live_units,
                        dead_units: Vec::new(),
                    },
                );
            }
            continue;
        }
        let repackable = live_bytes.saturating_mul(2) < total_bytes
            && reclamation_pages::repacked_entry_fits(live_units.len());
        if !listed.contains(&pack) && (live_units.is_empty() || repackable) {
            summary.reclaimable_bytes += total_bytes - live_bytes;
        }
        let dead_units = if live_units.is_empty() || repackable {
            let dead: Vec<_> = locator
                .unit_ranges()
                .map(|(hash, _, _)| hash)
                .filter(|hash| !live.contains(hash))
                .collect();
            candidate_dead_units.extend(dead.iter().copied());
            dead
        } else {
            live_units.clear();
            Vec::new()
        };
        rows.insert(
            pack,
            pack_usage::Pack {
                total_bytes,
                live_bytes,
                live_units,
                dead_units,
            },
        );
    }
    // Lagging-store cleanup: packs already in `compacted_packs_pages` whose
    // `PackLocator` was omitted from the latest checkpoint still have zero live
    // units vault-wide and can be listed directly in `dead_packs` (`FORMAT.md §7.6`).
    let anchor = summary.anchor;
    for &pack in &eligible {
        if seen_catalogues.contains(&pack) {
            continue;
        }
        if crate::core::storage::anchor_archive::compacted_pack(tx, anchor, pack)?
            || crate::core::storage::anchor_archive::compacted_pack(
                tx,
                candidate.previous_anchor,
                pack,
            )?
        {
            let total_bytes = pack.length_bytes();
            if !listed.contains(&pack) {
                summary.reclaimable_bytes += total_bytes;
            }
            rows.insert(
                pack,
                pack_usage::Pack {
                    total_bytes,
                    live_bytes: 0,
                    live_units: Vec::new(),
                    dead_units: Vec::new(),
                },
            );
        }
    }
    let mut unit_files = BTreeMap::<_, Option<FileId>>::new();
    for version in retained {
        let Some((file, units)) = versions.get(&version) else {
            continue;
        };
        let file = *file;
        let units = units.iter().filter(|hash| short_units.contains(*hash));
        let mut units = units.peekable();
        if units.peek().is_none() {
            continue;
        }
        for hash in units {
            unit_files
                .entry(*hash)
                .and_modify(|owner| {
                    if *owner != Some(file) {
                        *owner = None;
                    }
                })
                .or_insert(Some(file));
        }
    }
    let short_candidates = short_rows
        .into_iter()
        .filter_map(|(pack, usage)| {
            let file = *unit_files.get(&usage.live_units.first()?.0)?.as_ref()?;
            usage
                .live_units
                .iter()
                .all(|(hash, _, _)| unit_files.get(hash) == Some(&Some(file)))
                .then_some((pack, pack_usage::ShortPack { file, usage }))
        })
        .collect();
    let short_rows = mergeable_short_groups(short_candidates)
        .into_iter()
        .flatten()
        .collect();
    let covered_versions = versions
        .into_iter()
        .filter(|(_, (_, units))| units.iter().any(|hash| candidate_dead_units.contains(hash)))
        .map(|(version, _)| version)
        .collect();
    Ok(UsageSnapshot {
        summary,
        rows,
        short_rows,
        covered_versions,
    })
}

fn mergeable_short_groups(
    short_rows: BTreeMap<PackId, pack_usage::ShortPack>,
) -> Vec<Vec<(PackId, pack_usage::ShortPack)>> {
    let mut by_file = BTreeMap::<FileId, Vec<_>>::new();
    for (pack, row) in short_rows {
        by_file.entry(row.file).or_default().push((pack, row));
    }
    by_file
        .into_values()
        .filter(|packs| can_merge_short_group(packs))
        .collect()
}

fn can_merge_short_group(packs: &[(PackId, pack_usage::ShortPack)]) -> bool {
    if packs.len() < 2 {
        return false;
    }
    let mut seen = BTreeSet::new();
    let mut bytes = 0;
    for (hash, _, length) in packs.iter().flat_map(|(_, row)| &row.usage.live_units) {
        if seen.insert(*hash) {
            bytes += length;
            if bytes >= super::remote_packs::MIN_PACK_BYTES {
                return true;
            }
        }
    }
    false
}

/// Reuse a complete set only when it uses fewer packs than the source group.
fn select_short_survivors(
    units: &BTreeSet<[u8; 32]>,
    source_count: usize,
    mut candidates: BTreeMap<PackId, Vec<reclamation_pages::Survivor>>,
) -> Option<Vec<reclamation_pages::Survivor>> {
    let mut missing = units.clone();
    let mut selected = Vec::new();
    for _ in 1..source_count {
        let (coverage, std::cmp::Reverse(pack)) = candidates
            .iter()
            .map(|(&pack, units)| {
                let coverage = units
                    .iter()
                    .filter(|unit| missing.contains(&unit.hash))
                    .count();
                (coverage, std::cmp::Reverse(pack))
            })
            .max()?;
        if coverage == 0 {
            break;
        }
        selected.extend(
            candidates
                .remove(&pack)?
                .into_iter()
                .filter(|unit| missing.remove(&unit.hash)),
        );
        if missing.is_empty() {
            return Some(selected);
        }
    }
    None
}

impl Vault {
    /// Compute the next step of a reclamation plan against the current head.
    pub fn plan_reclamation(
        &self,
        store: &StoreId,
        unavailable: &BTreeSet<ObjectName>,
    ) -> Result<Option<ReclamationDraft>> {
        Ok(self
            .plan_store_reclamation(store, unavailable, false)?
            .map(|work| work.draft))
    }

    /// Bind file placement requirements to a single plan or preparation.
    pub fn plan_store_reclamation(
        &self,
        store: &StoreId,
        unavailable: &BTreeSet<ObjectName>,
        require_file_placement: bool,
    ) -> Result<Option<StoreReclamationDraft>> {
        if self.own_dormant()? {
            return Ok(None);
        }
        let inner = self.lock_inner()?;
        let tx = inner.db.read()?;
        // Until the store holds every pack offered to it, a plan could repack
        // units it has not received and send them twice.
        if super::remote_packs::store_backfill_pending(&tx, store)? {
            return Ok(None);
        }
        let Some(head) = crate::core::storage::anchor_archive::head(&tx)? else {
            return Ok(None);
        };
        let candidate = head.proof.candidate;
        let anchor = candidate.hash()?;
        let mut superseded =
            match super::checkpoint_publication::finality_plans::superseded_checkpoint_objects(
                &inner, &self.path, &tx, &candidate,
            ) {
                Ok(objects) => objects,
                Err(Error::NotFound(_)) => BTreeSet::new(),
                Err(error) => return Err(error),
            };
        if let Ok(reusable) =
            super::checkpoint_publication::finality_plans::reusable_superseded_bitmap_pages(
                &inner, &self.path, &tx, &candidate,
            )
        {
            for name in reusable {
                superseded.remove(&name);
            }
        }
        let recovery =
            super::checkpoint_publication::finality_plans::superseded_recovery_objects_at_anchor(
                &inner, &self.path, &candidate, *store,
            );
        match recovery {
            Ok(names) => superseded.extend(names),
            Err(Error::NotFound(_)) => {}
            Err(error) => return Err(error),
        }
        // The pages of completed plans go too, unless a plan in force still reaches them
        // or another plan has listed them.
        let mut listed = BTreeSet::new();
        let (mut spent, mut in_force) = (BTreeSet::new(), BTreeSet::new());
        let mut deleted = BTreeSet::new();
        let mut unreadable = false;
        for (_, row) in crate::core::storage::reclamation_plans::all_anchor_plans(&tx)? {
            if row.store != *store || !row.accepted {
                continue;
            }
            let stored = crate::core::storage::reclamation_plans::plan(&tx, &row.plan)?
                .ok_or_else(|| Error::Corrupted("An accepted plan was not applied".into()))?;
            let verified = match reclamation_pages::verify(
                inner.vault_id,
                &|epoch| index_key(&inner, epoch),
                &stored.plan,
                &mut |name| super::checkpoint_publication::bootstrap::read(&self.path, *name),
            ) {
                Ok(verified) => verified,
                // The pages of a completed plan may be gone from the store. The packs
                // it deleted have left the store, so naming one again harms nothing.
                // The plan pages it listed are unknown, and a voter waits for a page
                // that is gone, so this plan lists none.
                Err(Error::NotFound(_))
                    if crate::core::storage::reclamation_plans::completions(&tx, &row.plan)?
                        .iter()
                        .any(|stored| {
                            crate::core::storage::reclamation_plans::counts(&row, &stored.completed)
                        }) =>
                {
                    unreadable = true;
                    continue;
                }
                Err(error) => return Err(error),
            };
            listed.extend(verified.pack_ids());
            if super::checkpoint_publication::finality_plans::completed_at(&tx, &row, &candidate)? {
                spent.extend(verified.pages);
            } else {
                in_force.extend(verified.pages);
            }
            deleted.extend(verified.superseded);
        }
        // A plan past this cut is judged beside the one built here.
        for (_, stored) in crate::core::storage::reclamation_plans::all_plans(&tx)? {
            if stored.plan.store != *store
                || !super::checkpoint_publication::finality_plans::past_cut(&candidate, &stored)
            {
                continue;
            }
            match reclamation_pages::verify(
                inner.vault_id,
                &|epoch| index_key(&inner, epoch),
                &stored.plan,
                &mut |name| super::checkpoint_publication::bootstrap::read(&self.path, *name),
            ) {
                Ok(verified) => in_force.extend(verified.pages),
                Err(Error::NotFound(_)) => unreadable = true,
                Err(Error::Corrupted(_)) => {}
                Err(error) => return Err(error),
            }
        }
        if !unreadable {
            superseded.extend(spent.difference(&in_force));
        }
        superseded.retain(|name| !deleted.contains(name));
        let saved_summary =
            pack_usage::summary(&tx, *store)?.filter(|summary| summary.anchor == anchor);
        let saved_shorts = pack_usage::short_available(&tx, *store)?;
        if saved_summary.as_ref().is_some_and(|summary| {
            summary.planned
                || (superseded.is_empty()
                    && saved_shorts == Some(false)
                    && !meets_plan_threshold(summary))
        }) {
            return Ok(None);
        }
        let (rows, shorts) = if let (Some(summary), Some(shorts)) = (&saved_summary, saved_shorts) {
            (
                if meets_plan_threshold(summary) {
                    pack_usage::rows(&tx, *store)?
                } else {
                    BTreeMap::new()
                },
                if shorts {
                    pack_usage::short_rows(&tx, *store)?
                } else {
                    BTreeMap::new()
                },
            )
        } else {
            let own = inner.device_id;
            let planned = crate::core::storage::reclamation_plans::all_plans(&tx)?
                .iter()
                .any(|(_, stored)| {
                    stored.position.author == own
                        && stored.plan.previous_anchor == anchor
                        && stored.plan.store == *store
                });
            let known = store_packs(&tx, store)?;
            let catalogues = super::content_sources::known_pack_locators_at_tx(&tx)?;
            let UsageSnapshot {
                summary,
                rows,
                short_rows,
                covered_versions,
            } = derive_pack_usage(
                &tx,
                &candidate,
                &known,
                &catalogues,
                &listed,
                planned,
                &|reference| inner.archived_original_at(&tx, reference.device, reference.seq),
            )?;
            let write = inner.db.write()?;
            pack_usage::replace(&write, *store, &summary, &rows, &covered_versions)?;
            let short_due = !short_rows.is_empty();
            pack_usage::put_short_snapshot(&write, *store, short_due, &short_rows)?;
            write.discard_audit_dirty();
            write.commit()?;
            let dead_due = meets_plan_threshold(&summary);
            if summary.planned || (!dead_due && !short_due && superseded.is_empty()) {
                return Ok(None);
            }
            (
                if dead_due { rows } else { BTreeMap::new() },
                if short_due {
                    short_rows
                } else {
                    BTreeMap::new()
                },
            )
        };
        // A rebuild commits a new snapshot while the vault lock is held.
        // Read it before checking whether candidate units have new references.
        let tx = inner.db.read()?;
        let mut prepared_packs = BTreeSet::new();
        let mut prepared_units = BTreeSet::new();
        super::remote_packs::visit_prepared_locators(&tx, |locator| {
            prepared_packs.insert(locator.pack);
            prepared_units.extend(locator.units().into_iter().map(|(hash, _, _)| hash));
        })?;
        let fenced = crate::core::storage::anchor_locks::fenced_objects(&tx)?;
        let blocked = |pack| {
            let name = ObjectName::pack_slot(pack);
            listed.contains(&pack) || fenced.contains(&name) || prepared_packs.contains(&name)
        };
        let mut dead = Vec::new();
        let mut chosen = BTreeMap::new();
        let mut chosen_files = BTreeMap::new();
        let mut survivor_bytes = 0u64;
        for (pack, row) in by_dead_share(rows) {
            let name = ObjectName::pack_slot(pack);
            if crate::core::storage::anchor_archive::compacted_pack(&tx, anchor, pack)? {
                if listed.contains(&pack)
                    || prepared_packs.contains(&name)
                    || !super::remote_packs::has_store_confirmation(&tx, store, pack)?
                {
                    continue;
                }
                dead.push(pack);
                continue;
            }
            if row.dead_units.is_empty()
                || blocked(pack)
                || !super::remote_packs::has_store_confirmation(&tx, store, pack)?
                || crate::core::storage::pack_slots::publication(&tx, pack)?
                    .is_none_or(|(_, _, _, active)| !active)
                || crate::core::storage::anchor_locks::is_released(&tx, &name)?
            {
                continue;
            }
            let mut referenced = false;
            for unit in &row.dead_units {
                if crate::core::storage::reference_store::unit_has_uncovered_reference(
                    &tx,
                    unit,
                    |version| {
                        Ok(pack_usage::contains_version(&tx, *store, version)?
                            || crate::core::storage::anchor_archive::compacted_version(
                                &tx, anchor, version,
                            )?)
                    },
                )? {
                    referenced = true;
                    break;
                }
            }
            if referenced {
                continue;
            }
            if row.live_units.is_empty() {
                dead.push(pack);
            } else {
                // Packs come most dead first; the plan stops at the survivor
                // limit.
                if !fits_survivor_limit(survivor_bytes, row.live_bytes) {
                    break;
                }
                if require_file_placement {
                    let mut file = None;
                    let mut shared = false;
                    for (hash, _, _) in &row.live_units {
                        let owner =
                            crate::core::storage::reference_store::unit_single_file(&tx, hash)?;
                        if owner.is_none() || (file.is_some() && file != owner) {
                            shared = true;
                            break;
                        }
                        file = owner;
                    }
                    if shared {
                        continue;
                    }
                    chosen_files.insert(pack, file.ok_or(Error::Aborted)?);
                }
                survivor_bytes += row.live_bytes;
                chosen.insert(pack, row.live_units);
            }
        }
        dead.sort();
        let mut eligible_shorts = BTreeMap::new();
        for (pack, row) in shorts {
            if blocked(pack)
                || !super::remote_packs::has_store_confirmation(&tx, store, pack)?
                || crate::core::storage::pack_slots::publication(&tx, pack)?
                    .is_none_or(|(_, _, _, active)| !active)
                || crate::core::storage::anchor_locks::is_released(
                    &tx,
                    &ObjectName::pack_slot(pack),
                )?
            {
                continue;
            }
            let mut shared = false;
            for (hash, _, _) in &row.usage.live_units {
                if crate::core::storage::reference_store::unit_single_file(&tx, hash)?
                    != Some(row.file)
                {
                    shared = true;
                    break;
                }
            }
            if !shared {
                eligible_shorts.insert(pack, row);
            }
        }
        let mut short_bytes_left = REPACK_READ_LIMIT_BYTES;
        let mut short_sources = BTreeSet::new();
        for group in mergeable_short_groups(eligible_shorts) {
            let mut bytes = 0;
            let mut selected = Vec::new();
            for (pack, row) in group {
                if row.usage.total_bytes > short_bytes_left - bytes
                    || !fits_survivor_limit(survivor_bytes + bytes, row.usage.total_bytes)
                {
                    break;
                }
                bytes += row.usage.total_bytes;
                selected.push((pack, row));
            }
            if !can_merge_short_group(&selected) {
                continue;
            }
            short_bytes_left -= bytes;
            survivor_bytes += bytes;
            for (pack, row) in selected {
                short_sources.insert(pack);
                chosen_files.insert(pack, row.file);
                chosen.insert(pack, row.usage.live_units);
            }
        }
        if dead.is_empty() && chosen.is_empty() && superseded.is_empty() {
            return Ok(None);
        }
        let mut short_groups = BTreeMap::<FileId, (usize, BTreeSet<_>)>::new();
        let mut short_units = BTreeMap::new();
        for pack in &short_sources {
            let file = chosen_files[pack];
            let (count, units) = short_groups.entry(file).or_default();
            *count += 1;
            for &(hash, _, _) in &chosen[pack] {
                units.insert(hash);
                short_units.insert(hash, file);
            }
        }
        let mut short_locations = BTreeMap::<_, BTreeMap<_, Vec<_>>>::new();
        let mut locations = BTreeMap::new();
        let mut survivor_lengths = SurvivorLengths::new();
        let wanted: BTreeSet<_> = chosen
            .values()
            .flatten()
            .map(|(hash, _, _)| *hash)
            .collect();
        for hash in wanted {
            crate::core::storage::unit_index::visit_ranges(&tx, &hash, |intern, value| {
                let pack = crate::core::storage::pack_slots::identity(&tx, intern)?;
                let name = ObjectName::pack_slot(pack);
                if chosen.contains_key(&pack)
                    || (short_units.contains_key(&hash)
                        && pack.length_bytes() < super::remote_packs::MIN_PACK_BYTES)
                    || dead.binary_search(&pack).is_ok()
                    || listed.contains(&pack)
                    || fenced.contains(&name)
                    || unavailable.contains(&name)
                    || crate::core::storage::anchor_locks::is_released(&tx, &name)?
                    || !super::remote_packs::has_store_confirmation(&tx, store, pack)?
                    || crate::core::storage::pack_slots::publication(&tx, pack)?
                        .is_none_or(|(_, _, _, active)| !active)
                {
                    return Ok(());
                }
                if value.pack_length_bytes != pack.length_bytes() {
                    return Err(Error::Corrupted("Pack locator length differs".into()));
                }
                survivor_lengths.insert((pack, hash), value.length_bytes);
                let location = reclamation_pages::Survivor { hash, pack };
                if let Some(&file) = short_units.get(&hash) {
                    short_locations
                        .entry(file)
                        .or_default()
                        .entry(pack)
                        .or_default()
                        .push(location);
                } else {
                    let selected = locations.entry(hash).or_insert_with(|| location.clone());
                    if pack < selected.pack {
                        *selected = location;
                    }
                }
                Ok(())
            })?;
        }
        for (file, (source_count, units)) in short_groups {
            if let Some(candidates) = short_locations.remove(&file)
                && let Some(selected) = select_short_survivors(&units, source_count, candidates)
            {
                locations.extend(selected.into_iter().map(|unit| (unit.hash, unit)));
            }
        }
        let mut repacked = Vec::new();
        let mut missing = BTreeMap::new();
        for (pack, live) in chosen {
            let mut units = Vec::new();
            for (hash, offset, length) in live {
                if let Some(unit) = locations.get(&hash) {
                    units.push(unit.clone());
                } else {
                    missing
                        .entry(hash)
                        .and_modify(|location: &mut (PackId, u64, u64)| {
                            if chosen_files.contains_key(&pack)
                                && !chosen_files.contains_key(&location.0)
                            {
                                *location = (pack, offset, length);
                            }
                        })
                        .or_insert((pack, offset, length));
                }
            }
            // A plan lists a pack's survivors by unit; the catalogue lists
            // them in authored order.
            units.sort_unstable_by_key(|unit| unit.hash);
            repacked.push(reclamation_pages::RepackedPack { pack, units });
        }
        if !missing.is_empty() {
            let mut ranges = BTreeMap::<ObjectName, Vec<_>>::new();
            let mut remaining = REPACK_READ_LIMIT_BYTES;
            let waiting_files: BTreeSet<_> = missing
                .iter()
                .filter(|(hash, _)| {
                    prepared_units.contains(*hash) || inner.open_remote_pack_contains(hash)
                })
                .filter_map(|(_, (pack, _, _))| chosen_files.get(pack).copied())
                .collect();
            let mut missing: Vec<_> = missing.into_iter().collect();
            missing.sort_by_key(|(hash, (pack, _, _))| (!short_sources.contains(pack), *hash));
            for (hash, (pack, offset, length)) in missing {
                if prepared_units.contains(&hash)
                    || inner.open_remote_pack_contains(&hash)
                    || chosen_files
                        .get(&pack)
                        .is_some_and(|file| waiting_files.contains(file))
                    || length > remaining
                {
                    continue;
                }
                remaining -= length;
                ranges
                    .entry(ObjectName::pack_slot(pack))
                    .or_default()
                    .push((hash, offset, length));
            }
            let files = ranges
                .keys()
                .filter_map(|name| {
                    let file = chosen_files.get(&name.pack_id()?)?;
                    Some((*name, BTreeSet::from([*file])))
                })
                .collect();
            let tx = inner.db.read()?;
            let sources = ranges
                .into_iter()
                .map(|(pack, units)| {
                    let identity = pack.pack_id().ok_or(Error::Aborted)?;
                    let located = units
                        .into_iter()
                        .map(|(hash, _, _)| {
                            crate::core::storage::unit_index::located(&tx, identity, &hash)?
                                .ok_or_else(|| {
                                    Error::Corrupted("Repack source range is missing".into())
                                })
                        })
                        .collect::<Result<Vec<_>>>()?;
                    Ok(crate::core::index::PackLocator::from_units(pack, located))
                })
                .collect::<Result<Vec<_>>>()?;
            return Ok(Some(StoreReclamationDraft {
                draft: ReclamationDraft::Prepare(sources),
                files,
            }));
        }
        retain_repacked_within_budget(
            &mut repacked,
            &short_sources,
            &chosen_files,
            &survivor_lengths,
        );
        if dead.is_empty() && repacked.is_empty() && superseded.is_empty() {
            return Ok(None);
        }
        // Keep pack reclamation plans independent from superseded `k/` data-page
        // deletion: because Format-1 CFSPAGE\n pages are deterministically
        // content-addressed, the next anchor may legitimately re-emit an identical
        // `k/` page (e.g. a bitmap leaf), causing voters to reject deleting that page.
        // Superseded `c/` manifests and `r/` objects have unique sequence/hash
        // identities and are never re-emitted, so they can safely accompany pack work;
        // superseded `k/` pages are reclaimed on an anchor with no pending pack work.
        if !dead.is_empty() || !repacked.is_empty() {
            superseded.retain(|name| !matches!(name, ObjectName::CheckpointData { .. }));
        }
        let mut survivors = BTreeSet::new();
        let mut survivor_files = BTreeMap::<ObjectName, BTreeSet<FileId>>::new();
        for entry in &repacked {
            for unit in &entry.units {
                let survivor = ObjectName::pack_slot(unit.pack);
                survivors.insert(survivor);
                if let Some(file) = chosen_files.get(&entry.pack) {
                    survivor_files.entry(survivor).or_default().insert(*file);
                }
            }
        }
        let (epoch, key) = inner
            .index_keys
            .iter()
            .next_back()
            .ok_or_else(|| Error::NotFound("Plan page index key is unavailable".into()))?;
        let key: &[u8; 32] = key;
        let mut superseded_entries = superseded
            .into_iter()
            .map(|name| {
                let mut buf = Vec::new();
                crate::core::index::SupersededObjectRef::from_object_name(&name)?
                    .encode(&mut buf)?;
                Ok((buf, name))
            })
            .collect::<Result<Vec<_>>>()?;
        superseded_entries.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        let superseded: Vec<ObjectName> = superseded_entries.into_iter().map(|(_, n)| n).collect();
        let tree = if superseded.is_empty() {
            reclamation_pages::build(
                inner.vault_id,
                *epoch,
                key,
                *store,
                &dead,
                &repacked,
                reclamation_pages::PAGE_MAX_BYTES,
            )?
        } else {
            reclamation_pages::build_with_superseded(
                inner.vault_id,
                *epoch,
                key,
                *store,
                &dead,
                &repacked,
                &superseded,
                reclamation_pages::PAGE_MAX_BYTES,
            )?
        };
        let draft = ReclamationDraft::Ready {
            plan: PlannedReclamation {
                previous_anchor: anchor,
                store: *store,
                pages: tree.pages,
                dead_packs: tree.dead_packs,
                repacked_packs: tree.repacked_packs,
                superseded_objects: tree.superseded_objects,
                pack_count: (dead.len() + repacked.len()) as u64,
                pack_bytes: dead
                    .iter()
                    .chain(repacked.iter().map(|entry| &entry.pack))
                    .map(|pack| pack.length_bytes())
                    .sum(),
            },
            survivors,
            repacked_packs: repacked.len() as u64,
        };
        Ok(Some(StoreReclamationDraft {
            draft,
            files: survivor_files,
        }))
    }

    /// Publish a planned reclamation as an ordinary record, once its pages are in the store.
    ///
    /// The pages are checked again against the recorded counts, the head must
    /// still be the plan's anchor, and a device publishes at most one plan for
    /// a store against an anchor.
    pub fn publish_reclamation_plan(&self, planned: &PlannedReclamation) -> Result<[u8; 32]> {
        if self.own_dormant()? {
            return Err(Error::Locked(
                "This device is dormant; member return is required".into(),
            ));
        }
        let mut inner = self.lock_inner()?;
        let head = crate::core::storage::anchor_archive::head(&inner.db.read()?)?
            .map(|row| row.proof.candidate.hash())
            .transpose()?;
        if head != Some(planned.previous_anchor) {
            return Err(Error::Locked(
                "The anchor of this plan is no longer the head".into(),
            ));
        }
        let own = inner.device_id;
        if crate::core::storage::reclamation_plans::all_plans(&inner.db.read()?)?
            .iter()
            .any(|(_, stored)| {
                stored.position.author == own
                    && stored.plan.previous_anchor == planned.previous_anchor
                    && stored.plan.store == planned.store
            })
        {
            return Err(Error::Locked(
                "A plan for this store and anchor was already published".into(),
            ));
        }
        let held: BTreeMap<_, _> = planned.pages.iter().cloned().collect();
        let probe = ReclamationPlan {
            previous_anchor: planned.previous_anchor,
            store: planned.store,
            dead_packs: planned.dead_packs.clone(),
            repacked_packs: planned.repacked_packs.clone(),
            superseded_objects: planned.superseded_objects.clone(),
            delete_count: 1,
            delete_bytes: 0,
            not_before_epoch_ms: inner.clock.now_ms(),
        };
        let verified = reclamation_pages::verify_pages(
            inner.vault_id,
            &|epoch| index_key(&inner, epoch),
            &probe,
            &mut |name| Ok(held.get(name).cloned()),
        )?;
        if verified.pack_ids().count() as u64 != planned.pack_count
            || verified
                .pack_ids()
                .map(|pack| pack.length_bytes())
                .sum::<u64>()
                != planned.pack_bytes
        {
            return Err(Error::Corrupted(
                "Planned pages differ from the planned counts".into(),
            ));
        }
        let survivor_bytes = {
            let tx = inner.db.read()?;
            let mut bytes = 0u64;
            for unit in verified.repacked.iter().flat_map(|entry| &entry.units) {
                let (_, _, length, _) =
                    crate::core::storage::unit_index::located(&tx, unit.pack, &unit.hash)?
                        .ok_or_else(|| {
                            Error::NotFound(
                                "A planned survivor is not in its pack's catalogue".into(),
                            )
                        })?;
                bytes = bytes.saturating_add(length);
            }
            bytes
        };
        if !fits_survivor_limit(0, survivor_bytes) {
            return Err(Error::InvalidConfig(
                "Planned survivor ranges exceed the local byte limit".into(),
            ));
        }
        for (name, bytes) in &planned.pages {
            super::checkpoint_publication::bootstrap::retain(&self.path, *name, bytes)?;
        }
        let record = ReclamationPlan {
            delete_count: verified.count(),
            delete_bytes: verified.bytes,
            ..probe
        };
        let identity = record.identity()?;
        let epoch = inner.current_epoch;
        let mut mark_planned =
            |tx: &WriteTx<'_>| pack_usage::mark_planned(tx, planned.store, planned.previous_anchor);
        inner.commit_with_preparation(
            vec![IndexRecord::ReclamationPlan(record)],
            None,
            epoch,
            &[],
            || {},
            CommitPreparation::AtomicLocal(&mut mark_planned),
        )?;
        Ok(identity)
    }
}

impl Vault {
    /// Packs this device no longer treats as a location: those of the accepted
    /// plans of every candidate it voted for and of every anchor it admitted,
    /// ordered by name.
    pub fn reclamation_fenced_packs(&self) -> Result<Vec<ObjectName>> {
        let inner = self.lock_inner()?;
        Ok(
            crate::core::storage::anchor_locks::fenced_objects(&inner.db.read()?)?
                .into_iter()
                .filter(|name| name.pack_id().is_some())
                .collect(),
        )
    }
}

/// A plan this device executes, with the state it keeps for it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReclaimTask {
    /// Identity of the plan.
    pub plan: [u8; 32],
    /// Store the plan applies to.
    pub store: StoreId,
    /// Number of names in the plan's pages.
    pub delete_count: u64,
    /// Sum of the lengths of those names.
    pub delete_bytes: u64,
    /// The planner's clock at planning.
    pub not_before_epoch_ms: u64,
    /// This device's clock when it first found the plan ready.
    pub ready_epoch_ms: u64,
    /// The first instant, by this device's clock, at which it deletes.
    pub executable_epoch_ms: u64,
    /// Names in page order known to be gone.
    pub cursor: u64,
    /// Where the executor stands.
    pub phase: ReclaimPhase,
    /// Text of the last refused delete.
    pub last_refusal: Option<String>,
}

/// Why an accepted plan of a store is not ready on this device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnreadyReason {
    /// A page of the plan is not held.
    PagesNotHeld,
    /// The pages do not verify with the counts of the plan.
    PagesDiffer,
    /// The store does not report its uploads confirmed.
    UploadsUnconfirmed,
}

/// An accepted plan of a store that this device cannot execute yet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnreadyPlan {
    /// Identity of the plan.
    pub plan: [u8; 32],
    /// What it waits for.
    pub reason: UnreadyReason,
}

/// The accepted plans of one store as an executor sees them in a round.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReclaimRound {
    /// This device's clock when the round was read.
    pub now_epoch_ms: u64,
    /// Plans that are ready, in the order of their identity.
    pub tasks: Vec<ReclaimTask>,
    /// Plans that are not ready.
    pub unready: Vec<UnreadyPlan>,
}

impl Vault {
    /// The accepted plans of `store`, with the task row of each plan that is
    /// ready here. A task row is written the first time a plan is found
    /// ready and its ready time never changes afterwards.
    ///
    /// A plan is ready when the anchor that accepted it is admitted, every
    /// page is held and verifies with the counts of the plan, and the store
    /// reports its uploads confirmed. `Error::Locked` means this device is
    /// dormant or halted on two successors of an anchor and executes nothing.
    pub fn reclaim_tasks(&self, store: &StoreId, uploads_confirmed: bool) -> Result<ReclaimRound> {
        if self.own_dormant()? {
            return Err(Error::Locked(
                "This device is dormant; member return is required".into(),
            ));
        }
        self.settle_reclamation_completions()?;
        let inner = self.lock_inner()?;
        let (rows, delay_ms) = {
            let tx = inner.db.read()?;
            // A second successor of an anchor, or a chain not yet checked for
            // one, is no ground to delete.
            if crate::core::storage::anchor_conflicts::halted(&tx)?
                || crate::core::storage::anchor_events::conflict_check_pending(&tx)?
            {
                return Err(Error::Locked(
                    "Finality is halted by conflicting anchors or not yet checked".into(),
                ));
            }
            (
                crate::core::storage::reclamation_plans::all_anchor_plans(&tx)?,
                crate::core::index::retirement::policy(&tx)?.store_gc_delay_ms,
            )
        };
        let now = inner.clock.now_ms();
        let mut rows = rows
            .into_iter()
            .map(|(_, row)| row)
            .filter(|row| row.accepted && row.store == *store)
            .collect::<Vec<_>>();
        rows.sort_by_key(|row| row.plan);
        rows.dedup_by_key(|row| row.plan);
        let mut round = ReclaimRound {
            now_epoch_ms: now,
            ..Default::default()
        };
        for row in rows {
            let existing =
                crate::core::storage::reclaim_tasks::get(&inner.db.read()?, &row.plan, store)?;
            if let Some(done) = &existing {
                if done.phase == ReclaimPhase::Completed
                    && crate::core::storage::reclaim_tasks::confirmed_listing(
                        &inner.db.read()?,
                        &row.plan,
                        store,
                    )?
                {
                    round.tasks.push(task_of(&row, done.clone(), delay_ms));
                    continue;
                }
            }
            let stored =
                crate::core::storage::reclamation_plans::plan(&inner.db.read()?, &row.plan)?
                    .ok_or_else(|| Error::Corrupted("An accepted plan was not applied".into()))?;
            let verified = reclamation_pages::verify(
                inner.vault_id,
                &|epoch| index_key(&inner, epoch),
                &stored.plan,
                &mut |name| super::checkpoint_publication::bootstrap::read(&self.path, *name),
            );
            let reason = match verified {
                Ok(verified)
                    if verified.count() == row.delete_count
                        && verified.bytes == row.delete_bytes =>
                {
                    (!uploads_confirmed).then_some(UnreadyReason::UploadsUnconfirmed)
                }
                Ok(_) | Err(Error::Corrupted(_)) => Some(UnreadyReason::PagesDiffer),
                Err(Error::NotFound(_)) => Some(UnreadyReason::PagesNotHeld),
                Err(error) => return Err(error),
            };
            if let Some(reason) = reason {
                round.unready.push(UnreadyPlan {
                    plan: row.plan,
                    reason,
                });
                continue;
            }
            let mut task =
                existing
                    .clone()
                    .unwrap_or(crate::core::storage::reclaim_tasks::TaskRow {
                        ready_epoch_ms: now.max(1),
                        cursor: 0,
                        phase: ReclaimPhase::Waiting,
                        last_refusal: None,
                    });
            if task.phase == ReclaimPhase::Completed {
                // Older rows can have been ended by somebody else's record.
                task.phase = ReclaimPhase::Waiting;
                task.cursor = 0;
            }
            if task.phase == ReclaimPhase::Waiting
                && crate::core::storage::reclamation_plans::completions(
                    &inner.db.read()?,
                    &row.plan,
                )?
                .iter()
                .any(|stored| {
                    crate::core::storage::reclamation_plans::counts(&row, &stored.completed)
                })
            {
                // Check the reported absence first. A name present in the
                // listing sends the task through deletion and a new listing.
                task.phase = ReclaimPhase::Confirming;
                task.cursor = row.delete_count;
            }
            if existing.as_ref() != Some(&task) {
                let tx = inner.db.write()?;
                crate::core::storage::reclaim_tasks::put(&tx, &row.plan, store, &task)?;
                tx.commit()?;
            }
            round.tasks.push(task_of(&row, task, delay_ms));
        }
        Ok(round)
    }
}

/// A completion record applied here and whether it counts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompletionRecord {
    /// The device that published the record.
    pub executor: crate::core::index::DeviceId,
    /// The counts it reports.
    pub completion: PlanCompletion,
    /// Whether the store and counts equal those of the plan an admitted anchor
    /// accepted. A record that does not count has no effect.
    pub counts: bool,
}

const FORGOTTEN_PREFIX: &[u8] = b"reclaim-forgotten/v1/";

impl Vault {
    /// Every completion applied for a plan, in the order of the records, with
    /// whether it counts.
    pub fn reclamation_completion_records(&self, plan: &[u8; 32]) -> Result<Vec<CompletionRecord>> {
        let inner = self.lock_inner()?;
        let tx = inner.db.read()?;
        let row = crate::core::storage::reclamation_plans::accepted_row(&tx, plan)?;
        Ok(
            crate::core::storage::reclamation_plans::completions(&tx, plan)?
                .into_iter()
                .map(|stored| CompletionRecord {
                    executor: stored.position.author,
                    counts: row.as_ref().is_some_and(|row| {
                        crate::core::storage::reclamation_plans::counts(row, &stored.completed)
                    }),
                    completion: PlanCompletion {
                        deleted_count: row.as_ref().map_or(0, |row| row.delete_count),
                        deleted_bytes: row.as_ref().map_or(0, |row| row.delete_bytes),
                    },
                })
                .collect(),
        )
    }

    /// A device on which a completion counts forgets that the store holds the
    /// packs of the plan, once it holds the pages. The number of plans settled.
    pub fn settle_reclamation_completions(&self) -> Result<usize> {
        let inner = self.lock_inner()?;
        let counted = {
            let tx = inner.db.read()?;
            let mut rows = crate::core::storage::reclamation_plans::all_anchor_plans(&tx)?
                .into_iter()
                .map(|(_, row)| row)
                .filter(|row| row.accepted)
                .collect::<Vec<_>>();
            rows.sort_by_key(|row| row.plan);
            rows.dedup_by_key(|row| row.plan);
            let mut counted = Vec::new();
            for row in rows {
                let marker = [FORGOTTEN_PREFIX, row.plan.as_slice()].concat();
                if tx.get_raw(Table::Settings, &marker)?.is_some() {
                    continue;
                }
                if crate::core::storage::reclamation_plans::completions(&tx, &row.plan)?
                    .iter()
                    .any(|stored| {
                        crate::core::storage::reclamation_plans::counts(&row, &stored.completed)
                    })
                {
                    counted.push(row);
                }
            }
            counted
        };
        let mut settled = 0;
        for row in counted {
            let stored =
                crate::core::storage::reclamation_plans::plan(&inner.db.read()?, &row.plan)?
                    .ok_or_else(|| Error::Corrupted("An accepted plan was not applied".into()))?;
            let verified = match reclamation_pages::verify(
                inner.vault_id,
                &|epoch| index_key(&inner, epoch),
                &stored.plan,
                &mut |name| super::checkpoint_publication::bootstrap::read(&self.path, *name),
            ) {
                Ok(verified) => verified,
                // The pages are fetched on a later round.
                Err(Error::NotFound(_)) => continue,
                Err(error) => return Err(error),
            };
            let tx = inner.db.write()?;
            for pack in verified.pack_ids() {
                if let Some(intern) = crate::core::storage::pack_slots::intern_id(&tx, pack)? {
                    tx.remove_raw(
                        Table::StorePacks,
                        &crate::core::storage::metadata_store::store_pack_key(&row.store, intern),
                    )?;
                }
                pack_usage::remove(&tx, row.store, pack)?;
            }
            tx.put_sealed(
                Table::Settings,
                &[FORGOTTEN_PREFIX, row.plan.as_slice()].concat(),
                &Vec::<u8>::new(),
            )?;
            tx.commit()?;
            settled += 1;
        }
        Ok(settled)
    }

    /// Publish the completion of a plan whose names are all gone, unless one
    /// that counts is already known. The task row of this device becomes
    /// completed in the transaction that commits the record. Whether a record
    /// was published.
    pub fn publish_reclamation_completion(&self, plan: &[u8; 32], store: &StoreId) -> Result<bool> {
        if self.own_dormant()? {
            return Err(Error::Locked(
                "This device is dormant; member return is required".into(),
            ));
        }
        let mut inner = self.lock_inner()?;
        let (row, task, known) = {
            let tx = inner.db.read()?;
            let row = crate::core::storage::reclamation_plans::accepted_row(&tx, plan)?
                .filter(|row| row.store == *store)
                .ok_or_else(|| Error::NotFound("No admitted anchor accepted the plan".into()))?;
            let task = crate::core::storage::reclaim_tasks::get(&tx, plan, store)?
                .ok_or_else(|| Error::NotFound("The reclamation task is not known".into()))?;
            let known = crate::core::storage::reclamation_plans::completions(&tx, plan)?
                .iter()
                .any(|stored| {
                    crate::core::storage::reclamation_plans::counts(&row, &stored.completed)
                });
            (row, task, known)
        };
        if task.phase == ReclaimPhase::Completed {
            return Ok(false);
        }
        if task.phase != ReclaimPhase::Confirming || task.cursor != row.delete_count {
            return Err(Error::Locked(
                "The names of the plan are not all gone".into(),
            ));
        }
        if known {
            let tx = inner.db.write()?;
            crate::core::storage::reclaim_tasks::complete(&tx, plan, store)?;
            tx.commit()?;
            return Ok(false);
        }
        let record = crate::core::index::finality::ReclamationCompleted { plan: *plan };
        let epoch = inner.current_epoch;
        let mut confirm =
            |tx: &WriteTx<'_>| crate::core::storage::reclaim_tasks::complete(tx, plan, store);
        inner.commit_with_preparation(
            vec![IndexRecord::ReclamationCompleted(record)],
            None,
            epoch,
            &[],
            || {},
            CommitPreparation::AtomicLocal(&mut confirm),
        )?;
        Ok(true)
    }
}

/// Where a plan stands on this device, for status output.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlanStatus {
    /// Identity of the plan.
    pub plan: [u8; 32],
    /// Store the plan applies to.
    pub store: StoreId,
    /// Number of names in the plan's pages.
    pub delete_count: u64,
    /// Sum of the lengths of those names.
    pub delete_bytes: u64,
    /// The planner's clock at planning.
    pub not_before_epoch_ms: u64,
    /// The instant this device deletes from, by its clock; `None` while it has
    /// not found the plan ready.
    pub executable_epoch_ms: Option<u64>,
    /// Names known to be gone, in page order.
    pub cursor: u64,
    /// The executor's phase; `None` on a device that has no task for the plan.
    pub phase: Option<ReclaimPhase>,
    /// Text of the last refused delete.
    pub last_refusal: Option<String>,
    /// The first completion that counts, and the device that published it.
    pub completion: Option<(crate::core::index::DeviceId, PlanCompletion)>,
}

impl PlanStatus {
    /// The status as the CLI and the local API report it.
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "plan": blake3::Hash::from(self.plan).to_hex().to_string(),
            "store": self.store,
            "delete_count": self.delete_count,
            "delete_bytes": self.delete_bytes,
            "not_before_epoch_ms": self.not_before_epoch_ms,
            "executable_epoch_ms": self.executable_epoch_ms,
            "cursor": self.cursor,
            "phase": self.phase.map(|phase| match phase {
                ReclaimPhase::Waiting => "waiting",
                ReclaimPhase::Deleting => "deleting",
                ReclaimPhase::Confirming => "confirming",
                ReclaimPhase::Completed => "completed",
            }),
            "last_refused_delete": self.last_refusal,
            "completion": self.completion.as_ref().map(|(executor, completion)| serde_json::json!({
                "executor": executor,
                "deleted_count": completion.deleted_count,
                "deleted_bytes": completion.deleted_bytes,
            })),
        })
    }
}

impl Vault {
    /// Every plan an admitted anchor accepted, with this device's task for it
    /// and the completion that counts.
    pub fn reclamation_status(&self) -> Result<Vec<PlanStatus>> {
        let inner = self.lock_inner()?;
        let tx = inner.db.read()?;
        let delay_ms = crate::core::index::retirement::policy(&tx)?.store_gc_delay_ms;
        let mut rows = crate::core::storage::reclamation_plans::all_anchor_plans(&tx)?
            .into_iter()
            .map(|(_, row)| row)
            .filter(|row| row.accepted)
            .collect::<Vec<_>>();
        rows.sort_by_key(|row| row.plan);
        rows.dedup_by_key(|row| row.plan);
        rows.into_iter()
            .map(|row| {
                let task = crate::core::storage::reclaim_tasks::get(&tx, &row.plan, &row.store)?;
                let completion =
                    crate::core::storage::reclamation_plans::completions(&tx, &row.plan)?
                        .into_iter()
                        .find(|stored| {
                            crate::core::storage::reclamation_plans::counts(&row, &stored.completed)
                        })
                        .map(|stored| {
                            (
                                stored.position.author,
                                PlanCompletion {
                                    deleted_count: row.delete_count,
                                    deleted_bytes: row.delete_bytes,
                                },
                            )
                        });
                Ok(PlanStatus {
                    plan: row.plan,
                    store: row.store,
                    delete_count: row.delete_count,
                    delete_bytes: row.delete_bytes,
                    not_before_epoch_ms: row.not_before_epoch_ms,
                    executable_epoch_ms: task.as_ref().map(|task| {
                        row.not_before_epoch_ms
                            .max(task.ready_epoch_ms.saturating_add(delay_ms))
                    }),
                    cursor: task.as_ref().map_or(0, |task| task.cursor),
                    phase: task.as_ref().map(|task| task.phase),
                    last_refusal: task.and_then(|task| task.last_refusal),
                    completion,
                })
            })
            .collect()
    }
}

/// How far an executor has come on a plan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReclaimProgress {
    /// Names in page order known to be gone.
    pub cursor: u64,
    /// Waiting, deleting or confirming; a confirming listing completes the task.
    pub phase: ReclaimPhase,
    /// Text of the last refused delete; `None` once a delete went through.
    pub last_refusal: Option<String>,
}

impl Vault {
    /// Record the progress of the executor on a plan that has a task here.
    pub fn reclaim_progress(
        &self,
        plan: &[u8; 32],
        store: &StoreId,
        progress: &ReclaimProgress,
    ) -> Result<()> {
        if progress.phase == ReclaimPhase::Completed {
            return Err(Error::InvalidConfig(
                "A task completes only after its own confirming listing".into(),
            ));
        }
        let inner = self.lock_inner()?;
        let tx = inner.db.write()?;
        let mut row = crate::core::storage::reclaim_tasks::get(&tx, plan, store)?
            .ok_or_else(|| Error::NotFound("The reclamation task is not known".into()))?;
        if row.phase == ReclaimPhase::Completed {
            return Ok(());
        }
        row.cursor = progress.cursor;
        row.phase = progress.phase;
        row.last_refusal = progress.last_refusal.clone();
        crate::core::storage::reclaim_tasks::put(&tx, plan, store, &row)?;
        tx.commit()
    }
}

fn task_of(
    row: &crate::core::storage::reclamation_plans::AnchorPlanRow,
    task: crate::core::storage::reclaim_tasks::TaskRow,
    delay_ms: u64,
) -> ReclaimTask {
    ReclaimTask {
        plan: row.plan,
        store: row.store,
        delete_count: row.delete_count,
        delete_bytes: row.delete_bytes,
        not_before_epoch_ms: row.not_before_epoch_ms,
        ready_epoch_ms: task.ready_epoch_ms,
        executable_epoch_ms: row
            .not_before_epoch_ms
            .max(task.ready_epoch_ms.saturating_add(delay_ms)),
        cursor: task.cursor,
        phase: task.phase,
        last_refusal: task.last_refusal,
    }
}

/// What an executor reported once a listing showed none of a plan's names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlanCompletion {
    /// Number of names of the plan.
    pub deleted_count: u64,
    /// Sum of the lengths of those names.
    pub deleted_bytes: u64,
}

impl Vault {
    /// The completion of a plan that an admitted anchor accepted, once a
    /// completion record with the counts of the plan is applied here.
    pub fn reclamation_completion(&self, plan: &[u8; 32]) -> Result<Option<PlanCompletion>> {
        Ok(self
            .reclamation_completion_records(plan)?
            .into_iter()
            .find(|record| record.counts)
            .map(|record| record.completion))
    }
}

/// How this device deletes from a store it is the reclaimer of.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StoreReclaimer {
    /// With the access it synchronizes with: a store that cannot keep the
    /// right to delete apart from the right to write.
    SameAccess,
    /// With a second credential, named by this reference.
    Credential(crate::core::storage::CredentialReference),
}

impl StoreReclaimer {
    /// Public access kind without the credential reference.
    pub fn access_kind(&self) -> &'static str {
        match self {
            Self::SameAccess => "same_access",
            Self::Credential(_) => "credential",
        }
    }
}

impl crate::core::wire::WireValue for StoreReclaimer {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        match self {
            Self::SameAccess => Ok(vec![0]),
            Self::Credential(reference) => {
                let mut bytes = vec![1];
                bytes.extend(reference.encode_wire()?);
                Ok(bytes)
            }
        }
    }

    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        match bytes.split_first() {
            Some((0, [])) => Ok(Self::SameAccess),
            Some((1, rest)) => Ok(Self::Credential(
                crate::core::storage::CredentialReference::decode_wire(rest)?,
            )),
            _ => Err(Error::Corrupted("Invalid store reclaimer record".into())),
        }
    }
}

impl Vault {
    /// Whether this device is the reclaimer of a configured store, and how
    /// it deletes there. Local to the device; never synchronized.
    pub fn store_reclaimer(&self, store: &StoreId) -> Result<Option<StoreReclaimer>> {
        self.audited(crate::core::audit::AuditOperation::Policy, || {
            let inner = self.lock_inner()?;
            if !inner
                .db
                .local_stores()?
                .iter()
                .any(|config| config.id == *store)
            {
                return Err(Error::NotFound("Store is not configured".into()));
            }
            inner.db.read()?.get_sealed(
                crate::core::storage::metadata_store::Table::StoreReclaimers,
                &store.0,
            )
        })
    }

    /// Make this device the reclaimer of a configured store, or end that
    /// with `None`.
    pub fn set_store_reclaimer(
        &self,
        store: &StoreId,
        reclaimer: Option<StoreReclaimer>,
    ) -> Result<()> {
        self.audited(crate::core::audit::AuditOperation::Policy, || {
            use crate::core::storage::{local_policy::StoreLocation, metadata_store::Table};
            let inner = self.lock_inner()?;
            let config = inner
                .db
                .local_stores()?
                .into_iter()
                .find(|config| config.id == *store)
                .ok_or_else(|| Error::NotFound("Store is not configured".into()))?;
            match (&config.location, &reclaimer) {
                (_, None)
                | (
                    StoreLocation::Volumes { .. } | StoreLocation::Directory { .. },
                    Some(StoreReclaimer::SameAccess),
                ) => {}
                (
                    StoreLocation::S3 { .. } | StoreLocation::WebDav { .. },
                    Some(StoreReclaimer::Credential(reference)),
                ) => reference.validate()?,
                _ => {
                    return Err(Error::InvalidConfig(
                        "Reclaimer access is not supported for this store".into(),
                    ));
                }
            }
            let tx = inner.db.write()?;
            if let Some(value) = &reclaimer {
                tx.put_sealed(Table::StoreReclaimers, &store.0, value)?;
            } else {
                tx.remove_raw(Table::StoreReclaimers, &store.0)?;
            }
            tx.commit()
        })
    }
}

#[cfg(test)]
mod survivor_limit_tests {
    use super::*;

    fn pack(slot: u64, total_bytes: u64, live_bytes: u64) -> (PackId, pack_usage::Pack) {
        (
            PackId::new(
                crate::core::DeviceId([1; 32]),
                slot,
                [slot as u8; 32],
                total_bytes,
            )
            .unwrap(),
            pack_usage::Pack {
                total_bytes,
                live_bytes,
                live_units: Vec::new(),
                dead_units: Vec::new(),
            },
        )
    }

    #[test]
    fn a_plan_takes_the_most_dead_packs_first() {
        let rows = BTreeMap::from([
            pack(1, 1000, 400),
            pack(2, 100, 10),
            pack(3, 1000, 0),
            pack(4, 1000, 100),
            pack(5, 10, 1),
        ]);
        let order: Vec<_> = by_dead_share(rows).map(|(pack, _)| pack.slot()).collect();
        // 0 % live, then 10 % (slots 2, 4 and 5 by identity), then 40 %.
        assert_eq!(order, [3, 2, 4, 5, 1]);
    }

    #[test]
    fn actual_survivor_lengths_keep_or_drop_a_short_merge_as_one_group() {
        let ordinary = pack(1, 64, 32).0;
        let first_short = pack(2, 64, 64).0;
        let second_short = pack(3, 64, 64).0;
        let target = pack(4, 128, 128).0;
        // Each source keeps a different unit in the target pack.
        let entry = |pack: PackId| reclamation_pages::RepackedPack {
            pack,
            units: vec![reclamation_pages::Survivor {
                hash: [pack.slot() as u8; 32],
                pack: target,
            }],
        };
        let file = FileId([1; 16]);
        let files = BTreeMap::from([(first_short, file), (second_short, file)]);
        let shorts = BTreeSet::from([first_short, second_short]);
        for (last_length, expected) in [(5, 3), (6, 1)] {
            let lengths = SurvivorLengths::from([
                ((target, [1; 32]), PLAN_SURVIVOR_LIMIT_BYTES - 10),
                ((target, [2; 32]), 5),
                ((target, [3; 32]), last_length),
            ]);
            let mut repacked = vec![entry(ordinary), entry(first_short), entry(second_short)];
            retain_repacked_within_budget(&mut repacked, &shorts, &files, &lengths);
            assert_eq!(repacked.len(), expected);
            assert_eq!(repacked[0].pack, ordinary);
        }
    }

    #[test]
    fn a_plan_stops_at_four_gib_of_survivors() {
        assert_eq!(PLAN_SURVIVOR_LIMIT_BYTES, 4 * 1024 * 1024 * 1024);
        assert!(fits_survivor_limit(0, PLAN_SURVIVOR_LIMIT_BYTES));
        assert!(!fits_survivor_limit(0, PLAN_SURVIVOR_LIMIT_BYTES + 1));
        assert!(fits_survivor_limit(PLAN_SURVIVOR_LIMIT_BYTES - 5, 5));
        assert!(!fits_survivor_limit(PLAN_SURVIVOR_LIMIT_BYTES - 5, 6));
    }
}
