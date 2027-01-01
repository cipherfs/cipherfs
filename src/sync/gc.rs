//! Physical collection requires an independently admitted anchored plan.
use crate::sync::{Fetch, ObjectStore, PutResult, SyncEngineError, VaultSyncEngine};
use cipherfs::core::vault::{
    ReclaimPhase, ReclaimProgress, ReclaimTask, ReclamationDraft, StoreReclamationDraft,
    UpgradeGuardrailGap,
};
use cipherfs::core::{ObjectName, StoreId, Vault};
use std::collections::{BTreeMap, BTreeSet};

/// Work performed in one store collection round.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StoreGcReport {
    /// Pack objects deleted after their content or replacement became eligible.
    pub deleted_packs: u64,
    /// Sealed index containers deleted after verifying their covering anchor.
    pub deleted_segments: u64,
    /// Packs rewritten to retain only live units.
    pub repacked_packs: u64,
    /// Interrupted uploads whose live units were made readable by publishing a locator.
    pub repaired_locators: u64,
    /// Bytes removed from the store by anchored collection.
    pub deleted_bytes: u64,
    /// Collection deferred by incomplete evidence or a missing anchored plan.
    pub deferred: bool,
    /// Staging reached its reserve or could not fit the next survivor.
    pub staging_at_reserve: bool,
    /// No executable independently anchored selection is available.
    pub needs_anchored_plan: bool,
    /// Identity of the reclamation plan published in this round.
    pub published_plan: Option<[u8; 32]>,
    /// Packs the published plan lists.
    pub planned_packs: u64,
    /// Pack bytes the published plan lists.
    pub planned_bytes: u64,
    /// Accepted plans of the store that this device cannot execute yet, and why.
    pub unready_plans: Vec<cipherfs::core::vault::UnreadyPlan>,
    /// Deletes the store refused in this round; the cursor of each plan stayed.
    pub refused_deletes: Vec<RefusedDelete>,
    /// Plans whose names a listing found in the store again; their cursor
    /// returned to the start.
    pub reappeared_plans: Vec<[u8; 32]>,
    /// Completions published in this round.
    pub published_completions: u64,
    /// The upgrade guardrail item this store lacks after an approved format
    /// upgrade; nothing was deleted because of it.
    pub upgrade_guardrail_gap: Option<&'static str>,
}

/// A delete of a name of an accepted plan that the store refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RefusedDelete {
    /// Identity of the plan.
    pub plan: [u8; 32],
    /// The exact name.
    pub name: String,
    /// What the store reported.
    pub error: String,
}

/// Cursor writes are batched; a crash between two of them repeats deletes of
/// names that are already gone.
const CURSOR_BATCH: u64 = 64;

/// Advance anchored collection through the configured store reclaimer.
pub fn collect_store(
    vault: &Vault,
    store: &dyn ObjectStore,
    store_id: StoreId,
    logical: cipherfs::core::LogicalArtifactLimits,
) -> Result<StoreGcReport, SyncEngineError> {
    let setting = match vault.store_reclaimer(&store_id) {
        Ok(setting) => setting,
        Err(cipherfs::core::Error::NotFound(_)) => None,
        Err(error) => return Err(error.into()),
    };
    match setting {
        None => Ok(StoreGcReport {
            deferred: true,
            needs_anchored_plan: true,
            ..Default::default()
        }),
        Some(cipherfs::core::vault::StoreReclaimer::SameAccess) => {
            collect_store_with_policies(vault, store, store_id, logical, None)
        }
        Some(cipherfs::core::vault::StoreReclaimer::Credential(reference)) => {
            collect_store_with_policies(vault, store, store_id, logical, Some(&reference))
        }
    }
}

pub(in crate::sync) fn collect_store_with_policies(
    vault: &Vault,
    store: &dyn ObjectStore,
    store_id: StoreId,
    logical: cipherfs::core::LogicalArtifactLimits,
    reclaimer: Option<&cipherfs::core::storage::CredentialReference>,
) -> Result<StoreGcReport, SyncEngineError> {
    // Validate the live vault before planning or resuming an anchored task.
    vault.vault_id()?;
    if !store.carries_content() {
        return Ok(StoreGcReport::default());
    }
    let mut report = StoreGcReport {
        deferred: true,
        needs_anchored_plan: true,
        ..Default::default()
    };
    plan_store(vault, store, store_id, &mut report)?;
    let delete_transport = std::cell::OnceCell::new();
    let delete_store = || match reclaimer {
        None => Ok(store),
        Some(reference) => delete_transport
            .get_or_init(|| store.reclaimer_transport(reference))
            .as_ref()
            .map(|handle| handle.as_ref())
            .map_err(|_| "Reclaimer credential could not be opened"),
    };
    // The whole-store upload barrier walks every object, so it runs only
    // when an otherwise ready deletion plan waits on it.
    let mut tasks = vault.reclaim_tasks(&store_id, false);
    if tasks.as_ref().is_ok_and(|round| {
        round
            .unready
            .iter()
            .any(|plan| plan.reason == cipherfs::core::vault::UnreadyReason::UploadsUnconfirmed)
    }) && store.uploads_confirmed()?
    {
        tasks = vault.reclaim_tasks(&store_id, true);
    }
    match tasks {
        Ok(round) => {
            report.unready_plans = round.unready;
            let mut confirmations = std::collections::BTreeMap::new();
            let has_runnable = round.tasks.iter().any(|task| {
                task.phase != ReclaimPhase::Completed
                    && round.now_epoch_ms >= task.executable_epoch_ms
            });
            if has_runnable && let Ok(deleter) = delete_store() {
                let collected = collect_covered_log_containers(
                    vault,
                    store,
                    deleter,
                    store_id,
                    logical,
                    &mut confirmations,
                    &mut report,
                )?;
                if !collected {
                    return Ok(report);
                }
            }
            let guardrail = if has_runnable {
                confirm_upgrade_guardrail(vault, store, store_id, &mut report)?
            } else {
                Some(Default::default())
            };
            let Some(guardrail) = guardrail else {
                return Ok(report);
            };
            for task in round.tasks {
                if task.phase == ReclaimPhase::Completed
                    || round.now_epoch_ms < task.executable_epoch_ms
                {
                    continue;
                }
                delete_plan(
                    vault,
                    store,
                    &delete_store,
                    &task,
                    &guardrail,
                    &mut confirmations,
                    &mut report,
                )?;
            }
        }
        // Dormant, or halted on conflicting anchors: nothing is executed.
        Err(cipherfs::core::Error::Locked(_)) => {}
        Err(error) => return Err(error.into()),
    }
    Ok(report)
}

/// Once the admitted chain approved a later format, read the complete upgrade
/// guardrail back from this store before anything is deleted there
/// (`FORMAT.md §10`). Returns the guardrail objects, which no plan may delete;
/// the set is empty without an approved upgrade. `None` defers the round: an item
/// is absent, unreadable or invalid, and another store's guardrail does not count.
fn confirm_upgrade_guardrail(
    vault: &Vault,
    reader: &dyn ObjectStore,
    store: StoreId,
    report: &mut StoreGcReport,
) -> Result<Option<BTreeSet<ObjectName>>, SyncEngineError> {
    let Some(head) = vault
        .finality_head()?
        .filter(|head| head.upgrade_to_format >= 2)
    else {
        return Ok(Some(BTreeSet::new()));
    };
    match read_upgrade_guardrail(vault, reader, store, &head) {
        Ok(names) => Ok(Some(names)),
        Err(gap) => {
            tracing::warn!(
                error_code = "upgrade_guardrail_incomplete",
                store_id = %store,
                item = gap.item,
                error = %gap.detail,
                "Reclamation deferred: this store does not hold its complete upgrade guardrail"
            );
            report.deferred = true;
            report.upgrade_guardrail_gap = Some(gap.item);
            Ok(None)
        }
    }
}

fn read_upgrade_guardrail(
    vault: &Vault,
    reader: &dyn ObjectStore,
    store: StoreId,
    head: &cipherfs::core::index::finality::AnchorCandidate,
) -> Result<BTreeSet<ObjectName>, UpgradeGuardrailGap> {
    use crate::sync::stored_artifact::listed_names;
    use cipherfs::core::Error;
    fn gap<E: std::fmt::Display>(item: &'static str) -> impl Fn(E) -> UpgradeGuardrailGap {
        move |error| UpgradeGuardrailGap {
            item,
            detail: error.to_string(),
        }
    }
    let mut fetch = |name: ObjectName| match reader.get(&name) {
        Ok(Fetch::Found(bytes)) if name.matches_payload(&bytes) => Ok(Some(bytes)),
        Ok(_) => Ok(None),
        Err(error) => Err(Error::Other(error.to_string())),
    };
    let mut names = BTreeSet::new();
    for name in listed_names(reader, "u/").map_err(gap("notice"))? {
        let Some(bytes) = fetch(name).map_err(gap("notice"))? else {
            continue;
        };
        // The one path that verifies a notice reports a valid one as the stop itself.
        match vault.check_store_notice(&bytes, None) {
            Err(Error::UnsupportedFormat { .. }) => {
                names.insert(name);
            }
            Ok(()) => {}
            Err(error) => return Err(gap("notice")(error)),
        }
    }
    if names.is_empty() {
        return Err(gap("notice")("no valid notice for the upgrade anchor"));
    }
    let mut seal = None;
    for name in listed_names(reader, "c/").map_err(gap("sealing_manifest"))? {
        let Some(bytes) = fetch(name).map_err(gap("sealing_manifest"))? else {
            continue;
        };
        if !vault
            .seals_upgrade(head, name, &bytes)
            .map_err(gap("sealing_manifest"))?
        {
            continue;
        }
        // Every manifest that seals this cut lists the same pages; keep them all.
        names.insert(name);
        if !matches!(seal, Some(Ok(_))) {
            seal = Some(vault.verify_upgrade_seal(name, &bytes, &mut fetch));
        }
    }
    let seal =
        seal.unwrap_or_else(|| Err(gap("sealing_manifest")("no manifest seals the upgrade cut")))?;
    observe_recovery_reclamation_objects(vault, reader, store).map_err(gap("recovery"))?;
    let recovery = vault
        .upgrade_seal_recovery_object(store, &seal)
        .map_err(gap("recovery"))?
        .ok_or_else(|| gap("recovery")("no recovery object covers every required epoch"))?;
    names.insert(recovery);
    names.extend(seal.pages);
    Ok(names)
}

pub(crate) fn collect_covered_log_containers(
    vault: &Vault,
    reader: &dyn ObjectStore,
    deleter: &dyn ObjectStore,
    store: StoreId,
    logical: cipherfs::core::LogicalArtifactLimits,
    confirmations: &mut std::collections::BTreeMap<cipherfs::core::ObjectName, Result<(), String>>,
    report: &mut StoreGcReport,
) -> Result<bool, SyncEngineError> {
    let Some(head) = vault.finality_head()? else {
        return Ok(false);
    };
    if confirm_upgrade_guardrail(vault, reader, store, report)?.is_none() {
        return Ok(false);
    }
    let engine = VaultSyncEngine::new(vault, reader).with_logical_artifact_limits(logical);
    if !engine.verify_archived_head_in_store(store, &head)? {
        return Ok(false);
    }
    let (identity, kept) = vault.anchored_reclamation_survivors()?;
    if identity != head.hash()? || confirm_checkpoint_objects(reader, &kept, confirmations).is_err()
    {
        return Ok(false);
    }
    let mut after = None;
    loop {
        let page = reader.list("i/", after.as_deref(), 1000)?;
        for entry in page.entries {
            let Some(name) = cipherfs::core::ObjectName::parse(&entry.name) else {
                continue;
            };
            if !name.sealed_container_covered_by(&head.frontier) {
                continue;
            }
            match vault.reclaim_at_anchor(identity, || deleter.delete(&name)) {
                Ok(Ok(())) => {
                    report.deleted_segments += 1;
                    report.deleted_bytes += entry.size_bytes;
                }
                Ok(Err(error)) => {
                    tracing::warn!(error = %error, object = %name, "Anchored log container delete will be retried");
                    return Ok(false);
                }
                Err(cipherfs::core::Error::Locked(_)) => return Ok(false),
                Err(error) => return Err(error.into()),
            }
        }
        let Some(next) = page.next_after else {
            return Ok(true);
        };
        if after.as_ref().is_some_and(|previous| *previous >= next) {
            return Err(cipherfs::core::Error::Corrupted(
                "Anchored log listing cursor did not advance".into(),
            )
            .into());
        }
        after = Some(next);
    }
}

pub(in crate::sync) fn cache_reclamation_checkpoint(
    vault: &Vault,
    store: &dyn ObjectStore,
    candidate: &cipherfs::core::index::finality::AnchorCandidate,
) -> Result<(), SyncEngineError> {
    let encoded = candidate.canonical_bytes()?;
    loop {
        let pages = match vault.finality_retention_page_names(&encoded) {
            Ok(pages) => pages,
            Err(cipherfs::core::Error::NotFound(_)) => break,
            Err(error) => return Err(error.into()),
        };
        let mut fetched = false;
        for page in pages {
            if vault.finality_retention_page(page)?.is_none() {
                match store.get(&page)? {
                    Fetch::Found(bytes) => {
                        vault.cache_finality_retention_page(page, &bytes)?;
                        fetched = true;
                    }
                    Fetch::NotArrived => break,
                }
            }
        }
        if !fetched {
            break;
        }
    }
    match vault.cache_checkpoint_reachability(candidate.checkpoint, &mut |name| match store
        .get(name)
        .map_err(|error| cipherfs::core::Error::Other(error.to_string()))?
    {
        Fetch::Found(bytes) => Ok(Some(bytes)),
        Fetch::NotArrived => Ok(None),
    }) {
        Ok(()) | Err(cipherfs::core::Error::NotFound(_)) => Ok(()),
        Err(error) => Err(error.into()),
    }
}

pub(in crate::sync) fn observe_recovery_reclamation_objects(
    vault: &Vault,
    store: &dyn ObjectStore,
    store_id: StoreId,
) -> Result<(), SyncEngineError> {
    use crate::sync::stored_artifact::{ArtifactKind, list_artifacts};
    let limits = cipherfs::core::LogicalArtifactLimits::default();
    let artifacts = list_artifacts(store, ArtifactKind::Recovery, limits)?;
    vault.observe_recovery_reclamation_objects(
        store_id,
        artifacts.into_iter().filter_map(|artifact| {
            artifact
                .read(store, limits)
                .ok()
                .map(|value| value.into_core_candidate())
        }),
    )?;
    Ok(())
}

fn plan_store(
    vault: &Vault,
    store: &dyn ObjectStore,
    store_id: StoreId,
    report: &mut StoreGcReport,
) -> Result<(), SyncEngineError> {
    let anchors = vault.finality_anchors()?;
    if !anchors.is_empty() {
        observe_recovery_reclamation_objects(vault, store, store_id)?;
    }
    for candidate in anchors.iter().rev().take(2) {
        cache_reclamation_checkpoint(vault, store, candidate)?;
    }
    let mut unavailable = std::collections::BTreeSet::new();
    let volume_group = store.volume_store_id().is_some();
    loop {
        match vault.plan_store_reclamation(&store_id, &unavailable, volume_group) {
            Ok(Some(StoreReclamationDraft {
                draft: ReclamationDraft::Prepare(ranges),
                files,
            })) => {
                let units = vault.pack_locator_index()?;
                let mut groups = BTreeMap::<_, Vec<_>>::new();
                for locator in ranges {
                    let file = files
                        .get(&locator.pack)
                        .and_then(|ids| ids.first())
                        .copied();
                    if volume_group && file.is_none() {
                        return Err(cipherfs::core::Error::Corrupted(
                            "Volume survivor source has no file placement".into(),
                        )
                        .into());
                    }
                    groups.entry(file).or_default().push(locator);
                }
                for (file, ranges) in groups {
                    let mut held = Vec::new();
                    let mut missing = false;
                    for locator in ranges {
                        for (encryption, hash, offset, length) in
                            locator.groups.iter().flat_map(|group| {
                                group.units.iter().map(|(hash, offset, length)| {
                                    (group.encryption(), *hash, *offset, *length)
                                })
                            })
                        {
                            if vault.remote_pack_contains(&hash)? {
                                continue;
                            }
                            let Fetch::Found(bytes) =
                                store.get_range(&locator.pack, offset, length)?
                            else {
                                missing = true;
                                continue;
                            };
                            if bytes.len() as u64 != length
                                || units.verify(&hash, encryption, &bytes).is_err()
                            {
                                return Err(cipherfs::core::Error::Corrupted(
                                    "Repack source differs from its locator".into(),
                                )
                                .into());
                            }
                            if file.is_some() {
                                held.push((hash, bytes));
                            } else {
                                match vault.append_remote_pack_unit(hash, &bytes) {
                                    Ok(_) => (),
                                    Err(cipherfs::core::Error::StorageFull) => {
                                        report.staging_at_reserve = true;
                                        return Ok(());
                                    }
                                    Err(error) => return Err(error.into()),
                                }
                            }
                        }
                    }
                    if let Some(file) = file
                        && !missing
                    {
                        match vault.prepare_reclamation_file_units(file, held) {
                            Ok(()) => (),
                            Err(cipherfs::core::Error::StorageFull) => {
                                report.staging_at_reserve = true;
                                return Ok(());
                            }
                            Err(error) => return Err(error.into()),
                        }
                    }
                }
                return Ok(());
            }
            Ok(Some(StoreReclamationDraft {
                draft:
                    ReclamationDraft::Ready {
                        plan,
                        survivors,
                        repacked_packs,
                    },
                files,
            })) => {
                let locators = (volume_group && !survivors.is_empty())
                    .then(|| vault.pack_locator_index())
                    .transpose()?;
                let mut placements = BTreeMap::new();
                let mut all_confirmed = true;
                for name in survivors {
                    let pack = name.pack_id().ok_or(cipherfs::core::Error::Aborted)?;
                    let exact_name = name.to_string();
                    let page = store.list(&exact_name, None, 1)?;
                    if !page.entries.iter().any(|entry| {
                        entry.name == exact_name && entry.size_bytes == pack.length_bytes()
                    }) {
                        unavailable.insert(name);
                        all_confirmed = false;
                        continue;
                    }
                    if let Some(locators) = &locators {
                        let required = files.get(&name).ok_or_else(|| {
                            cipherfs::core::Error::Corrupted(
                                "Volume survivor has no file placement".into(),
                            )
                        })?;
                        for file in required {
                            if let std::collections::btree_map::Entry::Vacant(entry) =
                                placements.entry(*file)
                            {
                                let units = vault.volume_file_units(*file)?;
                                let Some(placement) =
                                    store.find_complete_version_placement(&units, locators)?
                                else {
                                    return Ok(());
                                };
                                entry.insert(placement);
                            }
                            if !store.confirm_pack_placement(&name, &placements[file])? {
                                unavailable.insert(name);
                                all_confirmed = false;
                                break;
                            }
                        }
                    }
                }
                if !all_confirmed {
                    continue;
                }
                let mut uploaded = true;
                for (name, bytes) in &plan.pages {
                    uploaded &= store.put(name, &mut bytes.as_slice())? != PutResult::Deferred;
                }
                if uploaded {
                    match vault.publish_reclamation_plan(&plan) {
                        Ok(identity) => {
                            report.published_plan = Some(identity);
                            report.planned_packs = plan.pack_count;
                            report.planned_bytes = plan.pack_bytes;
                            report.repacked_packs = repacked_packs;
                        }
                        Err(cipherfs::core::Error::Locked(_)) => {}
                        Err(error) => return Err(error.into()),
                    }
                }
                return Ok(());
            }
            Ok(None)
            | Err(
                cipherfs::core::Error::NotFound(_)
                | cipherfs::core::Error::Locked(_)
                | cipherfs::core::Error::PermissionDenied(_),
            ) => return Ok(()),
            Err(error) => return Err(error.into()),
        }
    }
}

/// Delete the names of one plan from the cursor on, in page order.
///
/// The names come from the verified pages of the plan and from nowhere
/// else. An absent object is done; any other error leaves the cursor, is
/// kept in the task and ends the work on this plan for the round.
fn delete_plan<'a>(
    vault: &Vault,
    reader: &dyn ObjectStore,
    open_store: &impl Fn() -> Result<&'a dyn ObjectStore, &'static str>,
    task: &ReclaimTask,
    guardrail: &BTreeSet<ObjectName>,
    confirmations: &mut std::collections::BTreeMap<cipherfs::core::ObjectName, Result<(), String>>,
    report: &mut StoreGcReport,
) -> Result<(), SyncEngineError> {
    let targets = match vault.reclamation_plan_targets(&task.plan) {
        Ok(names) => names,
        Err(cipherfs::core::Error::NotFound(_)) => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    if targets.len() as u64 != task.delete_count {
        return Err(cipherfs::core::Error::Corrupted(
            "Plan pages differ from the counts of the plan".into(),
        )
        .into());
    }
    let mut cursor = task.cursor.min(targets.len() as u64);
    let mut recorded = cursor;
    let record = |cursor: u64, phase, refusal: Option<String>| {
        vault.reclaim_progress(
            &task.plan,
            &task.store,
            &ReclaimProgress {
                cursor,
                phase,
                last_refusal: refusal,
            },
        )
    };
    if cursor < targets.len() as u64 && task.phase == ReclaimPhase::Waiting {
        record(cursor, ReclaimPhase::Deleting, task.last_refusal.clone())?;
    }
    let anchored = std::cell::OnceCell::new();
    let recovery_targets = std::cell::OnceCell::new();
    let mut ranges = std::collections::BTreeMap::new();
    while (cursor as usize) < targets.len() {
        let (name, survivors) = &targets[cursor as usize];
        let Some((_, length)) = name.expected_content() else {
            return Err(cipherfs::core::Error::Corrupted(
                "A reclamation plan lists an object without a committed length".into(),
            )
            .into());
        };
        let delete =
            |store: &dyn ObjectStore| store.delete(name).map_err(|error| error.to_string());
        let result = if guardrail.contains(name) {
            Err("The upgrade guardrail of this store includes this object".into())
        } else if name.pack_id().is_some() {
            confirm_survivors(vault, reader, survivors, confirmations, &mut ranges)
                .and_then(|()| open_store().map_err(str::to_owned))
                .and_then(delete)
        } else {
            match anchored.get_or_init(|| vault.anchored_reclamation_survivors()) {
                Ok((head, kept)) if !kept.contains(name) => {
                    confirm_checkpoint_objects(reader, kept, confirmations).and_then(|()| {
                        let store = open_store().map_err(str::to_owned)?;
                        if matches!(name, cipherfs::core::ObjectName::Recovery { .. }) {
                            let excluded = recovery_targets.get_or_init(|| {
                                targets
                                    .iter()
                                    .filter_map(|(name, _)| {
                                        matches!(name, cipherfs::core::ObjectName::Recovery { .. })
                                            .then_some(*name)
                                    })
                                    .collect()
                            });
                            delete_with_recovery_survivor(
                                vault,
                                reader,
                                *head,
                                *name,
                                excluded,
                                || delete(store),
                            )
                        } else {
                            vault
                                .reclaim_at_anchor(*head, || delete(store))
                                .map_err(|error| error.to_string())?
                        }
                    })
                }
                Ok(_) => Err("The active anchored checkpoint still reaches this object".into()),
                Err(error) => Err(error.to_string()),
            }
        };
        match result {
            Ok(()) => {
                cursor += 1;
                report.deleted_packs += u64::from(name.pack_id().is_some());
                report.deleted_bytes += length;
                if cursor - recorded >= CURSOR_BATCH {
                    record(cursor, ReclaimPhase::Deleting, None)?;
                    recorded = cursor;
                }
            }
            Err(error) => {
                record(cursor, ReclaimPhase::Deleting, Some(error.clone()))?;
                report.refused_deletes.push(RefusedDelete {
                    plan: task.plan,
                    name: name.to_string(),
                    error,
                });
                return Ok(());
            }
        }
    }
    record(cursor, ReclaimPhase::Confirming, None)?;
    if let Ok(store) = open_store() {
        let names = targets
            .into_iter()
            .map(|(name, _)| name)
            .collect::<Vec<_>>();
        confirm_plan(vault, store, &names, task, report)?;
    }
    Ok(())
}

pub(in crate::sync) fn delete_with_recovery_survivor(
    vault: &Vault,
    reader: &dyn ObjectStore,
    head: [u8; 32],
    target: cipherfs::core::ObjectName,
    targets: &std::collections::BTreeSet<cipherfs::core::ObjectName>,
    delete: impl Fn() -> Result<(), String>,
) -> Result<(), String> {
    use crate::sync::stored_artifact::{ArtifactKind, list_artifacts};
    let limits = cipherfs::core::LogicalArtifactLimits::default();
    let Some((_, len)) = target.expected_content() else {
        return Err("Recovery target has no committed length".into());
    };
    if len > limits.max_wire_size_bytes() as u64 {
        return Err("Recovery target exceeds the verification budget".into());
    }
    let Fetch::Found(target_bytes) = reader.get(&target).map_err(|error| error.to_string())? else {
        // A resumed plan may already have deleted the object. Its listing still
        // confirms absence before the plan can publish completion.
        return Ok(());
    };
    for artifact in list_artifacts(reader, ArtifactKind::Recovery, limits)
        .map_err(|error| SyncEngineError::from(error).to_string())?
    {
        if targets.contains(&artifact.logical_name()) {
            continue;
        }
        let Ok(verified) = artifact.read(reader, limits) else {
            continue;
        };
        let (name, bytes) = verified.into_core_candidate();
        if let Some(result) = vault
            .reclaim_with_recovery_survivor(head, (target, &target_bytes), (name, &bytes), &delete)
            .map_err(|error| error.to_string())?
        {
            return result;
        }
    }
    Err("No current recovery envelope survives the reclamation plan".into())
}

/// Read the complete anchored checkpoint before deleting any of its predecessor's objects.
fn confirm_checkpoint_objects(
    reader: &dyn ObjectStore,
    kept: &std::collections::BTreeSet<cipherfs::core::ObjectName>,
    confirmations: &mut std::collections::BTreeMap<cipherfs::core::ObjectName, Result<(), String>>,
) -> Result<(), String> {
    for &name in kept {
        if let Err(error) = confirmations
            .entry(name)
            .or_insert_with(|| match reader.get(&name) {
                Ok(Fetch::Found(bytes)) if name.matches_payload(&bytes) => Ok(()),
                Ok(_) => Err(format!(
                    "Anchored checkpoint object {name} is absent or differs"
                )),
                Err(error) => Err(format!(
                    "Could not confirm anchored checkpoint object {name}: {error}"
                )),
            })
        {
            return Err(error.clone());
        }
    }
    Ok(())
}

/// Confirm each survivor pack's exact name and length, then read back every
/// survivor range from this store and check it holds its unit, before an old
/// pack is deleted. Each check runs at most once per collection round.
fn confirm_survivors(
    vault: &Vault,
    reader: &dyn ObjectStore,
    checks: &[cipherfs::core::vault::SurvivorCheck],
    confirmations: &mut std::collections::BTreeMap<cipherfs::core::ObjectName, Result<(), String>>,
    ranges: &mut std::collections::BTreeMap<
        (cipherfs::core::ObjectName, u64, u64),
        Result<(), String>,
    >,
) -> Result<(), String> {
    let survivors: std::collections::BTreeSet<_> = checks.iter().map(|check| check.pack).collect();
    confirm_survivor_names(reader, &survivors, confirmations)?;
    for check in checks {
        let key = (check.pack, check.offset_bytes, check.length_bytes);
        if let Err(error) = ranges.entry(key).or_insert_with(|| {
            match reader.get_range(&check.pack, check.offset_bytes, check.length_bytes) {
                Ok(Fetch::Found(bytes)) => match vault.check_survivor(check, &bytes) {
                    Ok(true) => Ok(()),
                    Ok(false) => Err(format!(
                        "Survivor {} does not hold the unit its plan names",
                        check.pack
                    )),
                    Err(error) => Err(error.to_string()),
                },
                Ok(Fetch::NotArrived) => Err(format!("Survivor {} is not readable", check.pack)),
                Err(error) => Err(format!("Could not read survivor {}: {error}", check.pack)),
            }
        }) {
            return Err(error.clone());
        }
    }
    Ok(())
}

/// Confirm each exact name and length at most once per collection round.
fn confirm_survivor_names(
    reader: &dyn ObjectStore,
    survivors: &std::collections::BTreeSet<cipherfs::core::ObjectName>,
    confirmations: &mut std::collections::BTreeMap<cipherfs::core::ObjectName, Result<(), String>>,
) -> Result<(), String> {
    for survivor in survivors {
        if let Err(error) = confirmations.entry(survivor.clone()).or_insert_with(|| {
            let (_, length) = survivor
                .expected_content()
                .ok_or_else(|| format!("Invalid survivor {survivor}"))?;
            let name = survivor.to_string();
            let page = reader
                .list(&name, None, 1)
                .map_err(|error| format!("Could not confirm survivor {survivor}: {error}"))?;
            if page
                .entries
                .iter()
                .any(|entry| entry.name == name && entry.size_bytes == length)
            {
                Ok(())
            } else {
                Err(format!(
                    "Survivor {survivor} is absent or differs from its name"
                ))
            }
        }) {
            return Err(error.clone());
        }
    }
    Ok(())
}

/// Confirm absence in every namespace used by the plan before publishing
/// completion with its exact counts.
fn confirm_plan(
    vault: &Vault,
    store: &dyn ObjectStore,
    names: &[cipherfs::core::ObjectName],
    task: &ReclaimTask,
    report: &mut StoreGcReport,
) -> Result<(), SyncEngineError> {
    let planned: std::collections::BTreeSet<_> = names.iter().map(ToString::to_string).collect();
    let prefixes: std::collections::BTreeSet<_> = planned
        .iter()
        .map(|name| {
            let slash = name.find('/').ok_or_else(|| {
                cipherfs::core::Error::Corrupted("Plan target has no object namespace".into())
            })?;
            Ok(&name[..=slash])
        })
        .collect::<cipherfs::core::Result<_>>()?;
    let mut reappeared = false;
    for prefix in prefixes {
        let mut after: Option<String> = None;
        loop {
            let page = match store.list(prefix, after.as_deref(), 1000) {
                Ok(page) => page,
                Err(error) => {
                    tracing::warn!(error = %error, "The reclamation listing will be repeated on a later round");
                    return Ok(());
                }
            };
            reappeared |= page
                .entries
                .iter()
                .any(|entry| planned.contains(&entry.name));
            let Some(next) = page.next_after else { break };
            if after.as_ref().is_some_and(|previous| *previous >= next) {
                return Err(cipherfs::core::Error::Corrupted(
                    "Reclamation listing cursor did not advance".into(),
                )
                .into());
            }
            after = Some(next);
        }
    }
    if reappeared {
        vault.reclaim_progress(
            &task.plan,
            &task.store,
            &ReclaimProgress {
                cursor: 0,
                phase: ReclaimPhase::Deleting,
                last_refusal: None,
            },
        )?;
        report.reappeared_plans.push(task.plan);
        return Ok(());
    }
    match vault.publish_reclamation_completion(&task.plan, &task.store) {
        Ok(published) => report.published_completions += u64::from(published),
        Err(cipherfs::core::Error::Locked(_) | cipherfs::core::Error::NotFound(_)) => {}
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

/// Collect a store after first pulling all available index records.
pub fn synchronize_and_collect(
    vault: &Vault,
    store: &dyn ObjectStore,
) -> Result<StoreGcReport, SyncEngineError> {
    let engine = VaultSyncEngine::new(vault, store);
    let report = engine.synchronize()?;
    Ok(report.gc)
}

#[cfg(test)]
mod survivor_tests {
    use super::*;

    /// An old pack is deleted only after each survivor range is read back
    /// from the store and holds the unit the plan names.
    #[test]
    fn a_survivor_that_does_not_hold_its_unit_keeps_the_old_pack()
    -> Result<(), Box<dyn std::error::Error>> {
        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path().join("vault"), "pw")?;
        let store_path = root.path().join("store");
        std::fs::create_dir(&store_path)?;
        let store = crate::sync::DirectoryObjectStore::open(store_path, Default::default())?;
        let mut body = vec![0x5a_u8; 4096];
        let (unit_id, unit) = vault.seal_unit_for_test(b"survivor plaintext")?;
        body[128..128 + unit.len()].copy_from_slice(&unit);
        let pack = cipherfs::core::PackId::new(
            vault.device_id()?,
            1,
            *blake3::hash(&body).as_bytes(),
            body.len() as u64,
        )?;
        let name = cipherfs::core::ObjectName::pack_slot(pack);
        let current_epoch = vault.current_epoch()?;
        let check = |offset_bytes: u64| cipherfs::core::vault::SurvivorCheck {
            store: cipherfs::core::StoreId([7; 16]),
            pack: name,
            offset_bytes,
            length_bytes: unit.len() as u64,
            unit: unit_id,
            encryption: cipherfs::core::index::UnitEncryption {
                scheme: cipherfs::core::index::ContentScheme::CURRENT,
                epoch: current_epoch,
                subtree: cipherfs::core::index::SubtreeId::ROOT,
            },
        };
        let confirm = |checks: &[cipherfs::core::vault::SurvivorCheck]| {
            confirm_survivors(
                &vault,
                &store,
                checks,
                &mut BTreeMap::new(),
                &mut BTreeMap::new(),
            )
        };

        let absent = confirm(&[check(128)]).expect_err("an absent survivor is refused");
        assert!(absent.contains("absent"), "{absent}");
        store.put(&name, &mut body.as_slice())?;
        confirm(&[check(128)])?;
        let wrong = confirm(&[check(128), check(129)]).expect_err("wrong bytes are refused");
        assert!(wrong.contains("does not hold the unit"), "{wrong}");
        Ok(())
    }
}
