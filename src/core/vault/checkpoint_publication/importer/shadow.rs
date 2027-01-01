//! Fenced, durable native baseline for unified checkpoint materialization.

use super::*;
use crate::core::storage::{MetadataStore, checkpoint_fence as fences};

pub(super) mod activate;
#[cfg(test)]
mod child_count_tests;
mod controls;
mod execute;
mod inputs;
mod install_packs;
mod members;
mod merge;
#[cfg(test)]
mod own_activation_tests;
mod packs;
mod post_publish;
#[cfg(test)]
mod post_publish_tests;
pub use post_publish::CheckpointMaintenanceProgress;
mod reset;
mod retire;
mod schedule;
#[cfg(test)]
#[cfg(feature = "work-metrics")]
mod source_tests;
mod views;

const SHADOW_BASELINE: i32 = pb::LocalCheckpointShadowProgressPhase::Baseline as i32;
const SHADOW_SOURCES: i32 = pb::LocalCheckpointShadowProgressPhase::Sources as i32;
const SHADOW_CONTAINERS: i32 = pb::LocalCheckpointShadowProgressPhase::Containers as i32;
const SHADOW_ORIGINALS: i32 = pb::LocalCheckpointShadowProgressPhase::Originals as i32;
const SHADOW_RETAINED: i32 = pb::LocalCheckpointShadowProgressPhase::Retained as i32;
const SHADOW_MERGING: i32 = pb::LocalCheckpointShadowProgressPhase::Merging as i32;
const SHADOW_MERGED: i32 = pb::LocalCheckpointShadowProgressPhase::Merged as i32;
const SHADOW_SCHEDULING: i32 = pb::LocalCheckpointShadowProgressPhase::Scheduling as i32;
const SHADOW_ORDERED: i32 = pb::LocalCheckpointShadowProgressPhase::Ordered as i32;
const SHADOW_RESETTING_SHARED_REFERENCES: i32 =
    pb::LocalCheckpointShadowProgressPhase::ResettingSharedReferences as i32;
const SHADOW_REFERENCES_RESET: i32 = pb::LocalCheckpointShadowProgressPhase::ReferencesReset as i32;
const SHADOW_CLEARING_REGISTERED_SHARED_PROJECTION_ROWS: i32 =
    pb::LocalCheckpointShadowProgressPhase::ClearingRegisteredSharedProjectionRows as i32;
const SHADOW_REGISTERED_ROWS_CLEARED: i32 =
    pb::LocalCheckpointShadowProgressPhase::RegisteredRowsCleared as i32;
const SHADOW_PREPARING_CONTROL_STATE: i32 =
    pb::LocalCheckpointShadowProgressPhase::PreparingControlState as i32;
const SHADOW_CONTROL_STATE_PREPARED: i32 =
    pb::LocalCheckpointShadowProgressPhase::ControlStatePrepared as i32;
const SHADOW_COMPLETE_CATALOGUE_PREFLIGHT: i32 =
    pb::LocalCheckpointShadowProgressPhase::CompleteCataloguePreflight as i32;
const SHADOW_CATALOGUES_AND_LATER_LOCATORS_CHECKED: i32 =
    pb::LocalCheckpointShadowProgressPhase::CataloguesAndLaterLocatorsChecked as i32;
const SHADOW_INSTALLING_VERIFIED_CATALOGUE_PROJECTIONS: i32 =
    pb::LocalCheckpointShadowProgressPhase::InstallingVerifiedCatalogueProjections as i32;
const SHADOW_CATALOGUES_INSTALLED_PRIVATELY: i32 =
    pb::LocalCheckpointShadowProgressPhase::CataloguesInstalledPrivately as i32;
const SHADOW_PROJECTING_INDEPENDENTLY_VERIFIED_MEMBERS: i32 =
    pb::LocalCheckpointShadowProgressPhase::ProjectingIndependentlyVerifiedMembers as i32;
const SHADOW_MEMBERS_PROJECTED_PRIVATELY: i32 =
    pb::LocalCheckpointShadowProgressPhase::MembersProjectedPrivately as i32;
const SHADOW_EXECUTING_ORIGINAL_EFFECTS: i32 =
    pb::LocalCheckpointShadowProgressPhase::ExecutingOriginalEffects as i32;
const SHADOW_ORIGINAL_EFFECTS_APPLIED_PRIVATELY: i32 =
    pb::LocalCheckpointShadowProgressPhase::OriginalEffectsAppliedPrivately as i32;

const RETIREMENT_RETAINED: i32 =
    crate::core::wire::metadata_generated::LocalCheckpointRetirementPhase::Retained as i32;
const RETIREMENT_DELETION_INTENT: i32 =
    crate::core::wire::metadata_generated::LocalCheckpointRetirementPhase::PrivateFileDeletionIntent
        as i32;
const RETIREMENT_DIRECTORY_SYNCED: i32 =
    crate::core::wire::metadata_generated::LocalCheckpointRetirementPhase::DirectoryRemovalSynced
        as i32;

const PREFIX: &[u8] = b"checkpoint-shadow/v1/";
const IDENTITY: &[u8] = b"checkpoint-shadow-identity/v1";
const PROGRESS: &[u8] = b"checkpoint-shadow-progress/v1";
const ROW_MAX_BYTES: usize = 40 * 1024 * 1024;
const REGISTRATION_MAX_BYTES: usize = 16 * 1024;

fn layout_hash() -> [u8; 32] {
    baseline_layout_hash(false)
}

fn baseline_layout_hash(legacy: bool) -> [u8; 32] {
    let mut hasher =
        blake3::Hasher::new_derive_key(crate::core::format::labels::LOCAL_CHECKPOINT_SHADOW_LAYOUT);
    let mut tables = crate::core::storage::cas::checkpoint_baseline_tables();
    if legacy {
        tables.retain(|table| {
            !matches!(
                table.name(),
                "anchors" | "anchor_head" | "anchor_locks" | "fences"
            )
        });
    }
    hasher.update(&(tables.len() as u32).to_be_bytes());
    for table in tables {
        hasher.update(&(table.name().len() as u32).to_be_bytes());
        hasher.update(table.name().as_bytes());
    }
    *hasher.finalize().as_bytes()
}

/// Captured limits for the inactive native shadow baseline.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CheckpointShadowOptions {
    /// Native rows copied per transaction, 1..4096.
    pub step_max_count: usize,
    /// Complete native key/value bytes per transaction,64 KiB..40 MiB.
    pub step_max_bytes: usize,
    /// Independent verification database cache, 1..64 MiB.
    pub database_cache_bytes: usize,
}
impl Default for CheckpointShadowOptions {
    fn default() -> Self {
        Self {
            step_max_count: 4096,
            step_max_bytes: ROW_MAX_BYTES,
            database_cache_bytes: 16 * 1024 * 1024,
        }
    }
}
impl CheckpointShadowOptions {
    fn proto(self) -> Result<pb::LocalCheckpointStepBudget> {
        if !(1..=4096).contains(&self.step_max_count)
            || !(64 * 1024..=ROW_MAX_BYTES).contains(&self.step_max_bytes)
            || !(1024 * 1024..=64 * 1024 * 1024).contains(&self.database_cache_bytes)
        {
            return Err(Error::InvalidConfig(
                "Checkpoint shadow bounds are out of range".into(),
            ));
        }
        Ok(pb::LocalCheckpointStepBudget {
            step_max_count: self.step_max_count as u32,
            step_max_bytes: self.step_max_bytes as u64,
            database_cache_bytes: self.database_cache_bytes as u64,
        })
    }
    fn decode(p: &pb::LocalCheckpointStepBudget) -> Result<Self> {
        let result = Self {
            step_max_count: p.step_max_count as usize,
            step_max_bytes: usize::try_from(p.step_max_bytes).map_err(db_error)?,
            database_cache_bytes: usize::try_from(p.database_cache_bytes).map_err(db_error)?,
        };
        result.proto()?;
        Ok(result)
    }
}

/// Durable preparation phase; retained inputs are still inactive candidates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckpointShadowPhase {
    /// Copying the exact frozen native baseline.
    CopyingBase,
    /// Installing complete original source facts and exact clocks.
    SourceFacts,
    /// Retaining actual independently reconstructed signed containers.
    ReconstructedContainers,
    /// Retaining complete opaque originals, without selecting shared state.
    OriginalInputs,
    /// All checked source facts, reconstructed containers and originals are retained.
    InputsRetained,
    /// Collecting complete checkpoint, ordinary, archived and own original carriers.
    MergingOriginals,
    /// The complete inactive original union is ready for shared causal selection.
    OriginalsMerged,
    /// Building a resumable causal source graph and deterministic ready queue.
    SchedulingSources,
    /// Every source has an exact private causal position; effects remain inactive.
    SourcesScheduled,
    /// Validating and releasing shared occurrences inside the inactive builder.
    ResettingSharedReferences,
    /// Shared occurrences and flags are reset; local-only owners remain intact.
    SharedReferencesReset,
    /// Removing obsolete registered shared projection roots and owned metadata pages.
    ClearingSharedProjectionRows,
    /// The registered shared projection roots are empty; control preparation and selection remain.
    SharedProjectionRowsCleared,
    /// Preparing empty policy roots, control caches and inactive own/pack flags.
    PreparingControls,
    /// Control state is prepared; pack preflight and original selection remain.
    ControlsPrepared,
    /// Checking complete original first catalogues in private native orderings.
    PreflightingPackCatalogues,
    /// Every original catalogue and later locator is checked; no effects are selected.
    PackCataloguesPrepared,
    /// Installing immutable ranges, then activating each complete original slot.
    InstallingPackCatalogues,
    /// Original native catalogue projections are complete; shared file selection remains.
    PackCataloguesInstalled,
    /// Restoring member names, roles and capabilities from independent final authority.
    ProjectingMembers,
    /// Complete private member projection; file and retirement selection remain.
    MembersProjected,
    /// Applying real originals in causal source order inside the private generation.
    ExecutingOriginals,
    /// Original file/control effects and final target refresh are privately applied.
    OriginalEffectsApplied,
}
fn phase(value: i32) -> Result<CheckpointShadowPhase> {
    match value {
        SHADOW_BASELINE => Ok(CheckpointShadowPhase::CopyingBase),
        SHADOW_SOURCES => Ok(CheckpointShadowPhase::SourceFacts),
        SHADOW_CONTAINERS => Ok(CheckpointShadowPhase::ReconstructedContainers),
        SHADOW_ORIGINALS => Ok(CheckpointShadowPhase::OriginalInputs),
        SHADOW_RETAINED => Ok(CheckpointShadowPhase::InputsRetained),
        SHADOW_MERGING => Ok(CheckpointShadowPhase::MergingOriginals),
        SHADOW_MERGED => Ok(CheckpointShadowPhase::OriginalsMerged),
        SHADOW_SCHEDULING => Ok(CheckpointShadowPhase::SchedulingSources),
        SHADOW_ORDERED => Ok(CheckpointShadowPhase::SourcesScheduled),
        SHADOW_RESETTING_SHARED_REFERENCES => Ok(CheckpointShadowPhase::ResettingSharedReferences),
        SHADOW_REFERENCES_RESET => Ok(CheckpointShadowPhase::SharedReferencesReset),
        SHADOW_CLEARING_REGISTERED_SHARED_PROJECTION_ROWS => {
            Ok(CheckpointShadowPhase::ClearingSharedProjectionRows)
        }
        SHADOW_REGISTERED_ROWS_CLEARED => Ok(CheckpointShadowPhase::SharedProjectionRowsCleared),
        SHADOW_PREPARING_CONTROL_STATE => Ok(CheckpointShadowPhase::PreparingControls),
        SHADOW_CONTROL_STATE_PREPARED => Ok(CheckpointShadowPhase::ControlsPrepared),
        SHADOW_COMPLETE_CATALOGUE_PREFLIGHT => {
            Ok(CheckpointShadowPhase::PreflightingPackCatalogues)
        }
        SHADOW_CATALOGUES_AND_LATER_LOCATORS_CHECKED => {
            Ok(CheckpointShadowPhase::PackCataloguesPrepared)
        }
        SHADOW_INSTALLING_VERIFIED_CATALOGUE_PROJECTIONS => {
            Ok(CheckpointShadowPhase::InstallingPackCatalogues)
        }
        SHADOW_CATALOGUES_INSTALLED_PRIVATELY => Ok(CheckpointShadowPhase::PackCataloguesInstalled),
        SHADOW_PROJECTING_INDEPENDENTLY_VERIFIED_MEMBERS => {
            Ok(CheckpointShadowPhase::ProjectingMembers)
        }
        SHADOW_MEMBERS_PROJECTED_PRIVATELY => Ok(CheckpointShadowPhase::MembersProjected),
        SHADOW_EXECUTING_ORIGINAL_EFFECTS => Ok(CheckpointShadowPhase::ExecutingOriginals),
        SHADOW_ORIGINAL_EFFECTS_APPLIED_PRIVATELY => {
            Ok(CheckpointShadowPhase::OriginalEffectsApplied)
        }
        _ => Err(invalid("Unknown checkpoint shadow input phase")),
    }
}

/// A copied baseline and retained inputs are not an active checkpoint generation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckpointShadowProgress {
    /// Exact durable preparation phase.
    pub phase: CheckpointShadowPhase,
    /// Persistent allocation of this exact writer fence, never reused.
    pub generation: u64,
    /// Exact verified input admission revision captured by this shadow.
    pub admission_revision: u64,
    /// Complete native baseline rows copied, including later ordinary/local inputs.
    pub copied_row_count: u64,
    /// Complete source tables copied from the fenced baseline.
    pub copied_table_count: usize,
    /// Complete baseline is present; this is not an active-generation capability.
    pub base_copied: bool,
    /// An explicit abort released the writer fence and retained inactive data.
    pub cancelled: bool,
    /// All immutable input facts are retained; no shared selection has occurred.
    pub input_facts_ready: bool,
    /// Complete checkpoint and frozen ordinary originals have entered the same inactive pool.
    pub originals_merged: bool,
    /// Unique complete original carrier positions in the unified inactive pool.
    pub merged_original_record_count: u64,
    /// Complete sources have a durable private causal order, without selected views.
    pub causal_sources_ready: bool,
    /// Complete source positions emitted into the private causal order.
    pub scheduled_source_count: u64,
    /// Complete private shared-reference reset; no active views are published.
    pub shared_references_reset: bool,
    /// Shared occurrences released in the inactive native builder.
    pub released_shared_reference_count: u64,
    /// Registered shared file/member/retirement roots are empty, without new selection.
    pub shared_projection_rows_cleared: bool,
    /// Obsolete root rows removed from the fixed private projection registry.
    pub cleared_projection_row_count: u64,
    /// Individually authenticated obsolete metadata pages removed.
    pub cleared_projection_page_count: u64,
    /// Private control reset is complete; original effects still require preflight and selection.
    pub control_state_prepared: bool,
    /// Complete first-catalogue and later-locator proofs, without active effects.
    pub pack_catalogues_prepared: bool,
    /// Native catalogue projections are complete in the private generation.
    pub pack_catalogues_installed: bool,
    /// Member presentation and original admission bodies are restored privately.
    pub members_projected: bool,
    /// Complete original effects; this is not active publication or maintenance quiescence.
    pub original_effects_applied: bool,
    /// The complete native generation is installed in the primary database.
    pub published: bool,
    /// Closed private workspace roots have been durably removed.
    pub private_retired: bool,
    /// Complete source descriptors installed through the exact captured F.
    pub staged_source_count: u64,
    /// Complete original record inputs retained in the candidate queue.
    pub retained_original_record_count: u64,
    /// Complete independently signed reconstruction containers retained unchanged.
    pub reconstructed_container_count: u64,
}

/// Exact primary-database acknowledgement; abort needs no intact scratch file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckpointShadowAbort {
    /// Released writer-fence allocation.
    pub generation: u64,
    /// Original verified input revision captured by that allocation.
    pub admission_revision: u64,
    /// Exact registration is durably cancelled and cannot activate.
    pub cancelled: bool,
}

struct Registration(pb::LocalCheckpointShadowRegistration);
impl Registration {
    fn fence(&self) -> Result<fences::Fence> {
        let value =
            fences::Fence(required(self.0.fence.as_ref(), "checkpoint shadow fence")?.clone());
        value.encode_wire()?;
        Ok(value)
    }
    fn options(&self) -> Result<CheckpointShadowOptions> {
        CheckpointShadowOptions::decode(required(
            self.0.options.as_ref(),
            "checkpoint shadow bounds",
        )?)
    }
    fn identity(&self) -> Vec<u8> {
        let mut p = self.0.clone();
        p.ready = false;
        p.cancelled = false;
        p.published = false;
        p.published_progress.clear();
        p.retirement_phase = RETIREMENT_RETAINED;
        p.encode_to_vec()
    }
}
impl WireValue for Registration {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        let name = ObjectName::parse_checked(&self.0.manifest_object_name)?;
        let current_count = crate::core::storage::cas::checkpoint_baseline_tables().len();
        let current_layout = self.0.source_row_counts.len() == current_count
            && self.0.source_layout_hash.as_slice() == layout_hash();
        let legacy_layout = self.0.published
            && self.0.source_row_counts.len() == current_count - 4
            && self.0.source_layout_hash.as_slice() == baseline_layout_hash(true);
        if digest(name)?.as_slice() != self.fence()?.0.manifest_hash
            || !(current_layout || legacy_layout)
            || (self.0.published
                && (!self.0.ready || self.0.cancelled || self.0.published_progress.is_empty()))
            || (!self.0.published && !self.0.published_progress.is_empty())
            || !(RETIREMENT_RETAINED..=RETIREMENT_DIRECTORY_SYNCED)
                .contains(&self.0.retirement_phase)
            || (self.0.retirement_phase != RETIREMENT_RETAINED
                && !self.0.published
                && !self.0.cancelled)
            || self.0.restarted_from_generation >= self.fence()?.0.generation
        {
            return Err(invalid("Checkpoint shadow registration context differs"));
        }
        if self.0.published
            && State::decode_wire(&self.0.published_progress)?
                .0
                .native_row_counts
                .len()
                != self.0.source_row_counts.len()
        {
            return Err(invalid("Checkpoint shadow receipt baseline differs"));
        }
        self.options()?;
        let bytes = self.0.encode_to_vec();
        if bytes.len() > REGISTRATION_MAX_BYTES {
            return Err(invalid("Checkpoint shadow registration exceeds its bound"));
        }
        Ok(bytes)
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > REGISTRATION_MAX_BYTES {
            return Err(invalid("Checkpoint shadow registration exceeds its bound"));
        }
        let value = Self(canonical(bytes)?);
        value.encode_wire()?;
        Ok(value)
    }
}
struct State(pb::LocalCheckpointShadowProgress);
impl WireValue for State {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        let current_count = crate::core::storage::cas::checkpoint_baseline_tables().len();
        let legacy_complete = self.0.phase == SHADOW_ORIGINAL_EFFECTS_APPLIED_PRIVATELY
            && self.0.table_index as usize == current_count - 4
            && self.0.native_row_counts.len() == current_count - 4;
        let count = if legacy_complete {
            current_count - 4
        } else {
            current_count
        };
        phase(self.0.phase)?;
        if self.0.table_index as usize > count
            || self
                .0
                .after_key
                .as_ref()
                .is_some_and(|key| key.len() > 4096)
            || self.0.base_copied != (self.0.table_index as usize == count)
            || (self.0.base_copied && self.0.after_key.is_some())
            || self.0.base_copied != (self.0.phase > SHADOW_BASELINE)
            || self
                .0
                .after_input_key
                .as_ref()
                .is_some_and(|key| key.is_empty() || key.len() > 164)
            || (self.0.phase == SHADOW_BASELINE
                && (!self.0.native_row_counts.is_empty()
                    || self.0.staged_source_count != 0
                    || self.0.retained_original_record_count != 0
                    || self.0.reconstructed_container_count != 0
                    || self.0.visited_input_count != 0))
            || (self.0.phase > SHADOW_BASELINE
                && (self.0.native_row_counts.len() != count || self.0.next_sequence == 0))
        {
            return Err(invalid("Invalid checkpoint shadow copy cursor"));
        }
        Ok(self.0.encode_to_vec())
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > 8192 {
            return Err(invalid("Checkpoint shadow cursor exceeds its bound"));
        }
        let value = Self(canonical(bytes)?);
        value.encode_wire()?;
        Ok(value)
    }
}
fn key(name: ObjectName) -> Result<Vec<u8>> {
    Ok([PREFIX, &digest(name)?].concat())
}
fn registered(inner: &VaultInner, name: ObjectName) -> Result<Registration> {
    let row = inner
        .db
        .read()?
        .get_sealed_bounded::<Registration>(
            Table::CompactionJournal,
            &key(name)?,
            REGISTRATION_MAX_BYTES,
        )?
        .ok_or_else(|| Error::not_found("Checkpoint shadow has not been started"))?;
    if row.0.manifest_object_name != name.to_string() {
        return Err(invalid("Checkpoint shadow claim name differs"));
    }
    Ok(row)
}
pub(super) fn latest_published_name(tx: &impl TxRead) -> Result<Option<ObjectName>> {
    let mut latest = None;
    tx.visit_raw(
        Table::CompactionJournal,
        PREFIX,
        Some(&crate::core::helpers::prefix_end(PREFIX)),
        |row_key, sealed| {
            if sealed.len() > REGISTRATION_MAX_BYTES + 256 {
                return Err(invalid(
                    "Checkpoint shadow registration exceeds its sealed bound",
                ));
            }
            let row: Registration = tx.open_sealed(Table::CompactionJournal, row_key, sealed)?;
            if row.0.published {
                let name = ObjectName::parse_checked(&row.0.manifest_object_name)?;
                if key(name)? != row_key {
                    return Err(invalid("Checkpoint shadow registration key differs"));
                }
                let generation = row.fence()?.0.generation;
                if latest.is_none_or(|(prior, _)| generation > prior) {
                    latest = Some((generation, name));
                }
            }
            Ok(())
        },
    )?;
    Ok(latest.map(|(_, name)| name))
}

pub(super) fn published_admission(inner: &VaultInner, name: ObjectName) -> Result<(u64, u64)> {
    let row = registered(inner, name)?;
    if !row.0.published {
        return Err(Error::InvalidConfig(
            "Only published checkpoint inputs can be reclaimed".into(),
        ));
    }
    let fence = row.fence()?;
    Ok((fence.0.generation, fence.0.admission_revision))
}
fn report(row: &Registration, p: &State) -> Result<CheckpointShadowProgress> {
    let fence = row.fence()?;
    Ok(CheckpointShadowProgress {
        phase: phase(p.0.phase)?,
        generation: fence.0.generation,
        admission_revision: fence.0.admission_revision,
        copied_row_count: p.0.copied_row_count,
        copied_table_count: p.0.table_index as usize,
        base_copied: p.0.base_copied,
        cancelled: row.0.cancelled,
        input_facts_ready: p.0.phase >= SHADOW_RETAINED,
        originals_merged: p.0.phase >= SHADOW_MERGED,
        merged_original_record_count: p.0.merged_original_record_count,
        causal_sources_ready: p.0.phase >= SHADOW_ORDERED,
        scheduled_source_count: p.0.scheduled_source_count,
        shared_references_reset: p.0.phase >= SHADOW_REFERENCES_RESET,
        released_shared_reference_count: p.0.released_shared_reference_count,
        shared_projection_rows_cleared: p.0.phase >= SHADOW_REGISTERED_ROWS_CLEARED,
        control_state_prepared: p.0.phase >= SHADOW_CONTROL_STATE_PREPARED,
        pack_catalogues_prepared: p.0.phase >= SHADOW_CATALOGUES_AND_LATER_LOCATORS_CHECKED,
        pack_catalogues_installed: p.0.phase >= SHADOW_CATALOGUES_INSTALLED_PRIVATELY,
        members_projected: p.0.phase >= SHADOW_MEMBERS_PROJECTED_PRIVATELY,
        original_effects_applied: p.0.phase >= SHADOW_ORIGINAL_EFFECTS_APPLIED_PRIVATELY,
        published: row.0.published,
        private_retired: row.0.retirement_phase == RETIREMENT_DIRECTORY_SYNCED,
        cleared_projection_row_count: p.0.cleared_projection_row_count,
        cleared_projection_page_count: p.0.cleared_projection_page_count,
        staged_source_count: p.0.staged_source_count,
        retained_original_record_count: p.0.retained_original_record_count,
        reconstructed_container_count: p.0.reconstructed_container_count,
    })
}

struct Shadow {
    db: MetadataStore,
    execution: Arc<crate::core::vault::devices::VerifiedAuthorityMembership>,
    /// Compacted versions certified by the staged enrollment archive head,
    /// needed during private shadow execution before `activate.rs` installs
    /// `COMPACTED_VERSION` rows into `Table::Settings`.
    archived_compacted: Arc<BTreeSet<crate::core::index::VersionId>>,
    /// The importing device, whose own sources may name positions it holds
    /// only through its enrollment proof.
    own: DeviceId,
}

/// Retain the independently verified active archive. Additional sparse proof
/// knowledge is activated only within the checkpoint cut or frozen applied prefix.
fn execution_authority(
    inner: &VaultInner,
    name: ObjectName,
) -> Result<Arc<crate::core::vault::devices::VerifiedAuthorityMembership>> {
    let manifest = claim(inner, name, &super::store::registration(inner, name)?)?;
    cached_authority(
        inner,
        |cache| &mut cache.execution,
        name,
        &manifest,
        || build_execution_authority(inner, name, &manifest),
    )
}

fn build_execution_authority(
    inner: &VaultInner,
    name: ObjectName,
    manifest: &Manifest,
) -> Result<crate::core::vault::devices::VerifiedAuthorityMembership> {
    let authority = verify::authority_view(inner, name, manifest)?;
    let tx = inner.db.read()?;
    let mut through: BTreeMap<_, _> = tx
        .all_frontiers()?
        .into_iter()
        .map(|(device, frontier)| (device, frontier.applied_seq))
        .collect();
    for tip in &manifest.frontier {
        through
            .entry(tip.device)
            .and_modify(|seq| *seq = (*seq).max(tip.seq))
            .or_insert(tip.seq);
    }
    let mut events = Vec::new();
    for event in &authority.events {
        let retained = tx
            .get_raw_prefix(
                Table::AuthoritySegments,
                &crate::core::storage::metadata_store::segment_key(&event.device, event.seq),
                0,
            )?
            .is_some();
        if retained
            || through
                .get(&event.device)
                .is_some_and(|seq| event.seq <= *seq)
        {
            events.push(event.clone());
        }
    }
    let membership = match &authority.archive {
        Some(archive) => archive.chain.rebuild_membership(&events, None)?,
        None => inner.rebuild_membership(&events, None)?,
    };
    Ok(crate::core::vault::devices::VerifiedAuthorityMembership { events, membership })
}

fn execution_policy_authority(
    inner: &VaultInner,
    name: ObjectName,
    execution: &crate::core::vault::devices::VerifiedAuthorityMembership,
) -> Result<crate::core::vault::devices::VerifiedPolicyAuthority> {
    let tx = inner.db.read()?;
    let head = if let Some(archive) = super::enrollment_archive_for_checkpoint(inner, &tx, name)? {
        Some(archive.proof.candidate.hash()?)
    } else {
        crate::core::storage::anchor_archive::head_header(&tx)?.map(|head| head.hash)
    };
    execution.policy_authority(head)
}

impl Shadow {
    fn open(
        path: &std::path::Path,
        inner: &VaultInner,
        name: ObjectName,
        row: &Registration,
    ) -> Result<Self> {
        let fence = row.fence()?;
        let mut db = inner.db.checkpoint_root_view(fence, row.0.cancelled)?;
        let execution = execution_authority(inner, name)?;
        // Old certificates remain under the frozen active context during copy
        // and reset. Only the complete empty policy root can use the new one.
        let (reset, executing) = {
            let tx = db.read()?;
            let has_settings = tx.table_exists(Table::Settings)?;
            if row.0.ready && !has_settings {
                return Err(invalid("Checkpoint inactive settings root is missing"));
            }
            let phase = if has_settings {
                tx.get_sealed_bounded::<State>(Table::Settings, PROGRESS, 8192 + 256)?
                    .map(|state| state.0.phase)
            } else {
                None
            };
            (
                phase.is_some_and(|p| p >= SHADOW_PREPARING_CONTROL_STATE),
                phase.is_some_and(|p| p >= SHADOW_MEMBERS_PROJECTED_PRIVATELY),
            )
        };
        if reset {
            db = db
                .with_checkpoint_authority(&execution_policy_authority(inner, name, &execution)?)?;
        }
        let archived_compacted = if executing {
            let primary = inner.db.read()?;
            if let Some(archived) = super::enrollment_archive_for_checkpoint(inner, &primary, name)?
                && !archived.proof.candidate.compacted_versions.is_empty()
            {
                let lookup_key = |ep: KeyEpoch| inner.index_keys.get(&ep).map(|k| **k);
                crate::core::index::finality::retained_state::compacted_versions_with_keys(
                    archived.proof.candidate.vault_id,
                    archived.proof.candidate.height,
                    &archived.proof.candidate.compacted_versions,
                    None,
                    &lookup_key,
                    &mut |object| super::super::bootstrap::read(path, object),
                )?
            } else {
                BTreeSet::new()
            }
        } else {
            BTreeSet::new()
        };
        Ok(Self {
            db,
            execution,
            archived_compacted: Arc::new(archived_compacted),
            own: inner.device_id,
        })
    }
    fn state(&self, row: &Registration) -> Result<State> {
        let read = self.db.read()?;
        let p = self.journal_in(row, &read)?;
        merge::check_progress(&read, &p, false)?;
        schedule::check(&read, self.own, &p, false)?;
        if p.0.phase < SHADOW_EXECUTING_ORIGINAL_EFFECTS {
            reset::check(&read, &p)?;
            views::check(&read, &p)?;
            controls::check(&read, &p)?;
            install_packs::check(&read, &p)?;
        }
        packs::check(&read, &p)?;
        members::check(&read, &p)?;
        execute::check(&read, &p)?;
        Ok(p)
    }
    fn journal(&self, row: &Registration) -> Result<State> {
        self.journal_in(row, &self.db.read()?)
    }
    fn journal_in(
        &self,
        row: &Registration,
        read: &crate::core::storage::metadata_store::ReadTx<'_>,
    ) -> Result<State> {
        if read
            .get_sealed_bounded::<Vec<u8>>(Table::Settings, IDENTITY, REGISTRATION_MAX_BYTES + 256)?
            .as_deref()
            != Some(row.identity().as_slice())
        {
            return Err(invalid("Checkpoint native shadow identity differs"));
        }
        let p = read
            .get_sealed_bounded::<State>(Table::Settings, PROGRESS, 8192 + 256)?
            .ok_or_else(|| invalid("Checkpoint native shadow progress is missing"))?;
        check_counts(read, row, &p)?;
        inputs::check_queue_count(read, &p)?;
        Ok(p)
    }
}

fn initialize_inactive_roots(primary: &MetadataStore, inactive: &MetadataStore) -> Result<()> {
    let source = primary.read()?;
    let tx = inactive.write()?;
    let native = tx.coordinated_transaction()?;
    for table in Table::ALL {
        drop(native.open_table(table.definition()).map_err(db_error)?);
    }
    for table in crate::core::storage::cas::checkpoint_baseline_tables() {
        drop(native.open_table(table).map_err(db_error)?);
    }
    if tx
        .get_raw(Table::Settings, crate::core::storage::schema::SCHEMA_KEY)?
        .is_none()
    {
        for key in [
            crate::core::storage::schema::SCHEMA_KEY,
            crate::core::storage::metadata_store::ANCHOR_TABLE_MARKER,
            crate::core::storage::metadata_store::RECLAIMER_TABLE_MARKER,
        ] {
            let value = source
                .get_raw(Table::Settings, key)?
                .ok_or_else(|| invalid("Primary checkpoint settings marker is missing"))?;
            tx.put_raw(Table::Settings, key, &value)?;
        }
    }
    drop(source);
    tx.commit()
}

fn contribution_baseline(table: crate::core::storage::kv::TableDef<'_>) -> bool {
    table.name() == crate::core::storage::metadata_store::ORIGINAL_POOL.name()
}

fn baseline_range<'a>(
    table: crate::core::storage::kv::TableDef<'_>,
    after: Option<&'a [u8]>,
) -> (std::ops::Bound<&'a [u8]>, std::ops::Bound<&'a [u8]>) {
    use std::ops::Bound::Included;
    if contribution_baseline(table) {
        let range = crate::core::storage::metadata_store::CONTRIBUTION_POOL_RANGE;
        let lower = after.map_or(Included(range.start), Excluded);
        (lower, Excluded(range.end))
    } else {
        (after.map_or(Unbounded, Excluded), Unbounded)
    }
}

fn check_counts(
    read: &crate::core::storage::metadata_store::ReadTx<'_>,
    row: &Registration,
    state: &State,
) -> Result<()> {
    let tables = crate::core::storage::cas::checkpoint_baseline_tables();
    if state.0.phase > SHADOW_BASELINE {
        for (table, expected) in tables.iter().zip(&state.0.native_row_counts) {
            let count = if contribution_baseline(*table) {
                read.row_count(Table::CheckpointContributions)?
            } else {
                read.native()
                    .open_table(*table)
                    .map_err(db_error)?
                    .len()
                    .map_err(db_error)?
            };
            if count != *expected {
                return Err(invalid(
                    "Checkpoint shadow input roots differ from committed cardinalities",
                ));
            }
        }
        if state.0.copied_row_count
            != row
                .0
                .source_row_counts
                .iter()
                .try_fold(0u64, |sum, count| {
                    sum.checked_add(*count)
                        .ok_or_else(|| invalid("Checkpoint baseline total overflow"))
                })?
        {
            return Err(invalid(
                "Checkpoint shadow input phase lacks a complete baseline",
            ));
        }
        return Ok(());
    }
    let current = state.0.table_index as usize;
    let mut count = 0u64;
    for (index, table) in tables.iter().enumerate() {
        let length = if contribution_baseline(*table) {
            read.row_count(Table::CheckpointContributions)?
        } else {
            read.native()
                .open_table(*table)
                .map_err(db_error)?
                .len()
                .map_err(db_error)?
        };
        let settings = table.name() == Table::Settings.name();
        let schema_copied = index < current
            || (index == current
                && state
                    .0
                    .after_key
                    .as_deref()
                    .is_some_and(|key| key >= b"schema".as_slice()));
        let marker_copied = index < current
            || (index == current
                && state.0.after_key.as_deref().is_some_and(|key| {
                    key >= crate::core::storage::metadata_store::ANCHOR_TABLE_MARKER
                }));
        let reclaimer_marker_copied = index < current
            || (index == current
                && state.0.after_key.as_deref().is_some_and(|key| {
                    key >= crate::core::storage::metadata_store::RECLAIMER_TABLE_MARKER
                }));
        let reserved = if settings {
            2 + u64::from(!schema_copied)
                + u64::from(!marker_copied)
                + u64::from(!reclaimer_marker_copied)
        } else {
            0
        };
        let copied = length
            .checked_sub(reserved)
            .ok_or_else(|| invalid("Checkpoint shadow baseline roots lost reserved rows"))?;
        if (index < current && copied != row.0.source_row_counts[index])
            || (index == current && copied > row.0.source_row_counts[index])
            || (index > current && copied != 0)
        {
            return Err(invalid(
                "Checkpoint shadow native cardinality differs from its cursor",
            ));
        }
        count = count
            .checked_add(copied)
            .ok_or_else(|| invalid("Checkpoint shadow row count overflow"))?;
    }
    if count != state.0.copied_row_count {
        return Err(invalid("Checkpoint shadow total row count differs"));
    }
    Ok(())
}

fn verified_revision(inner: &VaultInner, path: &std::path::Path, name: ObjectName) -> Result<u64> {
    let row = super::store::registration(inner, name)?;
    if !row.0.ready {
        return Err(Error::InvalidConfig(
            "Checkpoint input scratch is not ready".into(),
        ));
    }
    let manifest = claim(inner, name, &row)?;
    verify::authority_view(inner, name, &manifest)?;
    if let Some(receipt) = super::retire::load(&inner.db.read()?, name)? {
        super::retire::usable(inner, path, name, &row, &manifest, &receipt)?;
        return Ok(receipt.progress()?.revision);
    }
    let options =
        CheckpointImportOptions::decode(required(row.0.options.as_ref(), "import options")?)?;
    let scratch = Scratch::open(path, name, options, false)?;
    let tx = inner.db.read()?;
    let write = scratch.db.begin_write().map_err(db_error)?;
    let p = checked_state(&scratch, &write, tx.crypto(), name, &row)?;
    verify::shape(&write, tx.crypto(), name, &manifest, &p)?;
    if p.phase != IMPORT_VERIFIED {
        return Err(Error::InvalidConfig(
            "Checkpoint input admission is incomplete".into(),
        ));
    }
    for tip in &manifest.frontier {
        let a = author(
            &write.open_table(META).map_err(db_error)?,
            tx.crypto(),
            name,
            tip.device,
        )?;
        if a.physical && !verify::approved(inner, name, &manifest, tip.device)? {
            return Err(Error::PermissionDenied(
                "Checkpoint approval changed before shadow construction".into(),
            ));
        }
    }
    Ok(p.revision)
}

impl Vault {
    /// Capture a durable native source/writer fence and inactive baseline copy.
    /// Flushes successful pending receipts before capturing ordinary/local suffixes.
    pub fn start_checkpoint_shadow(
        &self,
        name: ObjectName,
        options: CheckpointShadowOptions,
    ) -> Result<CheckpointShadowProgress> {
        self.start_shadow_body(name, options, None)
    }

    /// Start a fresh fenced generation after this exact cancelled generation's
    /// private retirement. Retrying the same restart resumes its new generation.
    pub fn restart_checkpoint_shadow(
        &self,
        name: ObjectName,
        cancelled_generation: u64,
        options: CheckpointShadowOptions,
    ) -> Result<CheckpointShadowProgress> {
        if cancelled_generation == 0 {
            return Err(Error::InvalidConfig(
                "Checkpoint restart generation must be nonzero".into(),
            ));
        }
        self.start_shadow_body(name, options, Some(cancelled_generation))
    }

    fn start_shadow_body(
        &self,
        name: ObjectName,
        options: CheckpointShadowOptions,
        restart_from: Option<u64>,
    ) -> Result<CheckpointShadowProgress> {
        self.resume_checkpoint_local_cleanup()?;
        self.resume_checkpoint_input_build_retirement()?;
        self.audited(crate::core::audit::AuditOperation::SyncImport, || {
            options.proto()?;
            let mut inner = self.lock_inner()?;
            let mut existing = inner.db.read()?.get_sealed_bounded::<Registration>(
                Table::CompactionJournal,
                &key(name)?,
                REGISTRATION_MAX_BYTES,
            )?;
            let replace = if let (Some(row), Some(expected)) = (&existing, restart_from) {
                if row.0.cancelled && row.fence()?.0.generation == expected {
                    if row.0.retirement_phase != RETIREMENT_DIRECTORY_SYNCED {
                        return Err(Error::InvalidConfig(
                            "Retire the cancelled private shadow before restarting".into(),
                        ));
                    }
                    retire::check(&inner, row)?;
                    existing.take()
                } else {
                    if row.0.restarted_from_generation != expected {
                        return Err(Error::InvalidConfig(
                            "Checkpoint restart generation differs".into(),
                        ));
                    }
                    None
                }
            } else {
                if restart_from.is_some() {
                    return Err(Error::InvalidConfig(
                        "Checkpoint restart has no cancelled generation".into(),
                    ));
                }
                None
            };
            let mut row = if let Some(row) = existing {
                if row.options()? != options || row.0.cancelled {
                    return Err(Error::InvalidConfig(
                        "Checkpoint shadow was aborted or its captured bounds changed".into(),
                    ));
                }
                if row.0.published {
                    return report(&row, &State::decode_wire(&row.0.published_progress)?);
                }
                row
            } else {
                let staged_return = {
                    let tx = inner.db.read()?;
                    super::enrollment_archive_for_checkpoint(&inner, &tx, name)?
                        .map(|archive| archive.is_staged_return(&tx, inner.device_id))
                        .transpose()?
                        .unwrap_or(false)
                };
                if !staged_return {
                    inner.flush_pending_records()?;
                }
                let revision = verified_revision(&inner, &self.path, name)?;
                let tx = inner.db.write()?;
                inner.cas.checkpoint_fence_barrier(&tx)?;
                if let Some(previous) = &replace {
                    activate::forget_cancelled(&tx, name, previous)?;
                }
                let counts = crate::core::storage::cas::checkpoint_baseline_tables()
                    .into_iter()
                    .map(|table| {
                        if contribution_baseline(table) {
                            return tx.row_count(Table::CheckpointContributions);
                        }
                        tx.coordinated_transaction()?
                            .open_table(table)
                            .map_err(db_error)?
                            .len()
                            .map_err(db_error)
                    })
                    .collect::<Result<Vec<_>>>()?;
                let fence = fences::acquire(&tx, digest(name)?, revision)?;
                let row = Registration(pb::LocalCheckpointShadowRegistration {
                    manifest_object_name: name.to_string(),
                    fence: Some(fence.0),
                    options: Some(options.proto()?),
                    ready: false,
                    cancelled: false,
                    source_row_counts: counts,
                    source_layout_hash: layout_hash().to_vec(),
                    published: false,
                    published_progress: Vec::new(),
                    retirement_phase: RETIREMENT_RETAINED,
                    restarted_from_generation: restart_from.unwrap_or(0),
                });
                tx.put_sealed(Table::CompactionJournal, &key(name)?, &row)?;
                tx.commit()?;
                shadow_exit("after-fence");
                row
            };
            fences::require_owner(&inner.db.read()?, &row.fence()?)?;
            if verified_revision(&inner, &self.path, name)? != row.fence()?.0.admission_revision {
                return Err(Error::Locked(
                    "Checkpoint admission changed after shadow fencing".into(),
                ));
            }
            let shadow = Shadow::open(&self.path, &inner, name, &row)?;
            if !row.0.ready {
                initialize_inactive_roots(&inner.db, &shadow.db)?;
                shadow_exit("after-shadow-roots");
                let tx = shadow.db.write()?;
                let existing = tx.get_sealed_bounded::<Vec<u8>>(
                    Table::Settings,
                    IDENTITY,
                    REGISTRATION_MAX_BYTES + 256,
                )?;
                if let Some(existing) = existing {
                    if existing != row.identity() {
                        return Err(invalid("Unready checkpoint shadow identity differs"));
                    }
                } else {
                    for table in crate::core::storage::cas::checkpoint_baseline_tables() {
                        let count = tx
                            .coordinated_transaction()?
                            .open_table(table)
                            .map_err(db_error)?
                            .len()
                            .map_err(db_error)?;
                        let settings = table.name() == Table::Settings.name();
                        if count != if settings { 3 } else { 0 } {
                            return Err(invalid("Unregistered checkpoint shadow is not empty"));
                        }
                        if settings
                            && tx
                                .get_raw(
                                    Table::Settings,
                                    crate::core::storage::metadata_store::ANCHOR_TABLE_MARKER,
                                )?
                                .as_deref()
                                != Some(b"1")
                        {
                            return Err(invalid(
                                "Unregistered checkpoint shadow anchor marker differs",
                            ));
                        }
                        if settings
                            && tx
                                .get_raw(
                                    Table::Settings,
                                    crate::core::storage::metadata_store::RECLAIMER_TABLE_MARKER,
                                )?
                                .as_deref()
                                != Some(b"1")
                        {
                            return Err(invalid(
                                "Unregistered checkpoint shadow reclaimer marker differs",
                            ));
                        }
                    }
                    tx.put_sealed(Table::Settings, IDENTITY, &row.identity())?;
                    inputs::initialize(&tx)?;
                    tx.put_sealed(
                        Table::Settings,
                        PROGRESS,
                        &State(pb::LocalCheckpointShadowProgress {
                            phase: SHADOW_BASELINE,
                            ..Default::default()
                        }),
                    )?;
                }
                tx.commit()?;
                shadow_exit("after-shadow-init");
                row.0.ready = true;
                let tx = inner.db.write_for_checkpoint(&row.fence()?)?;
                tx.put_sealed(Table::CompactionJournal, &key(name)?, &row)?;
                tx.commit()?;
                shadow_exit("after-shadow-ready");
            }
            report(&row, &shadow.state(&row)?)
        })
    }

    /// Copy one captured bounded page; old active metadata remains untouched.
    pub fn checkpoint_shadow_step(&self, name: ObjectName) -> Result<CheckpointShadowProgress> {
        self.audited(crate::core::audit::AuditOperation::SyncImport, || {
            let inner = self.lock_inner()?;
            let row = registered(&inner, name)?;
            if row.0.published {
                return report(&row, &State::decode_wire(&row.0.published_progress)?);
            }
            if !row.0.ready {
                return Err(Error::InvalidConfig(
                    "Resume checkpoint shadow initialization first".into(),
                ));
            }
            let state_started = std::time::Instant::now();
            let shadow = Shadow::open(&self.path, &inner, name, &row)?;
            let mut p = shadow.state(&row)?;
            tracing::debug!(target: "cipherfs_measurement", elapsed_ms = state_started.elapsed().as_millis(), phase = p.0.phase, "checkpoint shadow state");
            if row.0.cancelled {
                return report(&row, &p);
            }
            fences::require_owner(&inner.db.read()?, &row.fence()?)?;
            let revision_started = std::time::Instant::now();
            let revision = verified_revision(&inner, &self.path, name)?;
            tracing::debug!(target: "cipherfs_measurement", elapsed_ms = revision_started.elapsed().as_millis(), revision, "checkpoint shadow admission check");
            if revision != row.fence()?.0.admission_revision {
                return Err(Error::Locked(
                    "Checkpoint admission revision changed".into(),
                ));
            }
            if p.0.phase >= SHADOW_RETAINED {
                return merge::step(&inner, name, &row, &shadow, p);
            }
            if p.0.phase > SHADOW_BASELINE {
                return inputs::step(&self.path, &inner, name, &row, &shadow, p);
            }
            let options = row.options()?;
            let source = inner.db.read()?;
            let tx = shadow.db.write()?;
            let native = tx.coordinated_transaction()?;
            let tables = crate::core::storage::cas::checkpoint_baseline_tables();
            let mut rows = 0;
            let mut bytes = 0;
            while rows < options.step_max_count {
                let Some(table) = tables.get(p.0.table_index as usize).copied() else {
                    p.0.base_copied = true;
                    break;
                };
                let opened = source.native().open_table(table).map_err(db_error)?;
                let source_count = if contribution_baseline(table) {
                    source.row_count(Table::CheckpointContributions)?
                } else {
                    opened.len().map_err(db_error)?
                };
                if source_count != row.0.source_row_counts[p.0.table_index as usize] {
                    return Err(invalid("Fenced checkpoint source table changed"));
                }
                let next = opened
                    .range(baseline_range(table, p.0.after_key.as_deref()))
                    .map_err(db_error)?
                    .next()
                    .transpose()
                    .map_err(db_error)?;
                let Some((key, value)) = next else {
                    p.0.table_index += 1;
                    p.0.after_key = None;
                    continue;
                };
                crate::core::work_metrics::record(
                    crate::core::work_metrics::Counter::MetadataScanRow,
                    1,
                );
                let materialized = if contribution_baseline(table) {
                    let scope = Table::CheckpointContributions;
                    let logical_key = scope.logical_key(key.value())?;
                    crate::core::storage::checkpoint_contributions::baseline_value(
                        &source,
                        logical_key,
                        value.value(),
                    )?
                } else {
                    None
                };
                let copied_value = materialized.as_deref().unwrap_or_else(|| value.value());
                let length = key
                    .value()
                    .len()
                    .checked_add(copied_value.len())
                    .ok_or_else(|| invalid("Checkpoint native row length overflow"))?;
                if key.value().len() > 4096 || length > options.step_max_bytes {
                    return Err(invalid(
                        "Native checkpoint baseline row exceeds captured copy budget",
                    ));
                }
                if bytes + length > options.step_max_bytes {
                    break;
                }
                crate::core::work_metrics::metadata_value(value.value().len());
                if table.name() == Table::Settings.name()
                    && (matches!(key.value(), IDENTITY | PROGRESS)
                        || key.value() == crate::core::storage::checkpoint_merge::PROGRESS
                        || key.value() == schedule::PROGRESS_KEY
                        || key.value() == crate::core::storage::checkpoint_reset::KEY
                        || key.value() == crate::core::storage::checkpoint_views::KEY
                        || key.value() == crate::core::storage::checkpoint_controls::KEY
                        || key.value() == crate::core::storage::checkpoint_pack::KEY
                        || key.value() == crate::core::storage::checkpoint_pack_installation::KEY
                        || key.value() == crate::core::storage::checkpoint_members::KEY
                        || key.value() == execute::KEY)
                {
                    return Err(invalid("Primary metadata collides with shadow-only state"));
                }
                let mut target = native.open_table(table).map_err(db_error)?;
                if target
                    .get(key.value())
                    .map_err(db_error)?
                    .is_some_and(|old| old.value() != copied_value)
                {
                    return Err(invalid(
                        "Checkpoint baseline copy would overwrite a different row",
                    ));
                }
                let copied = if contribution_baseline(table) {
                    crate::core::storage::metadata_store::account_original_pool_baseline_copy(
                        &mut target,
                        tx.crypto(),
                        key.value(),
                        copied_value,
                    )?
                } else {
                    1
                };
                target.insert(key.value(), copied_value).map_err(db_error)?;
                p.0.after_key = Some(key.value().to_vec());
                p.0.copied_row_count =
                    p.0.copied_row_count
                        .checked_add(copied)
                        .ok_or_else(|| invalid("Checkpoint baseline total overflow"))?;
                rows += 1;
                bytes += length;
            }
            if p.0.table_index as usize == tables.len() {
                p.0.base_copied = true;
            }
            if p.0.base_copied {
                if let Some(archived) =
                    super::enrollment_archive_for_checkpoint(&inner, &source, name)?
                {
                    archived.chain.install_checkpoint_chain(&tx, None)?;
                }
                p.0.phase = SHADOW_SOURCES;
                p.0.next_sequence = 1;
                inputs::capture_counts(&tx, &mut p)?;
            }
            tx.put_sealed(Table::Settings, PROGRESS, &p)?;
            drop(source);
            tx.commit()?;
            if p.0.base_copied {
                shadow_exit("after-baseline-complete");
            }
            shadow_exit("after-baseline-page");
            report(&row, &shadow.state(&row)?)
        })
    }

    /// Advance private shared-state preparation after the complete original union.
    /// Source order is durable and bounded; it grants no active-generation capability.
    pub fn checkpoint_materialization_step(
        &self,
        name: ObjectName,
    ) -> Result<CheckpointShadowProgress> {
        self.audited(crate::core::audit::AuditOperation::SyncImport, || {
            let inner = self.lock_inner()?;
            let row = registered(&inner, name)?;
            if row.0.published {
                return report(&row, &State::decode_wire(&row.0.published_progress)?);
            }
            if !row.0.ready || row.0.cancelled {
                return Err(Error::InvalidConfig(
                    "Checkpoint materialization requires a ready live shadow".into(),
                ));
            }
            fences::require_owner(&inner.db.read()?, &row.fence()?)?;
            if verified_revision(&inner, &self.path, name)? != row.fence()?.0.admission_revision {
                return Err(Error::Locked(
                    "Checkpoint admission changed before materialization".into(),
                ));
            }
            let shadow = Shadow::open(&self.path, &inner, name, &row)?;
            let state = shadow.state(&row)?;
            if state.0.phase < SHADOW_MERGED {
                return Err(Error::InvalidConfig(
                    "Complete the checkpoint original union before materialization".into(),
                ));
            }
            if state.0.phase >= SHADOW_MEMBERS_PROJECTED_PRIVATELY {
                execute::step(&inner, &row, &shadow, state)
            } else if state.0.phase >= SHADOW_CATALOGUES_INSTALLED_PRIVATELY {
                members::step(&inner, &row, &shadow, state)
            } else if state.0.phase >= SHADOW_CATALOGUES_AND_LATER_LOCATORS_CHECKED {
                install_packs::step(&row, &shadow, state)
            } else if state.0.phase >= SHADOW_CONTROL_STATE_PREPARED {
                packs::step(&inner, &row, &shadow, state)
            } else if state.0.phase >= SHADOW_REGISTERED_ROWS_CLEARED {
                controls::step(&inner, name, &row, &shadow, state)
            } else if state.0.phase >= SHADOW_REFERENCES_RESET {
                views::step(&row, &shadow, state)
            } else if state.0.phase >= SHADOW_RESETTING_SHARED_REFERENCES {
                reset::step(&row, &shadow, state)
            } else {
                schedule::step(inner.device_id, &row, &shadow, state)
            }
        })
    }

    /// Explicitly begin shared projection construction after causal preparation.
    /// Repeating start retains the same private journal and captured source fence.
    pub fn start_checkpoint_materialization(
        &self,
        name: ObjectName,
    ) -> Result<CheckpointShadowProgress> {
        self.audited(crate::core::audit::AuditOperation::SyncImport, || {
            let inner = self.lock_inner()?;
            let row = registered(&inner, name)?;
            if row.0.published {
                return report(&row, &State::decode_wire(&row.0.published_progress)?);
            }
            if !row.0.ready || row.0.cancelled {
                return Err(Error::InvalidConfig(
                    "Checkpoint materialization requires a ready live shadow".into(),
                ));
            }
            fences::require_owner(&inner.db.read()?, &row.fence()?)?;
            if verified_revision(&inner, &self.path, name)? != row.fence()?.0.admission_revision {
                return Err(Error::Locked(
                    "Checkpoint admission changed before projection construction".into(),
                ));
            }
            let shadow = Shadow::open(&self.path, &inner, name, &row)?;
            let state = shadow.state(&row)?;
            if state.0.phase < SHADOW_ORDERED {
                return Err(Error::InvalidConfig(
                    "Complete the causal source order before projection construction".into(),
                ));
            }
            reset::start(&row, &shadow, state)
        })
    }

    /// Read persisted inactive baseline-copy progress without advancing a cursor.
    pub fn checkpoint_shadow_progress(&self, name: ObjectName) -> Result<CheckpointShadowProgress> {
        let inner = self.lock_inner()?;
        let row = registered(&inner, name)?;
        if row.0.published {
            return report(&row, &State::decode_wire(&row.0.published_progress)?);
        }
        if row.0.retirement_phase != RETIREMENT_RETAINED {
            return Err(Error::InvalidConfig(
                "Cancelled checkpoint shadow counters were retired".into(),
            ));
        }
        if !row.0.ready {
            return Err(Error::InvalidConfig(
                "Checkpoint shadow initialization is incomplete".into(),
            ));
        }
        let shadow = Shadow::open(&self.path, &inner, name, &row)?;
        let state = if row.0.cancelled {
            shadow.journal(&row)?
        } else {
            shadow.state(&row)?
        };
        report(&row, &state)
    }

    /// Release this exact fence atomically; retained shadow bytes remain inactive.
    pub fn abort_checkpoint_shadow(&self, name: ObjectName) -> Result<CheckpointShadowAbort> {
        self.abort_shadow_body(name, None)
    }

    /// Abort only the captured generation; a stale request cannot cancel a restart.
    pub fn abort_checkpoint_shadow_generation(
        &self,
        name: ObjectName,
        generation: u64,
    ) -> Result<CheckpointShadowAbort> {
        if generation == 0 {
            return Err(Error::InvalidConfig(
                "Checkpoint abort generation must be nonzero".into(),
            ));
        }
        self.abort_shadow_body(name, Some(generation))
    }

    fn abort_shadow_body(
        &self,
        name: ObjectName,
        generation: Option<u64>,
    ) -> Result<CheckpointShadowAbort> {
        self.audited(crate::core::audit::AuditOperation::SyncImport, || {
            let inner = self.lock_inner()?;
            let mut row = registered(&inner, name)?;
            let actual_generation = row.fence()?.0.generation;
            if generation.is_some_and(|generation| generation != actual_generation) {
                return Err(Error::Locked("Checkpoint abort generation changed".into()));
            }
            if row.0.published {
                return Err(Error::InvalidConfig(
                    "A published checkpoint generation cannot be aborted".into(),
                ));
            }
            if !row.0.cancelled {
                let tx = inner.db.write_for_checkpoint(&row.fence()?)?;
                activate::discard(&tx, name, &row)?;
                fences::release(&tx, &row.fence()?)?;
                row.0.cancelled = true;
                tx.put_sealed(Table::CompactionJournal, &key(name)?, &row)?;
                tx.commit()?;
                shadow_exit("after-shadow-abort");
            }
            let fence = row.fence()?;
            Ok(CheckpointShadowAbort {
                generation: fence.0.generation,
                admission_revision: fence.0.admission_revision,
                cancelled: true,
            })
        })
    }
}

#[cfg(test)]
fn shadow_exit(point: &str) {
    if std::env::var("CIPHERFS_TEST_SHADOW_EXIT").as_deref() == Ok(point) {
        std::process::exit(73);
    }
}
#[cfg(not(test))]
fn shadow_exit(_: &str) {}

pub(super) fn check(
    inner: &VaultInner,
    tx: &impl TxRead,
    path: &std::path::Path,
    data: bool,
) -> Result<()> {
    fences::check(tx)?;
    let owner = fences::current(tx)?;
    let mut found = false;
    tx.visit_raw(
        Table::CompactionJournal,
        PREFIX,
        Some(&crate::core::helpers::prefix_end(PREFIX)),
        |row_key, sealed| {
            if sealed.len() > REGISTRATION_MAX_BYTES + 256 {
                return Err(invalid(
                    "Checkpoint shadow registration exceeds its sealed bound",
                ));
            }
            let row: Registration = tx.open_sealed(Table::CompactionJournal, row_key, sealed)?;
            let name = ObjectName::parse_checked(&row.0.manifest_object_name)?;
            if key(name)? != row_key {
                return Err(invalid("Checkpoint shadow registration key differs"));
            }
            let fence = row.fence()?;
            fences::check_generation(tx, &fence)?;
            retire::check(inner, &row)?;
            if row.0.published {
                activate::check_published(inner, tx, name, &row)?;
                post_publish::check(tx, name, &row)?;
                return Ok(());
            }
            if row.0.cancelled {
                activate::check_cancelled(inner, tx, name, &row)?;
                if row.0.ready && row.0.retirement_phase == RETIREMENT_RETAINED {
                    Shadow::open(path, inner, name, &row)?.journal(&row)?;
                }
                return Ok(());
            }
            if !row.0.cancelled {
                if owner.as_ref() != Some(&fence) || found {
                    return Err(invalid("Checkpoint shadow writer fence differs"));
                }
                found = true;
            }
            if !row.0.ready {
                return Ok(());
            }
            let shadow = Shadow::open(path, inner, name, &row)?;
            let p = shadow.state(&row)?;
            activate::check_inactive(inner, name, &row, &shadow, &p)?;
            if data && !row.0.cancelled {
                if p.0.phase >= SHADOW_EXECUTING_ORIGINAL_EFFECTS {
                    execute::verify::check_data(inner, path, name, &row, &shadow, &p)?;
                } else {
                    check_prepared_data(inner, path, name, &row, &shadow.db, &p)?;
                }
            }
            Ok(())
        },
    )?;
    if owner.is_some() != found {
        return Err(invalid(
            "Checkpoint writer fence has no owning shadow registration",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod control_tests;
#[cfg(test)]
mod execution_tests;
#[cfg(test)]
mod pack_install_tests;
#[cfg(test)]
mod pack_tests;
#[cfg(test)]
mod retained_tests;
#[cfg(test)]
mod retire_tests;
#[cfg(test)]
mod tests;

fn check_prepared_data(
    inner: &VaultInner,
    path: &std::path::Path,
    name: ObjectName,
    row: &Registration,
    db: &MetadataStore,
    p: &State,
) -> Result<()> {
    if p.0.phase > SHADOW_BASELINE {
        inputs::check_data(path, inner, name, row, db, p)?;
        merge::check_progress(&db.read()?, p, true)?;
        schedule::check(&db.read()?, inner.device_id, p, true)?;
        reset::check_data(&inner.db.read()?, &db.read()?, p)?;
        let execution = execution_authority(inner, name)?;
        if p.0.phase >= SHADOW_MERGED {
            for event in &execution.events {
                if db
                    .read()?
                    .frontier(&event.device)?
                    .is_none_or(|frontier| frontier.applied_seq < event.seq)
                {
                    continue;
                }
                let original = crate::core::storage::checkpoint_merge::original(
                    &db.read()?,
                    event.device,
                    event.seq,
                    event.ordinal,
                )?;
                if original.source.hash != event.hash
                    || original.record_body != event.record_body
                    || original.time_ms != event.time_ms
                    || !original.eligible
                {
                    return Err(invalid(
                        "Merged permission differs from independently rooted authority",
                    ));
                }
            }
        }
        members::check_data(&db.read()?, &execution.membership, p)?;
        views::check_data(&inner.db.read()?, &db.read()?, p)?;
        controls::check_data(&inner.db.read()?, &db.read()?, p)?;
        packs::check_data(&db.read()?, &execution.membership, p)?;
        install_packs::check_data(&inner.db.read()?, &db.read()?, p)?;
    }
    let native = inner.db.read()?;
    let copied = db.read()?;
    let archived_closures = if p.0.phase > SHADOW_BASELINE {
        super::enrollment_archive_for_checkpoint(inner, &native, name)?
            .map(|archive| archive.chain.verify_shadow_chain(&native, &copied))
            .transpose()?
    } else {
        None
    };
    for (index, table) in crate::core::storage::cas::checkpoint_baseline_tables()
        .iter()
        .enumerate()
    {
        if index > p.0.table_index as usize {
            break;
        }
        if index == p.0.table_index as usize && p.0.after_key.is_none() {
            break;
        }
        let source = native.native().open_table(*table).map_err(db_error)?;
        let source_count = if contribution_baseline(*table) {
            native.row_count(Table::CheckpointContributions)?
        } else {
            source.len().map_err(db_error)?
        };
        if source_count != row.0.source_row_counts[index] {
            return Err(invalid("Fenced checkpoint baseline count changed"));
        }
        let target = copied.native().open_table(*table).map_err(db_error)?;
        for entry in source
            .range(baseline_range(*table, None))
            .map_err(db_error)?
        {
            let (key, value) = entry.map_err(db_error)?;
            if index == p.0.table_index as usize
                && p.0
                    .after_key
                    .as_deref()
                    .is_some_and(|after| key.value() > after)
            {
                break;
            }
            if value.value().len() > ROW_MAX_BYTES || key.value().len() > 4096 {
                return Err(invalid("Checkpoint baseline row exceeds its format bound"));
            }
            if target
                .get(key.value())
                .map_err(db_error)?
                .is_none_or(|copied| copied.value() != value.value())
                && !(p.0.phase > SHADOW_BASELINE
                    && (inputs::may_update_baseline(table.name(), key.value())
                        || reset::may_update_baseline(p, table.name(), key.value())
                        || views::may_update_baseline(p, table.name())
                        || controls::may_update_baseline(p, table.name(), key.value())
                        || install_packs::may_update_baseline(p, table.name(), key.value())))
            {
                if contribution_baseline(*table)
                    && let logical_key = Table::CheckpointContributions.logical_key(key.value())?
                    && let Some(other) = target.get(key.value()).map_err(db_error)?
                    && crate::core::storage::checkpoint_contributions::baseline_value_matches(
                        &native,
                        &copied,
                        logical_key,
                        value.value(),
                        other.value(),
                    )?
                {
                    continue;
                }
                if p.0.phase > SHADOW_BASELINE && table.name() == Table::SegmentMeta.name() {
                    use crate::core::storage::{
                        checkpoint_sources,
                        metadata_store::{SegmentMeta, decode_segment_key},
                    };
                    let previous = SegmentMeta::decode_wire(value.value())?;
                    let (device, seq) = decode_segment_key(key.value())?;
                    let reference = SegmentRef {
                        device,
                        seq,
                        hash: previous.hash,
                    };
                    if let Some(expected) = copied.segment_meta(&device, seq)?
                        && checkpoint_sources::fills_anchored_length(
                            &native, reference, &previous, &expected,
                        )?
                        && checkpoint_sources::read_if_retained(&copied, reference)?.is_some()
                    {
                        continue;
                    }
                }
                if archived_closures.as_ref().is_some_and(|closures| {
                    (table.name() == Table::AnchorHead.name() && key.value() == b"head")
                        || (table.name() == Table::Settings.name()
                            && closures.contains(key.value()))
                }) {
                    continue;
                }
                return Err(invalid(
                    "Checkpoint shadow differs from its exact fenced baseline",
                ));
            }
        }
    }

    Ok(())
}
