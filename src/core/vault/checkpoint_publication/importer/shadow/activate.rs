//! Verify the inactive generation, then publish every native root.
use super::*;
use crate::core::storage::{
    checkpoint_merge, checkpoint_sources,
    metadata_store::{
        CHECKPOINT_STAGE_PREFIX, ReadTx, StoredVersion, WriteTx, closed_checkpoint_root_prefix,
    },
};

mod registry;
use registry::{ROOTS, TABLES};
const ACTIVATION_READY: i32 = pb::LocalCheckpointActivationPhase::Ready as i32;
const ACTIVATION_PUBLISHED: i32 = pb::LocalCheckpointActivationPhase::Complete as i32;
const PREFIX: &[u8] = b"checkpoint-activation/v1/";
const MAX_BYTES: usize = 24 * 1024;

/// Durable installation state for the whole primary native registry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckpointActivationPhase {
    /// Reclaiming a preceding generation before reusing its staging roots.
    Reclaiming,
    /// Inactive roots are complete and ready for independent verification.
    Ready,
    /// All active roots and the released writer fence committed together.
    Published,
}
/// Inactive staging progress, or the committed primary-generation acknowledgement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckpointActivationProgress {
    /// Durable activation phase.
    pub phase: CheckpointActivationPhase,
    /// Original nonreusable primary writer-fence generation.
    pub generation: u64,
    /// Complete native rows materialized across the fixed registry.
    pub copied_row_count: u64,
    /// Complete native rows covered by independent publication verification.
    pub verified_row_count: u64,
    /// The whole native registry is active in the primary database.
    pub published: bool,
}
struct Progress(pb::LocalCheckpointActivation);
fn key(name: ObjectName) -> Result<Vec<u8>> {
    Ok([PREFIX, &digest(name)?].concat())
}
const PRIVATE_SETTINGS: &[&[u8]] = &[
    IDENTITY,
    PROGRESS,
    crate::core::storage::checkpoint_merge::PROGRESS,
    schedule::PROGRESS_KEY,
    crate::core::storage::checkpoint_reset::KEY,
    crate::core::storage::checkpoint_views::KEY,
    crate::core::storage::checkpoint_controls::KEY,
    crate::core::storage::checkpoint_pack::KEY,
    crate::core::storage::checkpoint_pack_installation::KEY,
    crate::core::storage::checkpoint_members::KEY,
    execute::KEY,
    execute::OWN_KEY,
];
fn layout() -> [u8; 32] {
    let mut h =
        blake3::Hasher::new_derive_key(crate::core::format::labels::LOCAL_CHECKPOINT_SHADOW_LAYOUT);
    h.update(b"checkpoint activation registry/v1\0");
    for p in ROOTS {
        for table in [p.active, p.staged, p.retired] {
            h.update(&(table.name().len() as u32).to_be_bytes());
            h.update(table.name().as_bytes());
        }
    }
    for key in PRIVATE_SETTINGS {
        h.update(&(key.len() as u32).to_be_bytes());
        h.update(key);
    }
    *h.finalize().as_bytes()
}
impl WireValue for Progress {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        let p = &self.0;
        if p.layout_hash != layout()
            || !matches!(p.phase, ACTIVATION_READY | ACTIVATION_PUBLISHED)
            || p.table_index as usize != ROOTS.len()
            || p.source_row_counts.len() != ROOTS.len()
            || p.copied_row_counts.len() != ROOTS.len()
            || p.verified_row_counts.len() != ROOTS.len()
            || p.after_key.is_some()
            || digest(ObjectName::parse_checked(&p.manifest_object_name)?)?.as_slice()
                != required(p.fence.as_ref(), "activation fence")?.manifest_hash
            || p.execution_progress.len() > 8192
        {
            return Err(invalid("Invalid native activation progress"));
        }
        let state = State::decode_wire(&p.execution_progress)?;
        if state.0.phase != SHADOW_ORIGINAL_EFFECTS_APPLIED_PRIVATELY {
            return Err(invalid(
                "Activation does not capture complete original effects",
            ));
        }
        if p.copied_row_counts != p.source_row_counts
            || (p.phase == ACTIVATION_PUBLISHED && p.verified_row_counts != p.source_row_counts)
            || (p.phase == ACTIVATION_READY
                && p.verified_row_counts.iter().any(|&count| count != 0))
        {
            return Err(invalid("Activation native root coverage differs"));
        }
        let bytes = p.encode_to_vec();
        if bytes.len() > MAX_BYTES {
            return Err(invalid("Activation progress exceeds bound"));
        }
        Ok(bytes)
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_BYTES {
            return Err(invalid("Activation progress exceeds bound"));
        }
        let p = Self(canonical(bytes)?);
        if p.encode_wire()? != bytes {
            return Err(invalid("Noncanonical native activation progress"));
        }
        Ok(p)
    }
}
fn progress(p: &Progress) -> Result<CheckpointActivationProgress> {
    let phase = match p.0.phase {
        ACTIVATION_READY => CheckpointActivationPhase::Ready,
        _ => CheckpointActivationPhase::Published,
    };
    Ok(CheckpointActivationProgress {
        phase,
        generation: required(p.0.fence.as_ref(), "activation fence")?.generation,
        copied_row_count: p.0.copied_row_counts.iter().sum(),
        verified_row_count: p.0.verified_row_counts.iter().sum(),
        published: p.0.phase == ACTIVATION_PUBLISHED,
    })
}
fn load(tx: &impl TxRead, name: ObjectName, row: &Registration) -> Result<Option<Progress>> {
    let p =
        tx.get_sealed_bounded::<Progress>(Table::CompactionJournal, &key(name)?, MAX_BYTES + 128)?;
    if p.as_ref().is_some_and(|p| {
        p.0.fence != row.0.fence
            || p.0.manifest_object_name != name.to_string()
            || (p.0.phase == ACTIVATION_PUBLISHED) != row.0.published
    }) {
        return Err(invalid("Activation and primary registration differ"));
    }
    Ok(p)
}
fn initialize(
    tx: &WriteTx<'_>,
    source: &ReadTx<'_>,
    row: &Registration,
    state: &State,
    name: ObjectName,
) -> Result<Option<Progress>> {
    let native = tx.coordinated_transaction()?;
    if tx
        .get_raw(Table::CompactionJournal, TABLES.journal_key)?
        .is_some()
        && TABLES.pending(tx)?
    {
        return Ok(None);
    }
    for pair in ROOTS {
        for t in [pair.active, pair.staged, pair.retired] {
            drop(native.open_table(t).map_err(db_error)?);
        }
    }
    if TABLES.pending(tx)? {
        return Ok(None);
    }
    let counts = staging_counts(source)?;
    Ok(Some(Progress(pb::LocalCheckpointActivation {
        manifest_object_name: name.to_string(),
        fence: row.0.fence.clone(),
        layout_hash: layout().to_vec(),
        phase: ACTIVATION_READY,
        table_index: ROOTS.len() as u32,
        source_row_counts: counts.clone(),
        copied_row_counts: counts,
        verified_row_counts: vec![0; ROOTS.len()],
        execution_progress: state.encode_wire()?,
        ..Default::default()
    })))
}

fn staging_counts(source: &ReadTx<'_>) -> Result<Vec<u64>> {
    ROOTS
        .iter()
        .map(|pair| {
            let table = source.native().open_table(pair.active).map_err(db_error)?;
            let mut count = table.len().map_err(db_error)?;
            if pair.active.name() == Table::Settings.name() {
                for &key in PRIVATE_SETTINGS {
                    if table.get(key).map_err(db_error)?.is_some() {
                        count -= 1;
                    }
                }
            }
            Ok(count)
        })
        .collect()
}

fn publish_enrollment_archive(
    inner: &VaultInner,
    path: &std::path::Path,
    tx: &WriteTx<'_>,
    archive: &super::super::VerifiedArchivedHead,
    manifest_epoch: KeyEpoch,
    manifest: &Manifest,
) -> Result<()> {
    use crate::core::storage::{anchor_locks, anchor_retirements, reclamation_plans};
    let admitted = crate::core::storage::retirement_work::observed_time(tx, inner.clock.now_ms())?;
    let head = &archive.proof.candidate;
    if archive.is_staged_return(tx, inner.device_id)? {
        let closed = archive
            .dormant_tip(inner.device_id)
            .ok_or_else(|| invalid("Archived return closure is missing"))?;
        crate::core::vault::policy::finish_archived_return_rebuild(
            inner,
            tx,
            closed,
            head.hash()?,
        )?;
    }
    let entries =
        super::super::entries::local(inner, path, head.checkpoint, manifest_epoch, manifest)?;
    let compaction = super::super::read_archived_compaction(
        archive,
        manifest_epoch,
        manifest,
        inner.genesis_key_epoch,
        &inner.epoch_keys,
        &mut |name| super::super::super::bootstrap::read(path, *name),
        &entries,
    )?;
    let previous = archive.chain.install_checkpoint_chain(tx, Some(admitted))?;
    for candidate in archive
        .chain
        .candidates()
        .filter(|candidate| candidate.height > previous)
    {
        let hash = candidate.hash()?;
        let can_replay_earlier = candidate.height < head.height
            && crate::core::index::retirement_finalization::Cut::at_frontier(
                tx,
                &candidate.frontier,
            )
            .is_ok()
            && {
                let genesis = inner.trust_anchor.genesis_hash;
                let prev_frontier = if candidate.previous_anchor == genesis {
                    Vec::new()
                } else {
                    crate::core::storage::anchor_archive::frontier_for_anchor(
                        tx,
                        candidate.previous_anchor,
                    )
                    .unwrap_or_default()
                };
                let mut complete = true;
                for tip in &candidate.frontier {
                    let prev_seq = prev_frontier
                        .iter()
                        .find(|p| p.device == tip.device)
                        .map_or(0, |p| p.seq);
                    for seq in (prev_seq + 1)..=tip.seq {
                        let Some(meta) = tx.segment_meta(&tip.device, seq)? else {
                            complete = false;
                            break;
                        };
                        let key =
                            crate::core::storage::metadata_store::segment_key(&tip.device, seq);
                        let reference = SegmentRef {
                            device: tip.device,
                            seq,
                            hash: meta.hash,
                        };
                        let backed = tx.get_raw_prefix(Table::Segments, &key, 0)?.is_some()
                            || tx
                                .get_raw_prefix(Table::BootstrapSources, &key, 0)?
                                .is_some()
                            || tx
                                .get_raw_prefix(Table::AuthoritySegments, &key, 0)?
                                .is_some()
                            || crate::core::storage::source_clocks::check_anchored_metadata(
                                tx, reference, &meta,
                            )
                            .unwrap_or(false)
                            || checkpoint_sources::read_if_retained(tx, reference)?.is_some();
                        if !backed {
                            complete = false;
                            break;
                        }
                    }
                    if !complete {
                        break;
                    }
                }
                complete
            };
        if candidate.height == head.height || can_replay_earlier {
            let selections =
                crate::core::index::retirement_finalization::selections_at_anchor_with_archive(
                    tx,
                    &candidate.frontier,
                    candidate.finalized_epoch_ms,
                    candidate.previous_anchor,
                    &|reference| inner.archived_original_at(tx, reference.device, reference.seq),
                    None,
                )?;
            let retirements =
                crate::core::index::retirement_finalization::finalizations_from_verified_selections(
                    tx,
                    &candidate.frontier,
                    candidate.finalized_epoch_ms,
                    admitted,
                    candidate.previous_anchor,
                    selections,
                )?;
            for retirement in retirements {
                anchor_retirements::insert_verified_at_height(
                    tx,
                    candidate.height,
                    hash,
                    &retirement,
                )?;
            }
        }
        reclamation_plans::admit_available(tx, hash, &candidate.plans)?;
        let fences = super::super::super::finality_plans::fences(inner, path, tx, candidate)?;
        // Nothing waits for a plan the archive omits or whose pages are not held:
        // the released bitmap of the head, installed below, names every pack that
        // a plan of this chain released.
        anchor_locks::put_fences(tx, hash, &fences.packs)?;
        anchor_locks::end_pending(tx, candidate.previous_anchor)?;
    }
    compaction.install(tx, head.hash()?)?;
    super::super::mark_published_archive(tx, head)?;
    let enrolled = crate::core::vault::enrollment_anchor_pending(tx)?
        .ok_or_else(|| invalid("Archived publication has no pending enrollment"))?;
    if !archive.chain.contains(enrolled) {
        return Err(invalid("Published archive omits the exact enrollment head"));
    }
    tx.remove_raw(
        Table::Settings,
        crate::core::vault::ENROLLMENT_ANCHOR_HEAD_KEY,
    )?;
    tx.remove_raw(Table::Settings, super::super::RECOVERY_CHECKPOINT_STORE_KEY)?;
    Ok(())
}

/// Apply the anchor candidates and votes past the admitted head as the log
/// would. A checkpoint carries them only as signed proof segments, which the
/// private execution does not replay, and an applied position is never pulled
/// again: without them this device could not join the vote they belong to.
fn apply_open_finality(
    inner: &VaultInner,
    tx: &WriteTx<'_>,
    membership: &crate::core::index::membership::MembershipView,
) -> Result<()> {
    use crate::core::index::{IndexRecord, apply, causal_source::CausalSource, segment};
    use crate::core::storage::{manifest_pages::TxPages, metadata_store::segment_key};
    let admitted = crate::core::storage::anchor_archive::head(tx)?
        .map_or_else(Vec::new, |row| row.proof.candidate.frontier);
    for (device, state) in tx.all_frontiers()? {
        let base = admitted
            .iter()
            .find(|tip| tip.device == device)
            .map_or(0, |tip| tip.seq);
        for seq in base + 1..=state.applied_seq {
            let key = segment_key(&device, seq);
            let end = crate::core::helpers::prefix_end(&key);
            let replayed = tx.range_raw(Table::AuthorIndex, &key, Some(&end), 1)?;
            let wire = tx.get_plain::<Vec<u8>>(Table::Segments, &key)?;
            let Some(wire) = wire.filter(|_| replayed.is_empty()) else {
                continue;
            };
            let index_key = inner
                .index_keys
                .get(&segment::peek_header(&wire)?.epoch)
                .ok_or_else(|| invalid("Applied proof source key is unavailable"))?;
            let source = segment::decode_index_segment(
                &wire,
                index_key,
                inner.db.object_identity_key(),
                &TxPages(tx),
            )?;
            let hash = segment::segment_hash(&wire);
            for (ordinal, record) in source.records.iter().enumerate() {
                let (IndexRecord::AnchorCandidate(_) | IndexRecord::AnchorVoteV1(_)) = record
                else {
                    continue;
                };
                let event = apply::IndexEvent {
                    record: record.clone(),
                    record_body: source.record_body(ordinal)?.clone(),
                    device,
                    seq,
                    ordinal: ordinal as u32,
                    time_ms: source.record_commit(ordinal)?.commit_time_ms,
                };
                let origin = CausalSource::read(tx, SegmentRef { device, seq, hash })?;
                let (mut view, mut effects) = (membership.clone(), Default::default());
                apply::apply_original_control(tx, &origin, &event, &mut view, &mut effects)?;
            }
        }
    }
    Ok(())
}

impl Vault {
    /// Copy, verify and atomically activate the complete prepared checkpoint generation.
    pub fn checkpoint_activation_step(
        &self,
        name: ObjectName,
    ) -> Result<CheckpointActivationProgress> {
        self.checkpoint_activation(name, false)
    }

    #[cfg(feature = "sync")]
    pub(crate) fn checkpoint_bootstrap_activation_step(
        &self,
        name: ObjectName,
    ) -> Result<CheckpointActivationProgress> {
        self.checkpoint_activation(name, true)
    }

    fn checkpoint_activation(
        &self,
        name: ObjectName,
        reclaim_after_publish: bool,
    ) -> Result<CheckpointActivationProgress> {
        self.audited(crate::core::audit::AuditOperation::SyncImport, || {
            let mut inner = self.lock_inner()?;
            let mut row = registered(&inner, name)?;
            if row.0.cancelled || !row.0.ready {
                return Err(Error::InvalidConfig(
                    "Activation requires a ready live checkpoint generation".into(),
                ));
            }
            let previous = load(&inner.db.read()?, name, &row)?;
            if row.0.published {
                return progress(
                    &previous.ok_or_else(|| invalid("Published activation receipt is missing"))?,
                );
            }
            fences::require_owner(&inner.db.read()?, &row.fence()?)?;
            let publishing = previous.is_some();
            let revision = verified_revision(&inner, &self.path, name)?;
            if revision != row.fence()?.0.admission_revision {
                return Err(Error::Locked(
                    "Checkpoint admission changed before native activation".into(),
                ));
            }
            let shadow = Shadow::open(&self.path, &inner, name, &row)?;
            let enrollment = if publishing {
                super::super::enrollment_archive_for_checkpoint(&inner, &inner.db.read()?, name)?
            } else {
                None
            };
            let authority = execution_policy_authority(&inner, name, &shadow.execution)?;
            let epoch = shadow.execution.membership.current_epoch();
            if publishing && epoch.is_some_and(|epoch| !inner.epoch_keys.contains_key(&epoch)) {
                return Err(Error::ContentUnavailable);
            }
            let mut config = inner
                .db
                .get_vault_config()?
                .ok_or_else(|| invalid("Vault config is missing"))?;
            let update_recovery = publishing
                && crate::core::storage::unlock_sources::recovery_auto_enabled(&inner.db)?
                && config.recovery_pk != shadow.execution.membership.recovery_pk;
            if update_recovery {
                config.recovery_pk = shadow.execution.membership.recovery_pk;
                config.recovery_wrap = if let Some(public_key) = &config.recovery_pk {
                    crate::core::crypto::seal::seal(
                        public_key,
                        &encoded_local_secrets(&local_secrets(
                            inner.device()?.seed_bytes(),
                            &inner.local_key,
                        ))?,
                        crate::core::format::labels::LOCAL_SECRETS,
                        &[],
                    )?
                } else {
                    Vec::new()
                };
            }
            let state = shadow.state(&row)?;
            if state.0.phase != SHADOW_ORIGINAL_EFFECTS_APPLIED_PRIVATELY {
                return Err(Error::InvalidConfig(
                    "Complete original effects before native activation".into(),
                ));
            }
            if publishing {
                execute::verify::check_data(&inner, &self.path, name, &row, &shadow, &state)?;
                check_inactive(&inner, name, &row, &shadow, &state)?;
            }
            let source = shadow.db.read()?;
            let tx = if publishing {
                inner
                    .db
                    .write_for_checkpoint_with_policy_authority(&row.fence()?, &authority)?
            } else {
                inner.db.write_for_checkpoint(&row.fence()?)?
            };
            let mut p = if let Some(p) = previous {
                p
            } else {
                let Some(p) = initialize(&tx, &source, &row, &state, name)? else {
                    TABLES.reclaim(&tx, row.options()?.step_max_count as u32)?;
                    drop(source);
                    tx.commit()?;
                    return Ok(CheckpointActivationProgress {
                        phase: CheckpointActivationPhase::Reclaiming,
                        generation: row.fence()?.0.generation,
                        copied_row_count: 0,
                        verified_row_count: 0,
                        published: false,
                    });
                };
                p
            };
            if p.0.execution_progress != state.encode_wire()? {
                return Err(invalid("Activation private execution source changed"));
            }
            if publishing {
                let execution = execute::read(&source, &state)?
                    .ok_or_else(|| invalid("Published checkpoint execution is missing"))?;
                drop(source);
                let native = tx.coordinated_transaction()?;
                let settings = ROOTS
                    .iter()
                    .find(|root| root.active.name() == Table::Settings.name())
                    .ok_or_else(|| invalid("Activation has no settings root"))?;
                {
                    let mut table = native.open_table(settings.staged).map_err(db_error)?;
                    for &key in PRIVATE_SETTINGS {
                        table.remove(key).map_err(db_error)?;
                    }
                }
                close_scratch_roots(&tx, row.fence()?.0.generation, true)?;
                shadow_exit("before-native-generation-published");
                TABLES.publish(&tx)?;
                crate::core::storage::anchor_events::invalidate_candidate_sources(&tx)?;
                // The plan and completion rows are derived from the published
                // originals; they are not native roots of the activation.
                crate::core::storage::reclamation_plans::rederive(&tx)?;
                if let Some(archive) = &enrollment {
                    let registration = super::super::store::registration(&inner, name)?;
                    let manifest_epoch =
                        crate::core::index::checkpoint_manifest::verify_manifest_signature(
                            &registration.0.manifest,
                            Default::default(),
                        )?
                        .key_epoch;
                    let manifest = claim(&inner, name, &registration)?;
                    publish_enrollment_archive(
                        &inner,
                        &self.path,
                        &tx,
                        archive,
                        manifest_epoch,
                        &manifest,
                    )?;
                }
                apply_open_finality(&inner, &tx, &shadow.execution.membership)?;
                crate::core::storage::pack_usage::reset(&tx)?;
                if update_recovery {
                    crate::core::storage::unlock_sources::stage_config(&tx, &config)?;
                }
                fences::release(&tx, &row.fence()?)?;
                row.0.published = true;
                row.0.published_progress = state.encode_wire()?;
                post_publish::initialize(
                    &tx,
                    name,
                    &row,
                    inner.device_id,
                    execution.0.evaluation_time_epoch_ms,
                )?;
                p.0.phase = ACTIVATION_PUBLISHED;
                p.0.verified_row_counts.clone_from(&p.0.source_row_counts);
                if reclaim_after_publish {
                    post_publish::schedule_cleanup(&tx, name)?;
                }
                tx.put_sealed(Table::CompactionJournal, &super::key(name)?, &row)?;
            } else {
                drop(source);
            }
            tx.put_sealed(Table::CompactionJournal, &key(name)?, &p)?;
            let peer_update = if p.0.phase == ACTIVATION_PUBLISHED {
                Some(
                    inner
                        .content_access_live
                        .prepare_peer_membership(&shadow.execution.membership)?,
                )
            } else {
                None
            };
            tx.commit()?;
            if p.0.phase == ACTIVATION_PUBLISHED {
                inner.membership = shadow.execution.membership.clone();
                if let Some(epoch) = epoch {
                    inner.current_epoch = epoch;
                    if let Some(hub) = inner
                        .audit_generation
                        .as_ref()
                        .and_then(std::sync::Weak::upgrade)
                    {
                        if let Some(key) = inner.epoch_keys.get(&epoch) {
                            hub.update_epoch(epoch, key)?;
                        }
                    }
                }
            }
            if let Some(update) = peer_update {
                update.commit(&inner.membership)?;
                if let Err(error) = inner.cas.recover_received_units() {
                    tracing::debug!(%error, "Received units still await their cache ranges");
                }
            }
            shadow_exit(if p.0.phase == ACTIVATION_PUBLISHED {
                "after-native-generation-published"
            } else {
                "after-native-generation-ready"
            });
            progress(&p)
        })
    }
    /// Reclaim obsolete native rows without copying their original value bodies.
    pub fn reclaim_checkpoint_generation(&self, maximum_row_count: u32) -> Result<bool> {
        self.audited(crate::core::audit::AuditOperation::Gc, || {
            let inner = self.lock_inner()?;
            if inner
                .db
                .read()?
                .get_raw(Table::CompactionJournal, TABLES.journal_key)?
                .is_none()
            {
                return Ok(true);
            }
            let owner = fences::current(&inner.db.read()?)?;
            let tx = if let Some(owner) = owner {
                inner.db.write_for_checkpoint(&owner)?
            } else {
                inner.db.write()?
            };
            let was_pending = TABLES.pending(&tx)?;
            let p = TABLES.reclaim(&tx, maximum_row_count)?;
            if was_pending && !p.pending {
                post_publish::schedule_generation_compaction(&tx)?;
            }
            tx.commit()?;
            Ok(!p.pending)
        })
    }
}
pub(super) fn check_inactive(
    inner: &VaultInner,
    name: ObjectName,
    row: &Registration,
    shadow: &Shadow,
    state: &State,
) -> Result<()> {
    let primary = inner.db.read()?;
    let Some(p) = load(&primary, name, row)? else {
        return Ok(());
    };
    if p.0.phase != ACTIVATION_READY || p.0.execution_progress != state.encode_wire()? {
        return Err(invalid("Activation source cursor differs"));
    }
    TABLES.check_read(&primary)?;
    if staging_counts(&shadow.db.read()?)? != p.0.source_row_counts {
        return Err(invalid("Activation staged cardinality differs"));
    }
    Ok(())
}

fn close_scratch_roots(tx: &WriteTx<'_>, generation: u64, publishing: bool) -> Result<()> {
    let native = tx.coordinated_transaction()?;
    let closed_prefix = closed_checkpoint_root_prefix(generation);
    for name in native.table_names()? {
        let Some(logical) = name.strip_prefix(CHECKPOINT_STAGE_PREFIX) else {
            continue;
        };
        let published = ROOTS.iter().any(|pair| pair.staged.name() == name);
        if publishing && published {
            continue;
        }
        let closed = format!("{closed_prefix}{logical}");
        let from = crate::core::storage::kv::TableDef::new(&name);
        native
            .rename_table(from, crate::core::storage::kv::TableDef::new(&closed))
            .map_err(db_error)?;
        if published {
            drop(native.open_table(from).map_err(db_error)?);
        }
    }
    Ok(())
}

pub(super) fn discard(tx: &WriteTx<'_>, name: ObjectName, row: &Registration) -> Result<()> {
    if load(tx, name, row)?.is_some_and(|p| p.0.phase == ACTIVATION_PUBLISHED) {
        return Err(invalid("Published native roots cannot be discarded"));
    }
    close_scratch_roots(tx, row.fence()?.0.generation, false)
}
pub(super) fn check_cancelled(
    inner: &VaultInner,
    tx: &impl TxRead,
    name: ObjectName,
    row: &Registration,
) -> Result<()> {
    if let Some(p) = load(tx, name, row)? {
        if p.0.phase == ACTIVATION_PUBLISHED {
            return Err(invalid("Cancelled checkpoint has a published activation"));
        }
        TABLES.check_read(&inner.db.read()?)?;
    }
    Ok(())
}
pub(super) fn forget_cancelled(
    tx: &WriteTx<'_>,
    name: ObjectName,
    row: &Registration,
) -> Result<()> {
    if let Some(p) = load(tx, name, row)? {
        if p.0.phase == ACTIVATION_PUBLISHED
            || !row.0.cancelled
            || row.0.retirement_phase != RETIREMENT_DIRECTORY_SYNCED
        {
            return Err(invalid("Only retired cancelled activation can restart"));
        }
        // The global table-set journal still owns any discarded native rows.
        // A later activation must reclaim them before reusing staged roots.
        TABLES.pending(tx)?;
        tx.remove_raw(Table::CompactionJournal, &key(name)?)?;
    }
    Ok(())
}
pub(super) fn check_published(
    inner: &VaultInner,
    tx: &impl TxRead,
    name: ObjectName,
    row: &Registration,
) -> Result<()> {
    let p = load(tx, name, row)?
        .ok_or_else(|| invalid("Published checkpoint activation receipt is missing"))?;
    if p.0.phase != ACTIVATION_PUBLISHED || p.0.execution_progress != row.0.published_progress {
        return Err(invalid("Published checkpoint counters differ"));
    }
    State::decode_wire(&row.0.published_progress)?;
    TABLES.check_read(&inner.db.read()?)?;
    Ok(())
}

/// Source authentication for a retained original whose signed file packet was
/// deliberately not downloaded after complete owner-approved checkpoint admission.
pub(in crate::core::vault) fn active_contribution(
    inner: &VaultInner,
    tx: &ReadTx<'_>,
    reference: SegmentRef,
    ordinal: u32,
) -> Result<ClassifiedContribution> {
    active_contribution_with_membership(inner, tx, reference, ordinal, &inner.membership)
}
fn active_contribution_with_membership(
    inner: &VaultInner,
    tx: &ReadTx<'_>,
    reference: SegmentRef,
    ordinal: u32,
    membership: &crate::core::index::membership::MembershipView,
) -> Result<ClassifiedContribution> {
    let item = crate::core::storage::checkpoint_contributions::original(tx, reference, ordinal)?;
    let (original, archived) = if checkpoint_sources::provenance(tx, reference)?.is_some() {
        let (source, archived) = active_source_with_membership(inner, tx, reference, membership)?;
        (
            source.record_with_file(
                item.kind,
                &item.contribution,
                tx.crypto().version_file(),
                &crate::core::storage::manifest_pages::TxPages(tx),
            )?,
            archived,
        )
    } else {
        use crate::core::storage::{anchor_archive, source_clocks};
        let retained_source = source_clocks::anchored_source(tx, reference)?
            .ok_or_else(|| invalid("Original has no active checkpoint provenance"))?;
        let head = anchor_archive::candidate_for_identity(tx, retained_source.anchor)?;
        let row = registered(inner, head.checkpoint)?;
        if !row.0.published {
            return Err(invalid("Retained original checkpoint is not active"));
        }
        check_published(inner, tx, head.checkpoint, &row)?;
        let registration = super::super::store::registration(inner, head.checkpoint)?;
        let manifest = claim(inner, head.checkpoint, &registration)?;
        if head.frontier != manifest.frontier
            || head.authority_tips != manifest.authority_tips
            || head.previous_anchor != manifest.base_anchor
            || retained_source.base != manifest.base_anchor
        {
            return Err(invalid(
                "Retained original checkpoint differs from its admitted anchor",
            ));
        }
        let publisher = head
            .frontier
            .iter()
            .find(|tip| tip.device == manifest.publisher)
            .ok_or_else(|| invalid("Retained original publisher is outside the anchor cut"))?;
        if !membership.is_authorized(&manifest.publisher, publisher.seq) {
            return Err(Error::PermissionDenied(
                "Active checkpoint owner approval is no longer authorized".into(),
            ));
        }
        let _frontier = anchor_archive::frontier_for_anchor(tx, retained_source.base)?;
        let desc = crate::core::storage::checkpoint_contributions::get(
            tx,
            ContributionKind::SegmentDescriptors,
            &crate::core::storage::metadata_store::segment_key(&reference.device, reference.seq),
        )?;
        let expanded = crate::core::index::checkpoint_inputs::expand_segment_input(
            desc.contribution.key(),
            desc.contribution.value(),
            &|epoch| {
                inner
                    .index_keys
                    .get(&epoch)
                    .map(|key| zeroize::Zeroizing::new(**key))
            },
        )?;
        let original =
            crate::core::index::checkpoint_inputs::CheckpointOriginalRecord::from_record_and_descriptor(
                item.kind,
                &item.contribution,
                &expanded,
                tx.crypto().version_file(),
                &crate::core::storage::manifest_pages::TxPages(tx),
            )?;
        (original, None)
    };
    let retained = checkpoint_merge::original(tx, reference.device, reference.seq, ordinal)?;
    if let Some(archived) = archived {
        let ordinal = ordinal as usize;
        if archived.record_body(ordinal)? != original.original()
            || archived.record_commit(ordinal)? != original.commit()
        {
            return Err(invalid(
                "Retained record differs from its signed archive original",
            ));
        }
    }
    if original.source() != reference
        || original.ordinal() != ordinal
        || original.original() != &retained.record_body
        || original.commit().commit_time_ms != retained.time_ms
        || original.key_epoch() != retained.epoch
    {
        return Err(invalid(
            "Active original differs from complete retained carrier",
        ));
    }
    Ok(item)
}
pub(in crate::core::vault) fn active_source(
    inner: &VaultInner,
    tx: &ReadTx<'_>,
    reference: SegmentRef,
) -> Result<CheckpointSourceDescriptor> {
    active_source_with_membership(inner, tx, reference, &inner.membership)
        .map(|(descriptor, _)| descriptor)
}
fn active_source_with_membership(
    inner: &VaultInner,
    tx: &ReadTx<'_>,
    reference: SegmentRef,
    membership: &crate::core::index::membership::MembershipView,
) -> Result<(
    CheckpointSourceDescriptor,
    Option<crate::core::index::segment::Segment>,
)> {
    let (name, revision) = checkpoint_sources::provenance(tx, reference)?
        .ok_or_else(|| invalid("Original has no active checkpoint provenance"))?;
    let row = registered(inner, name)?;
    if !row.0.published || row.fence()?.0.admission_revision != revision {
        return Err(invalid(
            "Original checkpoint input is not an active generation",
        ));
    }
    check_published(inner, tx, name, &row)?;
    let registration = super::super::store::registration(inner, name)?;
    let manifest = claim(inner, name, &registration)?;
    let publisher = manifest
        .frontier
        .iter()
        .find(|p| p.device == manifest.publisher)
        .ok_or_else(|| invalid("Active checkpoint publisher is outside its cut"))?;
    // Any admitted anchor in the chain binds its exact verified checkpoint.
    // A subsequent authority refresh or successor anchor can advance the head
    // while leaving this checkpoint and the original it authenticates inside
    // the admitted chain.
    let anchored = if let Some(head) = crate::core::storage::anchor_archive::head(tx)? {
        let mut matched = false;
        for height in (1..=head.proof.candidate.height).rev() {
            if let Some(row) = crate::core::storage::anchor_archive::at_height(tx, height)?
                && row.proof.candidate.checkpoint == name
                && row.proof.candidate.frontier == manifest.frontier
                && row.proof.candidate.authority_tips == manifest.authority_tips
            {
                matched = true;
                break;
            }
        }
        matched
    } else {
        false
    };
    if !membership.is_authorized(&manifest.publisher, publisher.seq) {
        return Err(Error::PermissionDenied(
            "Active checkpoint owner approval is no longer authorized".into(),
        ));
    }
    let input = checkpoint_sources::input(tx, reference)?;
    match crate::core::storage::checkpoint_contributions::get(
        tx,
        ContributionKind::SegmentDescriptors,
        input.key(),
    ) {
        Ok(item) if item.contribution == input => {}
        Ok(_) => {
            return Err(invalid(
                "Active source differs from complete retained contribution",
            ));
        }
        // A checkpoint omits a descriptor inside its base cut once no record
        // of the source survives. A device that held the original then keeps
        // only the source fact, which names the same signed segment.
        Err(Error::NotFound(_))
            if super::super::super::sources::is_compacted_source(
                tx,
                manifest.base_anchor,
                reference,
            )? => {}
        Err(error) => return Err(error),
    }
    let descriptor = CheckpointSourceDescriptor::decode(
        &input,
        &inner.trust_anchor,
        &|epoch| {
            inner
                .index_keys
                .get(&epoch)
                .map(|key| zeroize::Zeroizing::new(**key))
        },
        |hash| crate::core::storage::anchor_archive::cut_for_anchor(tx, hash),
    )?;
    let own_or_anchored_cut = reference.device == inner.device_id
        || crate::core::storage::anchor_archive::head(tx)?.is_some_and(|head| {
            head.proof
                .candidate
                .frontier
                .iter()
                .any(|tip| tip.device == reference.device && tip.seq >= reference.seq)
        });
    if anchored
        || own_or_anchored_cut
        || verify::approved(inner, name, &manifest, reference.device)?
    {
        return Ok((descriptor, None));
    }
    let wire = inner
        .archived_original_at(tx, reference.device, reference.seq)?
        .ok_or_else(|| {
            Error::PermissionDenied(
                "Active checkpoint owner approval is no longer authorized".into(),
            )
        })?;
    let index_key = inner
        .index_keys
        .get(&descriptor.key_epoch())
        .ok_or_else(|| invalid("Archived checkpoint source key is unavailable"))?;
    let archived = inner.decode_index_segment(&wire, index_key)?;
    let hash = crate::core::index::segment::segment_hash(&wire);
    let projected = crate::core::index::checkpoint_inputs::OriginalContributions::new(
        &archived,
        hash,
        wire.len() as u64,
    )
    .with_original_source(&wire)
    .next()
    .transpose()?
    .ok_or_else(|| invalid("Archived checkpoint source projection is missing"))?;
    if hash != reference.hash || projected.contribution != input {
        return Err(invalid(
            "Active source differs from its signed archive original",
        ));
    }
    Ok((descriptor, Some(archived)))
}

/// Ordinary replay must revalidate the retained checkpoint sources under the
/// newly verified membership before changing any selected native projection.
pub(in crate::core::vault) fn verify_active_sources(
    inner: &VaultInner,
    membership: &crate::core::index::membership::MembershipView,
) -> Result<()> {
    let tx = inner.db.read()?;
    if !tx.table_exists(Table::CheckpointMergedOriginals)? {
        if tx
            .get_raw(Table::CompactionJournal, TABLES.journal_key)?
            .is_some()
        {
            return Err(invalid("Committed active original root is missing"));
        }
        return Ok(());
    }
    let table = tx
        .native()
        .open_table(checkpoint_merge::ORIGINALS)
        .map_err(db_error)?;
    let mut previous = None;
    let scope = Table::CheckpointMergedOriginals;

    for entry in table
        .range(crate::core::storage::metadata_store::MERGED_POOL_RANGE)
        .map_err(db_error)?
    {
        let (key, _) = entry.map_err(db_error)?;
        let key = scope.logical_key(key.value())?;
        if key.len() != 44 {
            return Err(invalid("Active original position is invalid"));
        }
        let source_key: [u8; 40] = crate::core::helpers::try_bytes_into(&key[..40])?;
        if previous == Some(source_key) {
            continue;
        }
        previous = Some(source_key);
        let mut signed = false;
        for packet in [
            Table::Segments,
            Table::BootstrapSources,
            Table::AuthoritySegments,
        ] {
            signed |= tx.get_raw_prefix(packet, &source_key, 0)?.is_some();
        }
        if signed {
            continue;
        }
        let device = DeviceId(crate::core::helpers::try_bytes_into(&key[..32])?);
        let seq = u64::from_be_bytes(crate::core::helpers::try_bytes_into(&key[32..40])?);
        let ordinal = u32::from_be_bytes(crate::core::helpers::try_bytes_into(&key[40..])?);
        let original = checkpoint_merge::original(&tx, device, seq, ordinal)?;
        match active_contribution_with_membership(inner, &tx, original.source, ordinal, membership)
        {
            Ok(_) => {}
            Err(error @ Error::NotFound(_)) => {
                let Some(wire) = inner.archived_original_at(&tx, device, seq)? else {
                    return Err(error);
                };
                let index_key = inner
                    .index_keys
                    .get(&original.epoch)
                    .ok_or_else(|| invalid("Archived active source key is unavailable"))?;
                let archived = inner.decode_index_segment(&wire, index_key)?;
                let ordinal = ordinal as usize;
                if crate::core::index::segment::segment_hash(&wire) != original.source.hash
                    || archived.device != device
                    || archived.seq != seq
                    || archived.epoch != original.epoch
                    || archived.record_body(ordinal)? != &original.record_body
                    || archived.record_commit(ordinal)?.commit_time_ms != original.time_ms
                {
                    return Err(invalid("Active original differs from its signed archive"));
                }
            }
            Err(error) => return Err(error),
        }
    }
    Ok(())
}
pub(in crate::core::vault) fn active_version(
    inner: &VaultInner,
    tx: &ReadTx<'_>,
    version: &StoredVersion,
) -> Result<()> {
    let reference = SegmentRef {
        device: version.device,
        seq: version.seq,
        hash: tx
            .segment_hash(&version.device, version.seq)?
            .ok_or_else(|| invalid("Active original permanent hash is missing"))?,
    };
    active_contribution(inner, tx, reference, version.ordinal)?;
    let original =
        checkpoint_merge::original(tx, reference.device, reference.seq, version.ordinal)?;
    if !matches!(
        original.record(
            tx.crypto().version_file(),
            &crate::core::storage::manifest_pages::TxPages(tx)
        )?,
        IndexRecord::Version(_)
    ) || original.record_body != version.original_record_body
        || original.time_ms != version.time_ms
        || original.epoch != version.epoch
    {
        return Err(invalid(
            "Active version differs from approved complete original",
        ));
    }
    Ok(())
}
