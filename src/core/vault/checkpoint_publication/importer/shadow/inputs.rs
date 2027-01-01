//! Install complete verified facts before any unified shared-state selection.
use super::*;
use crate::core::storage::metadata_store::{FrontierEntry, ReadTx, TxRead, WriteTx, segment_key};
use crate::core::storage::{checkpoint_contributions, checkpoint_sources};

pub(super) const CANDIDATES: crate::core::storage::kv::TableDef<'static> =
    crate::core::storage::kv::TableDef::new("checkpoint_original_inputs");
const CONTROL_RESERVE_BYTES: usize = 8192;

pub(super) fn initialize(tx: &WriteTx<'_>) -> Result<()> {
    tx.coordinated_transaction()?
        .open_table(CANDIDATES)
        .map_err(db_error)?;
    crate::core::storage::checkpoint_merge::initialize(tx)?;
    schedule::initialize(tx)?;
    crate::core::storage::checkpoint_controls::initialize(tx)?;
    crate::core::storage::checkpoint_pack::initialize(tx)?;
    Ok(())
}
pub(super) fn check_queue_count(tx: &ReadTx<'_>, state: &State) -> Result<()> {
    let expected_count = if state.0.phase < SHADOW_MERGED {
        state.0.retained_original_record_count
    } else {
        0
    };
    if tx
        .native()
        .open_table(CANDIDATES)
        .map_err(db_error)?
        .len()
        .map_err(db_error)?
        != expected_count
    {
        return Err(invalid("Checkpoint original candidate cardinality differs"));
    }
    Ok(())
}
pub(super) fn capture_counts(tx: &WriteTx<'_>, state: &mut State) -> Result<()> {
    capture_counts_with_overrides(tx, state, None)
}
#[derive(Clone, Copy)]
pub(super) struct OmittedPoolCounts {
    pub(super) contributions: u64,
    pub(super) merged_original_pages: u64,
}

pub(super) fn capture_counts_with_overrides(
    tx: &WriteTx<'_>,
    state: &mut State,
    overrides: Option<OmittedPoolCounts>,
) -> Result<()> {
    crate::core::storage::policy_order::finish_writer(tx)?;
    tx.flush_reference_source_generation()?;
    state.0.native_row_counts = crate::core::storage::cas::checkpoint_baseline_tables()
        .into_iter()
        .map(|table| {
            if contribution_baseline(table) {
                return match overrides {
                    Some(counts) => Ok(counts.contributions),
                    None => tx.row_count(Table::CheckpointContributions),
                };
            }
            let count = tx
                .coordinated_transaction()?
                .open_table(table)
                .map_err(db_error)?
                .len()
                .map_err(db_error)?;
            if let Some(counts) = overrides
                && table.name() == Table::LocalValuePages.name()
            {
                return count
                    .checked_add(counts.merged_original_pages)
                    .ok_or_else(|| invalid("Local value page count overflow"));
            }
            Ok(count)
        })
        .collect::<Result<_>>()?;
    Ok(())
}
pub(super) fn may_update_baseline(table: &str, key: &[u8]) -> bool {
    table == Table::SeenFrontier.name()
        || table == crate::core::storage::metadata_store::ORIGINAL_POOL.name()
        || (table == Table::Settings.name() && key.starts_with(checkpoint_sources::PREFIX))
}

/// Exact signed originals of a checkpoint's authority archive by position.
type AuthorityArchive = BTreeMap<(DeviceId, u64), Vec<u8>>;

struct Admitted {
    path: std::path::PathBuf,
    archive: Option<Arc<super::super::VerifiedArchivedHead>>,
    base_frontier: Vec<SegmentRef>,
    returning: Option<DeviceId>,
    manifest: Manifest,
    manifest_epoch: KeyEpoch,
    scratch: Scratch,
    modes: BTreeMap<DeviceId, u8>,
    progress: pb::LocalCheckpointImportProgress,
    replay_original_count: u64,
}
impl Admitted {
    fn staged_complete(p: &State, index: usize) -> bool {
        p.0.phase > SHADOW_SOURCES || index < p.0.author_index as usize
    }

    fn staged_through(&self, p: &State, index: usize) -> u64 {
        if Self::staged_complete(p, index) {
            self.manifest.frontier[index].seq
        } else if index == p.0.author_index as usize {
            p.0.next_sequence.saturating_sub(1)
        } else {
            0
        }
    }

    fn open(
        path: &std::path::Path,
        inner: &VaultInner,
        name: ObjectName,
        row: &Registration,
    ) -> Result<Self> {
        let registration = super::super::store::registration(inner, name)?;
        let opened = opened_claim(inner, name, &registration)?;
        let manifest = opened.manifest;
        let options = CheckpointImportOptions::decode(required(
            registration.0.options.as_ref(),
            "input options",
        )?)?;
        let scratch = Scratch::open(path, name, options, false)?;
        let tx = inner.db.read()?;
        let write = scratch.db.begin_write().map_err(db_error)?;
        let p = checked_state(&scratch, &write, tx.crypto(), name, &registration)?;
        verify::shape(&write, tx.crypto(), name, &manifest, &p)?;
        if p.phase != IMPORT_VERIFIED || p.revision != row.fence()?.0.admission_revision {
            return Err(Error::Locked(
                "Checkpoint input admission is no longer the captured verified revision".into(),
            ));
        }
        let mut modes = BTreeMap::new();
        for tip in &manifest.frontier {
            let value = author(
                &write.open_table(META).map_err(db_error)?,
                tx.crypto(),
                name,
                tip.device,
            )?;
            modes.insert(tip.device, origin(&value));
        }
        let replay_original_count = p
            .checked_record_count
            .checked_sub(verify::omitted_manifest_original_count(&write)?)
            .ok_or_else(|| invalid("Checkpoint compaction markers exceed admitted records"))?;
        drop(write);
        let archive = super::super::enrollment_archive_for_checkpoint(inner, &tx, name)?;
        let base_frontier = if manifest.base_anchor == inner.trust_anchor.genesis_hash {
            Vec::new()
        } else if let Some(archive) = &archive {
            archive
                .chain
                .proven_frontier(manifest.base_anchor)?
                .to_vec()
        } else if crate::core::storage::anchor_archive::candidate_for_identity(
            &tx,
            manifest.base_anchor,
        )
        .is_ok()
        {
            crate::core::storage::anchor_archive::frontier_for_anchor(&tx, manifest.base_anchor)?
        } else {
            Vec::new()
        };
        let returning = archive
            .as_ref()
            .map(|archive| archive.is_staged_return(&tx, inner.device_id))
            .transpose()?
            .unwrap_or(false)
            .then_some(inner.device_id);
        Ok(Self {
            path: path.to_path_buf(),
            archive,
            base_frontier,
            returning,
            manifest,
            manifest_epoch: opened.key_epoch,
            scratch,
            modes,
            progress: p,
            replay_original_count,
        })
    }
    /// The signed original this device must keep for a staged source: a
    /// permission original of the verified sparse union, or else any other
    /// original of the checkpoint's authority archive (manifest field 6),
    /// such as a retention-policy carrier, that `staged` does not already
    /// hold as a signed packet. A later checkpoint this device publishes
    /// carries these again, and the store copy may be gone by then.
    fn proof_original(
        &self,
        inner: &VaultInner,
        staged: &impl TxRead,
        archive: &mut Option<AuthorityArchive>,
        source: &crate::core::index::checkpoint_inputs::CheckpointSourceDescriptor,
        reference: SegmentRef,
    ) -> Result<Option<Vec<u8>>> {
        if let Some(original) =
            super::super::super::approval::permission_original(&inner.db.read()?, reference)?
        {
            return Ok(Some(original));
        }
        let position = segment_key(&reference.device, reference.seq);
        if source.proof_source().is_some()
            || staged.get_raw(Table::Segments, &position)?.is_some()
            || staged
                .get_raw(Table::AuthoritySegments, &position)?
                .is_some()
        {
            return Ok(None);
        }
        let archive = match archive {
            Some(archive) => archive,
            None => archive.insert(self.authority_archive(inner)?),
        };
        Ok(archive.get(&(reference.device, reference.seq)).cloned())
    }

    /// Read the checkpoint's authority archive pages, retained when the
    /// import verified them.
    fn authority_archive(&self, inner: &VaultInner) -> Result<AuthorityArchive> {
        let mut originals = AuthorityArchive::new();
        if self.manifest.authority_archive_pages.is_empty() {
            return Ok(originals);
        }
        crate::core::index::finality::retained_state::visit_archive_pages_with_keys(
            self.manifest.vault_id,
            Some(self.manifest_epoch),
            &|epoch| inner.index_keys.get(&epoch).map(|key| **key),
            crate::core::index::finality::retained_state::ArchiveKind::Authority,
            &self.manifest.authority_archive_pages,
            |name| super::super::super::bootstrap::read(&self.path, name),
            |bytes| {
                let header = crate::core::index::segment::verify_signature(bytes)?;
                originals.insert((header.device, header.seq), bytes.to_vec());
                Ok(())
            },
        )?;
        Ok(originals)
    }

    fn compacted_original(
        &self,
        inner: &VaultInner,
        input: &redb::WriteTransaction,
        crypto: &LocalCrypto,
        name: ObjectName,
        item: &ClassifiedContribution,
        (device, seq): (DeviceId, u64),
    ) -> Result<Option<crate::core::index::checkpoint_inputs::CheckpointOriginalRecord>> {
        let Some(archive) = &self.archive else {
            return Ok(None);
        };
        if self.modes[&device] != 0 || self.manifest.base_anchor == inner.trust_anchor.genesis_hash
        {
            return Ok(None);
        }
        let base = archive.chain.proven_frontier(self.manifest.base_anchor)?;
        if seq > super::super::super::sources::compacted_descriptor_count(base, device) {
            return Ok(None);
        }
        let desc = input_at(
            input,
            crypto,
            name,
            &input_key(
                self.modes[&device],
                ContributionKind::SegmentDescriptors,
                &item.contribution.key()[..40],
            )?,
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
        crate::core::index::checkpoint_inputs::CheckpointOriginalRecord::from_record_and_descriptor(
            item.kind,
            &item.contribution,
            &expanded,
            inner.db.object_identity_key().map_or(
                crate::core::wire::VersionFile::Missing,
                crate::core::wire::VersionFile::Key,
            ),
            &crate::core::storage::manifest_pages::StorePages(&inner.db),
        )
        .map(Some)
    }

    /// The source phase starts past the base cut of an enrollment archive, and
    /// record originals bring the positions inside it. A carried proof segment
    /// may have no such record, so its own descriptor brings its position.
    fn record_proof_position(&self, tx: &WriteTx<'_>, item: &ClassifiedContribution) -> Result<()> {
        let Some(archive) = &self.archive else {
            return Ok(());
        };
        let key = item.contribution.key();
        let (device, seq) = crate::core::storage::metadata_store::decode_segment_key(key)?;
        if seq > self.compacted_descriptors(device)? {
            return Ok(());
        }
        let source = crate::core::index::checkpoint_inputs::CheckpointSourceDescriptor::decode(
            &item.contribution,
            &tx.identity()?.trust_anchor,
            &|epoch| tx.proof_index_key(epoch),
            |hash| crate::core::storage::anchor_archive::cut_for_anchor(tx, hash),
        )?;
        if source.proof_source().is_none() {
            return Ok(());
        }
        crate::core::storage::source_clocks::record_anchored_descriptor(
            tx,
            &source,
            self.manifest.base_anchor,
            archive.proof.candidate.hash()?,
        )
    }

    fn decode_original(
        &self,
        inner: &VaultInner,
        bytes: &[u8],
    ) -> Result<crate::core::index::Segment> {
        super::super::super::approval::source_with_archive(
            inner,
            bytes,
            self.archive.as_ref().map(|archive| &archive.chain),
        )
    }
    fn compacted_descriptors(&self, device: DeviceId) -> Result<u64> {
        if self.modes[&device] != 0 {
            return Ok(0);
        }
        let Some(archive) = &self.archive else {
            return Ok(0);
        };
        if self.manifest.anchor_archive_pages.is_empty() {
            return Ok(0);
        }
        let base = archive.chain.proven_frontier(self.manifest.base_anchor)?;
        Ok(super::super::super::sources::compacted_descriptor_count(
            base, device,
        ))
    }
    fn base_compacted_descriptors(&self, device: DeviceId) -> u64 {
        if self.base_frontier.is_empty() {
            return 0;
        }
        super::super::super::sources::compacted_descriptor_count(&self.base_frontier, device)
    }
    fn total_sources(&self) -> Result<u64> {
        self.manifest.frontier.iter().try_fold(0u64, |sum, tip| {
            let count = tip
                .seq
                .checked_sub(self.compacted_descriptors(tip.device)?)
                .ok_or_else(|| invalid("Checkpoint source cut ends before its base"))?;
            sum.checked_add(count)
                .ok_or_else(|| invalid("Checkpoint source total overflow"))
        })
    }
    fn total_inputs(
        &self,
        write: &redb::WriteTransaction,
        crypto: &LocalCrypto,
        name: ObjectName,
    ) -> Result<u64> {
        self.manifest.frontier.iter().try_fold(0u64, |sum, tip| {
            let value = author(
                &write.open_table(META).map_err(db_error)?,
                crypto,
                name,
                tip.device,
            )?;
            let aggregate = if value.physical {
                &value.physical_aggregate
            } else {
                &value.reconstructed_aggregate
            };
            sum.checked_add(
                AuthorCommitment::from_canonical_bytes(aggregate)?
                    .author_root()?
                    .contribution_count,
            )
            .ok_or_else(|| invalid("Checkpoint input total overflow"))
        })
    }
    fn shape(&self, p: &State) -> Result<()> {
        if p.0.author_index as usize > self.manifest.frontier.len()
            || p.0.staged_source_count > self.total_sources()?
            || (p.0.phase >= SHADOW_CONTAINERS
                && p.0.staged_source_count != self.total_sources()?)
            || p.0.reconstructed_container_count > self.progress.reconstructed_source_count
            || (p.0.phase >= SHADOW_ORIGINALS
                && p.0.reconstructed_container_count != self.progress.reconstructed_source_count)
            || p.0.retained_original_record_count > self.replay_original_count
            || (p.0.phase >= SHADOW_RETAINED
                && p.0.retained_original_record_count != self.replay_original_count)
        {
            return Err(invalid(
                "Checkpoint shadow input phase lacks exact source/original coverage",
            ));
        }
        if let Some(tip) = self.manifest.frontier.get(p.0.author_index as usize) {
            if p.0.next_sequence == 0 || p.0.next_sequence > tip.seq {
                return Err(invalid("Checkpoint shadow source cursor exceeds F"));
            }
        }
        Ok(())
    }
}
fn reset(p: &mut State, phase: i32) {
    p.0.phase = phase;
    p.0.author_index = 0;
    p.0.next_sequence = 1;
    p.0.source_total_bytes = 0;
    p.0.after_input_key = None;
}
fn reserve(size: usize, options: CheckpointShadowOptions) -> Result<()> {
    if size > options.step_max_bytes {
        return Err(invalid(
            "Checkpoint fact cannot fit captured shadow transaction budget",
        ));
    }
    Ok(())
}

pub(super) fn step(
    path: &std::path::Path,
    inner: &VaultInner,
    name: ObjectName,
    row: &Registration,
    shadow: &Shadow,
    mut p: State,
) -> Result<CheckpointShadowProgress> {
    let admitted = Admitted::open(path, inner, name, row)?;
    admitted.shape(&p)?;
    if p.0.phase == SHADOW_RETAINED {
        return report(row, &p);
    }
    let read = inner.db.read()?;
    let input = admitted.scratch.db.begin_write().map_err(db_error)?;
    let tx = shadow.db.write()?;
    let context = Context {
        inner,
        name,
        row,
        admitted: &admitted,
        input: &input,
        crypto: read.crypto(),
        tx: &tx,
    };
    let before = (
        p.0.staged_source_count,
        p.0.reconstructed_container_count,
        p.0.retained_original_record_count,
    );
    match p.0.phase {
        SHADOW_SOURCES => sources_step(&context, &mut p)?,
        SHADOW_CONTAINERS => containers_step(&context, &mut p)?,
        SHADOW_ORIGINALS => records_step(&context, &mut p)?,
        _ => return Err(invalid("Invalid checkpoint shadow input transition")),
    }
    admitted.shape(&p)?;
    capture_counts(&tx, &mut p)?;
    tx.put_sealed(Table::Settings, PROGRESS, &p)?;
    drop(read);
    tx.commit()?;
    if p.0.staged_source_count > before.0 {
        shadow_exit("after-source-facts");
    }
    if p.0.reconstructed_container_count > before.1 {
        shadow_exit("after-reconstructed-container");
    }
    if p.0.retained_original_record_count > before.2 {
        shadow_exit("after-original-inputs");
    }
    if p.0.phase == SHADOW_RETAINED {
        shadow_exit("after-input-facts-ready");
    }
    report(row, &shadow.state(row)?)
}

struct Context<'a, 'tx> {
    inner: &'a VaultInner,
    name: ObjectName,
    row: &'a Registration,
    admitted: &'a Admitted,
    input: &'a redb::WriteTransaction,
    crypto: &'a LocalCrypto,
    tx: &'a WriteTx<'tx>,
}

fn sources_step(context: &Context<'_, '_>, p: &mut State) -> Result<()> {
    let Context {
        inner,
        name,
        row,
        admitted,
        input,
        crypto,
        tx,
        ..
    } = *context;

    let options = row.options()?;
    let mut used = 0usize;
    let mut authority_archive = None;
    for _ in 0..options.step_max_count {
        let Some(tip) = admitted.manifest.frontier.get(p.0.author_index as usize) else {
            reset(p, SHADOW_CONTAINERS);
            return Ok(());
        };
        let compacted = admitted.compacted_descriptors(tip.device)?;
        if compacted > tip.seq {
            return Err(invalid("Checkpoint source cut ends before its base"));
        }
        if compacted == tip.seq {
            let previous = tx.frontier(&tip.device)?;
            let next = match previous {
                Some(previous)
                    if previous.seq >= tip.seq && admitted.returning != Some(tip.device) =>
                {
                    FrontierEntry {
                        applied_seq: previous.applied_seq.max(tip.seq),
                        ..previous
                    }
                }
                _ => FrontierEntry {
                    seq: tip.seq,
                    hash: tip.hash,
                    applied_seq: tip.seq,
                    total_bytes: 0,
                },
            };
            if previous != Some(next) {
                tx.put_frontier(&tip.device, &next)?;
            }
            p.0.author_index += 1;
            p.0.next_sequence = 1;
            p.0.source_total_bytes = 0;
            continue;
        }
        p.0.next_sequence = p.0.next_sequence.max(compacted + 1);
        let source_key = segment_key(&tip.device, p.0.next_sequence);
        let base_compacted = admitted.base_compacted_descriptors(tip.device);
        let maybe_item = if p.0.next_sequence <= base_compacted {
            super::super::verify::optional_descriptor_input_at(
                inner,
                input,
                crypto,
                name,
                &admitted.manifest,
                admitted.modes[&tip.device],
                (tip.device, p.0.next_sequence),
            )?
        } else {
            Some(super::super::verify::descriptor_input_at(
                inner,
                input,
                crypto,
                name,
                &admitted.manifest,
                admitted.modes[&tip.device],
                (tip.device, p.0.next_sequence),
            )?)
        };
        let Some(item) = maybe_item else {
            bump(&mut p.0.staged_source_count)?;
            if p.0.next_sequence == tip.seq {
                let previous = tx.frontier(&tip.device)?;
                let next = match previous {
                    Some(previous)
                        if previous.seq >= tip.seq && admitted.returning != Some(tip.device) =>
                    {
                        FrontierEntry {
                            applied_seq: previous.applied_seq.max(tip.seq),
                            ..previous
                        }
                    }
                    _ => FrontierEntry {
                        seq: tip.seq,
                        hash: tip.hash,
                        applied_seq: tip.seq,
                        total_bytes: 0,
                    },
                };
                if previous != Some(next) {
                    tx.put_frontier(&tip.device, &next)?;
                }
                p.0.author_index += 1;
                p.0.next_sequence = 1;
                p.0.source_total_bytes = 0;
            } else {
                p.0.next_sequence += 1;
            }
            continue;
        };
        let bytes = encode_input(&item.contribution);
        let cost = bytes
            .len()
            .checked_mul(3)
            .and_then(|n| n.checked_add(CONTROL_RESERVE_BYTES))
            .ok_or_else(|| invalid("Checkpoint source budget overflow"))?;
        reserve(cost, options)?;
        if used > 0 && used.saturating_add(cost) > options.step_max_bytes {
            return Ok(());
        }
        let source = checkpoint_sources::install_verified(
            tx,
            name,
            row.fence()?.0.admission_revision,
            admitted.modes[&tip.device] == 1,
            &bytes,
        )?;
        let reference = source.reference();
        if reference.device != tip.device
            || reference.seq != p.0.next_sequence
            || (reference.seq == tip.seq && reference.hash != tip.hash)
        {
            return Err(invalid("Staged checkpoint source differs from exact F"));
        }
        let mut step_cost = cost;
        if let Some(original) =
            admitted.proof_original(inner, tx, &mut authority_archive, &source, reference)?
        {
            step_cost = original
                .len()
                .checked_mul(2)
                .and_then(|n| n.checked_add(step_cost))
                .ok_or_else(|| invalid("Checkpoint permission archive budget overflow"))?;
            reserve(step_cost, options)?;
            let decoded = admitted.decode_original(inner, &original)?;
            source.check_original(&decoded, reference.hash, original.len() as u64)?;
            if staged_proof_table(&decoded) == Table::AuthoritySegments {
                crate::core::storage::authority_archive::record(tx, &original, &decoded)?;
            } else {
                let position =
                    crate::core::storage::metadata_store::segment_key(&decoded.device, decoded.seq);
                match tx.get_plain::<Vec<u8>>(Table::BootstrapSources, &position)? {
                    Some(previous) if previous != original => {
                        return Err(invalid("Checkpoint authority original would change"));
                    }
                    Some(_) => {}
                    None => tx.put_plain(Table::BootstrapSources, &position, &original)?,
                }
                crate::core::storage::source_clocks::record_proof(
                    tx,
                    &decoded,
                    reference.hash,
                    None,
                )?;
            }
        }
        if let Some(original) = source.proof_source() {
            step_cost = original
                .len()
                .checked_mul(2)
                .and_then(|n| n.checked_add(step_cost))
                .ok_or_else(|| invalid("Checkpoint proof archive budget overflow"))?;
            reserve(step_cost, options)?;
            let decoded = admitted.decode_original(inner, original)?;
            source.check_original(&decoded, reference.hash, original.len() as u64)?;
            if let Some(previous) = tx.get_plain::<Vec<u8>>(Table::Segments, &source_key)? {
                if previous.as_slice() != original {
                    return Err(invalid(
                        "Checkpoint proof carrier conflicts with retained original",
                    ));
                }
            } else {
                tx.put_plain(Table::Segments, &source_key, &original.to_vec())?;
            }
        }
        p.0.source_total_bytes =
            p.0.source_total_bytes
                .checked_add(source.source_length_bytes())
                .ok_or_else(|| invalid("Checkpoint exact source bytes overflow"))?;
        if let Some(known) = tx.frontier(&tip.device)? {
            if known.seq == reference.seq
                && (known.hash != reference.hash
                    || (compacted == 0
                        && known.total_bytes != 0
                        && known.total_bytes != p.0.source_total_bytes))
            {
                return Err(invalid(
                    "Checkpoint prefix differs from frozen ordinary byte frontier",
                ));
            }
        }
        bump(&mut p.0.staged_source_count)?;
        if reference.seq == tip.seq {
            let previous = tx.frontier(&tip.device)?;
            let next = match previous {
                Some(previous)
                    if previous.seq >= tip.seq && admitted.returning != Some(tip.device) =>
                {
                    FrontierEntry {
                        applied_seq: previous.applied_seq.max(tip.seq),
                        ..previous
                    }
                }
                _ => {
                    let mut omitted_any = false;
                    for s in (compacted + 1)..=base_compacted.min(tip.seq) {
                        if tx.segment_hash(&tip.device, s)?.is_none() {
                            omitted_any = true;
                            break;
                        }
                    }
                    FrontierEntry {
                        seq: tip.seq,
                        hash: tip.hash,
                        applied_seq: tip.seq,
                        total_bytes: if compacted == 0 && !omitted_any {
                            p.0.source_total_bytes
                        } else {
                            0
                        },
                    }
                }
            };
            if previous != Some(next) {
                tx.put_frontier(&tip.device, &next)?;
            }
            p.0.author_index += 1;
            p.0.next_sequence = 1;
            p.0.source_total_bytes = 0;
        } else {
            p.0.next_sequence += 1;
        }
        used = used.saturating_add(step_cost);
        if used >= options.step_max_bytes {
            return Ok(());
        }
    }
    Ok(())
}

fn containers_step(context: &Context<'_, '_>, p: &mut State) -> Result<()> {
    let Context {
        inner,
        name,
        row,
        admitted,
        input,
        crypto,
        tx,
    } = *context;

    let options = row.options()?;
    let mut used = 0usize;
    for _ in 0..options.step_max_count {
        let Some(tip) = admitted.manifest.frontier.get(p.0.author_index as usize) else {
            reset(p, SHADOW_ORIGINALS);
            return Ok(());
        };
        if admitted.modes[&tip.device] == 0 {
            p.0.author_index += 1;
            p.0.next_sequence = 1;
            continue;
        }
        let key = segment_key(&tip.device, p.0.next_sequence);
        let bytes = get(
            &input.open_table(ORIGINALS).map_err(db_error)?,
            crypto,
            name,
            ORIGINALS,
            &key,
        )?
        .ok_or_else(|| invalid("Independently reconstructed checkpoint original is missing"))?;
        let cost = bytes
            .len()
            .checked_add(CONTROL_RESERVE_BYTES)
            .ok_or_else(|| invalid("Checkpoint frame budget overflow"))?;
        reserve(cost, options)?;
        if used > 0 && used.saturating_add(cost) > options.step_max_bytes {
            return Ok(());
        }
        let decoded = admitted.decode_original(inner, &bytes)?;
        let reference = SegmentRef {
            device: tip.device,
            seq: p.0.next_sequence,
            hash: crate::core::index::segment::segment_hash(&bytes),
        };
        let (source, _) = checkpoint_sources::read(tx, reference)?;
        source.check_original(&decoded, reference.hash, bytes.len() as u64)?;
        if let Some(previous) = tx.get_plain::<Vec<u8>>(Table::Segments, &key)? {
            if previous.as_slice() != bytes.as_slice() {
                return Err(invalid(
                    "Reconstructed signed container conflicts with a retained original",
                ));
            }
        } else {
            tx.put_plain(Table::Segments, &key, &bytes.to_vec())?;
        }
        bump(&mut p.0.reconstructed_container_count)?;
        if reference.seq == tip.seq {
            p.0.author_index += 1;
            p.0.next_sequence = 1;
        } else {
            p.0.next_sequence += 1;
        }
        used = used.saturating_add(cost);
        if used >= options.step_max_bytes {
            return Ok(());
        }
    }
    Ok(())
}

fn staged_proof_table(source: &crate::core::index::Segment) -> Table {
    if crate::core::index::authority::carries_authority(source) {
        Table::AuthoritySegments
    } else {
        Table::BootstrapSources
    }
}

fn is_original(item: &ClassifiedContribution) -> bool {
    item.kind != ContributionKind::SegmentDescriptors
}
// The contribution pool owns the bytes. This index imposes source-position
// order across contribution kinds without writing a second original into redb.
pub(super) fn open_candidate(
    tx: &impl TxRead,
    cache: &mut checkpoint_contributions::DescriptorCache,
    position: &[u8],
    sealed: &[u8],
) -> Result<ClassifiedContribution> {
    if position.len() != 44 || sealed.len() > 129 {
        return Err(invalid("Checkpoint original candidate exceeds its bound"));
    }
    let value = tx.crypto().open(CANDIDATES.name(), position, sealed)?;
    let [kind] = value.as_slice() else {
        return Err(invalid(
            "Checkpoint original candidate has no contribution kind",
        ));
    };
    let kind = ContributionKind::try_from(u32::from(*kind))?;
    if kind == ContributionKind::SegmentDescriptors {
        return Err(invalid("Descriptor cannot be an original candidate"));
    }
    match cache.get_at(tx, &checkpoint_contributions::key(kind, position)?) {
        Err(Error::NotFound(_)) => {
            Err(invalid("Checkpoint original candidate has no contribution"))
        }
        result => result,
    }
}
fn records_step(context: &Context<'_, '_>, p: &mut State) -> Result<()> {
    let Context {
        inner,
        name,
        row,
        admitted,
        input,
        crypto,
        tx,
        ..
    } = *context;

    let options = row.options()?;
    let mut size = CONTROL_RESERVE_BYTES;
    let mut cached = None;
    let mut originals_cache =
        crate::core::storage::checkpoint_contributions::DescriptorCache::default();
    for _ in 0..options.step_max_count {
        let Some(tip) = admitted.manifest.frontier.get(p.0.author_index as usize) else {
            if p.0.retained_original_record_count != admitted.replay_original_count
                || p.0.visited_input_count != admitted.total_inputs(input, crypto, name)?
            {
                return Err(invalid(
                    "Checkpoint retained originals do not cover the complete selected input set",
                ));
            }
            p.0.phase = SHADOW_RETAINED;
            return Ok(());
        };
        let prefix = [&[admitted.modes[&tip.device]], tip.device.0.as_slice()].concat();
        if p.0
            .after_input_key
            .as_ref()
            .is_some_and(|key| !key.starts_with(&prefix))
        {
            return Err(invalid("Checkpoint retained-input cursor author differs"));
        }
        let Some(key) = next_key(
            input,
            DATA,
            &prefix,
            p.0.after_input_key.as_deref().unwrap_or_default(),
        )?
        else {
            p.0.author_index += 1;
            p.0.after_input_key = None;
            continue;
        };
        let item = complete_input_at(
            input,
            crypto,
            name,
            admitted.manifest.vault_id,
            &key,
            &|epoch| {
                inner
                    .index_keys
                    .get(&epoch)
                    .map(|key| zeroize::Zeroizing::new(**key))
            },
        )?;
        let input_size = encode_input(&item.contribution).len();
        let manifest_omitted = super::super::verify::omitted_manifest_original(
            input,
            crypto,
            name,
            admitted.modes[&tip.device],
            &item,
        )?;
        let mut cost = input_size
            .checked_mul(4)
            .ok_or_else(|| invalid("Checkpoint original budget overflow"))?;
        let mut backing_descriptor = None;
        if is_original(&item) {
            let (device, seq) = source_position(&item.contribution, &admitted.manifest)?;
            let compacted = if manifest_omitted {
                false
            } else {
                admitted
                    .compacted_original(inner, input, crypto, name, &item, (device, seq))?
                    .is_some()
            };
            if !compacted && !manifest_omitted {
                let hash = tx
                    .segment_hash(&device, seq)?
                    .ok_or_else(|| invalid("Staged original has no permanent source"))?;
                let reference = SegmentRef { device, seq, hash };
                if cached.as_ref().is_none_or(|(old, _, _)| *old != reference) {
                    let (source, source_size) = checkpoint_sources::read(tx, reference)?;
                    cost = cost
                        .checked_add(source_size)
                        .ok_or_else(|| invalid("Checkpoint original source budget overflow"))?;
                    cached = Some((reference, source, source_size));
                }
            }
            if !manifest_omitted {
                let source_key = &item.contribution.key()[..40];
                let kind = ContributionKind::SegmentDescriptors;
                let pool_key =
                    crate::core::storage::checkpoint_contributions::key(kind, source_key)?;
                if tx
                    .get_raw_prefix(Table::CheckpointContributions, &pool_key, 0)?
                    .is_none()
                {
                    let descriptor = super::super::verify::descriptor_input_at(
                        inner,
                        input,
                        crypto,
                        name,
                        &admitted.manifest,
                        admitted.modes[&device],
                        (device, seq),
                    )?;
                    let with_descriptor = encode_input(&descriptor.contribution)
                        .len()
                        .checked_mul(4)
                        .and_then(|bytes| cost.checked_add(bytes))
                        .ok_or_else(|| invalid("Checkpoint backing descriptor budget overflow"))?;
                    if with_descriptor
                        <= options.step_max_bytes.saturating_sub(CONTROL_RESERVE_BYTES)
                    {
                        cost = with_descriptor;
                        backing_descriptor = Some(descriptor);
                    }
                }
            }
            if size
                .checked_add(cost)
                .is_none_or(|total| total > options.step_max_bytes)
            {
                if size == CONTROL_RESERVE_BYTES {
                    return Err(invalid(
                        "Checkpoint original cannot fit captured shadow budget",
                    ));
                }
                return Ok(());
            }
            if !compacted && !manifest_omitted {
                let (_, source, _) = cached
                    .as_ref()
                    .ok_or_else(|| invalid("Checkpoint original source is missing"))?;
                source.record_with_file(
                    item.kind,
                    &item.contribution,
                    tx.crypto().version_file(),
                    // Imported pages are held by the vault, not yet the shadow.
                    &crate::core::index::manifest::Layered(
                        &crate::core::storage::manifest_pages::TxPages(tx),
                        &crate::core::storage::manifest_pages::StorePages(&inner.db),
                    ),
                )?;
            }
            if !manifest_omitted {
                let position = item
                    .contribution
                    .key()
                    .get(..44)
                    .ok_or_else(|| invalid("Checkpoint original position is missing"))?;
                let mut queue = tx
                    .coordinated_transaction()?
                    .open_table(CANDIDATES)
                    .map_err(db_error)?;
                if queue.get(position).map_err(db_error)?.is_some() {
                    return Err(invalid("Checkpoint original position is duplicated"));
                }
                let sealed = tx
                    .crypto()
                    .seal(CANDIDATES.name(), position, &[item.kind as u8])?;
                queue
                    .insert(position, sealed.as_slice())
                    .map_err(db_error)?;
                bump(&mut p.0.retained_original_record_count)?;
            }
        } else if size
            .checked_add(cost)
            .is_none_or(|total| total > options.step_max_bytes)
        {
            if size == CONTROL_RESERVE_BYTES {
                return Err(invalid(
                    "Checkpoint input cannot fit captured shadow traversal budget",
                ));
            }
            return Ok(());
        }
        if item.kind == ContributionKind::SegmentDescriptors {
            admitted.record_proof_position(tx, &item)?;
        }
        if let Some(descriptor) = backing_descriptor {
            crate::core::storage::checkpoint_contributions::insert(
                tx,
                &descriptor,
                &mut originals_cache,
            )?;
        }
        // The shadow holds the pages of every version it keeps; they were
        // checked and stored in the vault while the checkpoint was read.
        if !manifest_omitted
            && item.kind == crate::core::index::checkpoint::ContributionKind::Entries
            && let Some((_, root)) = item.contribution.manifest_version()?
        {
            let held = crate::core::index::manifest::Layered(
                &crate::core::storage::manifest_pages::TxPages(tx),
                &crate::core::storage::manifest_pages::StorePages(&inner.db),
            );
            for page in crate::core::index::manifest::pages_of(&root, &held)? {
                crate::core::storage::manifest_pages::put_from_checkpoint(tx, &page)?;
            }
        }
        if manifest_omitted {
            checkpoint_contributions::insert_compacted_manifest_original(
                tx,
                &item,
                &mut originals_cache,
            )?;
        } else {
            checkpoint_contributions::insert(tx, &item, &mut originals_cache)?;
        }
        size += cost;
        bump(&mut p.0.visited_input_count)?;
        p.0.after_input_key = Some(key);
    }
    Ok(())
}

pub(super) fn check_data(
    path: &std::path::Path,
    inner: &VaultInner,
    name: ObjectName,
    row: &Registration,
    shadow: &MetadataStore,
    p: &State,
) -> Result<()> {
    let admitted = Admitted::open(path, inner, name, row)?;
    admitted.shape(p)?;
    let primary = inner.db.read()?;
    let input = admitted.scratch.db.begin_write().map_err(db_error)?;
    let tx = shadow.read()?;
    let mut source_count = 0u64;
    let mut authority_archive = None;
    let mut frame_count = 0u64;
    for (index, tip) in admitted.manifest.frontier.iter().enumerate() {
        let through = admitted.staged_through(p, index);
        let mut total = 0u64;
        let compacted = admitted.compacted_descriptors(tip.device)?;
        let base_compacted = admitted.base_compacted_descriptors(tip.device);
        let mut omitted_any = false;
        for seq in (compacted + 1)..=through {
            let expected = if seq <= base_compacted {
                match super::super::verify::optional_descriptor_input_at(
                    inner,
                    &input,
                    primary.crypto(),
                    name,
                    &admitted.manifest,
                    admitted.modes[&tip.device],
                    (tip.device, seq),
                )? {
                    Some(expected) => expected,
                    None => {
                        omitted_any = true;
                        source_count += 1;
                        continue;
                    }
                }
            } else {
                super::super::verify::descriptor_input_at(
                    inner,
                    &input,
                    primary.crypto(),
                    name,
                    &admitted.manifest,
                    admitted.modes[&tip.device],
                    (tip.device, seq),
                )?
            };
            let hash = tx
                .segment_hash(&tip.device, seq)?
                .ok_or_else(|| invalid("Staged source hash missing"))?;
            let reference = SegmentRef {
                device: tip.device,
                seq,
                hash,
            };
            let (source, _) = checkpoint_sources::read(&tx, reference)?;
            if let Some(original) = source.proof_source() {
                if tx
                    .get_plain::<Vec<u8>>(Table::Segments, &segment_key(&tip.device, seq))?
                    .as_deref()
                    != Some(original)
                {
                    return Err(invalid(
                        "Staged signed proof carrier differs from its verified input",
                    ));
                }
            }
            checkpoint_sources::check_admitted(
                &tx,
                reference,
                name,
                row.fence()?.0.admission_revision,
                admitted.modes[&tip.device] == 1,
                &encode_input(&expected.contribution),
            )?;
            if let Some(original) =
                admitted.proof_original(inner, &tx, &mut authority_archive, &source, reference)?
            {
                let decoded = admitted.decode_original(inner, &original)?;
                if tx
                    .get_plain::<Vec<u8>>(
                        staged_proof_table(&decoded),
                        &segment_key(&tip.device, seq),
                    )?
                    .as_deref()
                    != Some(original.as_slice())
                {
                    return Err(invalid(
                        "Staged permission archive differs from its verified original",
                    ));
                }
                crate::core::storage::authority_archive::check_mapping(&tx, &original, &decoded)?;
            }
            total = total
                .checked_add(source.source_length_bytes())
                .ok_or_else(|| invalid("Staged prefix bytes overflow"))?;
            source_count += 1;
        }
        if Admitted::staged_complete(p, index) {
            let previous = primary.frontier(&tip.device)?;
            let expected = match previous {
                Some(previous)
                    if previous.seq >= tip.seq && admitted.returning != Some(tip.device) =>
                {
                    FrontierEntry {
                        applied_seq: previous.applied_seq.max(tip.seq),
                        ..previous
                    }
                }
                _ => FrontierEntry {
                    seq: tip.seq,
                    hash: tip.hash,
                    applied_seq: tip.seq,
                    total_bytes: if compacted == 0 && !omitted_any {
                        total
                    } else {
                        0
                    },
                },
            };
            if tx.frontier(&tip.device)? != Some(expected) {
                return Err(invalid(
                    "Staged frontier does not preserve the exact frozen suffix",
                ));
            }
        } else if tx.frontier(&tip.device)? != primary.frontier(&tip.device)? {
            return Err(invalid("Incomplete source prefix changed its frontier"));
        }
        let frame_through = if p.0.phase > SHADOW_CONTAINERS
            || (p.0.phase == SHADOW_CONTAINERS && index < p.0.author_index as usize)
        {
            tip.seq
        } else if p.0.phase == SHADOW_CONTAINERS && index == p.0.author_index as usize {
            p.0.next_sequence - 1
        } else {
            0
        };
        if admitted.modes[&tip.device] == 1 {
            for seq in 1..=frame_through {
                let position = segment_key(&tip.device, seq);
                let exact = get(
                    &input.open_table(ORIGINALS).map_err(db_error)?,
                    primary.crypto(),
                    name,
                    ORIGINALS,
                    &position,
                )?
                .ok_or_else(|| invalid("Verified reconstruction original missing"))?;
                if tx
                    .get_plain::<Vec<u8>>(Table::Segments, &position)?
                    .as_deref()
                    != Some(exact.as_slice())
                {
                    return Err(invalid("Staged reconstructed original changed"));
                }
                frame_count += 1;
            }
        }
    }
    if source_count != p.0.staged_source_count || frame_count != p.0.reconstructed_container_count {
        return Err(invalid(
            "Staged source/frame counts differ from cursor coverage",
        ));
    }
    for (device, frontier) in primary.all_frontiers()? {
        if !admitted.modes.contains_key(&device) && tx.frontier(&device)? != Some(frontier) {
            return Err(invalid(
                "Checkpoint shadow lost an ordinary author outside F",
            ));
        }
    }
    let queue = tx.native().open_table(CANDIDATES).map_err(db_error)?;
    let mut descriptor_cache = checkpoint_contributions::DescriptorCache::default();
    for entry in queue.iter().map_err(db_error)? {
        let (key, sealed) = entry.map_err(db_error)?;
        let item = open_candidate(&tx, &mut descriptor_cache, key.value(), sealed.value())?;
        let (device, seq) = source_position(&item.contribution, &admitted.manifest)?;
        let exact = complete_input_at(
            &input,
            primary.crypto(),
            name,
            admitted.manifest.vault_id,
            &input_key(admitted.modes[&device], item.kind, item.contribution.key())?,
            &|epoch| {
                inner
                    .index_keys
                    .get(&epoch)
                    .map(|key| zeroize::Zeroizing::new(**key))
            },
        )?;
        if item != exact {
            return Err(invalid(
                "Retained original differs from exact admitted input",
            ));
        }
        if verify::omitted_manifest_original(
            &input,
            primary.crypto(),
            name,
            admitted.modes[&device],
            &item,
        )? {
            return Err(invalid(
                "Compacted checkpoint original entered the replay queue",
            ));
        }
        if admitted
            .compacted_original(inner, &input, primary.crypto(), name, &item, (device, seq))?
            .is_none()
        {
            let hash = tx
                .segment_hash(&device, seq)?
                .ok_or_else(|| invalid("Original source hash missing"))?;
            checkpoint_sources::read(&tx, SegmentRef { device, seq, hash })?
                .0
                .record_with_file(
                    item.kind,
                    &item.contribution,
                    tx.crypto().version_file(),
                    &crate::core::index::manifest::Layered(
                        &crate::core::storage::manifest_pages::TxPages(&tx),
                        &crate::core::storage::manifest_pages::StorePages(&inner.db),
                    ),
                )?;
        }
    }
    check_complete_pool(inner, &primary, &tx, &input, &admitted, name, p)?;
    check_permission_archive(&primary, &tx, &admitted, inner, p)?;
    Ok(())
}

fn check_permission_archive(
    primary: &ReadTx<'_>,
    tx: &ReadTx<'_>,
    admitted: &Admitted,
    inner: &VaultInner,
    p: &State,
) -> Result<()> {
    use crate::core::storage::authority_archive;
    // Frozen originals and counter mappings are immutable. Every added original
    // must be an independently verified permission in the consumed source prefix.
    for table in [Table::AuthoritySegments, Table::AuthorityMap] {
        primary.visit_raw(table, &[], None, |key, value| {
            if tx.get_raw(table, key)?.as_deref() != Some(value) {
                return Err(invalid("Frozen permission archive changed"));
            }
            Ok(())
        })?;
    }
    tx.visit_raw(Table::AuthoritySegments, &[], None, |key, encoded| {
        if primary
            .get_raw_prefix(Table::AuthoritySegments, key, 0)?
            .is_some()
        {
            return Ok(());
        }
        let bytes = encoded.to_vec();
        let decoded = admitted.decode_original(inner, &bytes)?;
        let reference = SegmentRef {
            device: decoded.device,
            seq: decoded.seq,
            hash: crate::core::index::segment::segment_hash(&bytes),
        };
        let index = admitted
            .manifest
            .frontier
            .binary_search_by_key(&reference.device, |tip| tip.device)
            .map_err(|_| invalid("Added permission author is outside the input cut"))?;
        if key != segment_key(&reference.device, reference.seq)
            || reference.seq > admitted.manifest.frontier[index].seq
            || (p.0.phase == SHADOW_SOURCES
                && (index > p.0.author_index as usize
                    || (index == p.0.author_index as usize && reference.seq >= p.0.next_sequence)))
            || super::super::super::approval::permission_original(primary, reference)?.as_deref()
                != Some(bytes.as_slice())
        {
            return Err(invalid(
                "Added permission exceeds the verified source prefix",
            ));
        }
        authority_archive::check_mapping(tx, &bytes, &decoded)
    })?;
    authority_archive::visit_mappings(tx, |reference| {
        let bytes = authority_archive::read(tx, reference)?;
        authority_archive::validate_source(&admitted.decode_original(inner, &bytes)?, reference)
    })
}

fn check_complete_pool(
    inner: &VaultInner,
    primary: &ReadTx<'_>,
    tx: &ReadTx<'_>,
    input: &redb::WriteTransaction,
    admitted: &Admitted,
    name: ObjectName,
    p: &State,
) -> Result<()> {
    use crate::core::storage::checkpoint_contributions as pool;
    // Exact immutable union. Pool repacking, body relocation and captured
    // descriptor admission can change a frozen row's local encoding.
    primary.visit_raw(Table::CheckpointContributions, &[], None, |key, value| {
        let actual = tx
            .get_raw_bounded(Table::CheckpointContributions, key, pool::MAX_BYTES)?
            .ok_or_else(|| invalid("Frozen complete contribution disappeared"))?;
        if actual == value {
            return Ok(());
        }
        let relocated_body = pool::materialized_pool_body(primary, key, value)?.is_some();
        let mut descriptor_admitted = false;
        if key.len() == 41
            && key[40] == ContributionKind::SegmentDescriptors as u8
            && let Some((admission, _)) = pool::descriptor_admission(tx, &key[..40])?
        {
            let (device, sequence) =
                crate::core::storage::metadata_store::decode_segment_key(&key[..40])?;
            if let Ok(index) = admitted
                .manifest
                .frontier
                .binary_search_by_key(&device, |tip| tip.device)
            {
                descriptor_admitted = sequence > admitted.compacted_descriptors(device)?
                    && sequence <= admitted.staged_through(p, index)
                    && admission.manifest_object_name == name.to_string()
                    && admission.admission_revision == admitted.progress.revision
                    && admission.reconstructed == (admitted.modes[&device] == 1);
            }
        }
        // A frozen group member can be stored as a standalone row or packed
        // with new neighbours. Its source stamp can also share fields with a
        // descriptor that became available during staging. Compare the complete
        // authenticated contribution after reconstructing that stamp.
        let repacked_member = pool::is_grouped_member(value) || pool::is_grouped_member(&actual);
        if !(repacked_member || relocated_body || descriptor_admitted)
            || pool::open(primary, key, value)? != pool::open(tx, key, &actual)?
        {
            return Err(invalid("Frozen complete contribution changed"));
        }
        Ok(())
    })?;
    tx.visit_raw(Table::CheckpointContributions, &[], None, |key, value| {
        let item = pool::open(tx, key, value)?;
        if primary
            .get_raw_prefix(Table::CheckpointContributions, key, 0)?
            .is_some()
        {
            return Ok(());
        }
        let (device, seq) = source_position(&item.contribution, &admitted.manifest)?;
        let index = admitted
            .manifest
            .frontier
            .binary_search_by_key(&device, |tip| tip.device)
            .map_err(|_| invalid("Added contribution author is outside input cut"))?;
        let input_key = input_key(admitted.modes[&device], item.kind, item.contribution.key())?;
        let after = p.0.after_input_key.as_deref().unwrap_or_default();
        // A consumed original can install its exact descriptor before the
        // descriptor's own logical input cursor is reached.
        let backs_consumed_original = item.kind == ContributionKind::SegmentDescriptors
            && after.len() > 42
            && after.get(..41) == input_key.get(..41);
        if p.0.phase < SHADOW_ORIGINALS
            || (p.0.phase == SHADOW_ORIGINALS
                && (index > p.0.author_index as usize
                    || (index == p.0.author_index as usize
                        && input_key.as_slice() > after
                        && !backs_consumed_original)))
        {
            return Err(invalid("Complete contribution exceeds admitted prefix"));
        }
        let exact = if item.kind == ContributionKind::SegmentDescriptors {
            super::super::verify::descriptor_input_at(
                inner,
                input,
                primary.crypto(),
                name,
                &admitted.manifest,
                admitted.modes[&device],
                (device, seq),
            )?
        } else {
            complete_input_at(
                input,
                primary.crypto(),
                name,
                admitted.manifest.vault_id,
                &input_key,
                &|epoch| {
                    inner
                        .index_keys
                        .get(&epoch)
                        .map(|key| zeroize::Zeroizing::new(**key))
                },
            )?
        };
        if exact != item {
            return Err(invalid("Complete contribution differs from admitted input"));
        }
        Ok(())
    })?;
    // No consumed input may be omitted, including derived ranges and source rows.
    let mut originals_cache = pool::DescriptorCache::default();
    for (index, tip) in admitted.manifest.frontier.iter().enumerate() {
        if p.0.phase < SHADOW_ORIGINALS
            || (p.0.phase == SHADOW_ORIGINALS && index > p.0.author_index as usize)
        {
            break;
        }
        let prefix = [&[admitted.modes[&tip.device]], tip.device.0.as_slice()].concat();
        let mut after = Vec::new();
        while let Some(key) = next_key(input, DATA, &prefix, &after)? {
            if p.0.phase == SHADOW_ORIGINALS
                && index == p.0.author_index as usize
                && key.as_slice() > p.0.after_input_key.as_deref().unwrap_or_default()
            {
                break;
            }
            let item = complete_input_at(
                input,
                primary.crypto(),
                name,
                admitted.manifest.vault_id,
                &key,
                &|epoch| {
                    inner
                        .index_keys
                        .get(&epoch)
                        .map(|key| zeroize::Zeroizing::new(**key))
                },
            )?;
            if originals_cache.get(tx, item.kind, item.contribution.key())? != item {
                return Err(invalid("Consumed complete contribution is missing"));
            }
            if p.0.phase >= SHADOW_MERGED && is_original(&item) {
                crate::core::storage::checkpoint_merge::verify_admitted_original(tx, &item)?;
            }
            after = key;
        }
    }
    Ok(())
}
