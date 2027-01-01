//! Resumable independent original reconstruction and physical-claim comparison.

use super::*;
#[cfg(test)]
use crate::core::index::checkpoint::open_shard;
use crate::core::index::checkpoint::{Contribution, ContributionKind};
use crate::core::index::checkpoint_catalogue::{
    CATALOGUE_CURSOR_MAX_BYTES, CatalogueWalker, ShardReference,
};
use crate::core::index::checkpoint_inputs::AuthorCommitment;
use crate::core::index::checkpoint_manifest::{Manifest, ManifestLimits};
use crate::core::index::{CheckpointAttestation, SegmentRef};
use crate::core::storage::checkpoint_attestations as proofs;

const JOB: &[u8] = b"checkpoint-attestation-job/v1/";
const CLAIM: &[u8] = b"checkpoint-attestation-claim/v1/";
const STEP_MAX_COUNT: usize = 128;
const STEP_MAX_BYTES: usize = 8 * 1024 * 1024;
const RECONSTRUCT: i32 = pb::LocalCheckpointAttestationPhase::OriginalReconstruction as i32;
const COMPARE: i32 = pb::LocalCheckpointAttestationPhase::RemoteComparison as i32;
const COMPLETE: i32 = pb::LocalCheckpointAttestationPhase::Complete as i32;
fn invalid(message: &str) -> Error {
    Error::Corrupted(message.into())
}
fn hash(name: ObjectName) -> Result<[u8; 32]> {
    match name {
        ObjectName::Checkpoint { hash, .. } => Ok(hash),
        _ => Err(invalid("Expected checkpoint manifest")),
    }
}
fn key(prefix: &[u8], name: ObjectName) -> Result<Vec<u8>> {
    Ok([prefix, &hash(name)?].concat())
}

pub(super) fn original_claim(inner: &VaultInner, name: ObjectName) -> Result<Option<Vec<u8>>> {
    inner
        .db
        .read()?
        .get_sealed(Table::Settings, &key(CLAIM, name)?)
}

struct Job(pb::LocalCheckpointAttestationJob);
impl WireValue for Job {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        let name = self.name()?;
        hash(name)?;
        if self.0.revision == 0
            || !(RECONSTRUCT..=COMPLETE).contains(&self.0.phase)
            || self.0.next_sequence == 0
            || self.0.projection_cursor.len() > 256
            || self.0.catalogue_cursor.len() > CATALOGUE_CURSOR_MAX_BYTES
            || self
                .0
                .pending_shard
                .as_ref()
                .is_some_and(|v| v.len() > 16 * 1024)
            || self.0.pending_shard.is_none() && self.0.pending_index != 0
        {
            return Err(invalid("Invalid checkpoint attestation progress"));
        }
        AuthorCommitment::from_canonical_bytes(&self.0.expected)?;
        AuthorCommitment::from_canonical_bytes(&self.0.actual)?;
        Ok(self.0.encode_to_vec())
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > CATALOGUE_CURSOR_MAX_BYTES + 96 * 1024 {
            return Err(invalid("Attestation job exceeds bound"));
        }
        let value = Self(crate::core::wire::decode_message(bytes)?);
        if value.encode_wire()? != bytes {
            return Err(invalid("Noncanonical attestation progress"));
        }
        Ok(value)
    }
}
impl Job {
    fn name(&self) -> Result<ObjectName> {
        ObjectName::parse_checked(&self.0.manifest_object_name)
    }
    fn progress(&self) -> Result<CheckpointAttestationProgress> {
        Ok(CheckpointAttestationProgress {
            verified: self.0.phase == COMPLETE,
            originals_complete: self.0.phase != RECONSTRUCT,
            next_sequence: self.0.next_sequence,
            expected_count: AuthorCommitment::from_canonical_bytes(&self.0.expected)?
                .author_root()?
                .contribution_count,
            compared_count: AuthorCommitment::from_canonical_bytes(&self.0.actual)?
                .author_root()?
                .contribution_count,
        })
    }
}
/// Durable verification progress, carrying no finality or state-admission authority.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckpointAttestationProgress {
    /// Complete physical catalogue and exact own inputs independently verified.
    pub verified: bool,
    /// Own original prefix independently reconstructed and matched to manifest root.
    pub originals_complete: bool,
    /// Next own source during reconstruction; later local writes remain excluded.
    pub next_sequence: u64,
    /// Number of own original projections reconstructed so far.
    pub expected_count: u64,
    /// Number of own actual physical inputs compared so far.
    pub compared_count: u64,
}

fn load(inner: &VaultInner, name: ObjectName) -> Result<(Job, Manifest)> {
    let tx = inner.db.read()?;
    let job = tx
        .get_sealed::<Job>(Table::Settings, &key(JOB, name)?)?
        .ok_or_else(|| Error::not_found("Checkpoint attestation job missing"))?;
    if job.name()? != name {
        return Err(invalid("Attestation job object identity differs"));
    }
    let bytes = tx
        .get_sealed::<Vec<u8>>(Table::Settings, &key(CLAIM, name)?)?
        .ok_or_else(|| invalid("Attestation original manifest missing"))?;
    let opened = super::manifest::inspect(inner, name, &bytes, ManifestLimits::default())?
        .ok_or_else(|| Error::not_found("Attestation manifest epoch unavailable"))?;
    validate_context(inner, &tx, &opened.manifest)?;
    Ok((job, opened.manifest))
}
fn validate_context(inner: &VaultInner, tx: &impl TxRead, manifest: &Manifest) -> Result<()> {
    crate::core::storage::anchor_archive::require_cut_extends_base(
        tx,
        manifest.base_anchor,
        &manifest.frontier,
    )?;
    if manifest.vault_id != inner.vault_id
        || !inner.membership.is_authorized(&inner.device_id, u64::MAX)
        || manifest
            .frontier
            .binary_search_by_key(&inner.device_id, |r| r.device)
            .is_err()
    {
        return Err(invalid(
            "Attestation requires an active cut author and independently anchored base",
        ));
    }
    // Only locally authenticated accepted positions are authority here. A source-
    // hashes shard or publisher's permission summary is never used as proof. The
    // admitted base anchor authenticates a base tip this device has no row for.
    for tip in &manifest.frontier {
        if (tx.segment_hash(&tip.device, tip.seq)? != Some(tip.hash)
            && !sources::is_omitted_base_tip(tx, manifest.base_anchor, *tip)?)
            || tx
                .frontier(&tip.device)?
                .is_none_or(|p| p.applied_seq < tip.seq)
        {
            return Err(Error::not_found(
                "Attestation cut requires independently applied originals",
            ));
        }
    }
    Ok(())
}
fn cut(manifest: &Manifest) -> CheckpointSourceCut {
    CheckpointSourceCut {
        base_anchor: manifest.base_anchor,
        frontier: manifest.frontier.clone(),
    }
}
fn original(
    inner: &VaultInner,
    manifest: &Manifest,
    author: DeviceId,
    seq: u64,
) -> Result<CheckpointSource> {
    let tx = inner.db.read()?;
    let hash = tx
        .segment_hash(&author, seq)?
        .ok_or_else(|| invalid("Own original chain has a hole"))?;
    let previous = if seq == 1 {
        None
    } else if let Some(hash) = tx.segment_hash(&author, seq - 1)? {
        Some(hash)
    } else {
        let base = sources::base_pruning_frontier(&tx, manifest.base_anchor)?;
        if seq - 1 > sources::compacted_descriptor_count(&base, author) {
            return Err(invalid("Own original predecessor is absent"));
        }
        tx.segment_meta(&author, seq)?.and_then(|meta| meta.prev)
    };
    sources::original_at(
        inner,
        &tx,
        &cut(manifest),
        SegmentRef {
            device: author,
            seq,
            hash,
        },
        previous,
    )
}
fn expected_step(inner: &VaultInner, job: &mut Job, manifest: &Manifest) -> Result<()> {
    let tip = manifest.frontier[manifest
        .frontier
        .binary_search_by_key(&inner.device_id, |r| r.device)
        .map_err(|_| invalid("Attesting author absent"))?];
    let tx = inner.db.read()?;
    let manifest_cut = cut(manifest);
    let base = sources::base_pruning_frontier(&tx, manifest.base_anchor)?;
    let filter = sources::PreBaseFilter::new(&tx, &manifest_cut)?;
    let compacted = sources::compacted_descriptor_count(&base, inner.device_id);
    let reference = sources::reference_at_or_after(&tx, &manifest_cut, tip, job.0.next_sequence)?;
    if reference.seq != job.0.next_sequence {
        if !job.0.projection_cursor.is_empty() {
            return Err(invalid(
                "Own checkpoint original disappeared during attestation",
            ));
        }
        job.0.next_sequence = reference.seq;
    }
    let source = original(inner, manifest, inner.device_id, reference.seq)?;
    let mut inputs = if job.0.projection_cursor.is_empty() {
        source.contributions()
    } else {
        source.resume_contributions(&job.0.projection_cursor)?
    };
    let mut expected = AuthorCommitment::from_canonical_bytes_in_domain(
        &job.0.expected,
        inner.trust_anchor.genesis_hash,
    )?;
    let mut size = 0usize;
    for _ in 0..STEP_MAX_COUNT {
        let Some(input) = inputs.next() else {
            job.0.projection_cursor.clear();
            if job.0.next_sequence == tip.seq {
                let claimed = manifest
                    .author_roots
                    .iter()
                    .find(|r| r.author == inner.device_id)
                    .ok_or_else(|| invalid("Manifest author aggregate absent"))?;
                if expected.author_root()? != *claimed {
                    return Err(invalid(
                        "Manifest omits or changes own original contributions",
                    ));
                }
                job.0.phase = COMPARE;
            } else {
                job.0.next_sequence = job
                    .0
                    .next_sequence
                    .checked_add(1)
                    .ok_or_else(|| invalid("Attestation sequence overflow"))?;
            }
            job.0.expected = expected.canonical_bytes()?;
            return Ok(());
        };
        let input = input?;
        // Inside `base_anchor`'s cut (`seq <= base_seq`), apply the exact same
        // `FORMAT.md §6.4` survival rules as the checkpoint builder.
        if input.kind == ContributionKind::SegmentDescriptors {
            if job.0.next_sequence <= compacted && !filter.retain_descriptor(&tx, &source)? {
                continue;
            }
        } else if !filter.retain_record(
            &tx,
            inner.device_id,
            job.0.next_sequence,
            input.kind,
            &input.contribution,
        )? {
            continue;
        }
        let contribution = if input.kind == ContributionKind::SegmentDescriptors
            && job.0.next_sequence <= compacted
        {
            filter.project_descriptor(
                &tx,
                inner.device_id,
                job.0.next_sequence,
                input.contribution,
            )?
        } else {
            input.contribution
        };
        size += contribution.key().len() + contribution.value().len();
        expected.insert(input.kind, &contribution)?;
        if size >= STEP_MAX_BYTES {
            break;
        }
    }
    job.0.projection_cursor = inputs.save_cursor()?;
    job.0.expected = expected.canonical_bytes()?;
    Ok(())
}
fn verify_input(
    vault: &Vault,
    manifest: &Manifest,
    author: DeviceId,
    reference: &ShardReference,
    input: &Contribution,
    actual: &mut AuthorCommitment,
    cached: &mut Option<CheckpointSource>,
) -> Result<()> {
    if reference.kind() == crate::core::index::checkpoint::ContributionKind::ManifestPages {
        // A page belongs to no author: only its digest is checked here.
        input.page()?;
        return Ok(());
    }
    let bytes = input.key();
    if bytes.len() < 40 {
        return Err(invalid("Checkpoint input lacks exact source position"));
    }
    let owner = DeviceId(crate::core::helpers::try_bytes_into(&bytes[..32])?);
    let seq = u64::from_be_bytes(crate::core::helpers::try_bytes_into(&bytes[32..40])?);
    let tip = manifest
        .frontier
        .binary_search_by_key(&owner, |p| p.device)
        .ok()
        .map(|i| manifest.frontier[i]);
    if seq == 0 || tip.is_none_or(|p| seq > p.seq) {
        return Err(invalid("Checkpoint input exceeds declared cut"));
    }
    if owner != author {
        return Ok(());
    }
    if cached
        .as_ref()
        .is_none_or(|v| v.reference().device != owner || v.reference().seq != seq)
    {
        let inner = vault.lock_inner()?;
        *cached = Some(original(&inner, manifest, owner, seq)?);
    }
    let source = cached
        .as_ref()
        .ok_or_else(|| invalid("Own original cache absent"))?;
    let projected = source.contribution_at(reference.kind(), bytes)?;
    let expected = projected.contribution;
    // Aggregate algebra intentionally excludes outer time; compare the entire
    // original projection, including immutable routing/generation time, first.
    if expected != *input {
        return Err(invalid(
            "Checkpoint input differs from original bytes or source time",
        ));
    }
    actual.insert(projected.kind, input)
}

pub(super) fn check(inner: &VaultInner, tx: &impl TxRead) -> Result<()> {
    tx.visit_raw(
        Table::Settings,
        JOB,
        Some(&crate::core::helpers::prefix_end(JOB)),
        |row_key, sealed| {
            let job: Job = tx.open_sealed(Table::Settings, row_key, sealed)?;
            let name = job.name()?;
            if key(JOB, name)? != row_key {
                return Err(invalid("Attestation job key differs"));
            }
            let bytes = tx
                .get_sealed::<Vec<u8>>(Table::Settings, &key(CLAIM, name)?)?
                .ok_or_else(|| invalid("Attestation job original manifest missing"))?;
            let manifest = super::manifest::inspect(inner, name, &bytes, Default::default())?
                .ok_or_else(|| invalid("Attestation job original epoch missing"))?
                .manifest;
            let author = inner.device_id;
            let index = manifest
                .frontier
                .binary_search_by_key(&author, |r| r.device)
                .map_err(|_| invalid("Attestation job author absent from cut"))?;
            crate::core::storage::anchor_archive::require_cut_extends_base(
                tx,
                manifest.base_anchor,
                &manifest.frontier,
            )?;
            if job.0.next_sequence > manifest.frontier[index].seq {
                return Err(invalid("Attestation job base or original progress differs"));
            }
            let expected =
                AuthorCommitment::from_canonical_bytes(&job.0.expected)?.author_root()?;
            let actual = AuthorCommitment::from_canonical_bytes(&job.0.actual)?.author_root()?;
            if expected.author != author
                || actual.author != author
                || actual.contribution_count > expected.contribution_count
                || job.0.phase != RECONSTRUCT && expected != manifest.author_roots[index]
                || job.0.phase == RECONSTRUCT && actual.contribution_count != 0
                || job.0.phase == COMPLETE && job.0.expected != job.0.actual
            {
                return Err(invalid(
                    "Attestation job aggregates differ from sealed phase or claim",
                ));
            }
            let cursor: pb::LocalCheckpointCatalogueCursor =
                crate::core::wire::decode_message(&job.0.catalogue_cursor)?;
            if cursor.vault_id != inner.vault_id.0
                || cursor.root != manifest.catalog_root.canonical_bytes()?
                || cursor.encode_to_vec() != job.0.catalogue_cursor
                || job.0.phase == COMPLETE && (!cursor.complete || job.0.pending_shard.is_some())
            {
                return Err(invalid("Attestation job catalogue extent differs"));
            }
            if !job.0.projection_cursor.is_empty() {
                let source = original(inner, &manifest, author, job.0.next_sequence)?;
                source.resume_contributions(&job.0.projection_cursor)?;
            }
            if let Some(reference) = &job.0.pending_shard {
                ShardReference::from_canonical_bytes(reference)?;
            }
            Ok(())
        },
    )?;
    tx.visit_raw(
        Table::Settings,
        proofs::PREFIX,
        Some(&crate::core::helpers::prefix_end(proofs::PREFIX)),
        |row_key, _| {
            let suffix = &row_key[proofs::PREFIX.len()..];
            if suffix.len() != 64 {
                return Err(invalid("Attestation proof key length differs"));
            }
            let hash = crate::core::helpers::try_bytes_into(&suffix[..32])?;
            let author = DeviceId(crate::core::helpers::try_bytes_into(&suffix[32..])?);
            let (reference, proof, bytes) = proofs::read(tx, hash, author)?
                .ok_or_else(|| invalid("Attestation proof disappeared"))?;
            decode_proof(inner, reference, &proof, &bytes)?;
            Ok(())
        },
    )?;
    tx.visit_raw(
        Table::Settings,
        proofs::ORIGINAL,
        Some(&crate::core::helpers::prefix_end(proofs::ORIGINAL)),
        |row_key, sealed| {
            let bytes: Vec<u8> = tx.open_sealed(Table::Settings, row_key, sealed)?;
            let header = crate::core::index::segment::verify_signature(&bytes)?;
            if row_key[proofs::ORIGINAL.len()..]
                != crate::core::storage::metadata_store::segment_key(&header.device, header.seq)
                || tx.segment_hash(&header.device, header.seq)?
                    != Some(crate::core::index::segment::segment_hash(&bytes))
            {
                return Err(invalid(
                    "Attestation original key or permanent hash differs",
                ));
            }
            let key = inner
                .index_keys
                .get(&header.epoch)
                .ok_or_else(|| invalid("Attestation archive epoch absent"))?;
            let source = inner.decode_index_segment(&bytes, key)?;
            if matches!(source.causality.base, crate::core::index::SourceBase::Anchor(base) if base != inner.trust_anchor.genesis_hash) {
                crate::core::storage::finality::validate_active_records(tx, &source)?;
            } else {
                source.causality.base.verify_bootstrap(&source, crate::core::index::segment::segment_hash(&bytes), &inner.trust_anchor)?;
            }
            if !source
                .records
                .iter()
                .any(|r| matches!(r, IndexRecord::CheckpointAttestation(_)))
            {
                return Err(invalid("Attestation archive contains no signed approval"));
            }
            Ok(())
        },
    )
}

fn decode_proof(
    inner: &VaultInner,
    reference: SegmentRef,
    proof: &proofs::Proof,
    bytes: &[u8],
) -> Result<CheckpointAttestation> {
    let header = crate::core::index::segment::verify_signature(bytes)?;
    let secret = inner
        .index_keys
        .get(&header.epoch)
        .ok_or_else(|| Error::not_found("Attestation original epoch unavailable"))?;
    let source = inner.decode_index_segment(bytes, secret)?;
    if matches!(source.causality.base, crate::core::index::SourceBase::Anchor(base) if base != inner.trust_anchor.genesis_hash)
    {
        crate::core::storage::finality::validate_active_records(&inner.db.read()?, &source)?;
    } else {
        source
            .causality
            .base
            .verify_bootstrap(&source, reference.hash, &inner.trust_anchor)?;
    }
    if source.record_body(proof.0.ordinal as usize)?.body() != proof.0.record_body {
        return Err(invalid(
            "Attestation proof differs from original signed body",
        ));
    }
    let Some(IndexRecord::CheckpointAttestation(value)) =
        source.records.get(proof.0.ordinal as usize)
    else {
        return Err(invalid("Attestation proof has wrong record kind"));
    };
    Ok(value.clone())
}

impl Vault {
    /// Begin independent approval of this exact original signed manifest. Both
    /// Full and Partial authors may approve their own complete original prefix.
    pub fn start_checkpoint_attestation(
        &self,
        name: ObjectName,
        bytes: &[u8],
    ) -> Result<CheckpointAttestationProgress> {
        let mut inner = self.lock_inner()?;
        inner.flush_pending_records()?;
        let opened = super::manifest::inspect(&inner, name, bytes, ManifestLimits::default())?
            .ok_or_else(|| Error::not_found("Checkpoint manifest epoch unavailable"))?;
        let tx = inner.db.write()?;
        validate_context(&inner, &tx, &opened.manifest)?;
        if let Some(job) = tx.get_sealed::<Job>(Table::Settings, &key(JOB, name)?)? {
            if job.name()? != name
                || tx
                    .get_sealed::<Vec<u8>>(Table::Settings, &key(CLAIM, name)?)?
                    .as_deref()
                    != Some(bytes)
            {
                return Err(invalid("Attestation exact manifest changed"));
            }
            return job.progress();
        }
        let empty = AuthorCommitment::empty_in_domain(
            inner.vault_id,
            opened.manifest.base_anchor,
            inner.trust_anchor.genesis_hash,
            inner.device_id,
        )?
        .canonical_bytes()?;
        let cursor = CatalogueWalker::new(
            inner.vault_id,
            opened.manifest.catalog_root,
            CatalogueLimits::default(),
        )?
        .save_cursor()?;
        let job = Job(pb::LocalCheckpointAttestationJob {
            manifest_object_name: name.to_string(),
            revision: 1,
            phase: RECONSTRUCT,
            next_sequence: 1,
            projection_cursor: Vec::new(),
            expected: empty.clone(),
            actual: empty,
            catalogue_cursor: cursor,
            pending_shard: None,
            pending_index: 0,
        });
        tx.put_sealed(Table::Settings, &key(CLAIM, name)?, &bytes.to_vec())?;
        tx.put_sealed(Table::Settings, &key(JOB, name)?, &job)?;
        let progress = job.progress()?;
        tx.commit()?;
        Ok(progress)
    }
    /// Reconstruct at most 128 own projections from one original, or compare at
    /// most 128 inputs in one physical shard. Network callbacks run unlocked.
    /// Errors leave all durable progress unchanged; reopen resumes the exact cut.
    pub fn checkpoint_attestation_step(
        &self,
        name: ObjectName,
        fetch: &mut impl FnMut(&ObjectName) -> Result<Option<Vec<u8>>>,
    ) -> Result<CheckpointAttestationProgress> {
        let (mut job, manifest, author, vault_id, genesis) = {
            let inner = self.lock_inner()?;
            let (job, manifest) = load(&inner, name)?;
            (
                job,
                manifest,
                inner.device_id,
                inner.vault_id,
                inner.trust_anchor.genesis_hash,
            )
        };
        if job.0.phase == COMPLETE {
            return job.progress();
        }
        let before = job.encode_wire()?;
        let reconstructing = job.0.phase == RECONSTRUCT;
        if reconstructing {
            let inner = self.lock_inner()?;
            expected_step(&inner, &mut job, &manifest)?;
        } else {
            let key_for =
                |epoch| {
                    let inner = self.lock_inner()?;
                    inner.index_keys.get(&epoch).map(|k| **k).ok_or_else(|| {
                        Error::not_found("Checkpoint verification epoch unavailable")
                    })
                };
            let secret = crate::core::index::checkpoint::EpochKeys(&key_for);
            let reference = if let Some(bytes) = &job.0.pending_shard {
                Some(ShardReference::from_canonical_bytes(bytes)?)
            } else {
                let mut walker = CatalogueWalker::resume(
                    vault_id,
                    manifest.catalog_root.clone(),
                    CatalogueLimits::default(),
                    &job.0.catalogue_cursor,
                    fetch,
                    &secret,
                )?;
                let next = walker.next(fetch, &secret)?;
                job.0.catalogue_cursor = walker.save_cursor()?;
                job.0.pending_shard = next
                    .as_ref()
                    .map(ShardReference::canonical_bytes)
                    .transpose()?;
                next
            };
            if let Some(reference) = reference {
                let bytes = fetch(&reference.name())?
                    .ok_or_else(|| Error::not_found("Checkpoint shard not arrived"))?;
                reference.verify_shard(vault_id, &secret, &bytes, ShardLimits::default())?;
                let (_, inputs) = crate::core::index::checkpoint::open_shard(
                    vault_id,
                    reference.kind(),
                    &secret,
                    &bytes,
                    ShardLimits::default(),
                )?;
                let start = job.0.pending_index as usize;
                if start > inputs.len() {
                    return Err(invalid("Attestation shard cursor exceeds input count"));
                }
                let mut actual =
                    AuthorCommitment::from_canonical_bytes_in_domain(&job.0.actual, genesis)?;
                let mut cached = None;
                let mut size = 0usize;
                for input in inputs.iter().skip(start).take(STEP_MAX_COUNT) {
                    verify_input(
                        self,
                        &manifest,
                        author,
                        &reference,
                        input,
                        &mut actual,
                        &mut cached,
                    )?;
                    job.0.pending_index += 1;
                    size += input.key().len() + input.value().len();
                    if size >= STEP_MAX_BYTES {
                        break;
                    }
                }
                job.0.actual = actual.canonical_bytes()?;
                if job.0.pending_index as usize == inputs.len() {
                    job.0.pending_shard = None;
                    job.0.pending_index = 0;
                }
            } else {
                if job.0.expected != job.0.actual {
                    return Err(invalid(
                        "Checkpoint physical catalogue omits or duplicates own inputs",
                    ));
                }
                job.0.phase = COMPLETE;
            }
        }
        job.0.revision = job
            .0
            .revision
            .checked_add(1)
            .ok_or_else(|| invalid("Attestation revision overflow"))?;
        let inner = self.lock_inner()?;
        let tx = inner.db.write()?;
        validate_context(&inner, &tx, &manifest)?;
        if tx
            .get_sealed::<Job>(Table::Settings, &key(JOB, name)?)?
            .ok_or_else(|| invalid("Attestation job disappeared"))?
            .encode_wire()?
            != before
        {
            return Err(Error::Other(
                "Checkpoint attestation advanced concurrently; retry".into(),
            ));
        }
        tx.put_sealed(Table::Settings, &key(JOB, name)?, &job)?;
        let progress = job.progress()?;
        tx.commit()?;
        exit_at(if reconstructing {
            "after-original-progress"
        } else {
            "after-remote-progress"
        });
        Ok(progress)
    }
    /// Publish a real author-signed ordinary log record only after complete
    /// independent verification. Exact retries return the first durable carrier.
    pub fn publish_checkpoint_attestation(&self, name: ObjectName) -> Result<SegmentRef> {
        if self.own_dormant()? {
            return Err(Error::Locked(
                "This device is dormant; member return is required".into(),
            ));
        }
        if !self.abandoned_source_writes()?.is_empty() {
            return Err(Error::Locked(
                "Local writes depend on an abandoned member source".into(),
            ));
        }
        let mut inner = self.lock_inner()?;
        inner.flush_pending_records()?;
        let (job, manifest) = load(&inner, name)?;
        if job.0.phase != COMPLETE {
            return Err(Error::InvalidConfig(
                "Checkpoint author verification is incomplete".into(),
            ));
        }
        if let Some((reference, _, _)) =
            proofs::read(&inner.db.read()?, hash(name)?, inner.device_id)?
        {
            return Ok(reference);
        }
        let _ = manifest;
        let value = CheckpointAttestation {
            manifest_hash: hash(name)?,
        };
        inner.commit(vec![IndexRecord::CheckpointAttestation(value)])?;
        exit_at("after-attestation-signing");
        let tx = inner.db.read()?;
        let (reference, _, _) = proofs::read(&tx, hash(name)?, inner.device_id)?
            .ok_or_else(|| invalid("Signed attestation was not indexed"))?;
        Ok(reference)
    }
    /// Read the original signed approval only while its author remains authorized.
    /// This point proof does not activate a checkpoint or approve other authors.
    pub fn checkpoint_attestation(
        &self,
        name: ObjectName,
        author: DeviceId,
    ) -> Result<Option<(SegmentRef, CheckpointAttestation)>> {
        let inner = self.lock_inner()?;
        let tx = inner.db.read()?;
        let Some((reference, proof, bytes)) = proofs::read(&tx, hash(name)?, author)? else {
            return Ok(None);
        };
        if !inner.membership.is_authorized(&author, reference.seq) {
            return Ok(None);
        }
        Ok(Some((
            reference,
            decode_proof(&inner, reference, &proof, &bytes)?,
        )))
    }
}

fn exit_at(phase: &str) {
    #[cfg(test)]
    if std::env::var("CIPHERFS_CHECKPOINT_ATTESTATION_EXIT_PHASE").as_deref() == Ok(phase) {
        std::process::exit(71);
    }
    #[cfg(not(test))]
    let _ = phase;
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::core::index::{ImportOutcome, VersionBody, VersionRecord};

    fn exchange(from: &Vault, to: &Vault) -> Result<()> {
        let mut pending: Vec<_> = from
            .export_segments_since(&[])?
            .into_iter()
            .map(|(_, bytes)| bytes)
            .collect();
        for _ in 0..32 {
            let mut deferred = Vec::new();
            for bytes in pending {
                match to.import_segment(&bytes)? {
                    ImportOutcome::Deferred { .. } => deferred.push(bytes),
                    ImportOutcome::Rejected(reason) => return Err(invalid(&reason)),
                    _ => {}
                }
            }
            if deferred.is_empty() {
                return Ok(());
            }
            pending = deferred;
        }
        Err(invalid("Attestation fixture has unresolved originals"))
    }
    pub(in crate::core::vault::checkpoint_publication) fn prepare(
        vault: &Vault,
    ) -> Result<(CheckpointPublicationReservation, PreparedCheckpointManifest)> {
        let p = vault.reserve_checkpoint_publication()?;
        let mut build = vault.start_checkpoint_input_build(p, Default::default())?;
        for round in 0..512 {
            if build.step()?.complete {
                break;
            }
            assert!(round < 511);
        }
        for round in 0..512 {
            if build
                .build_shards_step(Default::default(), Default::default())?
                .root
                .is_some()
            {
                break;
            }
            assert!(round < 511);
        }
        Ok((p, build.prepare_manifest(Default::default())?))
    }
    pub(in crate::core::vault::checkpoint_publication) fn pair(
        root: &std::path::Path,
    ) -> Result<(Vault, Vault)> {
        let a = Vault::create(root.join("a"), "pw")?;
        let pending = crate::core::vault::PendingDevice::new("partial author")?;
        let enrollment = a.enroll_device(&pending.request()?)?;
        let b = pending.complete(root.join("b"), "pw", &enrollment, Default::default())?;
        b.set_role(crate::core::index::Role::Partial)?;
        let mut records = Vec::new();
        for number in 0u32..140 {
            let inner = b.lock_inner()?;
            let path = format!("gone-{number}");
            let root = inner
                .new_path_record(path.clone(), VersionBody::Content(inner.new_body(1, false)))?;
            let deleted = VersionRecord::new_with_identity(
                root.file,
                vec![root.id],
                path,
                VersionBody::FileTombstone,
                root.identity.clone(),
            )?;
            records.extend([IndexRecord::Version(root), IndexRecord::Version(deleted)]);
        }
        b.lock_inner()?.commit_with_time(records, None)?;
        exchange(&b, &a)?;
        exchange(&a, &b)?;
        Ok((a, b))
    }

    #[test]
    fn partial_author_reconstructs_complete_originals_reopens_and_publishes_exactly_once()
    -> Result<()> {
        let root = tempfile::tempdir()?;
        let (a, mut b) = pair(root.path())?;
        let (p, claim) = prepare(&a)?;
        let author = b.lock_inner()?.device_id;
        let before = b.local_frontier()?;
        assert!(b.checkpoint_attestation(claim.name(), author)?.is_none());
        b.start_checkpoint_attestation(claim.name(), claim.bytes())?;
        assert!(b.publish_checkpoint_attestation(claim.name()).is_err());
        b.write_file("after-cut", b"excluded")?;
        b.flush_pending_records()?;
        let mut completed = false;
        let mut observed_partial = false;
        for round in 0..512 {
            let progress = b.checkpoint_attestation_step(claim.name(), &mut |name| {
                // Re-entrant read proves the transport callback does not hold the vault mutex.
                b.local_frontier()?;
                Ok(Some(a.prepared_checkpoint_data(p, *name)?))
            })?;
            observed_partial |= !progress.originals_complete && progress.expected_count >= 128;
            b.close()?;
            b = Vault::open(root.path().join("b"), "pw")?;
            if progress.verified {
                completed = true;
                break;
            }
            assert!(round < 511);
        }
        assert!(completed && observed_partial);
        let after_verification = b.local_frontier()?;
        assert_ne!(after_verification, before);
        let carrier = b.publish_checkpoint_attestation(claim.name())?;
        let after_publish = b.local_frontier()?;
        assert_ne!(after_publish, after_verification);
        b.close()?;
        b = Vault::open(root.path().join("b"), "pw")?;
        assert_eq!(b.publish_checkpoint_attestation(claim.name())?, carrier);
        assert_eq!(b.local_frontier()?, after_publish);
        let (_, approval) = b.checkpoint_attestation(claim.name(), author)?.unwrap();
        let opened = a
            .inspect_checkpoint_manifest_claim(claim.name(), claim.bytes(), Default::default())?
            .unwrap();
        assert_eq!(approval.manifest_hash, hash(claim.name())?);
        assert!(opened.manifest.frontier.iter().any(|r| r.device == author));
        exchange(&b, &a)?;
        assert_eq!(
            a.checkpoint_attestation(claim.name(), author)?,
            Some((carrier, approval))
        );
        a.fsck(true)?;
        b.fsck(true)?;
        // Attestations themselves have permanent originals, and never block future native builds.
        prepare(&a)?;
        Ok(())
    }

    #[test]
    fn attestation_missing_objects_and_changed_original_root_never_advance() -> Result<()> {
        let root = tempfile::tempdir()?;
        let (a, b) = pair(root.path())?;
        let (p, claim) = prepare(&a)?;
        b.start_checkpoint_attestation(claim.name(), claim.bytes())?;
        let mut progress = b.start_checkpoint_attestation(claim.name(), claim.bytes())?;
        for _ in 0..512 {
            if progress.originals_complete {
                break;
            }
            progress = b.checkpoint_attestation_step(claim.name(), &mut |_| {
                panic!("Original reconstruction fetched publisher input")
            })?;
        }
        assert!(progress.originals_complete && !progress.verified);
        assert!(
            b.checkpoint_attestation_step(claim.name(), &mut |_| Ok(None))
                .is_err()
        );
        assert_eq!(
            b.start_checkpoint_attestation(claim.name(), claim.bytes())?,
            progress
        );
        assert!(b.publish_checkpoint_attestation(claim.name()).is_err());
        // A valid publisher signature cannot approve an incorrect author's complete root.
        let inner = a.lock_inner()?;
        let mut manifest = super::super::manifest::inspect(
            &inner,
            claim.name(),
            claim.bytes(),
            Default::default(),
        )?
        .unwrap()
        .manifest;
        let author = b.lock_inner()?.device_id;
        manifest
            .author_roots
            .iter_mut()
            .find(|r| r.author == author)
            .unwrap()
            .root[0] ^= 1;
        let bad_bytes = crate::core::index::checkpoint_manifest::seal_manifest(
            &manifest,
            p.epoch,
            &inner.index_keys[&p.epoch],
            inner.device.as_ref().unwrap(),
            Default::default(),
            inner.membership.write_format()?,
        )?;
        let bad = crate::core::index::checkpoint_manifest::open_manifest(
            &bad_bytes,
            &inner.index_keys[&p.epoch],
            Default::default(),
        )?;
        drop(inner);
        b.start_checkpoint_attestation(bad.name, &bad_bytes)?;
        let mut rejected = false;
        for _ in 0..512 {
            match b.checkpoint_attestation_step(bad.name, &mut |_| {
                panic!("Unreconstructed root fetched remote input")
            }) {
                Ok(_) => {}
                Err(_) => {
                    rejected = true;
                    break;
                }
            }
        }
        assert!(rejected);
        assert!(b.publish_checkpoint_attestation(bad.name).is_err());
        Ok(())
    }

    #[test]
    fn checkpoint_attestation_process_exit_child() -> Result<()> {
        let Some(root) = std::env::var_os("CIPHERFS_CHECKPOINT_ATTESTATION_EXIT_ROOT") else {
            return Ok(());
        };
        let root = std::path::PathBuf::from(root);
        let a = Vault::open(root.join("a"), "pw")?;
        let b = Vault::open(root.join("b"), "pw")?;
        let p = a.checkpoint_publication_reservation(1)?;
        let claim = a.prepared_checkpoint_manifest(p)?;
        for _ in 0..512 {
            if b.checkpoint_attestation_step(claim.name(), &mut |name| {
                Ok(Some(a.prepared_checkpoint_data(p, *name)?))
            })?
            .verified
            {
                break;
            }
        }
        b.publish_checkpoint_attestation(claim.name())?;
        Err(invalid("Attestation child missed process-exit boundary"))
    }

    #[test]
    fn attestation_source_stamp_and_omission_rejected() -> Result<()> {
        use crate::core::index::checkpoint::{ContributionKind, seal_shard};
        use crate::core::index::checkpoint_catalogue::CatalogueBuilder;
        let root = tempfile::tempdir()?;
        let (a, b) = pair(root.path())?;
        let (p, claim) = prepare(&a)?;
        let author = b.device_id()?;
        let opened = a
            .inspect_checkpoint_manifest_claim(claim.name(), claim.bytes(), Default::default())?
            .unwrap();
        let (vault, epoch, secret) = {
            let inner = a.lock_inner()?;
            (
                inner.vault_id,
                inner.current_epoch,
                Zeroizing::new(**inner.index_keys.get(&inner.current_epoch).unwrap()),
            )
        };
        for omit in [false, true] {
            let mut manifest = opened.manifest.clone();
            let mut walker =
                CatalogueWalker::new(vault, manifest.catalog_root.clone(), Default::default())?;
            let mut builder = CatalogueBuilder::new(vault, epoch, &secret, Default::default())?;
            let mut objects = BTreeMap::new();
            let mut changed = false;
            while let Some(mut reference) = walker.next(
                &mut |name| Ok(Some(a.prepared_checkpoint_data(p, *name)?)),
                &secret,
            )? {
                if !changed && reference.kind() == ContributionKind::Entries {
                    let bytes = a.prepared_checkpoint_data(p, reference.name())?;
                    let (shard_epoch, mut inputs) =
                        open_shard(vault, reference.kind(), &secret, &bytes, Default::default())?;
                    if let Some(at) = inputs
                        .iter()
                        .position(|input| input.key()[..32] == author.0)
                    {
                        if omit {
                            inputs.remove(at);
                        } else {
                            let input = &inputs[at];
                            let new_time = input.commit_time_ms() + 1;
                            let inconsistent = Contribution::new(
                                input.key().to_vec(),
                                input.value().to_vec(),
                                new_time,
                            )?;
                            assert!(
                                seal_shard(
                                    vault,
                                    reference.kind(),
                                    shard_epoch,
                                    &secret,
                                    &[inconsistent],
                                    Default::default(),
                                )
                                .is_err(),
                                "The shard cannot encode an independent outer timestamp"
                            );
                            let mut body: crate::core::wire::generated::IndexRecord =
                                crate::core::wire::decode_message(input.value())?;
                            body.committed_epoch_ms = new_time;
                            inputs[at] = Contribution::new(
                                input.key().to_vec(),
                                body.encode_to_vec(),
                                new_time,
                            )?;
                        }
                        let bytes = seal_shard(
                            vault,
                            reference.kind(),
                            shard_epoch,
                            &secret,
                            &inputs,
                            Default::default(),
                        )?;
                        let replacement = ShardReference::from_shard(
                            vault,
                            reference.kind(),
                            &secret,
                            &bytes,
                            Default::default(),
                        )?;
                        if !omit {
                            assert_ne!(
                                reference.name(),
                                replacement.name(),
                                "The committed source timestamp contributes to the aggregate"
                            );
                        }
                        objects.insert(replacement.name(), bytes);
                        reference = replacement;
                        changed = true;
                    }
                }
                builder.push(reference, &mut |name, bytes| {
                    objects.insert(name, bytes.to_vec());
                    Ok(())
                })?;
            }
            assert!(changed);
            manifest.catalog_root = builder.finish(&mut |name, bytes| {
                objects.insert(name, bytes.to_vec());
                Ok(())
            })?;
            let bytes = {
                let inner = a.lock_inner()?;
                crate::core::index::checkpoint_manifest::seal_manifest(
                    &manifest,
                    epoch,
                    &secret,
                    inner.device.as_ref().unwrap(),
                    Default::default(),
                    inner.membership.write_format()?,
                )?
            };
            let name = crate::core::index::checkpoint_manifest::open_manifest(
                &bytes,
                &secret,
                Default::default(),
            )?
            .name;
            b.start_checkpoint_attestation(name, &bytes)?;
            let mut failed = false;
            for _ in 0..512 {
                let before = b.start_checkpoint_attestation(name, &bytes)?;
                match b.checkpoint_attestation_step(name, &mut |name| {
                    if let Some(bytes) = objects.get(name) {
                        Ok(Some(bytes.clone()))
                    } else {
                        Ok(Some(a.prepared_checkpoint_data(p, *name)?))
                    }
                }) {
                    Ok(progress) => assert!(!progress.verified),
                    Err(_) => {
                        assert_eq!(b.start_checkpoint_attestation(name, &bytes)?, before);
                        failed = true;
                        break;
                    }
                }
            }
            assert!(failed);
            assert!(b.publish_checkpoint_attestation(name).is_err());
            assert!(b.checkpoint_attestation(name, author)?.is_none());
        }
        Ok(())
    }

    #[test]
    fn checkpoint_attestation_process_exits_preserve_exact_progress_and_signed_retry() -> Result<()>
    {
        for phase in [
            "after-original-progress",
            "after-remote-progress",
            "after-attestation-signing",
        ] {
            let root = tempfile::tempdir()?;
            let (a, b) = pair(root.path())?;
            let (p, claim) = prepare(&a)?;
            b.start_checkpoint_attestation(claim.name(), claim.bytes())?;
            a.close()?;
            b.close()?;
            let output=std::process::Command::new(std::env::current_exe()?)
                .args(["--exact","core::vault::checkpoint_publication::attestation::tests::checkpoint_attestation_process_exit_child","--nocapture"])
                .env("CIPHERFS_CHECKPOINT_ATTESTATION_EXIT_ROOT",root.path())
                .env("CIPHERFS_CHECKPOINT_ATTESTATION_EXIT_PHASE",phase).output()?;
            assert_eq!(
                output.status.code(),
                Some(71),
                "{phase}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            let a = Vault::open(root.path().join("a"), "pw")?;
            let b = Vault::open(root.path().join("b"), "pw")?;
            b.fsck(true)?;
            let recovered = b.start_checkpoint_attestation(claim.name(), claim.bytes())?;
            match phase {
                "after-original-progress" => {
                    assert!(recovered.expected_count > 0 && !recovered.originals_complete)
                }
                "after-remote-progress" => assert!(
                    recovered.originals_complete
                        && recovered.compared_count > 0
                        && !recovered.verified
                ),
                "after-attestation-signing" => assert!(recovered.verified),
                _ => unreachable!(),
            }
            let mut complete = false;
            for _ in 0..512 {
                if b.checkpoint_attestation_step(claim.name(), &mut |name| {
                    Ok(Some(a.prepared_checkpoint_data(p, *name)?))
                })?
                .verified
                {
                    complete = true;
                    break;
                }
            }
            assert!(complete);
            let author = b.lock_inner()?.device_id;
            let existing = b.checkpoint_attestation(claim.name(), author)?;
            let first = b.publish_checkpoint_attestation(claim.name())?;
            if phase == "after-attestation-signing" {
                assert_eq!(existing.unwrap().0, first);
            } else {
                assert!(existing.is_none());
            }
            let frontier = b.local_frontier()?;
            assert_eq!(b.publish_checkpoint_attestation(claim.name())?, first);
            assert_eq!(b.local_frontier()?, frontier);
            b.fsck(true)?;
        }
        Ok(())
    }
}
