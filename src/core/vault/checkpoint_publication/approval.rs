//! Portable author approval, rooted in permission originals rather than file state.

use super::*;
use crate::core::LogicalArtifactLimits;
use crate::core::artifact_limits::ArtifactSchema;
use crate::core::index::checkpoint_manifest::{AuthorRoot, Manifest};
use crate::core::index::{AuthorityRef, Segment, SegmentRef, authority, segment};
use crate::core::storage::checkpoint_attestations;
use crate::core::storage::metadata_store::segment_key;
use crate::core::wire::{index as values, metadata_generated as local_pb, required};

const APPROVAL: &[u8] = b"checkpoint-approval/v1/";
const AUTHORITY: &[u8] = b"checkpoint-proof-authority/v1/";

fn invalid(message: &str) -> Error {
    Error::Corrupted(message.into())
}
fn manifest_hash(name: ObjectName) -> Result<[u8; 32]> {
    match name {
        ObjectName::Checkpoint { hash, .. } => Ok(hash),
        _ => Err(invalid("Expected exact checkpoint manifest name")),
    }
}
fn key(name: ObjectName, author: DeviceId) -> Result<Vec<u8>> {
    Ok([APPROVAL, &manifest_hash(name)?, &author.0].concat())
}

/// Independent proof of an author's endorsement of one exact manifest. It does
/// not prove its physical inputs or activate any file, frontier, key or GC state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedCheckpointApproval {
    manifest: ObjectName,
    source: SegmentRef,
    root: AuthorRoot,
}
impl VerifiedCheckpointApproval {
    /// Exact original immutable manifest endorsed by this author.
    pub fn manifest_name(&self) -> ObjectName {
        self.manifest
    }
    /// Exact original signed ordinary carrier, without advancing its log locally.
    pub fn signed_source(&self) -> SegmentRef {
        self.source
    }
    /// Complete claimed author aggregate, still requiring physical-input validation.
    pub fn author_root(&self) -> AuthorRoot {
        self.root
    }
}

struct Stored(pb::LocalCheckpointApproval);
impl Stored {
    fn limits(&self) -> Result<LogicalArtifactLimits> {
        LogicalArtifactLimits::new(self.0.max_wire_size_bytes)?
            .with_max_entries_count(self.0.max_entries_count)
    }
}
impl WireValue for Stored {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        self.limits()?.check_size(self.0.proof.len())?;
        if self.0.vault_id.len() != 16 {
            return Err(invalid("Invalid stored checkpoint approval vault"));
        }
        Ok(self.0.encode_to_vec())
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        if bytes.len()
            > crate::core::artifact_limits::MAX_LOGICAL_ARTIFACT_SIZE_BYTES as usize + 128
        {
            return Err(invalid("Stored checkpoint approval exceeds bound"));
        }
        let result = Self(crate::core::wire::decode_message(bytes)?);
        if result.encode_wire()? != bytes {
            return Err(invalid("Noncanonical stored checkpoint approval"));
        }
        Ok(result)
    }
}

fn insert_original(
    out: &mut BTreeMap<Vec<u8>, Vec<u8>>,
    total: &mut usize,
    bytes: Vec<u8>,
    limits: LogicalArtifactLimits,
) -> Result<()> {
    if bytes.len() > segment::MAX_SEGMENT_BYTES {
        return Err(invalid("Permission original exceeds segment bound"));
    }
    let header = segment::verify_signature(&bytes)?;
    let key = segment_key(&header.device, header.seq).to_vec();
    if let Some(old) = out.get(&key) {
        if old != &bytes {
            return Err(invalid(
                "Permission originals fork at an exact signed position",
            ));
        }
        return Ok(());
    }
    limits.check_entries(out.len() + 1)?;
    *total = total
        .checked_add(bytes.len())
        .ok_or_else(|| invalid("Permission proof size overflow"))?;
    limits.check_size(*total)?;
    out.insert(key, bytes);
    Ok(())
}

fn known_authority(
    tx: &impl TxRead,
    limits: LogicalArtifactLimits,
) -> Result<BTreeMap<Vec<u8>, Vec<u8>>> {
    let mut out = BTreeMap::new();
    let mut total = 0;
    tx.visit_raw(Table::AuthoritySegments, &[], None, |_, bytes| {
        insert_original(&mut out, &mut total, bytes.to_vec(), limits)
    })?;
    let mut cached = BTreeMap::new();
    let mut cached_bytes = 0;
    tx.visit_raw(
        Table::Settings,
        AUTHORITY,
        Some(&crate::core::helpers::prefix_end(AUTHORITY)),
        |row_key, sealed| {
            let bytes: Vec<u8> = tx.open_sealed(Table::Settings, row_key, sealed)?;
            let header = segment::verify_signature(&bytes)?;
            if row_key[AUTHORITY.len()..] != segment_key(&header.device, header.seq) {
                return Err(invalid("Retained sparse permission key differs"));
            }
            insert_original(&mut cached, &mut cached_bytes, bytes, limits)
        },
    )?;
    let cached: Vec<_> = cached.into_values().collect();
    // Earlier versions could retain detached closed suffixes. They do not
    // compete with an independently applied permission original.
    for bytes in super::super::devices::filter_closed_authority(tx, &cached)? {
        insert_original(&mut out, &mut total, bytes, limits)?;
    }
    Ok(out)
}

pub(super) fn authority_union(
    inner: &VaultInner,
    tx: &impl TxRead,
    remote: &[Vec<u8>],
    limits: LogicalArtifactLimits,
) -> Result<Vec<Vec<u8>>> {
    limits.check_proof(remote)?;
    let mut out = known_authority(tx, limits)?;
    let mut total = out.values().map(Vec::len).sum();
    let working = limits.union_working_limits()?;
    for bytes in super::super::devices::filter_closed_authority(tx, remote)? {
        insert_original(&mut out, &mut total, bytes, working)?;
    }
    for (position, bytes) in &out {
        let author = DeviceId(crate::core::helpers::try_bytes_into(&position[..32])?);
        let seq = u64::from_be_bytes(crate::core::helpers::try_bytes_into(&position[32..])?);
        if tx
            .segment_hash(&author, seq)?
            .is_some_and(|hash| hash != segment::segment_hash(bytes))
        {
            return Err(invalid(
                "Sparse permission proof conflicts with an independently known ordinary hash",
            ));
        }
    }
    let originals: Vec<_> = out.into_values().collect();
    super::super::devices::verified_sparse_authority_at(
        &inner.db.read()?,
        &inner.trust_anchor,
        &originals,
        &inner.epoch_keys,
    )?;
    Ok(originals)
}

pub(super) fn source(inner: &VaultInner, bytes: &[u8]) -> Result<Segment> {
    source_with_archive(inner, bytes, None)
}

pub(super) fn source_with_archive(
    inner: &VaultInner,
    bytes: &[u8],
    archive: Option<&crate::core::storage::anchor_archive::ArchivedChain>,
) -> Result<Segment> {
    let header = segment::verify_signature(bytes)?;
    let key = inner
        .index_keys
        .get(&header.epoch)
        .ok_or_else(|| Error::not_found("Checkpoint proof original epoch is unavailable"))?;
    let source = inner.decode_index_segment(bytes, key)?;
    inner.validate_version_identities(&source.records)?;
    if matches!(source.causality.base, crate::core::index::SourceBase::Anchor(base) if base != inner.trust_anchor.genesis_hash)
    {
        if let Some(archive) = archive {
            archive.validate_source(&source)?;
        } else {
            crate::core::storage::finality::validate_active_records(&inner.db.read()?, &source)?;
        }
    } else {
        source.causality.base.verify_bootstrap(
            &source,
            segment::segment_hash(bytes),
            &inner.trust_anchor,
        )?;
    }
    if source.vault_id != inner.vault_id {
        return Err(invalid("Checkpoint proof source belongs to another vault"));
    }
    Ok(source)
}

fn in_cut(manifest: &Manifest, device: DeviceId, seq: u64) -> bool {
    manifest
        .frontier
        .binary_search_by_key(&device, |r| r.device)
        .ok()
        .is_some_and(|i| seq <= manifest.frontier[i].seq)
}

fn validate(
    inner: &VaultInner,
    tx: &impl TxRead,
    name: ObjectName,
    author: DeviceId,
    bytes: &[u8],
    limits: LogicalArtifactLimits,
) -> Result<(
    VerifiedCheckpointApproval,
    local_pb::CheckpointAttestationProof,
)> {
    let proof: local_pb::CheckpointAttestationProof =
        limits.decode(bytes, ArtifactSchema::CheckpointAttestationProof)?;
    if limits.encode(&proof)? != bytes || proof.author_suffix.is_empty() {
        return Err(invalid(
            "Noncanonical or incomplete checkpoint attestation proof",
        ));
    }
    let manifest = super::manifest::inspect(inner, name, &proof.manifest, Default::default())?
        .ok_or_else(|| Error::not_found("Checkpoint proof manifest epoch is unavailable"))?
        .manifest;
    crate::core::storage::anchor_archive::require_cut_extends_base(
        tx,
        manifest.base_anchor,
        &manifest.frontier,
    )?;
    let position = values::segment_ref_from_proto(required(
        proof.source.as_ref(),
        "attestation proof source",
    )?)?;
    let tip = manifest
        .frontier
        .iter()
        .find(|p| p.device == author)
        .ok_or_else(|| invalid("Approval author absent from manifest cut"))?;
    if position.device != author || position.seq <= tip.seq {
        return Err(invalid("Approval carrier is not after its author's cut"));
    }
    // A portable receipt carries its own rooted permission graph. Local
    // knowledge augments it to prevent rolling back already known revocations.
    super::super::devices::verified_sparse_authority_at(
        &inner.db.read()?,
        &inner.trust_anchor,
        &proof.authority_segments,
        &inner.epoch_keys,
    )?;
    let originals = authority_union(inner, tx, &proof.authority_segments, limits)?;
    let events = super::super::devices::verified_sparse_authority_at(
        &inner.db.read()?,
        &inner.trust_anchor,
        &originals,
        &inner.epoch_keys,
    )?;
    let membership = inner.rebuild_membership(&events, None)?;
    if !membership.is_authorized(&author, position.seq) {
        return Err(Error::PermissionDenied(
            "Checkpoint approval author is not authorized at its carrier".into(),
        ));
    }
    let mut permissions = BTreeMap::new();
    let mut cut_originals = Vec::new();
    for bytes in &originals {
        let decoded = source(inner, bytes)?;
        if authority::carries_authority(&decoded) {
            permissions.insert(
                (decoded.device, decoded.causality.authority.sequence),
                (segment::segment_hash(bytes), decoded.clone()),
            );
        }
        if in_cut(&manifest, decoded.device, decoded.seq) {
            cut_originals.push(bytes.clone());
        }
    }
    let cut_events = super::super::devices::verified_sparse_authority_at(
        &inner.db.read()?,
        &inner.trust_anchor,
        &cut_originals,
        &inner.epoch_keys,
    )?;
    let cut_membership = inner.rebuild_membership(&cut_events, Some(&manifest.frontier))?;
    if !cut_membership.is_authorized(&author, tip.seq) {
        return Err(Error::PermissionDenied(
            "Checkpoint approval author has no authority at the cut".into(),
        ));
    }
    let publisher_tip = manifest
        .frontier
        .iter()
        .find(|p| p.device == manifest.publisher)
        .ok_or_else(|| invalid("Publisher absent from cut"))?;
    if !cut_membership.is_authorized(&manifest.publisher, publisher_tip.seq)
        || cut_membership
            .get(&manifest.publisher)
            .is_none_or(|m| m.role != Role::Full)
    {
        return Err(Error::PermissionDenied(
            "Checkpoint publisher is not Full at the authenticated cut".into(),
        ));
    }
    let mut expected_tips = BTreeMap::new();
    for ((device, _), (hash, original)) in &permissions {
        if in_cut(&manifest, *device, original.seq) {
            let value = AuthorityRef {
                device: *device,
                authority_seq: original.causality.authority.sequence,
                segment_seq: original.seq,
                hash: *hash,
            };
            expected_tips.insert(*device, value);
        }
    }
    if expected_tips.into_values().collect::<Vec<_>>() != manifest.authority_tips {
        return Err(invalid(
            "Manifest permission tips differ from independently rooted originals at F",
        ));
    }
    let mut previous = *tip;
    let mut open_batch: Option<(crate::core::index::BatchPart, bool)> = None;
    let mut approval = None;
    for bytes in &proof.author_suffix {
        let decoded = source(inner, bytes)?;
        decoded.validate_record_bodies()?;
        let hash = segment::segment_hash(bytes);
        if decoded.device != author
            || previous.seq.checked_add(1) != Some(decoded.seq)
            || decoded.prev != Some(previous.hash)
        {
            return Err(invalid(
                "Approval suffix is not an exact original author-chain bridge after F",
            ));
        }
        let carries = authority::carries_authority(&decoded);
        let continues = match (open_batch, decoded.batch) {
            (None, None) => true,
            (None, Some(b)) => b.part == 1,
            (Some((a, prev_carries)), Some(b)) => {
                a.of == b.of && a.part.checked_add(1) == Some(b.part) && prev_carries == carries
            }
            (Some(_), None) => false,
        };
        if !continues {
            return Err(invalid("Approval suffix splits an atomic group"));
        }
        open_batch = decoded
            .batch
            .filter(|b| b.part < b.of)
            .map(|b| (b, carries));
        let mut tips = Vec::new();
        for parent in decoded
            .causality
            .authority
            .previous
            .iter()
            .chain(&decoded.causality.authority.dependencies)
        {
            let (hash, original) = permissions
                .get(&(parent.device, parent.authority_seq))
                .ok_or_else(|| invalid("Approval permission parent missing"))?;
            if *hash != parent.hash || original.seq != parent.segment_seq {
                return Err(invalid("Approval permission parent differs"));
            }
            tips.extend(original.causality.authority.after(parent.segment(), true)?);
        }
        if authority::from_parent_tips(&decoded, tips)? != decoded.causality.authority {
            return Err(invalid("Approval permission context is incomplete"));
        }
        if authority::carries_authority(&decoded)
            && permissions
                .get(&(author, decoded.causality.authority.sequence))
                .is_none_or(|(h, s)| *h != hash || s.seq != decoded.seq)
        {
            return Err(invalid(
                "Approval bridge's permission original is not independently present",
            ));
        }
        if decoded.seq == position.seq {
            if hash != position.hash {
                return Err(invalid("Approval carrier hash differs"));
            }
            let Some(IndexRecord::CheckpointAttestation(value)) =
                decoded.records.get(proof.ordinal as usize)
            else {
                return Err(invalid("Approval ordinal does not name an attestation"));
            };
            if value.manifest_hash != manifest_hash(name)? {
                return Err(invalid(
                    "Signed approval does not bind the complete exact manifest",
                ));
            }
            let past = crate::core::storage::source_clocks::complete(tx, &decoded, hash)?.0;
            for tip in &manifest.frontier {
                if tip.device == author {
                    continue;
                }
                if past
                    .iter()
                    .find(|p| p.device == tip.device)
                    .is_none_or(|p| p.seq < tip.seq || p.seq == tip.seq && p.hash != tip.hash)
                {
                    return Err(invalid(
                        "Approval signed causal past omits the declared cut",
                    ));
                }
            }
            let root = manifest
                .author_roots
                .iter()
                .find(|r| r.author == author)
                .copied()
                .ok_or_else(|| {
                    invalid("Signed approval author is absent from manifest author roots")
                })?;
            approval = Some(VerifiedCheckpointApproval {
                manifest: name,
                source: position,
                root,
            });
        }
        previous = SegmentRef {
            device: author,
            seq: decoded.seq,
            hash,
        };
    }
    if open_batch.is_some() {
        return Err(invalid(
            "Approval proof has an incomplete terminal atomic group",
        ));
    }
    let approved =
        approval.ok_or_else(|| invalid("Approval signed carrier missing from own suffix"))?;
    let last = source(
        inner,
        proof
            .author_suffix
            .last()
            .ok_or_else(|| invalid("Approval bridge empty"))?,
    )?;
    let carrier = source(
        inner,
        proof
            .author_suffix
            .get((position.seq - tip.seq - 1) as usize)
            .ok_or_else(|| invalid("Approval source position exceeds bridge"))?,
    )?;
    let end = position
        .seq
        .checked_add(carrier.batch.map_or(0, |b| u64::from(b.of - b.part)))
        .ok_or_else(|| invalid("Approval group end overflow"))?;
    if last.seq != end {
        return Err(invalid(
            "Approval suffix has unrelated trailing original segments",
        ));
    }
    Ok((approved, proof))
}

pub(super) fn permission_key(device: DeviceId, seq: u64) -> Vec<u8> {
    [AUTHORITY, segment_key(&device, seq).as_slice()].concat()
}

fn persist_authority(
    tx: &crate::core::storage::metadata_store::WriteTx<'_>,
    originals: &[Vec<u8>],
) -> Result<()> {
    for bytes in super::super::devices::filter_closed_authority(tx, originals)? {
        let header = segment::verify_signature(&bytes)?;
        let row_key = permission_key(header.device, header.seq);
        if let Some(old) = tx.get_sealed::<Vec<u8>>(Table::Settings, &row_key)? {
            if old == bytes {
                continue;
            }
            if !super::super::devices::filter_closed_authority(tx, &[old])?.is_empty() {
                return Err(invalid(
                    "Retained independent permission original would change",
                ));
            }
        }
        tx.put_sealed(Table::Settings, &row_key, &bytes)?;
    }
    Ok(())
}

/// An exact original already admitted by the independently verified sparse
/// permission union, including complete permission atomic companions.
pub(super) fn permission_original(
    tx: &impl TxRead,
    reference: SegmentRef,
) -> Result<Option<Vec<u8>>> {
    let position = segment_key(&reference.device, reference.seq);
    let proof_key = permission_key(reference.device, reference.seq);
    let mut bytes = None;
    if let Some(cached) = tx.get_sealed_bounded::<Vec<u8>>(
        Table::Settings,
        &proof_key,
        segment::MAX_SEGMENT_BYTES + 32,
    )? {
        bytes = super::super::devices::filter_closed_authority(tx, &[cached])?.pop();
    }
    if bytes.is_none() {
        bytes = tx.get_raw_bounded(
            Table::AuthoritySegments,
            &position,
            segment::MAX_SEGMENT_BYTES + 32,
        )?;
    }
    if let Some(bytes) = &bytes {
        let header = segment::verify_signature(bytes)?;
        if header.device != reference.device
            || header.seq != reference.seq
            || segment::segment_hash(bytes) != reference.hash
        {
            return Err(invalid(
                "Retained permission original differs from its exact source",
            ));
        }
    }
    Ok(bytes)
}

fn original_at(tx: &impl TxRead, author: DeviceId, seq: u64) -> Result<Vec<u8>> {
    let position = segment_key(&author, seq);
    for table in [
        Table::Segments,
        Table::AuthoritySegments,
        Table::BootstrapSources,
    ] {
        if let Some(raw) = tx.get_raw_bounded(table, &position, segment::MAX_SEGMENT_BYTES + 32)? {
            return Ok(raw);
        }
    }
    tx.get_sealed(
        Table::Settings,
        &[checkpoint_attestations::ORIGINAL, position.as_slice()].concat(),
    )?
    .ok_or_else(|| Error::not_found("Original approval bridge is unavailable"))
}

pub(super) fn check(inner: &VaultInner, tx: &impl TxRead) -> Result<()> {
    let limits =
        LogicalArtifactLimits::new(crate::core::artifact_limits::MAX_LOGICAL_ARTIFACT_SIZE_BYTES)?;
    if tx
        .first_raw_bounded(
            Table::Settings,
            AUTHORITY,
            Some(&crate::core::helpers::prefix_end(AUTHORITY)),
            AUTHORITY.len() + 40,
            crate::core::storage::local_value_pages::LOCAL_VALUE_PAGE_BYTES + 128,
        )?
        .is_some()
    {
        let originals = authority_union(inner, tx, &[], limits)?;
        let events = super::super::devices::verified_sparse_authority_at(
            &inner.db.read()?,
            &inner.trust_anchor,
            &originals,
            &inner.epoch_keys,
        )?;
        inner.rebuild_membership(&events, None)?;
    }
    tx.visit_raw(
        Table::Settings,
        APPROVAL,
        Some(&crate::core::helpers::prefix_end(APPROVAL)),
        |row_key, sealed| {
            let row: Stored = tx.open_sealed(Table::Settings, row_key, sealed)?;
            if row.0.vault_id != inner.vault_id.0 {
                return Err(invalid("Stored approval vault differs"));
            }
            let proof: local_pb::CheckpointAttestationProof = row
                .limits()?
                .decode(&row.0.proof, ArtifactSchema::CheckpointAttestationProof)?;
            let position = values::segment_ref_from_proto(required(
                proof.source.as_ref(),
                "stored approval source",
            )?)?;
            let header = crate::core::index::checkpoint_manifest::verify_manifest_signature(
                &proof.manifest,
                Default::default(),
            )?;
            let name =
                ObjectName::checkpoint(header.publisher, header.publication_seq, &proof.manifest)?;
            if row_key != key(name, position.device)? {
                return Err(invalid("Stored approval key differs from original claim"));
            }
            match validate(
                inner,
                tx,
                name,
                position.device,
                &row.0.proof,
                row.limits()?,
            ) {
                Ok(_) | Err(Error::PermissionDenied(_)) => Ok(()),
                Err(error) => Err(error),
            }
        },
    )
}

impl Vault {
    /// Export exact original author approval and its own post-cut bridge plus
    /// independent sparse permission proof, under a locally selected budget.
    pub fn checkpoint_attestation_proof(
        &self,
        name: ObjectName,
        author: DeviceId,
        limits: LogicalArtifactLimits,
    ) -> Result<Vec<u8>> {
        {
            let inner = self.lock_inner()?;
            let tx = inner.db.read()?;
            if let Some(row) = tx.get_sealed_bounded::<Stored>(
                Table::Settings,
                &key(name, author)?,
                limits.max_wire_size_bytes().saturating_add(128),
            )? {
                if row.0.vault_id != inner.vault_id.0 {
                    return Err(invalid("Retained approval belongs to another vault"));
                }
                validate(&inner, &tx, name, author, &row.0.proof, limits)?;
                return Ok(row.0.proof);
            }
        }
        let candidate = self.checkpoint_manifest_candidate(name)?;
        let inner = self.lock_inner()?;
        let tx = inner.db.read()?;
        let manifest =
            if let Some(bytes) = candidate.or(super::attestation::original_claim(&inner, name)?) {
                bytes
            } else {
                let ObjectName::Checkpoint {
                    publisher,
                    publication_seq,
                    ..
                } = name
                else {
                    return Err(invalid("Expected checkpoint manifest"));
                };
                if publisher != inner.device_id {
                    return Err(Error::not_found(
                        "Original approval manifest is unavailable",
                    ));
                }
                let prepared = super::manifest::read_ready(
                    &inner,
                    &self.path,
                    reservation(&inner, publication_seq)?,
                )?;
                if prepared.name() != name {
                    return Err(invalid("Prepared manifest differs from proof request"));
                }
                prepared.bytes().to_vec()
            };
        let opened = super::manifest::inspect(&inner, name, &manifest, Default::default())?
            .ok_or_else(|| Error::not_found("Manifest epoch unavailable"))?;
        let (reference, proof, bytes) =
            checkpoint_attestations::read(&tx, manifest_hash(name)?, author)?
                .ok_or_else(|| Error::not_found("Ordinary signed approval is unavailable"))?;
        let carrier = source(&inner, &bytes)?;
        let tip = opened
            .manifest
            .frontier
            .iter()
            .find(|r| r.device == author)
            .ok_or_else(|| invalid("Approval author absent from cut"))?;
        let end = reference
            .seq
            .checked_add(carrier.batch.map_or(0, |b| u64::from(b.of - b.part)))
            .ok_or_else(|| invalid("Approval group end overflow"))?;
        let count = end
            .checked_sub(tip.seq)
            .ok_or_else(|| invalid("Approval source precedes cut"))?;
        limits.check_entries(
            usize::try_from(count).map_err(|_| invalid("Approval suffix count overflow"))?,
        )?;
        let mut output = local_pb::CheckpointAttestationProof {
            manifest,
            author_suffix: Vec::new(),
            source: Some(values::segment_ref_to_proto(&reference)),
            ordinal: proof.0.ordinal,
            authority_segments: Vec::new(),
        };
        let mut total = output.encoded_len();
        for seq in tip
            .seq
            .checked_add(1)
            .ok_or_else(|| invalid("Approval cut sequence overflow"))?..=end
        {
            let bytes = original_at(&tx, author, seq)?;
            total = total
                .checked_add(bytes.len() + 16)
                .ok_or_else(|| invalid("Approval export size overflow"))?;
            limits.check_size(total)?;
            output.author_suffix.push(bytes);
        }
        for bytes in known_authority(&tx, limits)?.into_values() {
            limits
                .check_entries(output.author_suffix.len() + output.authority_segments.len() + 1)?;
            total = total
                .checked_add(bytes.len() + 16)
                .ok_or_else(|| invalid("Approval export size overflow"))?;
            limits.check_size(total)?;
            output.authority_segments.push(bytes);
        }
        let bytes = limits.encode(&output)?;
        validate(&inner, &tx, name, author, &bytes, limits)?;
        Ok(bytes)
    }

    /// Retain an independently verified original approval without importing any
    /// ordinary source hash, clock, member cache, file state or epoch key.
    pub fn receive_checkpoint_attestation_proof(
        &self,
        name: ObjectName,
        author: DeviceId,
        bytes: &[u8],
        limits: LogicalArtifactLimits,
    ) -> Result<VerifiedCheckpointApproval> {
        let inner = self.lock_inner()?;
        let tx = inner.db.write()?;
        let (approval, proof) = validate(&inner, &tx, name, author, bytes, limits)?;
        let row_key = key(name, author)?;
        if let Some(old) = tx.get_sealed_bounded::<Stored>(
            Table::Settings,
            &row_key,
            limits.max_wire_size_bytes().saturating_add(128),
        )? {
            if old.0.vault_id != inner.vault_id.0 {
                return Err(invalid("Retained approval belongs to another vault"));
            }
            if old.0.proof == bytes {
                return Ok(approval);
            }
            // Additional valid permission history may accompany the same claim.
            // Retain the first original receipt and atomically add that knowledge.
            persist_authority(&tx, &proof.authority_segments)?;
            let (first, _) = validate(&inner, &tx, name, author, &old.0.proof, old.limits()?)?;
            tx.commit()?;
            return Ok(first);
        }
        persist_authority(&tx, &proof.authority_segments)?;
        tx.put_sealed(
            Table::Settings,
            &row_key,
            &Stored(pb::LocalCheckpointApproval {
                proof: bytes.to_vec(),
                max_wire_size_bytes: limits.max_wire_size_bytes() as u64,
                max_entries_count: limits.max_entries_count() as u32,
                vault_id: inner.vault_id.0.to_vec(),
            }),
        )?;
        tx.commit()?;
        exit_at("after-approval-commit");
        Ok(approval)
    }

    /// Recheck retained approval against all independently known permission
    /// originals. Later known revocation can withdraw this unfinalized approval.
    pub fn checkpoint_approval(
        &self,
        name: ObjectName,
        author: DeviceId,
    ) -> Result<Option<VerifiedCheckpointApproval>> {
        let inner = self.lock_inner()?;
        let tx = inner.db.read()?;
        cached(&inner, &tx, name, author)
    }

    /// Retain independently rooted sparse permission knowledge for checkpoint
    /// admission. This never applies ordinary logs or updates the active view.
    pub fn receive_checkpoint_authority_proof(
        &self,
        originals: &[Vec<u8>],
        limits: LogicalArtifactLimits,
    ) -> Result<()> {
        let inner = self.lock_inner()?;
        let tx = inner.db.write()?;
        let union = authority_union(&inner, &tx, originals, limits)?;
        let events = super::super::devices::verified_sparse_authority_at(
            &inner.db.read()?,
            &inner.trust_anchor,
            &union,
            &inner.epoch_keys,
        )?;
        inner.rebuild_membership(&events, None)?;
        persist_authority(&tx, originals)?;
        tx.commit()?;
        exit_at("after-authority-commit");
        Ok(())
    }
}

pub(super) fn cached(
    inner: &VaultInner,
    tx: &impl TxRead,
    name: ObjectName,
    author: DeviceId,
) -> Result<Option<VerifiedCheckpointApproval>> {
    let Some(row) = tx.get_sealed::<Stored>(Table::Settings, &key(name, author)?)? else {
        return Ok(None);
    };
    if row.0.vault_id != inner.vault_id.0 {
        return Err(invalid("Stored approval belongs to another vault"));
    }
    match validate(inner, tx, name, author, &row.0.proof, row.limits()?) {
        Ok((approval, _)) => Ok(Some(approval)),
        Err(Error::PermissionDenied(_)) => Ok(None),
        Err(error) => Err(error),
    }
}

fn exit_at(phase: &str) {
    #[cfg(test)]
    if std::env::var("CIPHERFS_CHECKPOINT_APPROVAL_EXIT_PHASE").as_deref() == Ok(phase) {
        std::process::exit(71);
    }
    #[cfg(not(test))]
    let _ = phase;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checkpoint_approval_public_fixture_writer() -> Result<()> {
        let Some(destination) = std::env::var_os("CIPHERFS_WRITE_CHECKPOINT_APPROVAL_FIXTURE")
        else {
            return Ok(());
        };
        let destination = std::path::PathBuf::from(destination);
        if destination.exists() {
            return Err(invalid("Refusing to replace a tracked approval fixture"));
        }
        if destination.starts_with(env!("CARGO_MANIFEST_DIR")) {
            let tracked = std::process::Command::new("git")
                .args(["ls-files", "--"])
                .arg(&destination)
                .output()?;
            if !tracked.status.success() || !tracked.stdout.is_empty() {
                return Err(invalid("Refusing to replace a tracked approval fixture"));
            }
        }
        let root = tempfile::tempdir()?;
        let (a, b) = super::super::attestation::tests::pair(root.path())?;
        let (publication, claim) = super::super::attestation::tests::prepare(&a)?;
        let author = b.device_id()?;
        b.start_checkpoint_attestation(claim.name(), claim.bytes())?;
        for round in 0..512 {
            if b.checkpoint_attestation_step(claim.name(), &mut |name| {
                Ok(Some(a.prepared_checkpoint_data(publication, *name)?))
            })?
            .verified
            {
                break;
            }
            assert!(round < 511);
        }
        let signed = b.publish_checkpoint_attestation(claim.name())?;
        let proof = b.checkpoint_attestation_proof(claim.name(), author, Default::default())?;
        let pending = crate::core::vault::PendingDevice::new("public synthetic receiver")?;
        let enrollment = a.enroll_device(&pending.request()?)?;
        let receiver = pending.complete(
            root.path().join("receiver"),
            "pw",
            &enrollment,
            Default::default(),
        )?;
        let approval = receiver.receive_checkpoint_attestation_proof(
            claim.name(),
            author,
            &proof,
            Default::default(),
        )?;
        assert_eq!(approval.signed_source(), signed);
        assert_eq!(
            receiver.checkpoint_attestation_proof(claim.name(), author, Default::default())?,
            proof
        );
        receiver.fsck(true)?;
        let inner = a.lock_inner()?;
        let data = serde_json::json!({
            "synthetic":"Every key and identity in this fixture is public synthetic test material.",
            "proof_wire":hex::encode(&proof),"manifest_name":claim.name().to_string(),"author":hex::encode(author.0),
            "vault_id":hex::encode(inner.vault_id.0),"genesis_device":hex::encode(inner.trust_anchor.genesis_device.0),
            "genesis_hash":hex::encode(inner.trust_anchor.genesis_hash),
            "synthetic_master_key":hex::encode(**inner.epoch_keys.get(&inner.genesis_key_epoch).unwrap()),
            "source_seq":signed.seq,"source_hash":hex::encode(signed.hash),
            "author_root":hex::encode(approval.author_root().root),"contribution_count":approval.author_root().contribution_count,
        });
        std::fs::write(
            destination,
            serde_json::to_vec_pretty(&data).map_err(|e| invalid(&e.to_string()))?,
        )?;
        Ok(())
    }

    #[test]
    fn approval_reader_budget_rejects_paged_values_before_reading_body_pages() -> Result<()> {
        let root = tempfile::tempdir()?;
        let mut store = MetadataStore::create(root.path().join("metadata.redb"))?;
        store.unlock(&[7; 32], false)?;
        let bytes = vec![8; 2 * 1024 * 1024];
        let tx = store.write()?;
        tx.put_sealed(Table::Settings, b"large-proof", &bytes)?;
        tx.commit()?;
        assert_eq!(
            store.read()?.get_sealed_bounded::<Vec<u8>>(
                Table::Settings,
                b"large-proof",
                bytes.len() + 16
            )?,
            Some(bytes)
        );
        let tx = store.write()?;
        tx.clear(Table::LocalValuePages)?;
        tx.commit()?;
        let read = store.read()?;
        let error = read
            .get_sealed_bounded::<Vec<u8>>(Table::Settings, b"large-proof", 64)
            .err()
            .ok_or_else(|| invalid("Oversized reader unexpectedly succeeded"))?;
        assert!(error.to_string().contains("reader budget"));
        assert!(
            read.get_sealed::<Vec<u8>>(Table::Settings, b"large-proof")
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn checkpoint_approval_process_exit_child() -> Result<()> {
        let Some(root) = std::env::var_os("CIPHERFS_CHECKPOINT_APPROVAL_EXIT_ROOT") else {
            return Ok(());
        };
        let root = std::path::PathBuf::from(root);
        let vault = Vault::open(root.join("receiver"), "pw")?;
        if std::env::var("CIPHERFS_CHECKPOINT_APPROVAL_EXIT_PHASE").as_deref()
            == Ok("after-authority-commit")
        {
            let originals: Vec<Vec<u8>> =
                serde_json::from_slice(&std::fs::read(root.join("authority.json"))?)
                    .map_err(|e| invalid(&e.to_string()))?;
            vault.receive_checkpoint_authority_proof(&originals, Default::default())?;
        } else {
            let name =
                ObjectName::parse_checked(&std::fs::read_to_string(root.join("manifest.name"))?)?;
            let author = DeviceId(crate::core::helpers::try_bytes_into(&std::fs::read(
                root.join("author.bin"),
            )?)?);
            vault.receive_checkpoint_attestation_proof(
                name,
                author,
                &std::fs::read(root.join("approval.proof"))?,
                Default::default(),
            )?;
        }
        Err(invalid("Approval child missed process-exit boundary"))
    }

    #[test]
    fn checkpoint_approval_process_exits_preserve_proof_and_permission_knowledge_atomically()
    -> Result<()> {
        for phase in ["after-approval-commit", "after-authority-commit"] {
            let root = tempfile::tempdir()?;
            let (a, b) = super::super::attestation::tests::pair(root.path())?;
            let (publication, claim) = super::super::attestation::tests::prepare(&a)?;
            let author = b.device_id()?;
            b.start_checkpoint_attestation(claim.name(), claim.bytes())?;
            for round in 0..512 {
                if b.checkpoint_attestation_step(claim.name(), &mut |name| {
                    Ok(Some(a.prepared_checkpoint_data(publication, *name)?))
                })?
                .verified
                {
                    break;
                }
                assert!(round < 511);
            }
            let signed = b.publish_checkpoint_attestation(claim.name())?;
            let proof = b.checkpoint_attestation_proof(claim.name(), author, Default::default())?;
            let pending = crate::core::vault::PendingDevice::new("sparse receiver")?;
            let enrollment = a.enroll_device(&pending.request()?)?;
            let c = pending.complete(
                root.path().join("receiver"),
                "pw",
                &enrollment,
                Default::default(),
            )?;
            let before = c.local_frontier()?;
            let mut missing_graph: local_pb::CheckpointAttestationProof =
                crate::core::wire::decode_message(&proof)?;
            missing_graph.authority_segments.clear();
            assert!(
                c.receive_checkpoint_attestation_proof(
                    claim.name(),
                    author,
                    &missing_graph.encode_to_vec(),
                    Default::default()
                )
                .is_err()
            );
            assert!(c.checkpoint_approval(claim.name(), author)?.is_none());
            if phase == "after-authority-commit" {
                c.receive_checkpoint_attestation_proof(
                    claim.name(),
                    author,
                    &proof,
                    Default::default(),
                )?;
                let mut expanded: local_pb::CheckpointAttestationProof =
                    crate::core::wire::decode_message(&proof)?;
                expanded.authority_segments = c.checkpoint_authority_proof()?;
                assert_eq!(
                    c.receive_checkpoint_attestation_proof(
                        claim.name(),
                        author,
                        &expanded.encode_to_vec(),
                        Default::default()
                    )?
                    .signed_source(),
                    signed
                );
                assert_eq!(
                    c.checkpoint_attestation_proof(claim.name(), author, Default::default())?,
                    proof
                );
                a.revoke_device(author)?;
                std::fs::write(
                    root.path().join("authority.json"),
                    serde_json::to_vec(&a.checkpoint_authority_proof()?)
                        .map_err(|e| invalid(&e.to_string()))?,
                )?;
            }
            std::fs::write(root.path().join("manifest.name"), claim.name().to_string())?;
            std::fs::write(root.path().join("author.bin"), author.0)?;
            std::fs::write(root.path().join("approval.proof"), &proof)?;
            c.close()?;
            let output=std::process::Command::new(std::env::current_exe()?)
                .args(["--exact","core::vault::checkpoint_publication::approval::tests::checkpoint_approval_process_exit_child","--nocapture"])
                .env("CIPHERFS_CHECKPOINT_APPROVAL_EXIT_ROOT",root.path())
                .env("CIPHERFS_CHECKPOINT_APPROVAL_EXIT_PHASE",phase).output()?;
            assert_eq!(
                output.status.code(),
                Some(71),
                "{phase}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            let c = Vault::open(root.path().join("receiver"), "pw")?;
            assert_eq!(c.local_frontier()?, before);
            if phase == "after-approval-commit" {
                assert_eq!(
                    c.checkpoint_approval(claim.name(), author)?
                        .unwrap()
                        .signed_source(),
                    signed
                );
                assert_eq!(
                    c.receive_checkpoint_attestation_proof(
                        claim.name(),
                        author,
                        &proof,
                        Default::default()
                    )?
                    .signed_source(),
                    signed
                );
                assert_eq!(
                    c.checkpoint_attestation_proof(claim.name(), author, Default::default())?,
                    proof
                );
            } else {
                assert!(c.checkpoint_approval(claim.name(), author)?.is_none());
                assert!(
                    c.receive_checkpoint_attestation_proof(
                        claim.name(),
                        author,
                        &proof,
                        Default::default()
                    )
                    .is_err()
                );
            }
            c.fsck(true)?;
        }
        Ok(())
    }
}
