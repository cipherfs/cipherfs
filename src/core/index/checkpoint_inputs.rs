//! Deterministic immutable source projections and complete per-author aggregates (`FORMAT.md §6.4`).

use super::checkpoint::{COMMITMENT_STATE_BYTES, Contribution, ContributionKind, LtHashState};
use super::checkpoint_manifest::AuthorRoot;
use super::{DeviceId, IndexRecord, Segment, SegmentRef, VaultId};
use crate::core::wire::{generated as pb, index as values, required};
use crate::core::{Error, Result};
use prost::Message;

mod normalize;
pub use normalize::{CheckpointOriginalRecord, CheckpointSourceDescriptor};

/// Closed author-scoped contribution kinds (`1..=5`); `ManifestPages (6)` is outside author commitments.
pub const CONTRIBUTION_KINDS: [ContributionKind; 5] = [
    ContributionKind::Entries,
    ContributionKind::Locators,
    ContributionKind::SegmentDescriptors,
    ContributionKind::Positions,
    ContributionKind::Retirements,
];

/// Maximum canonical complete author aggregate size (`~2.2 KiB`).
pub const AUTHOR_COMMITMENT_MAX_BYTES: usize = 4 * 1024;

fn invalid(message: &str) -> Error {
    Error::Corrupted(message.into())
}

/// Complete per-author commitment: five per-kind counts plus one 2,048-byte LtHash
/// summing all contributions of this author across kinds `1..=5`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthorCommitment {
    vault: VaultId,
    base: [u8; 32],
    author: DeviceId,
    kind_counts: [u64; 5],
    lthash: LtHashState,
}

impl AuthorCommitment {
    /// Create an empty per-author commitment bound to `vault`, `base`, and `author`.
    pub fn empty(vault: VaultId, base: [u8; 32], author: DeviceId) -> Result<Self> {
        Self::empty_in_domain(vault, base, base, author)
    }

    pub(in crate::core) fn empty_in_domain(
        vault: VaultId,
        base: [u8; 32],
        genesis_hash: [u8; 32],
        author: DeviceId,
    ) -> Result<Self> {
        if base == [0; 32] || genesis_hash == [0; 32] {
            return Err(invalid(
                "Checkpoint author base and genesis hash must be nonzero",
            ));
        }
        Ok(Self {
            vault,
            base,
            author,
            kind_counts: [0; 5],
            lthash: LtHashState::empty(vault, genesis_hash),
        })
    }

    #[cfg(test)]
    pub(in crate::core) fn advance_base(&mut self, base: [u8; 32]) -> Result<()> {
        if base == [0; 32] {
            return Err(invalid("Checkpoint author base must be nonzero"));
        }
        self.base = base;
        Ok(())
    }

    /// Add one author-scoped contribution to this author's counts and LtHash commitment.
    pub fn insert(&mut self, kind: ContributionKind, input: &Contribution) -> Result<()> {
        if !kind.is_author_scoped() {
            return Err(invalid("Manifest pages belong to no author"));
        }
        if input.key().get(..32) != Some(self.author.0.as_slice()) {
            return Err(invalid("Checkpoint input belongs to a different author"));
        }
        self.total_count()?
            .checked_add(1)
            .ok_or_else(|| invalid("Checkpoint author count overflow"))?;
        let index = kind as usize - 1;
        self.kind_counts[index] = self.kind_counts[index]
            .checked_add(1)
            .ok_or_else(|| invalid("Checkpoint author kind count overflow"))?;
        self.lthash.insert(kind, input);
        Ok(())
    }

    /// Remove one author-scoped contribution from this author's counts and LtHash commitment.
    pub fn remove(&mut self, kind: ContributionKind, input: &Contribution) -> Result<()> {
        if !kind.is_author_scoped() {
            return Err(invalid("Manifest pages belong to no author"));
        }
        if input.key().get(..32) != Some(self.author.0.as_slice()) {
            return Err(invalid("Checkpoint input belongs to a different author"));
        }
        let index = kind as usize - 1;
        self.kind_counts[index] = self.kind_counts[index]
            .checked_sub(1)
            .ok_or_else(|| invalid("Checkpoint author kind count underflow"))?;
        self.lthash.remove(kind, input);
        Ok(())
    }

    /// Number of contributions currently included for `kind` (`0` for non-author-scoped kinds).
    pub fn kind_count(&self, kind: ContributionKind) -> u64 {
        if kind.is_author_scoped() {
            self.kind_counts[kind as usize - 1]
        } else {
            0
        }
    }

    /// Raw 2,048-byte LtHash-2048-16 state for this author.
    pub fn lthash(&self) -> &[u8; COMMITMENT_STATE_BYTES] {
        self.lthash.state()
    }

    /// Total number of contributions across all five author-scoped kinds.
    pub fn total_count(&self) -> Result<u64> {
        self.kind_counts.iter().try_fold(0u64, |sum, &count| {
            sum.checked_add(count)
                .ok_or_else(|| invalid("Checkpoint author count overflow"))
        })
    }

    /// Encode this author commitment into its canonical protobuf bytes.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        let total = self.total_count()?;
        if total == 0 && self.lthash.state() != &[0; COMMITMENT_STATE_BYTES] {
            return Err(invalid(
                "Empty checkpoint author commitment has nonempty LtHash",
            ));
        }
        let bytes = pb::CheckpointAuthorCommitment {
            vault_id: self.vault.0.to_vec(),
            base_anchor: Some(values::digest_to_proto(&self.base)),
            author_device_id: values::device_to_bytes(self.author),
            kind_counts: CONTRIBUTION_KINDS
                .iter()
                .zip(self.kind_counts)
                .map(
                    |(&kind, contribution_count)| pb::CheckpointAuthorKindCount {
                        kind: kind as i32,
                        contribution_count,
                    },
                )
                .collect(),
            lthash: self.lthash.state().to_vec(),
        }
        .encode_to_vec();
        if bytes.len() > AUTHOR_COMMITMENT_MAX_BYTES {
            return Err(invalid("Checkpoint author aggregate exceeds its bound"));
        }
        Ok(bytes)
    }

    /// Decode and verify an author commitment from canonical protobuf bytes.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self> {
        Self::decode_in_domain(bytes, None)
    }

    pub(in crate::core) fn from_canonical_bytes_in_domain(
        bytes: &[u8],
        genesis_hash: [u8; 32],
    ) -> Result<Self> {
        Self::decode_in_domain(bytes, Some(genesis_hash))
    }

    fn decode_in_domain(bytes: &[u8], genesis_hash: Option<[u8; 32]>) -> Result<Self> {
        if bytes.len() > AUTHOR_COMMITMENT_MAX_BYTES {
            return Err(invalid("Checkpoint author aggregate exceeds its bound"));
        }
        let p: pb::CheckpointAuthorCommitment = crate::core::wire::decode_message(bytes)?;
        let vault = VaultId(crate::core::helpers::try_bytes_into(&p.vault_id)?);
        let base = values::digest_from_proto(required(
            p.base_anchor.as_ref(),
            "checkpoint author base anchor",
        )?)?;
        let author = values::device_from_bytes(&p.author_device_id)?;
        let domain = genesis_hash.unwrap_or(base);
        let mut result = Self::empty_in_domain(vault, base, domain, author)?;
        if p.kind_counts.len() != CONTRIBUTION_KINDS.len() {
            return Err(invalid("Checkpoint author omits a contribution kind"));
        }
        for (index, entry) in p.kind_counts.iter().enumerate() {
            if entry.kind != CONTRIBUTION_KINDS[index] as i32 {
                return Err(invalid(
                    "Checkpoint author kinds must have exact registry order",
                ));
            }
            result.kind_counts[index] = entry.contribution_count;
        }
        let state = crate::core::helpers::try_bytes_into::<COMMITMENT_STATE_BYTES>(&p.lthash)?;
        if result.total_count()? == 0 && state != [0; COMMITMENT_STATE_BYTES] {
            return Err(invalid(
                "Empty checkpoint author commitment has nonempty LtHash",
            ));
        }
        result.lthash = LtHashState::from_state(vault, domain, state);
        if result.canonical_bytes()? != bytes {
            return Err(invalid("Noncanonical checkpoint author aggregate"));
        }
        Ok(result)
    }

    /// Derive the domain-separated [`AuthorRoot`] digest and total count for this commitment.
    pub fn author_root(&self) -> Result<AuthorRoot> {
        Ok(AuthorRoot {
            author: self.author,
            root: blake3::derive_key(
                crate::core::format::labels::CHECKPOINT_AUTHOR_ROOT,
                &self.canonical_bytes()?,
            ),
            contribution_count: self.total_count()?,
        })
    }
}

/// One classified immutable input.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClassifiedContribution {
    /// Contribution kind under which `contribution` is classified.
    pub kind: ContributionKind,
    /// Immutable contribution key, value bytes, and commit time.
    pub contribution: Contribution,
}

/// Single-source streaming projections for one verified original segment.
pub struct OriginalContributions<'a> {
    segment: &'a Segment,
    hash: [u8; 32],
    source_length_bytes: u64,
    original_source: Option<&'a [u8]>,
    emitted_source: bool,
    ordinal: usize,
    failed: bool,
}

impl<'a> OriginalContributions<'a> {
    pub(in crate::core) fn new(
        segment: &'a Segment,
        hash: [u8; 32],
        source_length_bytes: u64,
    ) -> Self {
        Self {
            segment,
            hash,
            source_length_bytes,
            original_source: None,
            emitted_source: false,
            ordinal: 0,
            failed: false,
        }
    }

    pub(in crate::core) fn with_original_source(mut self, bytes: &'a [u8]) -> Self {
        self.original_source = Some(bytes);
        self
    }

    /// Serialize the current projection position into a bounded local cursor.
    pub fn save_cursor(&self) -> Result<Vec<u8>> {
        if self.failed {
            return Err(invalid("Failed projection cannot save a cursor"));
        }
        Ok(
            crate::core::wire::metadata_generated::LocalCheckpointProjectionCursor {
                source: values::segment_ref_to_proto(&self.reference()).encode_to_vec(),
                emitted_source: self.emitted_source,
                ordinal: self.ordinal as u32,
                sub_index: 0,
            }
            .encode_to_vec(),
        )
    }

    pub(in crate::core) fn resume(
        segment: &'a Segment,
        hash: [u8; 32],
        source_length_bytes: u64,
        bytes: &[u8],
    ) -> Result<Self> {
        if bytes.len() > 256 {
            return Err(invalid("Projection cursor exceeds its bound"));
        }
        let p: crate::core::wire::metadata_generated::LocalCheckpointProjectionCursor =
            crate::core::wire::decode_message(bytes)?;
        let mut result = Self::new(segment, hash, source_length_bytes);
        if p.source != values::segment_ref_to_proto(&result.reference()).encode_to_vec()
            || p.ordinal as usize > segment.records.len()
            || p.sub_index != 0
            || (!p.emitted_source && p.ordinal != 0)
        {
            return Err(invalid("Projection cursor source or position differs"));
        }
        result.emitted_source = p.emitted_source;
        result.ordinal = p.ordinal as usize;
        if result.save_cursor()? != bytes {
            return Err(invalid("Noncanonical projection cursor"));
        }
        Ok(result)
    }

    fn reference(&self) -> SegmentRef {
        SegmentRef {
            device: self.segment.device,
            seq: self.segment.seq,
            hash: self.hash,
        }
    }

    fn source_position(&self) -> Vec<u8> {
        let mut key = Vec::with_capacity(44);
        key.extend_from_slice(&self.segment.device.0);
        key.extend_from_slice(&self.segment.seq.to_be_bytes());
        key.extend_from_slice(&(self.ordinal as u32).to_be_bytes());
        key
    }

    fn classify(
        kind: ContributionKind,
        key: Vec<u8>,
        value: Vec<u8>,
        time: u64,
    ) -> Result<ClassifiedContribution> {
        Ok(ClassifiedContribution {
            kind,
            contribution: Contribution::new(key, value, time)?,
        })
    }

    fn original_record(&self, kind: ContributionKind) -> Result<ClassifiedContribution> {
        Self::classify(
            kind,
            self.source_position(),
            Contribution::original_record_input(self.segment, self.ordinal as u32)?,
            self.segment.record_commit(self.ordinal)?.commit_time_ms,
        )
    }

    fn source(&self) -> Result<ClassifiedContribution> {
        let s = self.segment;
        if self.source_length_bytes
            < (super::segment::SEGMENT_HEADER_BYTES + 16 + crate::core::crypto::SIGNATURE_BYTES)
                as u64
            || self.source_length_bytes > super::segment::MAX_SEGMENT_BYTES as u64
        {
            return Err(invalid("Checkpoint original container length is invalid"));
        }
        let value = if carries_proof(s) {
            let bytes = self
                .original_source
                .ok_or_else(|| invalid("Checkpoint proof carrier is unavailable"))?;
            if bytes.len() as u64 != self.source_length_bytes
                || super::segment::segment_hash(bytes) != self.hash
            {
                return Err(invalid("Checkpoint proof carrier differs from its source"));
            }
            pb::CheckpointSegmentInput {
                proof_source: bytes.to_vec(),
                ..Default::default()
            }
        } else {
            segment_input(
                s,
                self.hash,
                s.records.len() as u32,
                self.source_length_bytes,
            )?
        };
        Self::classify(
            ContributionKind::SegmentDescriptors,
            [s.device.0.as_slice(), &s.seq.to_be_bytes()].concat(),
            value.encode_to_vec(),
            s.time_ms,
        )
    }

    fn advance(&mut self) {
        self.ordinal += 1;
    }

    fn next_input(&mut self) -> Result<Option<ClassifiedContribution>> {
        if !self.emitted_source {
            self.emitted_source = true;
            return self.source().map(Some);
        }
        while let Some(record) = self.segment.records.get(self.ordinal) {
            let result = match record {
                IndexRecord::Version(_) => ClassifiedContribution {
                    kind: ContributionKind::Entries,
                    contribution: Contribution::from_verified_version(
                        self.segment,
                        self.ordinal as u32,
                    )?,
                },
                IndexRecord::PackLocator(_) => self.original_record(ContributionKind::Locators)?,
                IndexRecord::SyncPosition(_) => {
                    self.original_record(ContributionKind::Positions)?
                }
                IndexRecord::Retire { .. } | IndexRecord::CancelRetire { .. } => {
                    self.original_record(ContributionKind::Retirements)?
                }
                // Authority records (tags 16..=79) live in authority_archive_pages;
                // manifest pages (tags 3..=4) live in kind 6 keyed by digest;
                // proof records (tags 112..=116) travel inside kind 3's proof_source.
                _ if super::membership::is_membership_input(record)
                    || matches!(
                        record,
                        IndexRecord::Manifest(_)
                            | IndexRecord::CheckpointAttestation(_)
                            | IndexRecord::AnchorCandidate(_)
                            | IndexRecord::AnchorVoteV1(_)
                            | IndexRecord::ReclamationPlan(_)
                            | IndexRecord::ReclamationCompleted(_)
                    ) =>
                {
                    self.advance();
                    continue;
                }
                _ => {
                    return Err(invalid(
                        "Checkpoint projection encountered unsupported record kind",
                    ));
                }
            };
            self.advance();
            return Ok(Some(result));
        }
        Ok(None)
    }
}

impl Iterator for OriginalContributions<'_> {
    type Item = Result<ClassifiedContribution>;
    fn next(&mut self) -> Option<Self::Item> {
        if self.failed {
            return None;
        }
        match self.next_input() {
            Ok(Some(value)) => Some(Ok(value)),
            Ok(None) => None,
            Err(error) => {
                self.failed = true;
                Some(Err(error))
            }
        }
    }
}

impl std::iter::FusedIterator for OriginalContributions<'_> {}

fn segment_input(
    s: &Segment,
    hash: [u8; 32],
    record_count: u32,
    source_length_bytes: u64,
) -> Result<pb::CheckpointSegmentInput> {
    Ok(pb::CheckpointSegmentInput {
        hash: Some(values::digest_to_proto(&hash)),
        key_epoch: Some(values::epoch_to_proto(s.epoch)),
        format: s.format,
        context: s.context_bytes()?,
        record_count,
        source_length_bytes,
        proof_source: Vec::new(),
    })
}

/// Whether this is a proof record (`tags 112..=116`).
pub(in crate::core) fn is_proof_record(record: &IndexRecord) -> bool {
    matches!(
        record,
        IndexRecord::CheckpointAttestation(_)
            | IndexRecord::AnchorCandidate(_)
            | IndexRecord::AnchorVoteV1(_)
            | IndexRecord::ReclamationPlan(_)
            | IndexRecord::ReclamationCompleted(_)
    )
}

/// Whether the segment descriptor carries the complete signed segment (`tags 112..=116`).
pub(in crate::core) fn carries_proof(segment: &Segment) -> bool {
    segment.records.iter().any(is_proof_record)
}

/// Encoded length of the segment's descriptor contribution (kind 3).
pub(in crate::core) fn descriptor_contribution_encoded_len(
    segment: &Segment,
    source_length_bytes: u64,
) -> Result<usize> {
    let value_len = if carries_proof(segment) {
        let proof = usize::try_from(source_length_bytes)
            .map_err(|_| invalid("Checkpoint proof carrier length overflow"))?;
        // Field 16 (tag byte 0x82, 0x01 = 2 bytes) + length varint + proof bytes.
        2 + prost::length_delimiter_len(proof) + proof
    } else {
        segment_input(
            segment,
            [0; 32],
            segment.records.len() as u32,
            source_length_bytes,
        )?
        .encoded_len()
    };
    Ok(Contribution::encoded_len_for_lengths(40, value_len))
}

/// Index key of an epoch, when the reader holds it.
pub(in crate::core) type EpochIndexKey<'a> =
    &'a dyn Fn(super::KeyEpoch) -> Option<zeroize::Zeroizing<[u8; 32]>>;

/// Decode a canonical `CheckpointSegmentInput`. For proof carriers (`proof_source`
/// non-empty), verifies that all other fields are absent, opens the signed segment,
/// and returns an expanded `CheckpointSegmentInput` carrying both the derived fields
/// and `proof_source`.
pub(in crate::core) fn expand_segment_input(
    position: &[u8],
    value: &[u8],
    keys: EpochIndexKey<'_>,
) -> Result<pb::CheckpointSegmentInput> {
    let descriptor: pb::CheckpointSegmentInput = crate::core::wire::decode_message(value)?;
    if descriptor.encode_to_vec() != value {
        return Err(invalid("Noncanonical checkpoint segment descriptor"));
    }
    if descriptor.proof_source.is_empty() {
        return Ok(descriptor);
    }
    let shared = pb::CheckpointSegmentInput {
        proof_source: descriptor.proof_source.clone(),
        ..Default::default()
    };
    if value != shared.encode_to_vec() {
        return Err(invalid(
            "Checkpoint proof descriptor repeats fields derived from its signed segment",
        ));
    }
    let bytes = descriptor.proof_source;
    let header = super::segment::verify_signature(&bytes)?;
    let key = keys(header.epoch)
        .ok_or_else(|| Error::not_found("Checkpoint proof segment epoch key is unavailable"))?;
    let segment = super::segment::decode(&bytes, &key)?;
    if !carries_proof(&segment) {
        return Err(invalid(
            "Checkpoint descriptor carries a segment without proof records",
        ));
    }
    if position != [segment.device.0.as_slice(), &segment.seq.to_be_bytes()].concat() {
        return Err(invalid(
            "Checkpoint proof carrier names another position than its descriptor",
        ));
    }
    let hash = super::segment::segment_hash(&bytes);
    let length = bytes.len() as u64;
    let mut expanded = segment_input(&segment, hash, segment.records.len() as u32, length)?;
    expanded.proof_source = bytes;
    Ok(expanded)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checkpoint_author_root_advances_without_rehashing_genesis_domain() -> Result<()> {
        let author = crate::core::crypto::DeviceKey::from_seed(&[33; 32])?.device_id();
        let vault = VaultId([1; 16]);
        let genesis = [2; 32];
        let next = [3; 32];
        let input = Contribution::new([author.0.as_slice(), &[0; 12]].concat(), vec![5], 6)?;
        let mut aggregate = AuthorCommitment::empty(vault, genesis, author)?;
        aggregate.insert(ContributionKind::Entries, &input)?;
        let old_root = aggregate.author_root()?.root;
        let old_state = *aggregate.lthash();
        aggregate.advance_base(next)?;
        assert_ne!(aggregate.author_root()?.root, old_root);
        assert_eq!(aggregate.lthash(), &old_state);
        let wire = aggregate.canonical_bytes()?;
        let mut restored = AuthorCommitment::from_canonical_bytes_in_domain(&wire, genesis)?;
        restored.remove(ContributionKind::Entries, &input)?;
        assert_eq!(restored.lthash(), &[0; COMMITMENT_STATE_BYTES]);
        assert_eq!(restored.total_count()?, 0);

        let suffix = Contribution::new([author.0.as_slice(), &[7; 12]].concat(), vec![8], 9)?;
        restored.insert(ContributionKind::Entries, &suffix)?;
        let mut rebuilt = AuthorCommitment::empty_in_domain(vault, next, genesis, author)?;
        rebuilt.insert(ContributionKind::Entries, &suffix)?;
        assert_eq!(restored, rebuilt);
        assert_eq!(restored.author_root()?, rebuilt.author_root()?);
        Ok(())
    }
}
