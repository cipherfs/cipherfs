//! Closed, lossless input normalization before any checkpoint materialization (`FORMAT.md §6.4`).

use super::*;
use crate::core::index::{
    BatchPart, IndexRecord, KeyEpoch, RecordCommit, SegmentCausality, SourceBase,
    membership::TrustAnchor,
};
use crate::core::wire::HashedBytes;

/// Exact source facts retained by an approved checkpoint (`Kind 3: SegmentDescriptors`).
pub struct CheckpointSourceDescriptor {
    reference: SegmentRef,
    header: Segment,
    past: Vec<SegmentRef>,
    authority: crate::core::index::SegmentAuthority,
    source_length_bytes: u64,
    record_count: u32,
    proof_source: Option<Vec<u8>>,
}

/// Complete original body and commit facts, checked against a source descriptor.
pub struct CheckpointOriginalRecord {
    source: SegmentRef,
    ordinal: u32,
    commit: RecordCommit,
    original: HashedBytes,
    original_hash: [u8; 32],
    record: IndexRecord,
    key_epoch: KeyEpoch,
    sealed_epoch_ms: u64,
    previous_hash: Option<[u8; 32]>,
    causality: SegmentCausality,
    batch: Option<BatchPart>,
}

fn canonical<M: Message + Default>(bytes: &[u8]) -> Result<M> {
    let value: M = crate::core::wire::decode_message(bytes)?;
    if value.encode_to_vec() != bytes {
        return Err(invalid("Noncanonical checkpoint normalized input"));
    }
    Ok(value)
}

fn batch_part(value: Option<&pb::BatchPart>, seq: u64) -> Result<Option<BatchPart>> {
    value
        .map(|batch| {
            if batch.count < 2
                || batch.part == 0
                || batch.part > batch.count
                || u64::from(batch.part) > seq
                || seq
                    .checked_add(u64::from(batch.count - batch.part))
                    .is_none()
            {
                return Err(invalid("Invalid checkpoint source atomic group"));
            }
            Ok(BatchPart {
                part: batch.part,
                of: batch.count,
            })
        })
        .transpose()
}

impl CheckpointSourceDescriptor {
    pub(in crate::core) fn decode(
        input: &Contribution,
        anchor: &TrustAnchor,
        keys: super::EpochIndexKey<'_>,
        admitted: impl Fn([u8; 32]) -> Result<crate::core::index::BaseCut>,
    ) -> Result<Self> {
        if input.key().len() != 40 {
            return Err(invalid("Invalid checkpoint segment descriptor key length"));
        }
        let device = DeviceId(crate::core::helpers::try_bytes_into(&input.key()[..32])?);
        let seq = u64::from_be_bytes(crate::core::helpers::try_bytes_into(&input.key()[32..40])?);
        let value = super::expand_segment_input(input.key(), input.value(), keys)?;
        let hash =
            values::digest_from_proto(required(value.hash.as_ref(), "checkpoint source hash")?)?;
        let reference = SegmentRef { device, seq, hash };
        let epoch = values::epoch_from_proto(required(
            value.key_epoch.as_ref(),
            "checkpoint source epoch",
        )?)?;
        let raw_context = value.context;
        let context: pb::SegmentContext = crate::core::wire::decode_message(&raw_context)?;
        let previous = context
            .previous_hash
            .as_ref()
            .map(values::digest_from_proto)
            .transpose()?;
        let base = SourceBase::from_proto(context.base_anchor.as_ref())?;
        let listed = context
            .author_list
            .iter()
            .map(values::segment_ref_from_proto)
            .collect::<Result<Vec<_>>>()?;
        let authority = match context.authority.as_ref() {
            Some(a) => crate::core::index::SegmentAuthority::from_proto(a)?,
            None => crate::core::index::SegmentAuthority::default(),
        };
        let batch = batch_part(context.batch.as_ref(), reference.seq)?;
        let proof_source = (!value.proof_source.is_empty()).then_some(value.proof_source);
        let header = Segment {
            format: value.format,
            vault_id: anchor.vault_id,
            device: reference.device,
            seq: reference.seq,
            prev: previous,
            epoch,
            time_ms: context.sealed_epoch_ms,
            causality: SegmentCausality {
                base,
                listed,
                authority,
                raw_context,
            },
            batch,
            records: vec![],
            record_bodies: vec![],
            record_commits: vec![],
        };
        let mut result = Self {
            reference,
            header,
            past: Vec::new(),
            authority: Default::default(),
            source_length_bytes: value.source_length_bytes,
            record_count: value.record_count,
            proof_source,
        };
        if reference.seq == 0
            || (reference.seq == 1) != previous.is_none()
            || input.commit_time_ms() != result.header.time_ms
            || !crate::core::wire::has_segment_decoder(result.header.format)
            || result.source_length_bytes
                < (crate::core::index::segment::SEGMENT_HEADER_BYTES
                    + 16
                    + crate::core::crypto::SIGNATURE_BYTES) as u64
            || result.source_length_bytes > crate::core::index::segment::MAX_SEGMENT_BYTES as u64
            || u64::from(result.record_count) > result.source_length_bytes
        {
            return Err(invalid(
                "Checkpoint source identity, time, format or length differs",
            ));
        }
        let cut = match base {
            SourceBase::Anchor(hash) if hash != anchor.genesis_hash => {
                if reference.device == anchor.genesis_device && reference.seq == 1 {
                    return Err(invalid("Checkpoint genesis cannot use an admitted anchor"));
                }
                admitted(hash)?
            }
            _ => {
                base.verify_position(anchor.vault_id, reference, anchor)?;
                Default::default()
            }
        };
        if matches!(base, SourceBase::Genesis)
            && (!result.header.causality.listed.is_empty() || result.record_count == 0)
        {
            return Err(invalid("Checkpoint genesis source has an invalid context"));
        }
        if let Some(bytes) = result.proof_source() {
            let header = crate::core::index::segment::verify_signature(bytes)?;
            if bytes.len() as u64 != result.source_length_bytes
                || crate::core::index::segment::segment_hash(bytes) != reference.hash
                || header.device != reference.device
                || header.seq != reference.seq
                || header.epoch != epoch
            {
                return Err(invalid(
                    "Checkpoint proof carrier differs from its descriptor",
                ));
            }
        }
        crate::core::index::causality::validate_frontier(&result.header.causality.listed)?;
        if result
            .header
            .causality
            .listed
            .iter()
            .any(|p| p.device == reference.device)
        {
            return Err(invalid("Checkpoint source lists its own author"));
        }
        let past = crate::core::index::causality::segment_past(&result.header, &cut)?;
        let signed = &result.header.causality.authority;
        let carries = signed.carries_authority_flag()?;
        signed.validate(reference.device, reference.seq, carries)?;
        let authority = signed.restore(reference.device, &cut.authority_tips)?;
        crate::core::index::authority::validate_frontier(&authority, &past)?;
        result.past = past;
        result.authority = authority;
        Ok(result)
    }

    /// Identity `(device, seq, hash)` of the described source segment.
    pub fn reference(&self) -> SegmentRef {
        self.reference
    }
    /// Complete wire byte length of the original signed segment container.
    pub fn source_length_bytes(&self) -> u64 {
        self.source_length_bytes
    }
    /// Wire format version of the original segment.
    pub fn format(&self) -> u32 {
        self.header.format
    }
    /// Hash of the immediately preceding segment by the same author, if `seq > 1`.
    pub fn previous_hash(&self) -> Option<[u8; 32]> {
        self.header.prev
    }
    /// Number of index records in the original segment.
    pub fn record_count(&self) -> u32 {
        self.record_count
    }
    pub(in crate::core) fn proof_source(&self) -> Option<&[u8]> {
        self.proof_source.as_deref()
    }
    /// Key epoch under which the original segment was sealed.
    pub fn key_epoch(&self) -> KeyEpoch {
        self.header.epoch
    }
    /// Signed causal context carried by the original segment.
    pub fn causality(&self) -> &SegmentCausality {
        &self.header.causality
    }
    /// Explicit foreign segment dependencies listed in the original segment context.
    pub fn dependencies(&self) -> &[SegmentRef] {
        &self.header.causality.listed
    }
    pub(in crate::core) fn complete_past(&self) -> &[SegmentRef] {
        &self.past
    }
    pub(in crate::core) fn complete_authority(&self) -> &crate::core::index::SegmentAuthority {
        &self.authority
    }
    /// Atomic batch membership of the original segment, if part of a multi-segment batch.
    pub fn batch(&self) -> Option<BatchPart> {
        self.header.batch
    }
    /// Signed sealing timestamp of the original segment in Unix epoch milliseconds.
    pub fn sealing_time_epoch_ms(&self) -> u64 {
        self.header.time_ms
    }

    /// Verify that this descriptor matches the exact facts of a decoded original `Segment`.
    pub fn check_original(
        &self,
        original: &Segment,
        hash: [u8; 32],
        length_bytes: u64,
    ) -> Result<()> {
        if self.reference
            != (SegmentRef {
                device: original.device,
                seq: original.seq,
                hash,
            })
            || self.source_length_bytes != length_bytes
            || self.proof_source.is_some() != super::carries_proof(original)
            || self.record_count as usize != original.records.len()
            || self.header.format != original.format
            || self.header.vault_id != original.vault_id
            || self.header.epoch != original.epoch
            || self.header.prev != original.prev
            || self.header.time_ms != original.time_ms
            || self.header.causality != original.causality
            || self.header.batch != original.batch
        {
            return Err(invalid(
                "Checkpoint source facts differ from their exact signed original",
            ));
        }
        Ok(())
    }

    /// Decode and validate one record contribution against this source descriptor.
    pub fn record(
        &self,
        kind: ContributionKind,
        input: &Contribution,
    ) -> Result<CheckpointOriginalRecord> {
        self.record_with_file(
            kind,
            input,
            crate::core::wire::VersionFile::Missing,
            &crate::core::index::manifest::NoPages,
        )
    }

    pub(in crate::core) fn record_with_file(
        &self,
        kind: ContributionKind,
        input: &Contribution,
        file: crate::core::wire::VersionFile<'_>,
        pages: &dyn crate::core::index::manifest::PageSource,
    ) -> Result<CheckpointOriginalRecord> {
        let value = self.authenticated_record_input(input)?;
        let (author, sequence, ordinal) = record_position(input.key())?;
        if author != self.reference.device
            || sequence != self.reference.seq
            || ordinal >= self.record_count
            || value.committed_epoch_ms > self.header.time_ms
            || value.committed_epoch_ms != input.commit_time_ms()
        {
            return Err(invalid("Checkpoint record position or commit time differs"));
        }
        let original = HashedBytes::new(value.body);
        let record = crate::core::wire::records::decode_record_with_file(
            &original,
            self.reference.device,
            file,
            pages,
        )?;
        validate_record_kind(&record, kind)?;
        Ok(CheckpointOriginalRecord {
            source: self.reference,
            ordinal,
            commit: RecordCommit {
                commit_time_ms: value.committed_epoch_ms,
            },
            original_hash: *blake3::hash(original.body()).as_bytes(),
            original,
            record,
            key_epoch: self.header.epoch,
            sealed_epoch_ms: self.header.time_ms,
            previous_hash: self.header.prev,
            causality: self.header.causality.clone(),
            batch: self.header.batch,
        })
    }

    pub(in crate::core) fn authenticated_record_input(
        &self,
        input: &Contribution,
    ) -> Result<pb::IndexRecord> {
        let value: pb::IndexRecord = canonical(input.value())?;
        if value.body.is_empty() || value.body.len() as u64 > self.source_length_bytes {
            return Err(invalid(
                "Checkpoint original record exceeds its source container",
            ));
        }
        Ok(value)
    }
}

impl CheckpointOriginalRecord {
    /// Join an authenticated record contribution with its segment's descriptor proto
    /// (without re-verifying the descriptor's base cut).
    pub(in crate::core) fn from_record_and_descriptor(
        kind: ContributionKind,
        input: &Contribution,
        descriptor: &pb::CheckpointSegmentInput,
        file: crate::core::wire::VersionFile<'_>,
        pages: &dyn crate::core::index::manifest::PageSource,
    ) -> Result<Self> {
        let value: pb::IndexRecord = canonical(input.value())?;
        let (author, sequence, ordinal) = record_position(input.key())?;
        if !descriptor.proof_source.is_empty()
            || (descriptor.format != 0 && ordinal >= descriptor.record_count)
        {
            return Err(invalid(
                "Checkpoint record descriptor is proof_source or ordinal exceeds record_count",
            ));
        }
        let hash = values::digest_from_proto(required(
            descriptor.hash.as_ref(),
            "checkpoint descriptor hash",
        )?)?;
        let key_epoch = values::epoch_from_proto(required(
            descriptor.key_epoch.as_ref(),
            "checkpoint descriptor epoch",
        )?)?;
        let raw_context = descriptor.context.clone();
        let context: pb::SegmentContext = crate::core::wire::decode_message(&raw_context)?;
        let previous_hash = context
            .previous_hash
            .as_ref()
            .map(values::digest_from_proto)
            .transpose()?;
        let base = SourceBase::from_proto(context.base_anchor.as_ref())?;
        let listed = context
            .author_list
            .iter()
            .map(values::segment_ref_from_proto)
            .collect::<Result<Vec<_>>>()?;
        let authority = match context.authority.as_ref() {
            Some(a) => crate::core::index::SegmentAuthority::from_proto(a)?,
            None => crate::core::index::SegmentAuthority::default(),
        };
        let batch = batch_part(context.batch.as_ref(), sequence)?;
        if value.body.is_empty() || value.committed_epoch_ms != input.commit_time_ms() {
            return Err(invalid(
                "Checkpoint record input body or commit time differs",
            ));
        }
        let original = HashedBytes::new(value.body);
        let record =
            crate::core::wire::records::decode_record_with_file(&original, author, file, pages)?;
        validate_record_kind(&record, kind)?;
        Ok(Self {
            source: SegmentRef {
                device: author,
                seq: sequence,
                hash,
            },
            ordinal,
            commit: RecordCommit {
                commit_time_ms: value.committed_epoch_ms,
            },
            original_hash: *blake3::hash(original.body()).as_bytes(),
            original,
            record,
            key_epoch,
            sealed_epoch_ms: context.sealed_epoch_ms,
            previous_hash,
            causality: SegmentCausality {
                base,
                listed,
                authority,
                raw_context,
            },
            batch,
        })
    }
}

pub(in crate::core) fn record_position(key: &[u8]) -> Result<(DeviceId, u64, u32)> {
    if key.len() != 44 {
        return Err(invalid("Checkpoint record key must be 44 bytes"));
    }
    let author = DeviceId(crate::core::helpers::try_bytes_into(&key[..32])?);
    let sequence = u64::from_be_bytes(crate::core::helpers::try_bytes_into(&key[32..40])?);
    let ordinal = u32::from_be_bytes(crate::core::helpers::try_bytes_into(&key[40..44])?);
    Ok((author, sequence, ordinal))
}

fn validate_record_kind(record: &IndexRecord, kind: ContributionKind) -> Result<()> {
    let ok = match (record, kind) {
        (IndexRecord::Version(_), ContributionKind::Entries)
        | (IndexRecord::PackLocator(_), ContributionKind::Locators)
        | (IndexRecord::SyncPosition(_), ContributionKind::Positions)
        | (
            IndexRecord::Retire { .. } | IndexRecord::CancelRetire { .. },
            ContributionKind::Retirements,
        ) => true,
        _ => false,
    };
    if !ok {
        return Err(invalid(
            "Checkpoint original record is in the wrong contribution kind",
        ));
    }
    Ok(())
}

impl CheckpointOriginalRecord {
    pub(in crate::core) fn batch(&self) -> Option<BatchPart> {
        self.batch
    }
    pub(in crate::core) fn key_epoch(&self) -> KeyEpoch {
        self.key_epoch
    }
    pub(in crate::core) fn sealed_epoch_ms(&self) -> u64 {
        self.sealed_epoch_ms
    }
    pub(in crate::core) fn dependencies(&self) -> &[SegmentRef] {
        &self.causality.listed
    }
    pub(in crate::core) fn previous_hash(&self) -> Option<[u8; 32]> {
        self.previous_hash
    }
    pub(in crate::core) fn source_causality(&self) -> &SegmentCausality {
        &self.causality
    }
    /// Source segment identity carrying this record.
    pub fn source(&self) -> SegmentRef {
        self.source
    }
    /// Zero-based record ordinal within the source segment.
    pub fn ordinal(&self) -> u32 {
        self.ordinal
    }
    /// Signed commit metadata of this record.
    pub fn commit(&self) -> RecordCommit {
        self.commit
    }
    /// Exact original encoded record body bytes.
    pub fn original(&self) -> &HashedBytes {
        &self.original
    }
    /// BLAKE3 digest of the original encoded record body bytes.
    pub fn original_hash(&self) -> [u8; 32] {
        self.original_hash
    }
    /// Decoded index record value.
    pub fn record(&self) -> &IndexRecord {
        &self.record
    }
}
