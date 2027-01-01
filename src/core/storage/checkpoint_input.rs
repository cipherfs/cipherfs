//! Bounded immutable merged-source discovery and version authentication.
use super::checkpoint_merge::{self as originals, reader::Header};
use super::local_value_pages::{self as pages, ByteBudget, SourceReader};
use super::metadata_store::{StoredVersion, Table, TxRead, segment_key};
use super::{original_input_scan as version_scan, original_references};
use crate::core::index::{DeviceId, SegmentRef, VersionId};
use crate::core::wire::{WireValue, metadata_generated as pb};
use crate::core::{Error, Result};
use prost::Message;

pub(in crate::core) const MAX_BYTES: usize = 8192;

#[derive(Clone)]
pub(in crate::core) struct Progress(pub(in crate::core) pb::LocalCheckpointOriginalInput);

fn invalid() -> Error {
    Error::Corrupted("Checkpoint original source cursor differs".into())
}

impl WireValue for Progress {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        let p = &self.0;
        if p.source_position.len() != 44
            || p.source_position[32..40] == [0; 8]
            || p.source_hash.len() != 32
            || !(pb::LocalCheckpointOriginalInputPhase::FixedWrapperMetadata as i32
                ..=pb::LocalCheckpointOriginalInputPhase::Complete as i32)
                .contains(&p.phase)
            || (p.phase == pb::LocalCheckpointOriginalInputPhase::FixedWrapperMetadata as i32
                && (!p.key_epoch.is_empty()
                    || p.committed_epoch_ms != 0
                    || p.eligible
                    || p.original_record.is_some()
                    || p.record_kind != 0
                    || p.source.is_some()
                    || p.version.is_some()
                    || p.references.is_some()))
            || (p.phase > pb::LocalCheckpointOriginalInputPhase::FixedWrapperMetadata as i32
                && (p.key_epoch.len() != 32
                    || p.original_record.is_none()
                    || !crate::core::index::CORE_RECORD_KINDS.contains(&p.record_kind)
                        && !crate::core::index::EXTENSION_RECORD_KINDS.contains(&p.record_kind)
                    || p.source.is_none()
                    || (p.record_kind == 1) != p.version.is_some()))
        {
            return Err(invalid());
        }
        if let Some(source) = &p.source {
            pages::validate_scan(source)?;
            if source.source_fingerprint.len() != 32
                || (p.phase == pb::LocalCheckpointOriginalInputPhase::Complete as i32)
                    != source.complete
            {
                return Err(invalid());
            }
        }
        if let Some(record) = &p.original_record {
            if record.length_bytes == 0
                || record.length_bytes > crate::core::index::segment::MAX_SEGMENT_BYTES as u64
                || record
                    .offset_bytes
                    .checked_add(record.length_bytes)
                    .is_none_or(|end| end > originals::ORIGINAL_MAX_BYTES as u64)
            {
                return Err(invalid());
            }
        }
        if let Some(version) = &p.version {
            version_scan::validate(version)?;
            if version.phase < pb::LocalVersionScanPhase::SharedEnvelope as i32
                || version.current.is_some()
                || version.own_protected.is_some()
                || version.source_fingerprint
                    != p.source.as_ref().ok_or_else(invalid)?.source_fingerprint
                || version.epoch_identity != p.key_epoch
                || version.author_identity != p.source_position[..32]
                || version.sequence.to_be_bytes() != p.source_position[32..40]
                || version.ordinal.to_be_bytes() != p.source_position[40..]
                || version.time_epoch_ms != p.committed_epoch_ms
                || version.original_record != p.original_record
                || (p.phase == pb::LocalCheckpointOriginalInputPhase::Complete as i32
                    && version.phase != pb::LocalVersionScanPhase::Complete as i32)
            {
                return Err(invalid());
            }
        }
        if let Some(references) = &p.references {
            let version = p
                .version
                .as_ref()
                .filter(|_| p.phase == pb::LocalCheckpointOriginalInputPhase::Complete as i32)
                .ok_or_else(invalid)?;
            let semantics = version.semantics.as_ref().ok_or_else(invalid)?;
            if let Some(original) = &references.original {
                original_references::validate(original)?;
                if references.complete
                    != (original.phase == pb::LocalOriginalReferencesPhase::Complete as i32)
                {
                    return Err(invalid());
                }
            } else if references != &pb::LocalReferenceScan::default() {
                return Err(invalid());
            }
            if references.parent_ordinal > semantics.parent_count
                || references.unit_ordinal > semantics.unit_count
                || (references.unit_ordinal > 0
                    && references.parent_ordinal != semantics.parent_count)
            {
                return Err(invalid());
            }
        }
        let bytes = p.encode_to_vec();
        if bytes.len() > MAX_BYTES {
            return Err(invalid());
        }
        Ok(bytes)
    }

    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_BYTES {
            return Err(invalid());
        }
        let p = Self(crate::core::wire::decode_message(bytes)?);
        if p.encode_wire()? != bytes {
            return Err(invalid());
        }
        Ok(p)
    }
}

impl Progress {
    pub(in crate::core) fn source(&self) -> Result<SegmentRef> {
        self.encode_wire()?;
        Ok(SegmentRef {
            device: DeviceId(crate::core::helpers::try_bytes_into(
                &self.0.source_position[..32],
            )?),
            seq: u64::from_be_bytes(crate::core::helpers::try_bytes_into(
                &self.0.source_position[32..40],
            )?),
            hash: crate::core::helpers::try_bytes_into(&self.0.source_hash)?,
        })
    }

    pub(in crate::core) fn version_id(&self) -> Result<Option<VersionId>> {
        self.encode_wire()?;
        if self.0.phase != pb::LocalCheckpointOriginalInputPhase::Complete as i32 {
            return Err(invalid());
        }
        self.0
            .version
            .as_ref()
            .map(|v| crate::core::helpers::try_bytes_into(&v.claimed_identity).map(VersionId))
            .transpose()
    }

    pub(in crate::core) fn verify_loaded(
        &self,
        original: &originals::Original,
        pages: &dyn crate::core::index::manifest::PageSource,
    ) -> Result<()> {
        self.encode_wire()?;
        if self.0.phase != pb::LocalCheckpointOriginalInputPhase::Complete as i32
            || original.key() != self.0.source_position
            || original.source != self.source()?
            || self.0.key_epoch != original.epoch.0
            || original.time_ms != self.0.committed_epoch_ms
            || original.eligible != self.0.eligible
        {
            return Err(invalid());
        }
        let source = self.0.source.as_ref().ok_or_else(invalid)?;
        let hash = if source.page_count == 1 {
            crate::core::helpers::try_bytes_into(&source.pending_hash)?
        } else {
            *pages::scan_hash_mode(source, blake3::hazmat::Mode::Hash)?.as_bytes()
        };
        if original.encoded_hash() != hash {
            return Err(invalid());
        }
        if let Some(version) = &self.0.version {
            let semantics = version.semantics.as_ref().ok_or_else(invalid)?;
            let file = crate::core::index::FileId(crate::core::helpers::try_bytes_into(
                &semantics.file_identity,
            )?);
            let crate::core::index::IndexRecord::Version(record) =
                original.record(crate::core::wire::VersionFile::Local(file), pages)?
            else {
                return Err(invalid());
            };
            if version.claimed_identity != record.id.0 {
                return Err(invalid());
            }
            version_scan::require_decoded(
                version,
                &StoredVersion {
                    record,
                    epoch: original.epoch,
                    device: original.source.device,
                    seq: original.source.seq,
                    ordinal: original.ordinal,
                    time_ms: original.time_ms,
                    original_record_body: original.record_body.clone(),
                },
            )?;
        }
        Ok(())
    }
}

pub(in crate::core) fn fresh(key: &[u8], source: SegmentRef) -> Result<Progress> {
    if key.len() != 44 || key[..40] != segment_key(&source.device, source.seq) {
        return Err(invalid());
    }
    let p = Progress(pb::LocalCheckpointOriginalInput {
        phase: pb::LocalCheckpointOriginalInputPhase::FixedWrapperMetadata as i32,
        source_position: key.to_vec(),
        source_hash: source.hash.to_vec(),
        ..Default::default()
    });
    p.encode_wire()?;
    Ok(p)
}

pub(in crate::core) fn check_context(
    tx: &impl TxRead,
    p: &Progress,
    source: SegmentRef,
) -> Result<()> {
    if p.source()? != source {
        return Err(invalid());
    }
    let fence =
        p.0.source
            .as_ref()
            .map_or(&[][..], |s| s.source_fingerprint.as_slice());
    let mut budget = ByteBudget::default();
    if SourceReader::open_activation_scan(
        tx,
        Table::CheckpointMergedOriginals,
        &p.0.source_position,
        fence,
        &mut budget,
    )?
    .is_none()
    {
        return Err(invalid());
    }
    Ok(())
}

/// Only exact source bytes and version identity/semantics are closed here.
/// Authorization, reference effects and final projection keep their own proofs.
pub(in crate::core) fn advance(
    tx: &impl TxRead,
    p: &mut Progress,
    maximum_bytes: usize,
) -> Result<(usize, bool)> {
    p.encode_wire()?;
    if p.0.phase == pb::LocalCheckpointOriginalInputPhase::Complete as i32 {
        return Ok((0, false));
    }
    let maximum = maximum_bytes.min(4 * pages::LOCAL_VALUE_PAGE_BYTES);
    let mut budget = ByteBudget::limited(maximum);
    let mut next = p.clone();
    let fence = next
        .0
        .source
        .as_ref()
        .map_or(&[][..], |s| s.source_fingerprint.as_slice());
    let Some(mut reader) = SourceReader::open_activation_scan(
        tx,
        Table::CheckpointMergedOriginals,
        &next.0.source_position,
        fence,
        &mut budget,
    )?
    else {
        return Ok((0, false));
    };
    if next.0.phase == pb::LocalCheckpointOriginalInputPhase::FixedWrapperMetadata as i32 {
        let Some(header) = Header::read(&mut reader, &next.0.source_position)? else {
            drop(reader);
            return Ok((budget.used_from(maximum), false));
        };
        if header.source != next.source()? {
            return Err(invalid());
        }
        let Some((time_ms, eligible)) = header.metadata(&mut reader)? else {
            drop(reader);
            return Ok((budget.used_from(maximum), false));
        };
        let end = header.record.offset_bytes + header.record.length_bytes;
        let Some(kind) = version_scan::field(&mut reader, header.record.offset_bytes, end)? else {
            drop(reader);
            return Ok((budget.used_from(maximum), false));
        };
        if kind.wire != 2
            || !crate::core::index::CORE_RECORD_KINDS.contains(&kind.number)
                && !crate::core::index::EXTENSION_RECORD_KINDS.contains(&kind.number)
            || kind.next_bytes != end
        {
            return Err(invalid());
        }
        next.0.key_epoch = header.epoch.0.to_vec();
        next.0.committed_epoch_ms = time_ms;
        next.0.eligible = eligible;
        next.0.record_kind = kind.number;
        if kind.number == 1 {
            next.0.version = Some(version_scan::seed_merged(
                &reader,
                &next.0.source_position,
                &header.epoch.0,
                time_ms,
                &header.record,
            )?);
        }
        let mut raw = pb::LocalValueScan::default();
        reader.prepare_scan(&mut raw)?;
        next.0.source = Some(raw);
        next.0.original_record = Some(header.record);
        next.0.phase = pb::LocalCheckpointOriginalInputPhase::AuthenticationAndIdentity as i32;
    } else {
        let raw = next.0.source.as_mut().ok_or_else(invalid)?;
        let complete = if let Some(version) = &mut next.0.version {
            version_scan::advance_merged_reader(&mut reader, raw, version)?
        } else {
            reader.advance_raw(raw, |_, _| Ok(()))?
        };
        if complete {
            next.0.phase = pb::LocalCheckpointOriginalInputPhase::Complete as i32;
        }
    }
    next.encode_wire()?;
    let changed = next.encode_wire()? != p.encode_wire()?;
    drop(reader);
    let used = budget.used_from(maximum);
    *p = next;
    Ok((used, changed))
}
