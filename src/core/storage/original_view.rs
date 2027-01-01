//! Compact target view admitted only after exact original and reference closure.
use super::metadata_store::TxRead;
use crate::core::index::{DeviceId, FileId, VersionId};
use crate::core::wire::metadata_generated as pb;
use crate::core::{Error, Result};

pub(super) struct View {
    pub(super) file: FileId,
    pub(super) content_unit_count: Option<u64>,
}

pub(super) fn validated(
    tx: &impl TxRead,
    id: &VersionId,
    row: &pb::LocalVersionLocation,
    raw: &pb::LocalValueScan,
    source: &pb::LocalVersionScan,
    references: &pb::LocalReferenceScan,
) -> Result<View> {
    if !row.active || row.current != source.current.is_some() {
        return Err(Error::Corrupted("Invalid selected active input".into()));
    }
    let view = validate_body(id, &row.file_id, raw, source, references)?;
    require_position(tx, id, &view.file, source)?;
    if row.shared_release_next_ordinal.is_some() && tx.retired(id)?.is_none() {
        return Err(Error::Corrupted(
            "Pending suffix has no retired view".into(),
        ));
    }
    Ok(view)
}

/// Original body/reference closure is independent of which accepted carrier
/// supplies replay provenance. Both carriers must authenticate this VersionId.
pub(super) fn validate_body(
    id: &VersionId,
    file_id: &[u8],
    raw: &pb::LocalValueScan,
    source: &pb::LocalVersionScan,
    references: &pb::LocalReferenceScan,
) -> Result<View> {
    super::local_value_pages::validate_scan(raw)?;
    super::original_input_scan::validate(source)?;
    if !raw.complete
        || source.phase != pb::LocalVersionScanPhase::Complete as i32
        || raw.source_fingerprint != source.source_fingerprint
    {
        return Err(Error::Corrupted(
            "Compact input precedes original authentication".into(),
        ));
    }
    super::original_input_scan::require_target(source, id)?;
    let semantics = source
        .semantics
        .as_ref()
        .ok_or_else(|| Error::Corrupted("Missing original semantics".into()))?;
    let iterator = references
        .original
        .as_ref()
        .ok_or_else(|| Error::Corrupted("Missing original reference closure".into()))?;
    super::original_references::validate(iterator)?;
    if !references.complete
        || iterator.phase != pb::LocalOriginalReferencesPhase::Complete as i32
        || references.parent_ordinal != semantics.parent_count
        || references.unit_ordinal != semantics.unit_count
        || iterator.plaintext_total_bytes != semantics.size_bytes
    {
        return Err(Error::Corrupted(
            "Compact input precedes complete original references".into(),
        ));
    }
    if file_id != semantics.file_identity {
        return Err(Error::Corrupted(
            "Version location identity mismatch".into(),
        ));
    }
    if let Some(current) = &source.current {
        super::original_current::require_kind(current, semantics)?;
    }
    let file = FileId(crate::core::helpers::try_bytes_into(
        &semantics.file_identity,
    )?);
    Ok(View {
        file,
        content_unit_count: (semantics.version_kind == pb::LocalVersionKind::Content as i32)
            .then_some(semantics.unit_count),
    })
}

pub(super) fn require_position(
    tx: &impl TxRead,
    id: &VersionId,
    file: &FileId,
    source: &pb::LocalVersionScan,
) -> Result<()> {
    if source.epoch_identity.len() != 32 {
        return Err(Error::Corrupted("Invalid original epoch identity".into()));
    }
    let author = DeviceId(crate::core::helpers::try_bytes_into(
        &source.author_identity,
    )?);
    super::source_index::require_version_position(
        tx,
        &author,
        source.sequence,
        source.ordinal,
        file,
        id,
    )
}
