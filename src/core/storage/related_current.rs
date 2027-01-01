//! Source-fenced, bounded protection from a historical target's current entry.
use super::local_value_pages::{self as pages, ByteBudget, OpenSource};
use super::metadata_store::{Table, TxRead};
use crate::core::index::{FileId, VersionId};
use crate::core::wire::metadata_generated as pb;
use crate::core::{Error, Result};

pub(super) const RELATED_FRESH: i32 = pb::LocalRelatedCurrentPhase::Fresh as i32;
pub(super) const RELATED_VALIDATING: i32 =
    pb::LocalRelatedCurrentPhase::ValidationInProgress as i32;

pub(super) fn fresh() -> pb::LocalRelatedCurrent {
    pb::LocalRelatedCurrent {
        phase: RELATED_FRESH,
        ..Default::default()
    }
}

fn error(message: &str) -> Error {
    Error::Corrupted(message.into())
}

pub(super) enum Progress {
    Pending,
    Changed,
    Ready(bool),
}

pub(super) fn validate(value: &pb::LocalRelatedCurrent) -> Result<()> {
    if value.phase == pb::LocalRelatedCurrentPhase::Fresh as i32 {
        return if value == &fresh() {
            Ok(())
        } else {
            Err(error("Invalid fresh related current scan"))
        };
    }
    if !matches!(
        pb::LocalRelatedCurrentPhase::try_from(value.phase),
        Ok(pb::LocalRelatedCurrentPhase::Absent
            | pb::LocalRelatedCurrentPhase::ValidationInProgress
            | pb::LocalRelatedCurrentPhase::FullyValidated)
    ) || value.file_id.len() != 16
        || value.target_id.len() != 32
        || (value.phase != pb::LocalRelatedCurrentPhase::FullyValidated as i32 && value.protected)
    {
        return Err(error("Invalid related current scan"));
    }
    if value.phase == pb::LocalRelatedCurrentPhase::Absent as i32 {
        if !value.source_fingerprint.is_empty()
            || value.discovery.is_some()
            || value.input_bytes.is_some()
            || value.input_version.is_some()
            || value.input_scan.is_some()
            || !value.selected_identity.is_empty()
        {
            return Err(error("Absent related current has original progress"));
        }
        return Ok(());
    }
    if value.source_fingerprint.len() != 32 || !matches!(value.selected_identity.len(), 0 | 32) {
        return Err(error("Invalid related source identity"));
    }
    let discovery = value
        .discovery
        .as_ref()
        .ok_or_else(|| error("Missing related identity discovery"))?;
    let raw = value
        .input_bytes
        .as_ref()
        .ok_or_else(|| error("Missing related byte cursor"))?;
    let input = value
        .input_version
        .as_ref()
        .ok_or_else(|| error("Missing related original cursor"))?;
    let references = value
        .input_scan
        .as_ref()
        .ok_or_else(|| error("Missing related reference cursor"))?;
    super::original_input_scan::validate(discovery)?;
    super::original_input_scan::validate(input)?;
    pages::validate_scan(raw)?;
    if discovery.current.is_some()
        || [
            discovery.source_fingerprint.as_slice(),
            raw.source_fingerprint.as_slice(),
            input.source_fingerprint.as_slice(),
        ]
        .iter()
        .any(|f| !f.is_empty() && *f != value.source_fingerprint)
        || (!value.selected_identity.is_empty()
            && (discovery.phase != pb::LocalVersionScanPhase::Complete as i32
                || discovery.claimed_identity != value.selected_identity))
        || (input.phase != pb::LocalVersionScanPhase::Fresh as i32
            && value.selected_identity.len() != 32)
        || (input
            .current
            .as_ref()
            .is_some_and(|c| c.watched_identity != value.target_id))
        || ((!raw.complete || input.phase != pb::LocalVersionScanPhase::Complete as i32)
            && (references.complete
                || references.parent_ordinal != 0
                || references.unit_ordinal != 0
                || references.original.is_some()))
    {
        return Err(error("Related original cursors disagree"));
    }
    if let Some(original) = &references.original {
        super::original_references::validate(original)?;
    }
    if value.phase == pb::LocalRelatedCurrentPhase::FullyValidated as i32 {
        let current = input
            .current
            .as_ref()
            .ok_or_else(|| error("Missing related current metadata"))?;
        if !raw.complete
            || input.phase != pb::LocalVersionScanPhase::Complete as i32
            || !references.complete
            || value.selected_identity.len() != 32
            || value.protected
                != (value.selected_identity == value.target_id || current.watched_head)
        {
            return Err(error("Related protection precedes full validation"));
        }
    }
    Ok(())
}

fn initial(file: &FileId, target: &VersionId, fence: Option<[u8; 32]>) -> pb::LocalRelatedCurrent {
    let mut value = pb::LocalRelatedCurrent {
        phase: pb::LocalRelatedCurrentPhase::Absent as i32,
        file_id: file.0.to_vec(),
        target_id: target.0.to_vec(),
        ..Default::default()
    };
    if let Some(fence) = fence {
        value.phase = pb::LocalRelatedCurrentPhase::ValidationInProgress as i32;
        value.source_fingerprint = fence.to_vec();
        value.discovery = Some(super::original_input_scan::fresh());
        value.input_bytes = Some(Default::default());
        value.input_version = Some(super::original_input_scan::fresh());
        value.input_scan = Some(Default::default());
    }
    value
}

#[allow(clippy::too_many_arguments)]
pub(super) fn advance(
    tx: &impl TxRead,
    file: &FileId,
    target: &VersionId,
    value: &mut pb::LocalRelatedCurrent,
    remaining: &mut usize,
    bytes: &mut ByteBudget,
) -> Result<Progress> {
    validate(value)?;
    if value.phase != pb::LocalRelatedCurrentPhase::Fresh as i32
        && (value.file_id != file.0 || value.target_id != target.0)
    {
        return Err(error("Related target changed"));
    }
    let (fence, mut reader) = match pages::open_optional(tx, Table::Entries, &file.0, bytes)? {
        OpenSource::Yield => return Ok(Progress::Pending),
        OpenSource::Missing => (None, None),
        OpenSource::Present(reader) => (Some(*reader.fingerprint()), Some(reader)),
    };
    let mut next = if value.phase == pb::LocalRelatedCurrentPhase::Fresh as i32 {
        initial(file, target, fence)
    } else {
        value.clone()
    };
    if value.phase != pb::LocalRelatedCurrentPhase::Fresh as i32
        && value.source_fingerprint.as_slice() != fence.as_ref().map_or(&[][..], |f| f.as_slice())
    {
        *value = initial(file, target, fence);
        return Ok(Progress::Changed);
    }
    if next.phase == pb::LocalRelatedCurrentPhase::Absent as i32 {
        *value = next;
        return Ok(Progress::Ready(false));
    }
    let reader = reader
        .as_mut()
        .ok_or_else(|| error("Missing related original reader"))?;
    if next.selected_identity.is_empty() {
        let discovery = next
            .discovery
            .as_mut()
            .ok_or_else(|| error("Missing related discovery"))?;
        let Some(selected) = super::original_input_scan::peek_current_identity(reader, discovery)?
        else {
            *value = next;
            return Ok(Progress::Pending);
        };
        next.selected_identity = selected.0.to_vec();
    }
    let selected = VersionId(crate::core::helpers::try_bytes_into(
        &next.selected_identity,
    )?);
    let raw = next
        .input_bytes
        .as_mut()
        .ok_or_else(|| error("Missing related bytes"))?;
    let input = next
        .input_version
        .as_mut()
        .ok_or_else(|| error("Missing related original"))?;
    if !super::original_input_scan::advance_watched_reader(reader, &selected, target, raw, input)? {
        validate(&next)?;
        *value = next;
        return Ok(Progress::Pending);
    }
    let row = super::entry_store::location(tx, &selected)?
        .ok_or_else(|| error("Related current has no location"))?;
    if !row.active || !row.current || row.file_id != file.0 {
        return Err(error("Related current location disagrees"));
    }
    let references = next
        .input_scan
        .as_mut()
        .ok_or_else(|| error("Missing related references"))?;
    if !super::original_references::advance_on_reader(
        tx, reader, &selected, input, &row, references, remaining,
    )? {
        validate(&next)?;
        *value = next;
        return Ok(Progress::Pending);
    }
    let view = super::original_view::validated(tx, &selected, &row, raw, input, references)?;
    if view.file != *file {
        return Err(error("Related current belongs to another file"));
    }
    let current = input
        .current
        .as_ref()
        .ok_or_else(|| error("Missing validated related heads"))?;
    next.protected = selected == *target || current.watched_head;
    next.phase = pb::LocalRelatedCurrentPhase::FullyValidated as i32;
    validate(&next)?;
    let protected = next.protected;
    *value = next;
    Ok(Progress::Ready(protected))
}

#[cfg(test)]
#[cfg(feature = "work-metrics")]
mod tests;
