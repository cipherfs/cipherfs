//! Selected and archival child originals, without whole source/parent/unit arrays.
use super::local_value_pages::{ByteBudget, SourceReader};
use super::metadata_store::{Table, TxRead};
use crate::core::index::{FileId, VersionId};
use crate::core::wire::metadata_generated as pb;
use crate::core::{Error, Result};

pub(super) const CHILD_FRESH: i32 = pb::LocalChildInputPhase::Fresh as i32;
pub(super) const CHILD_SELECTED: i32 = pb::LocalChildInputPhase::SelectedInput as i32;
pub(super) const CHILD_ARCHIVED: i32 = pb::LocalChildInputPhase::ArchivedInput as i32;
pub(super) const CHILD_COMPLETE: i32 = pb::LocalChildInputPhase::Complete as i32;

pub(super) fn fresh() -> pb::LocalChildInput {
    pb::LocalChildInput {
        phase: CHILD_FRESH,
        ..Default::default()
    }
}

fn error(message: &str) -> Error {
    Error::Corrupted(message.into())
}

pub(super) fn validate(value: &pb::LocalChildInput) -> Result<()> {
    if value.phase == CHILD_FRESH {
        return if value == &fresh() {
            Ok(())
        } else {
            Err(error("Invalid fresh child input"))
        };
    }
    if !(CHILD_SELECTED..=CHILD_COMPLETE).contains(&value.phase)
        || value.child_id.len() != 32
        || value.parent_id.len() != 32
        || value.location_fingerprint.len() != 32
    {
        return Err(error("Invalid child source identity"));
    }
    let raw = value
        .selected_bytes
        .as_ref()
        .ok_or_else(|| error("Missing selected child bytes"))?;
    let source = value
        .selected_version
        .as_ref()
        .ok_or_else(|| error("Missing selected child original"))?;
    super::local_value_pages::validate_scan(raw)?;
    super::original_input_scan::validate(source)?;
    if (value.phase >= CHILD_ARCHIVED
        && (!raw.complete || source.phase != super::original_input_scan::SCAN_COMPLETE))
        || value.archived_bytes.is_some() != value.archived_version.is_some()
        || (value.archived_full_input && !value.archived_metadata_complete)
    {
        return Err(error("Child source phases disagree"));
    }
    if let (Some(raw), Some(source)) = (&value.archived_bytes, &value.archived_version) {
        super::local_value_pages::validate_scan(raw)?;
        super::original_input_scan::validate(source)?;
        if source.current.is_some()
            || (!value.archived_full_input && source.phase > super::original_input_scan::SCAN_LOCAL)
            || (value.phase == CHILD_COMPLETE
                && (!raw.complete
                    || (value.archived_full_input
                        && source.phase != super::original_input_scan::SCAN_COMPLETE)
                    || !value.archived_metadata_complete))
        {
            return Err(error("Invalid archival child source phase"));
        }
    } else if value.archived_full_input || value.archived_metadata_complete {
        return Err(error("Missing child archival source"));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(super) fn advance(
    tx: &impl TxRead,
    child: &VersionId,
    parent: &VersionId,
    ordinal: u64,
    row: &pb::LocalVersionLocation,
    fence: &[u8; 32],
    value: &mut pb::LocalChildInput,
    references: &mut pb::LocalReferenceScan,
    remaining: &mut usize,
    budget: &mut ByteBudget,
) -> Result<bool> {
    validate(value)?;
    let mut next = value.clone();
    let mut next_references = references.clone();
    if next.phase == CHILD_FRESH {
        next = pb::LocalChildInput {
            phase: CHILD_SELECTED,
            child_id: child.0.to_vec(),
            parent_id: parent.0.to_vec(),
            parent_ordinal: ordinal,
            location_fingerprint: fence.to_vec(),
            selected_bytes: Some(Default::default()),
            selected_version: Some(super::original_input_scan::fresh()),
            archived_bytes: row.has_archived_input.then(Default::default),
            archived_version: row
                .has_archived_input
                .then(super::original_input_scan::fresh),
            ..Default::default()
        };
    }
    if next.child_id != child.0
        || next.parent_id != parent.0
        || next.parent_ordinal != ordinal
        || next.location_fingerprint != fence
        || next.archived_bytes.is_some() != row.has_archived_input
    {
        return Err(error("Child source or authored ordinal changed"));
    }
    let file = FileId(crate::core::helpers::try_bytes_into(&row.file_id)?);
    let (table, key) = super::entry_store::input_address(tx, child, row)?;
    let selected_raw = next
        .selected_bytes
        .as_mut()
        .ok_or_else(|| error("Missing child raw cursor"))?;
    let selected_source = next
        .selected_version
        .as_mut()
        .ok_or_else(|| error("Missing child source cursor"))?;
    let mut selected_complete = false;
    if let Some(mut reader) =
        SourceReader::open_scan(tx, table, &key, &selected_raw.source_fingerprint, budget)?
    {
        if super::original_input_scan::advance_selected_reader(
            &mut reader,
            (table, &key),
            child,
            selected_raw,
            selected_source,
        )? {
            if row.current != selected_source.current.is_some() {
                return Err(error("Selected child location disagrees"));
            }
            if super::original_references::advance_parent_watched(
                tx,
                &mut reader,
                child,
                selected_source,
                row,
                &mut next_references,
                remaining,
                ordinal,
            )? {
                super::original_view::validate_body(
                    child,
                    &row.file_id,
                    selected_raw,
                    selected_source,
                    &next_references,
                )?;
                let watched = next_references
                    .original
                    .as_ref()
                    .ok_or_else(|| error("Missing child parent witness"))?;
                if watched.watched_parent != parent.0 {
                    return Err(error("Child edge disagrees with original authored parent"));
                }
                selected_complete = true;
            }
        }
    }
    if !selected_complete {
        *value = next;
        *references = next_references;
        return Ok(false);
    }
    next.phase = CHILD_ARCHIVED;
    let complete = if row.has_archived_input {
        let key = super::entry_store::archived_key(&file, child);
        let raw = next
            .archived_bytes
            .as_mut()
            .ok_or_else(|| error("Missing archival byte cursor"))?;
        let source = next
            .archived_version
            .as_mut()
            .ok_or_else(|| error("Missing archival original cursor"))?;
        match SourceReader::open_scan(tx, Table::Versions, &key, &raw.source_fingerprint, budget)? {
            Some(mut reader) => {
                reader.prepare_scan(raw)?;
                if !next.archived_metadata_complete {
                    if super::original_input_scan::advance_input_metadata(&mut reader, source)? {
                        next.archived_metadata_complete = true;
                        next.archived_full_input = source
                            .original_record
                            .as_ref()
                            .is_some_and(|s| s.length_bytes != 0);
                    }
                }
                if next.archived_metadata_complete {
                    let ready = if next.archived_full_input {
                        let ready = super::original_input_scan::advance_selected_reader(
                            &mut reader,
                            (Table::Versions, &[]),
                            child,
                            raw,
                            source,
                        )?;
                        if ready {
                            super::original_view::validate_body(
                                child,
                                &row.file_id,
                                raw,
                                source,
                                &next_references,
                            )?;
                        }
                        ready
                    } else {
                        reader.advance_raw(raw, |_, _| Ok(()))?;
                        raw.complete
                    };
                    if ready {
                        super::original_view::require_position(tx, child, &file, source)?;
                    }
                    ready
                } else {
                    false
                }
            }
            _ => false,
        }
    } else {
        super::original_view::require_position(tx, child, &file, selected_source)?;
        true
    };
    if row.shared_release_next_ordinal.is_some() && tx.retired(child)?.is_none() {
        return Err(error("Child suffix has no retired view"));
    }
    if complete {
        next.phase = CHILD_COMPLETE;
    }
    validate(&next)?;
    *value = next;
    *references = next_references;
    Ok(complete)
}

#[cfg(test)]
#[cfg(feature = "work-metrics")]
mod tests;
