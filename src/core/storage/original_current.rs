//! Stream derived current-entry metadata without reconstructing its input.
use super::local_value_pages::SourceReader;
use super::metadata_store::TxRead;
use super::original_input_scan::Field;
use crate::core::index::VersionId;
use crate::core::wire::metadata_generated as pb;
use crate::core::{Error, Result};

const CURRENT_FILE: i32 = pb::LocalCurrentEntryKind::PathFile as i32;
const CURRENT_DIRECTORY: i32 = pb::LocalCurrentEntryKind::PathDirectory as i32;
const CURRENT_OBJECT: i32 = pb::LocalCurrentEntryKind::Object as i32;

fn error(message: &str) -> Error {
    Error::Corrupted(message.into())
}

pub(super) fn validate(value: &pb::LocalCurrentScan) -> Result<()> {
    if let Some(utf8) = &value.utf8 {
        super::original_semantics::validate_utf8(utf8)?;
    }
    if value
        .kind
        .is_some_and(|kind| !matches!(kind, CURRENT_FILE | CURRENT_DIRECTORY | CURRENT_OBJECT))
        || !matches!(value.last_head.len(), 0 | 32)
        || !matches!(value.watched_identity.len(), 0 | 32)
        || (value.watched_head && value.watched_identity.len() != 32)
        || (value.last_head.is_empty() != (value.head_count == 0))
        || value
            .materialized_path_value
            .as_ref()
            .is_some_and(|p| p.len() > crate::core::index::MAX_PATH_BYTES)
        || (value.complete
            && (!matches!(
                value.kind,
                Some(CURRENT_FILE | CURRENT_DIRECTORY | CURRENT_OBJECT)
            ) || !value.has_input
                || value.pending_head.is_some()
                || value.utf8.is_some()
                || value.materialized_path.is_some() != value.materialized_path_value.is_some()
                || (value.kind == Some(CURRENT_OBJECT)
                    && value
                        .materialized_path_value
                        .as_ref()
                        .is_some_and(|p| !p.is_empty()))))
    {
        return Err(error("Invalid current entry scan"));
    }
    for span in [&value.pending_head, &value.materialized_path]
        .into_iter()
        .flatten()
    {
        if span.offset_bytes.checked_add(span.length_bytes).is_none() {
            return Err(error("Current entry scan range overflow"));
        }
    }
    Ok(())
}

pub(super) fn observe(value: &mut pb::LocalCurrentScan, field: &Field) {
    match field.number {
        1 => value.kind = Some(field.scalar as i32),
        2 => value.has_input = true,
        3 => value.pending_head = Some(field.span.clone()),
        4 => {
            value.materialized_path = Some(field.span.clone());
            value.materialized_path_value = None;
            value.utf8 = Some(pb::LocalUtf8Scan {
                source: Some(field.span.clone()),
                ..Default::default()
            });
        }
        _ => {}
    }
}

pub(super) fn pending<T: TxRead>(
    reader: &mut SourceReader<'_, T>,
    value: &mut pb::LocalCurrentScan,
    id: &VersionId,
) -> Result<bool> {
    if let Some(span) = &value.pending_head {
        if span.length_bytes != 32 {
            return Err(error("Invalid current entry head length"));
        }
        let Some(head) = reader.read(span.offset_bytes, 32)? else {
            return Ok(false);
        };
        if head.as_slice() == id.0
            || (!value.last_head.is_empty() && value.last_head.as_slice() >= head.as_slice())
        {
            return Err(error("Invalid current entry head order or identity"));
        }
        value.last_head = head.to_vec();
        value.watched_head |= head.as_slice() == value.watched_identity.as_slice();
        value.head_count = value
            .head_count
            .checked_add(1)
            .ok_or_else(|| error("Current entry head count overflow"))?;
        value.pending_head = None;
    }
    if let Some(utf8) = &mut value.utf8 {
        if !super::original_semantics::advance_utf8(reader, utf8)? {
            return Ok(false);
        }
        value.utf8 = None;
    }
    Ok(true)
}

pub(super) fn finish<T: TxRead>(
    reader: &mut SourceReader<'_, T>,
    value: &mut pb::LocalCurrentScan,
    id: &VersionId,
) -> Result<bool> {
    if !pending(reader, value, id)? {
        return Ok(false);
    }
    if !matches!(
        value.kind,
        Some(CURRENT_FILE | CURRENT_DIRECTORY | CURRENT_OBJECT)
    ) || !value.has_input
    {
        return Err(error("Invalid current entry kind or missing input"));
    }
    if let Some(span) = &value.materialized_path {
        if value.materialized_path_value.is_none() {
            if span.length_bytes > crate::core::index::MAX_PATH_BYTES as u64 {
                return Err(error("Invalid current entry path length"));
            }
            let Some(bytes) = reader.read(span.offset_bytes, span.length_bytes as usize)? else {
                return Ok(false);
            };
            let path = String::from_utf8(bytes.to_vec())
                .map_err(|_| error("Invalid current entry path UTF-8"))?;
            if value.kind == Some(CURRENT_OBJECT) {
                if !path.is_empty() {
                    return Err(error("Object current entry has a path"));
                }
            } else {
                crate::core::index::validate_path(&path)?;
            }
            value.materialized_path_value = Some(path);
        }
    }
    value.complete = true;
    validate(value)?;
    Ok(true)
}

pub(super) fn require_kind(
    current: &pb::LocalCurrentScan,
    semantics: &pb::LocalVersionSemantics,
) -> Result<()> {
    validate(current)?;
    if !current.complete
        || semantics.namespace_kind
            != if current.kind == Some(CURRENT_OBJECT) {
                2
            } else {
                1
            }
        || (semantics.version_kind != super::original_semantics::KIND_TOMBSTONE
            && (semantics.version_kind == super::original_semantics::KIND_DIRECTORY)
                != (current.kind == Some(CURRENT_DIRECTORY)))
    {
        return Err(error("Current entry kind disagrees with original version"));
    }
    Ok(())
}
