//! Stream original protobuf wire shape and final bounded semantic fields.
//! Parent/unit values remain in the authenticated source for reference cursors.
use super::local_value_pages::{LOCAL_VALUE_PAGE_BYTES, SourceReader};
use super::metadata_store::TxRead;
use super::original_input_scan::field;
use crate::core::wire::{WireValue, generated as shared, metadata_generated as pb};
use crate::core::{Error, Result};
use prost::Message;

pub(super) const SEM_FRESH: i32 = pb::LocalVersionSemanticsPhase::Fresh as i32;
pub(super) const SEM_TRAVERSAL: i32 = pb::LocalVersionSemanticsPhase::WireFieldTraversal as i32;
pub(super) const SEM_COMPLETE: i32 = pb::LocalVersionSemanticsPhase::Complete as i32;
pub(super) const KIND_MISSING: i32 = pb::LocalVersionKind::Missing as i32;
pub(super) const KIND_CONTENT: i32 = pb::LocalVersionKind::Content as i32;
pub(super) const KIND_TOMBSTONE: i32 = pb::LocalVersionKind::Tombstone as i32;
pub(super) const KIND_DIRECTORY: i32 = pb::LocalVersionKind::Directory as i32;

pub(super) fn fresh() -> pb::LocalVersionSemantics {
    pb::LocalVersionSemantics {
        phase: SEM_FRESH,
        version_kind: KIND_MISSING,
        ..Default::default()
    }
}

const VERSION: i32 = 1;
const CONTENT: i32 = 2;
const DIRECTORY: i32 = 3;
const UNIT: i32 = 5;
const DIGEST: i32 = 6;
const ATTRIBUTE: i32 = 7;
const EMPTY: i32 = 8;
// Matches `crate::core::wire::primitives` MAX_PROTOBUF_DEPTH (64 nested levels + root).
const FRAME_MAX_COUNT: usize = 65;
// Enough to frame the existing 4097-unit fixture before its first reference page.
const SEMANTIC_FIELD_BATCH_MAX_COUNT: usize = 131072;
const ATTRIBUTE_PROJECTION_MAX_BYTES: usize = 262_144;

fn error(message: &str) -> Error {
    Error::Corrupted(message.into())
}
fn empty_span() -> pb::LocalValueSpan {
    pb::LocalValueSpan::default()
}

pub(super) fn validate(value: &pb::LocalVersionSemantics) -> Result<()> {
    if value.phase == SEM_FRESH {
        if value != &fresh() {
            return Err(error("Invalid fresh semantic cursor"));
        }
        return Ok(());
    }
    if !(SEM_TRAVERSAL..=SEM_COMPLETE).contains(&value.phase)
        || !(KIND_MISSING..=KIND_DIRECTORY).contains(&value.version_kind)
        || value.frames.len() > FRAME_MAX_COUNT
        || value.frames.iter().any(|f| {
            !matches!(
                f.kind,
                VERSION | CONTENT | DIRECTORY | UNIT | DIGEST | ATTRIBUTE | EMPTY
            ) || f.offset_bytes > f.end_bytes
        })
        || value.attributes.iter().map(Vec::len).sum::<usize>() > ATTRIBUTE_PROJECTION_MAX_BYTES
        || value.content_projection.len() > ATTRIBUTE_PROJECTION_MAX_BYTES
        || value.path_value.len() > crate::core::index::MAX_PATH_BYTES
        || value.object_key_value.len() > crate::core::index::MAX_OBJECT_KEY_BYTES
        || !matches!(value.file_identity.len(), 0 | 16)
        || !matches!(value.subtree_identity.len(), 0 | 16)
        || !matches!(value.content_root_value.len(), 0 | 32)
        || value.content_branches > 1
        || value
            .content_type_value
            .as_ref()
            .is_some_and(|s| s.len() > 255)
        || value
            .attribute_key_value
            .as_ref()
            .is_some_and(|s| s.len() > 255)
        || value
            .attribute_value_bytes
            .as_ref()
            .is_some_and(|s| s.len() > crate::core::attributes::READER_MAX_ATTRIBUTES_BYTES)
        || (value.phase == SEM_COMPLETE
            && (!value.frames.is_empty()
                || value.utf8.is_some()
                || value.file_identity.len() != 16
                || !value.path_complete
                || !matches!(value.namespace_kind, 1 | 2)
                || value.object_key_value.is_empty()
                || (value.namespace_kind == 2
                    && (!value.path_value.is_empty() || value.version_kind == KIND_DIRECTORY))
                || !(KIND_CONTENT..=KIND_DIRECTORY).contains(&value.version_kind)))
    {
        return Err(error("Invalid original semantic cursor"));
    }
    for span in [
        &value.path,
        &value.object_key,
        &value.subtree,
        &value.content_root,
        &value.content_type,
        &value.attribute_key,
        &value.attribute_value,
    ]
    .into_iter()
    .flatten()
    {
        if span.offset_bytes.checked_add(span.length_bytes).is_none() {
            return Err(error("Semantic range overflow"));
        }
    }
    if let Some(utf8) = &value.utf8 {
        validate_utf8(utf8)?;
    }
    Ok(())
}

impl WireValue for pb::LocalVersionSemantics {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        validate(self)?;
        Ok(self.encode_to_vec())
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        let value = crate::core::wire::decode_message(bytes)?;
        validate(&value)?;
        Ok(value)
    }
}

pub(super) fn validate_utf8(value: &pb::LocalUtf8Scan) -> Result<()> {
    let source = value
        .source
        .as_ref()
        .ok_or_else(|| error("Missing original string range"))?;
    if source
        .offset_bytes
        .checked_add(source.length_bytes)
        .is_none()
        || value.processed_bytes > source.length_bytes
        || value.pending_input.len() > 3
        || value.pending_input.len() as u64 > value.processed_bytes
    {
        return Err(error("Invalid original UTF-8 cursor"));
    }
    Ok(())
}

pub(super) fn advance_utf8<T: TxRead>(
    reader: &mut SourceReader<'_, T>,
    value: &mut pb::LocalUtf8Scan,
) -> Result<bool> {
    validate_utf8(value)?;
    let source = value
        .source
        .as_ref()
        .ok_or_else(|| error("Missing string source"))?;
    while value.processed_bytes < source.length_bytes {
        let count = (source.length_bytes - value.processed_bytes).min(LOCAL_VALUE_PAGE_BYTES as u64)
            as usize;
        let Some(bytes) = reader.read(source.offset_bytes + value.processed_bytes, count)? else {
            return Ok(false);
        };
        let mut joined =
            zeroize::Zeroizing::new(Vec::with_capacity(value.pending_input.len() + bytes.len()));
        joined.extend_from_slice(&value.pending_input);
        joined.extend_from_slice(&bytes);
        match std::str::from_utf8(&joined) {
            Ok(_) => value.pending_input.clear(),
            Err(fault) if fault.error_len().is_none() => {
                let tail = &joined[fault.valid_up_to()..];
                if tail.len() > 3 {
                    return Err(error("Invalid incomplete UTF-8 scalar"));
                }
                value.pending_input = tail.to_vec();
            }
            Err(_) => return Err(error("Invalid UTF-8 in original known string")),
        }
        value.processed_bytes += count as u64;
    }
    if !value.pending_input.is_empty() {
        return Err(error("Truncated original UTF-8 scalar"));
    }
    Ok(true)
}

fn push(value: &mut pb::LocalVersionSemantics, kind: i32, start: u64, end: u64) -> Result<()> {
    if value.frames.len() == FRAME_MAX_COUNT {
        return Err(error("Original semantic recursion limit exceeded"));
    }
    value.frames.push(pb::LocalProtobufFrame {
        kind,
        offset_bytes: start,
        end_bytes: end,
    });
    Ok(())
}

fn shape(kind: i32, number: u32) -> Option<(u8, Option<i32>, bool)> {
    let scalar = Some((0, None, false));
    let bytes = Some((2, None, false));
    let text = Some((2, None, true));
    match (kind, number) {
        (VERSION, 3) => Some((2, Some(DIGEST), false)),
        (VERSION, 4) => text,
        (VERSION, 16) => Some((2, Some(CONTENT), false)),
        (VERSION, 17) => Some((2, Some(DIRECTORY), false)),
        (VERSION, 18) => Some((2, Some(EMPTY), false)),
        (VERSION, 19) => Some((2, Some(EMPTY), false)),
        (VERSION, 1) => scalar,
        (VERSION, 2) => bytes,
        (CONTENT, 1 | 2 | 6) => scalar,
        (CONTENT, 3) => bytes,
        (CONTENT, 4) => text,
        (CONTENT, 5) | (DIRECTORY, 1) => Some((2, Some(ATTRIBUTE), false)),
        (CONTENT, 16) => Some((2, Some(EMPTY), false)),
        (CONTENT, 17) => Some((2, Some(UNIT), false)),
        (CONTENT, 18) => Some((2, Some(DIGEST), false)),
        (DIGEST, 1) | (UNIT, 2) => scalar,
        (UNIT, 1) => Some((2, Some(DIGEST), false)),
        (DIGEST, 2) | (ATTRIBUTE, 2) => bytes,
        (ATTRIBUTE, 1) => text,
        _ => None,
    }
}

fn reset_variant(value: &mut pb::LocalVersionSemantics, kind: i32, key_offset: u64) -> Result<()> {
    if value.version_kind != KIND_MISSING {
        return Err(error("Multiple protobuf oneof branches in VersionBody"));
    }
    value.version_kind = kind;
    value.variant_start_bytes = key_offset;
    value.size_bytes = 0;
    value.unit_plaintext_total_bytes = 0;
    value.unit_plaintext_length_bytes = None;
    value.mtime_encoded = 0;
    value.executable = false;
    value.is_symlink = false;
    value.subtree = None;
    value.content_root = None;
    value.content_root_value.clear();
    value.content_branches = 0;
    value.content_type = None;
    value.unit_count = 0;
    value.attributes.clear();
    value.invalid_attributes = false;
    value.attribute_key = None;
    value.attribute_value = None;
    value.subtree_identity.clear();
    value.content_type_value = None;
    value.attribute_key_value = None;
    value.attribute_value_bytes = None;
    Ok(())
}

fn selected_attributes(
    value: &pb::LocalVersionSemantics,
) -> Result<Vec<crate::core::attributes::Attribute>> {
    value
        .attributes
        .iter()
        .map(|bytes| {
            let attribute = crate::core::wire::decode_message::<shared::Attribute>(bytes)?;
            Ok(crate::core::attributes::Attribute::new(
                attribute.key,
                attribute.value,
            ))
        })
        .collect()
}

fn finish_attribute<T: TxRead>(
    reader: &mut SourceReader<'_, T>,
    value: &mut pb::LocalVersionSemantics,
) -> Result<bool> {
    if value.invalid_attributes {
        return Ok(true);
    }
    let key = value.attribute_key.clone().unwrap_or_else(empty_span);
    let bytes = value.attribute_value.clone().unwrap_or_else(empty_span);
    if key.length_bytes > 255
        || bytes.length_bytes > crate::core::attributes::READER_MAX_ATTRIBUTES_BYTES as u64
    {
        value.invalid_attributes = true;
        value.attributes.clear();
        return Ok(true);
    }
    if value.attribute_key_value.is_none() {
        let Some(key) = reader.read(key.offset_bytes, key.length_bytes as usize)? else {
            return Ok(false);
        };
        value.attribute_key_value = Some(
            String::from_utf8(key.to_vec())
                .map_err(|_| error("Invalid selected attribute UTF-8"))?,
        );
    }
    if value.attribute_value_bytes.is_none() {
        let Some(bytes) = reader.read(bytes.offset_bytes, bytes.length_bytes as usize)? else {
            return Ok(false);
        };
        value.attribute_value_bytes = Some(bytes.to_vec());
    }
    let key = value
        .attribute_key_value
        .clone()
        .ok_or_else(|| error("Missing selected Attribute key"))?;
    let bytes = value
        .attribute_value_bytes
        .as_ref()
        .ok_or_else(|| error("Missing selected Attribute value"))?;
    let mut list = selected_attributes(value)?;
    list.push(crate::core::attributes::Attribute::new(
        key.clone(),
        bytes.to_vec(),
    ));
    if crate::core::attributes::validate_attributes(&list).is_err() {
        value.invalid_attributes = true;
        value.attributes.clear();
    } else {
        value.attributes.push(
            shared::Attribute {
                key,
                value: bytes.to_vec(),
            }
            .encode_to_vec(),
        );
    }
    Ok(true)
}

fn parse<T: TxRead>(
    reader: &mut SourceReader<'_, T>,
    value: &mut pb::LocalVersionSemantics,
) -> Result<bool> {
    let mut remaining = SEMANTIC_FIELD_BATCH_MAX_COUNT;
    loop {
        if let Some(utf8) = value.utf8.as_mut() {
            if !advance_utf8(reader, utf8)? {
                return Ok(false);
            }
            value.utf8 = None;
        }
        let Some(frame) = value.frames.last().cloned() else {
            return Ok(true);
        };
        if frame.end_bytes > reader.length_bytes() {
            return Err(error("Semantic frame exceeds original source"));
        }
        if frame.offset_bytes == frame.end_bytes {
            if frame.kind == ATTRIBUTE {
                if !finish_attribute(reader, value)? {
                    return Ok(false);
                }
                value.attribute_key_value = None;
                value.attribute_value_bytes = None;
                value.attribute_key = None;
                value.attribute_value = None;
            }
            if frame.kind == UNIT {
                let length = value
                    .unit_plaintext_length_bytes
                    .take()
                    .ok_or_else(|| error("Missing original unit plaintext length"))?;
                value.unit_plaintext_total_bytes = value
                    .unit_plaintext_total_bytes
                    .checked_add(u64::from(length))
                    .ok_or_else(|| error("Original plaintext total overflow"))?;
            }
            value.frames.pop();
            continue;
        }
        if remaining == 0 {
            return Ok(false);
        }
        let Some(field) = field(reader, frame.offset_bytes, frame.end_bytes)? else {
            return Ok(false);
        };
        remaining -= 1;
        let known = shape(frame.kind, field.number);
        if known.is_none() && value.frames.len() == FRAME_MAX_COUNT {
            return Err(error(
                "Original semantic unknown field recursion limit exceeded",
            ));
        }
        if known.is_some_and(|(wire, _, _)| wire != field.wire) {
            return Err(error("Original semantic known field has wrong wire type"));
        }
        match (frame.kind, field.number) {
            (VERSION, 3) => {
                value.parent_count = value
                    .parent_count
                    .checked_add(1)
                    .ok_or_else(|| error("Original parent count overflow"))?
            }
            (VERSION, 4) => value.path = Some(field.span.clone()),
            (VERSION, 16) => reset_variant(value, KIND_CONTENT, frame.offset_bytes)?,
            (VERSION, 17) => reset_variant(value, KIND_DIRECTORY, frame.offset_bytes)?,
            (VERSION, 18) => reset_variant(value, KIND_TOMBSTONE, frame.offset_bytes)?,
            (VERSION, 19) => reset_variant(value, KIND_TOMBSTONE, frame.offset_bytes)?,
            (VERSION, 1) => value.namespace_kind = field.scalar as i32,
            (VERSION, 2) => value.object_key = Some(field.span.clone()),
            (CONTENT, 1) => value.mtime_encoded = field.scalar,
            (CONTENT, 2) => {
                if field.scalar > 1 {
                    return Err(error("Invalid original executable boolean"));
                }
                value.executable = field.scalar != 0;
            }
            (CONTENT, 6) => {
                if field.scalar > 1 {
                    return Err(error("Invalid original is_symlink boolean"));
                }
                value.is_symlink = field.scalar != 0;
            }

            (CONTENT, 3) => value.subtree = Some(field.span.clone()),
            (CONTENT, 16 | 17 | 18) => {
                // Exactly one content reference; a second is rejected, not merged.
                value.content_branches += 1;
                if value.content_branches > 1 {
                    return Err(error("Content body contains multiple content references"));
                }
                match field.number {
                    17 => value.unit_count = 1,
                    18 => value.content_root = Some(field.span.clone()),
                    _ => {}
                }
            }
            (CONTENT, 4) => value.content_type = Some(field.span.clone()),
            (UNIT, 2) => {
                let length = u32::try_from(field.scalar)
                    .map_err(|_| error("Original unit plaintext length overflows"))?;
                if value.unit_plaintext_length_bytes.replace(length).is_some() {
                    return Err(error("Repeated original unit plaintext length"));
                }
            }
            (ATTRIBUTE, 1) => value.attribute_key = Some(field.span.clone()),
            (ATTRIBUTE, 2) => value.attribute_value = Some(field.span.clone()),
            _ => {}
        }
        value
            .frames
            .last_mut()
            .ok_or_else(|| error("Missing semantic frame"))?
            .offset_bytes = field.next_bytes;
        if let Some((_, nested, is_text)) = known {
            if is_text {
                value.utf8 = Some(pb::LocalUtf8Scan {
                    source: Some(field.span.clone()),
                    ..Default::default()
                });
            }
            if let Some(kind) = nested {
                if kind == ATTRIBUTE {
                    value.attribute_key = None;
                    value.attribute_value = None;
                    value.attribute_key_value = None;
                    value.attribute_value_bytes = None;
                }
                push(value, kind, field.span.offset_bytes, field.next_bytes)?;
            }
        }
    }
}

fn read_small<T: TxRead>(
    reader: &mut SourceReader<'_, T>,
    span: &Option<pb::LocalValueSpan>,
    maximum: u64,
) -> Result<Option<Vec<u8>>> {
    let span = span.clone().unwrap_or_else(empty_span);
    if span.length_bytes > maximum {
        return Err(error("Selected original semantic field exceeds its limit"));
    }
    Ok(reader
        .read(span.offset_bytes, span.length_bytes as usize)?
        .map(|bytes| bytes.to_vec()))
}

fn finish<T: TxRead>(
    reader: &mut SourceReader<'_, T>,
    value: &mut pb::LocalVersionSemantics,
) -> Result<bool> {
    let namespace_kind = match value.namespace_kind {
        1 => crate::core::index::NamespaceKind::Path,
        2 => crate::core::index::NamespaceKind::Object,
        _ => return Err(error("Invalid original namespace kind")),
    };
    let entry_kind = match value.version_kind {
        KIND_CONTENT => crate::core::index::EntryKind::File,
        KIND_DIRECTORY => crate::core::index::EntryKind::Directory,
        KIND_TOMBSTONE => {
            let Some(tag) = reader.read(value.variant_start_bytes, 2)? else {
                return Ok(false);
            };
            match tag.as_slice() {
                [0x92, 0x01] => crate::core::index::EntryKind::File,
                [0x9a, 0x01] => crate::core::index::EntryKind::Directory,
                _ => return Err(error("Invalid original tombstone field tag")),
            }
        }
        _ => return Err(error("Invalid selected version semantic fields")),
    };
    if value.object_key_value.is_empty() {
        let Some(key) = read_small(
            reader,
            &value.object_key,
            crate::core::index::MAX_OBJECT_KEY_BYTES as u64,
        )?
        else {
            return Ok(false);
        };
        let identity =
            crate::core::index::ObjectIdentity::from_wire_key(namespace_kind, entry_kind, key)?;
        value.object_key_value = identity.object_key;
    }
    let identity = crate::core::index::ObjectIdentity {
        namespace_kind,
        entry_kind,
        object_key: value.object_key_value.clone(),
    };
    identity.validate()?;
    if value.file_identity.is_empty() {
        value.file_identity = reader.version_file().resolve(&identity)?.0.to_vec();
    }
    if !value.path_complete {
        let Some(path) = read_small(
            reader,
            &value.path,
            crate::core::index::MAX_PATH_BYTES as u64,
        )?
        else {
            return Ok(false);
        };
        let path =
            String::from_utf8(path).map_err(|_| error("Invalid final original path UTF-8"))?;
        match namespace_kind {
            crate::core::index::NamespaceKind::Path => crate::core::index::validate_path(&path)?,
            crate::core::index::NamespaceKind::Object
                if !path.is_empty() || value.version_kind == KIND_DIRECTORY =>
            {
                return Err(error("Object original has a path or directory body"));
            }
            crate::core::index::NamespaceKind::Object => {}
        }
        value.path_value = path;
        value.path_complete = true;
    }
    if !(KIND_CONTENT..=KIND_DIRECTORY).contains(&value.version_kind) || value.invalid_attributes {
        return Err(error("Invalid selected version semantic fields"));
    }
    if value.version_kind == KIND_CONTENT {
        if value.subtree_identity.is_empty() {
            value.subtree_identity = if value.subtree.is_some() {
                let Some(subtree) = read_small(reader, &value.subtree, 16)? else {
                    return Ok(false);
                };
                if subtree.len() != 16 || subtree == crate::core::index::SubtreeId::ROOT.0 {
                    return Err(error("Invalid content subtree identity"));
                }
                subtree
            } else {
                crate::core::index::SubtreeId::ROOT.0.to_vec()
            };
        }
        if value.content_branches != 1 {
            return Err(error("Content body has no content reference"));
        }
        if value.content_root.is_some() && value.content_root_value.is_empty() {
            let Some(digest) = read_small(reader, &value.content_root, 64)? else {
                return Ok(false);
            };
            let digest: crate::core::wire::generated::Digest =
                crate::core::wire::decode_message(&digest)?;
            let root = crate::core::wire::index::digest_from_proto(&digest)?;
            // The manifest must be held: a missing page leaves the version
            // unresolved, never an empty file.
            let mut count = 0u64;
            let size = crate::core::index::manifest::walk(
                &crate::core::index::manifest::ContentRef::Root(root),
                &super::manifest_pages::TxPages(reader.tx()),
                |_| {
                    count += 1;
                    Ok(())
                },
            )?;
            value.unit_count = count;
            value.unit_plaintext_total_bytes = size;
            value.content_root_value = root.to_vec();
        }
        if value.content_type_value.is_none() {
            value.content_type_value = Some(if value.content_type.is_some() {
                let Some(kind) = read_small(reader, &value.content_type, 255)? else {
                    return Ok(false);
                };
                String::from_utf8(kind).map_err(|_| error("Invalid content type UTF-8"))?
            } else {
                crate::core::attributes::OCTET_STREAM.into()
            });
        }
        if value.is_symlink
            && (namespace_kind != crate::core::index::NamespaceKind::Path
                || value.content_type.is_some()
                || value.unit_count != 1
                || !value.content_root_value.is_empty()
                || value.unit_plaintext_total_bytes == 0
                || value.unit_plaintext_total_bytes > crate::core::index::MAX_PATH_BYTES as u64)
        {
            return Err(error("Invalid symlink ContentBody constraints"));
        }
        let content_type = value
            .content_type_value
            .clone()
            .ok_or_else(|| error("Missing content type"))?;
        let attributes = selected_attributes(value)?;
        let projection = shared::ContentBody {
            mtime_epoch_ns: ((value.mtime_encoded >> 1) as i64)
                ^ -((value.mtime_encoded & 1) as i64),
            executable: value.executable,
            subtree_id: (value.subtree_identity != crate::core::index::SubtreeId::ROOT.0)
                .then(|| value.subtree_identity.clone()),
            content_type: (!value.is_symlink).then_some(content_type),
            attributes: attributes
                .into_iter()
                .map(|a| shared::Attribute {
                    key: a.key,
                    value: a.value,
                })
                .collect(),
            is_symlink: value.is_symlink,
            content: None,
        };
        let encoded = projection.encode_to_vec();
        crate::core::wire::records::decode_content_metadata(&encoded)?;
        value.size_bytes = value.unit_plaintext_total_bytes;
        value.content_projection = encoded;
    } else {
        crate::core::attributes::validate_attributes(&selected_attributes(value)?)?;
    }
    value.phase = SEM_COMPLETE;
    Ok(true)
}

/// Validate source wire shape and final bounded fields without parent/unit arrays.
/// Complete source/reference and plaintext total checks are still required.
pub(super) fn advance<T: TxRead>(
    reader: &mut SourceReader<'_, T>,
    source: &pb::LocalValueSpan,
    value: &mut pb::LocalVersionSemantics,
) -> Result<bool> {
    validate(value)?;
    let mut next = value.clone();
    if next.phase == SEM_FRESH {
        next.phase = SEM_TRAVERSAL;
        push(
            &mut next,
            VERSION,
            source.offset_bytes,
            source
                .offset_bytes
                .checked_add(source.length_bytes)
                .ok_or_else(|| error("Original semantic source overflow"))?,
        )?;
    }
    if next.phase == SEM_TRAVERSAL && parse(reader, &mut next)? {
        finish(reader, &mut next)?;
    }
    validate(&next)?;
    let complete = next.phase == SEM_COMPLETE;
    *value = next;
    Ok(complete)
}

pub(super) fn require_decoded(
    value: &pb::LocalVersionSemantics,
    input: &super::metadata_store::StoredVersion,
) -> Result<()> {
    validate(value)?;
    let kind = match &input.record.body {
        crate::core::index::VersionBody::Content(_) => KIND_CONTENT,
        crate::core::index::VersionBody::FileTombstone
        | crate::core::index::VersionBody::DirectoryTombstone => KIND_TOMBSTONE,
        crate::core::index::VersionBody::Directory(_) => KIND_DIRECTORY,
    };
    if value.phase != SEM_COMPLETE
        || value.file_identity != input.record.file.0
        || value.namespace_kind
            != match input.record.identity.namespace_kind {
                crate::core::index::NamespaceKind::Path => 1,
                crate::core::index::NamespaceKind::Object => 2,
            }
        || value.object_key_value != input.record.identity.object_key
        || value.path_value != input.record.path
        || value.parent_count != input.record.parents.len() as u64
        || value.version_kind != kind
    {
        return Err(error(
            "Streamed semantic fields disagree with original projection",
        ));
    }
    match &input.record.body {
        crate::core::index::VersionBody::Content(body) => {
            let projected =
                crate::core::wire::records::decode_content_metadata(&value.content_projection)?;
            if value.unit_count != body.units.len() as u64 || value.size_bytes != body.size {
                return Err(error("Streamed original content counts disagree"));
            }
            let expected = crate::core::index::ContentBody {
                size: 0,
                mtime_ns: body.mtime_ns,
                executable: body.executable,
                is_symlink: body.is_symlink,
                subtree: body.subtree,
                units: Vec::new(),
                content_type: body.content_type.clone(),
                attributes: body.attributes.clone(),
            };
            let root = match crate::core::index::manifest::Manifest::build(&body.units)?.content {
                crate::core::index::manifest::ContentRef::Root(root) => root.to_vec(),
                _ => Vec::new(),
            };
            if projected != expected || value.content_root_value != root {
                return Err(error("Streamed original content metadata disagrees"));
            }
        }
        crate::core::index::VersionBody::Directory(body) => {
            if selected_attributes(value)? != body.attributes {
                return Err(error("Streamed original directory attributes disagree"));
            }
        }
        crate::core::index::VersionBody::FileTombstone
        | crate::core::index::VersionBody::DirectoryTombstone => {}
    }
    Ok(())
}
