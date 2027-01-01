//! Source-fenced discovery and identity hashing of exact original input ranges.
//! Semantic/reference validation must follow; an envelope is not authority.
use super::local_value_pages::{self as pages, ByteBudget, LOCAL_VALUE_PAGE_BYTES, SourceReader};
use super::metadata_store::{Table, TxRead};
use crate::core::index::VersionId;
use crate::core::wire::{WireValue, metadata_generated as pb};
use crate::core::{Error, Result};
use prost::Message;

pub(super) const SCAN_FRESH: i32 = pb::LocalVersionScanPhase::Fresh as i32;
pub(super) const SCAN_LOCAL: i32 = pb::LocalVersionScanPhase::LocalEnvelope as i32;
pub(super) const SCAN_SHARED: i32 = pb::LocalVersionScanPhase::SharedEnvelope as i32;
pub(super) const SCAN_HASH: i32 = pb::LocalVersionScanPhase::IdentityHash as i32;
pub(super) const SCAN_COMPLETE: i32 = pb::LocalVersionScanPhase::Complete as i32;

pub(super) fn fresh() -> pb::LocalVersionScan {
    pb::LocalVersionScan {
        phase: SCAN_FRESH,
        ..Default::default()
    }
}

const CURRENT: i32 = 1;
const INPUT: i32 = 2;
const RECORD: i32 = 3;
const OWN: i32 = 8;
// Matches `crate::core::wire::primitives` MAX_PROTOBUF_DEPTH (64 nested levels + root).
const PARSER_STACK_MAX_COUNT: usize = 65;
const INPUT_FIELD_BATCH_MAX_COUNT: usize = 1024;
const VERSION_HASH_CHUNK_BYTES: usize = blake3::CHUNK_LEN;

fn corrupted(message: &str) -> Error {
    Error::Corrupted(message.into())
}

pub(super) fn validate(value: &pb::LocalVersionScan) -> Result<()> {
    if let Some(current) = &value.current {
        super::original_current::validate(current)?;
        if value.phase >= SCAN_SHARED && !current.complete {
            return Err(corrupted(
                "Current entry scan precedes local metadata completion",
            ));
        }
    }
    if value.phase == SCAN_FRESH {
        if value != &fresh() {
            return Err(corrupted("Invalid fresh original discovery"));
        }
        return Ok(());
    }
    if !(SCAN_LOCAL..=SCAN_COMPLETE).contains(&value.phase)
        || value.source_fingerprint.len() != 32
        || value.wrapper_seen_fields & !0b110 != 0
        || value.input_seen_fields & !0b1111110 != 0
        || (value.own_protected.is_none() && value.wrapper_seen_fields != 0)
        || value.frames.len() > PARSER_STACK_MAX_COUNT
        || value.frames.iter().any(|frame| {
            frame.offset_bytes > frame.end_bytes
                || (frame.kind == OWN && value.own_protected.is_none())
                || (value.phase == SCAN_LOCAL && !matches!(frame.kind, CURRENT | INPUT | OWN))
                || (value.phase == SCAN_SHARED && frame.kind != RECORD)
        })
        || (value.phase >= SCAN_HASH && !value.frames.is_empty())
        || (value.phase == SCAN_LOCAL
            && (value.has_preimage || value.record_seen || value.preimage.is_some()))
        || (value.phase >= SCAN_SHARED
            && (value.epoch_identity.len() != 32
                || value.author_identity.len() != 32
                || value.original_record.is_none()))
        || (value.phase >= SCAN_HASH && (!value.has_preimage || !value.record_seen))
        || (value.phase < SCAN_HASH && (value.preimage_hash.is_some() || value.semantics.is_some()))
        || (value.phase < SCAN_HASH && !value.claimed_identity.is_empty())
        || !matches!(value.claimed_identity.len(), 0 | 32)
        || (value.phase == SCAN_COMPLETE && value.claimed_identity.len() != 32)
        || (value.own_protected.is_some() && value.current.is_some())
    {
        return Err(corrupted("Invalid original discovery cursor"));
    }
    for span in [
        &value.key_epoch,
        &value.author,
        &value.original_record,
        &value.preimage,
    ]
    .into_iter()
    .flatten()
    {
        if span.offset_bytes.checked_add(span.length_bytes).is_none() {
            return Err(corrupted("Original range overflow"));
        }
    }
    if value.phase >= SCAN_HASH {
        let hash = value
            .preimage_hash
            .as_ref()
            .ok_or_else(|| corrupted("Missing original identity hash cursor"))?;
        validate_hash(
            hash,
            span(&value.preimage, "Missing original preimage")?.length_bytes,
        )?;
        if hash.complete != (value.phase == SCAN_COMPLETE) {
            return Err(corrupted("Original identity hash phase mismatch"));
        }
        let semantics = value
            .semantics
            .as_ref()
            .ok_or_else(|| corrupted("Missing original semantic cursor"))?;
        super::original_semantics::validate(semantics)?;
        if semantics.phase != super::original_semantics::SEM_COMPLETE
            && (hash.consumed_bytes != 0 || value.phase == SCAN_COMPLETE)
        {
            return Err(corrupted("Original hashing precedes semantic framing"));
        }
    }
    if value.phase == SCAN_COMPLETE {
        require_target(
            value,
            &VersionId(crate::core::helpers::try_bytes_into(
                &value.claimed_identity,
            )?),
        )?;
    }
    Ok(())
}

fn validate_hash(hash: &pb::LocalBlake3State, length_bytes: u64) -> Result<()> {
    let count = length_bytes
        .div_ceil(VERSION_HASH_CHUNK_BYTES as u64)
        .max(1);
    let expected_next = if hash.complete {
        count
    } else {
        hash.consumed_bytes / VERSION_HASH_CHUNK_BYTES as u64
    };
    if hash.chunk_count != count
        || hash.consumed_bytes > length_bytes
        || hash.next_chunk != expected_next
        || hash.pending_input.len() >= VERSION_HASH_CHUNK_BYTES
        || (hash.complete
            && (hash.consumed_bytes != length_bytes || !hash.pending_input.is_empty()))
        || (!hash.complete
            && hash.pending_input.len() as u64
                != hash.consumed_bytes % VERSION_HASH_CHUNK_BYTES as u64)
        || (hash.next_chunk == 0 && (!hash.pending_hash.is_empty() || !hash.hash_stack.is_empty()))
        || (hash.next_chunk > 0
            && (hash.pending_hash.len() != 32
                || hash.hash_stack.len() != (hash.next_chunk - 1).count_ones() as usize))
        || hash.hash_stack.iter().any(|value| value.len() != 32)
    {
        return Err(corrupted("Invalid original chunk hash cursor"));
    }
    Ok(())
}

impl WireValue for pb::LocalVersionScan {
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

pub(super) struct Field {
    pub(super) number: u32,
    pub(super) wire: u8,
    pub(super) scalar: u64,
    pub(super) span: pb::LocalValueSpan,
    pub(super) next_bytes: u64,
}

fn varint<T: TxRead>(
    reader: &mut SourceReader<'_, T>,
    mut at: u64,
    end: u64,
) -> Result<Option<(u64, u64)>> {
    let mut value = 0;
    for shift in (0..70).step_by(7) {
        if at == end {
            return Err(corrupted("Truncated original protobuf varint"));
        }
        let Some(bytes) = reader.read(at, 1)? else {
            return Ok(None);
        };
        let byte = bytes[0];
        at += 1;
        if shift == 63 && byte > 1 {
            return Err(corrupted("Original protobuf varint overflow"));
        }
        if shift > 0 && byte == 0 {
            return Err(corrupted("Non-minimal original protobuf varint"));
        }
        value |= u64::from(byte & 127) << shift;
        if byte & 128 == 0 {
            return Ok(Some((value, at)));
        }
    }
    Err(corrupted("Original protobuf varint overflow"))
}

pub(super) fn field<T: TxRead>(
    reader: &mut SourceReader<'_, T>,
    at: u64,
    end: u64,
) -> Result<Option<Field>> {
    let Some((key, mut next)) = varint(reader, at, end)? else {
        return Ok(None);
    };
    let key =
        u32::try_from(key).map_err(|_| corrupted("Original protobuf field tag exceeds u32"))?;
    let number = key >> 3;
    let wire = (key & 7) as u8;
    if number == 0 || (19000..=19999).contains(&number) {
        return Err(corrupted("Invalid original protobuf field key"));
    }
    let mut scalar = 0;
    let mut span = pb::LocalValueSpan::default();
    let length = match wire {
        0 => {
            let Some((value, after)) = varint(reader, next, end)? else {
                return Ok(None);
            };
            scalar = value;
            next = after;
            0
        }
        1 => 8,
        2 => {
            let Some((length, after)) = varint(reader, next, end)? else {
                return Ok(None);
            };
            next = after;
            length
        }
        5 => 4,
        _ => return Err(corrupted("Invalid original protobuf wire type")),
    };
    if wire == 2 {
        span = pb::LocalValueSpan {
            offset_bytes: next,
            length_bytes: length,
        };
    }
    next = next
        .checked_add(length)
        .filter(|n| *n <= end)
        .ok_or_else(|| corrupted("Original protobuf field exceeds its frame"))?;
    Ok(Some(Field {
        number,
        wire,
        scalar,
        span,
        next_bytes: next,
    }))
}

fn push(value: &mut pb::LocalVersionScan, kind: i32, offset: u64, end: u64) -> Result<()> {
    if value.frames.len() == PARSER_STACK_MAX_COUNT {
        return Err(corrupted("Original protobuf recursion limit exceeded"));
    }
    value.frames.push(pb::LocalProtobufFrame {
        kind,
        offset_bytes: offset,
        end_bytes: end,
    });
    Ok(())
}

fn parse<T: TxRead>(
    reader: &mut SourceReader<'_, T>,
    value: &mut pb::LocalVersionScan,
    remaining: &mut usize,
    target: Option<&VersionId>,
) -> Result<bool> {
    while let Some(frame) = value.frames.last().cloned() {
        if let Some(current) = &mut value.current {
            if !super::original_current::pending(
                reader,
                current,
                target.ok_or_else(|| corrupted("Current validation requires selected identity"))?,
            )? {
                return Ok(false);
            }
        }
        if frame.end_bytes > reader.length_bytes() {
            return Err(corrupted("Original parser frame exceeds source"));
        }
        if frame.offset_bytes == frame.end_bytes {
            value.frames.pop();
            continue;
        }
        if *remaining == 0 {
            return Ok(false);
        }
        let Some(field) = field(reader, frame.offset_bytes, frame.end_bytes)? else {
            return Ok(false);
        };
        *remaining -= 1;
        let expected = match (frame.kind, field.number) {
            (CURRENT, 1) | (INPUT, 3 | 4 | 6) | (OWN, 2) => Some(0),
            (CURRENT, 2 | 3 | 4) | (INPUT, 1 | 2 | 5) | (OWN, 1) => Some(2),
            _ => None,
        };
        if expected.is_none() && value.frames.len() == PARSER_STACK_MAX_COUNT {
            return Err(corrupted(
                "Original protobuf unknown field recursion limit exceeded",
            ));
        }
        if expected.is_some_and(|wire| wire != field.wire) {
            return Err(corrupted("Original known field has wrong wire type"));
        }
        let seen = match (frame.kind, field.number) {
            (OWN, 1 | 2) => Some(&mut value.wrapper_seen_fields),
            (INPUT, 1..=6) => Some(&mut value.input_seen_fields),
            _ => None,
        };
        if let Some(seen) = seen {
            let bit = 1u32 << field.number;
            if *seen & bit != 0 {
                return Err(corrupted("Duplicate original local field"));
            }
            *seen |= bit;
        }
        if (frame.kind == OWN && field.number == 2 && field.scalar > 1)
            || (frame.kind == INPUT && field.number == 6 && field.scalar > u32::MAX as u64)
        {
            return Err(corrupted("Invalid original local scalar"));
        }
        if frame.kind == CURRENT && target.is_some() {
            super::original_current::observe(
                value
                    .current
                    .as_mut()
                    .ok_or_else(|| corrupted("Missing current entry cursor"))?,
                &field,
            );
        }
        let nested = match (frame.kind, field.number) {
            (OWN, 1) => Some(INPUT),
            // Historical creation hint: wire type is still validated above.
            // Current protection is authenticated separately against this root.
            (OWN, 2) => None,
            (CURRENT, 2) => Some(INPUT),
            (INPUT, 1) => {
                value.key_epoch = Some(field.span.clone());
                None
            }
            (INPUT, 2) => {
                value.author = Some(field.span.clone());
                None
            }
            (INPUT, 3) => {
                value.sequence = field.scalar;
                None
            }
            (INPUT, 4) => {
                value.time_epoch_ms = field.scalar;
                None
            }
            (INPUT, 5) => {
                value.original_record = Some(field.span.clone());
                None
            }
            (INPUT, 6) => {
                value.ordinal = field.scalar as u32;
                None
            }
            (RECORD, _) => {
                if value.record_seen || field.number != 1 || field.wire != 2 {
                    return Err(corrupted(
                        "Original record must contain exactly one version variant",
                    ));
                }
                value.record_seen = true;
                value.has_preimage = true;
                value.preimage = Some(field.span.clone());
                None
            }
            _ => None,
        };
        value
            .frames
            .last_mut()
            .ok_or_else(|| corrupted("Missing original parser frame"))?
            .offset_bytes = field.next_bytes;
        if let Some(kind) = nested {
            push(value, kind, field.span.offset_bytes, field.next_bytes)?;
        }
    }
    Ok(true)
}

fn span<'a>(value: &'a Option<pb::LocalValueSpan>, name: &str) -> Result<&'a pb::LocalValueSpan> {
    value.as_ref().ok_or_else(|| corrupted(name))
}

fn initialize<T: TxRead>(
    reader: &SourceReader<'_, T>,
    table: Table,
    fingerprint: &[u8],
    next: &mut pb::LocalVersionScan,
) -> Result<()> {
    if next.phase == SCAN_FRESH {
        next.phase = SCAN_LOCAL;
        next.source_fingerprint = fingerprint.to_vec();
        let kind = match table {
            Table::Entries => {
                next.current = Some(Default::default());
                CURRENT
            }
            Table::Versions => INPUT,
            _ => return Err(corrupted("Unsupported original input table")),
        };
        push(next, kind, 0, reader.length_bytes())?;
    } else if next.source_fingerprint != fingerprint {
        return Err(corrupted("Original discovery source changed"));
    }
    Ok(())
}

fn finish_local_metadata<T: TxRead>(
    reader: &mut SourceReader<'_, T>,
    next: &mut pb::LocalVersionScan,
    target: Option<&VersionId>,
    remaining: &mut usize,
    allow_unprotected_own: bool,
) -> Result<bool> {
    if !parse(reader, next, remaining, target)? {
        return Ok(false);
    }
    if next.own_protected == Some(false) && !allow_unprotected_own {
        return Err(corrupted("Own source is not accepted for protection"));
    }
    if let Some(current) = &mut next.current {
        if !super::original_current::finish(
            reader,
            current,
            target.ok_or_else(|| corrupted("Missing current selected identity"))?,
        )? {
            return Ok(false);
        }
    }
    let author = span(&next.author, "Missing original author")?;
    if reader.table() == Table::Entries
        && author.length_bytes == super::entry_sources::HANDLE_BYTES as u64
    {
        if next
            .key_epoch
            .as_ref()
            .is_some_and(|epoch| epoch.length_bytes != 0)
            || next.sequence != 0
        {
            return Err(corrupted("Mixed current entry source encodings"));
        }
        let Some(handle) = reader.read(author.offset_bytes, super::entry_sources::HANDLE_BYTES)?
        else {
            return Ok(false);
        };
        let handle: [u8; super::entry_sources::HANDLE_BYTES] =
            crate::core::helpers::try_bytes_into(&handle)?;
        let Some((source, epoch)) = reader.entry_source(&handle)? else {
            return Ok(false);
        };
        next.epoch_identity = epoch.0.to_vec();
        next.author_identity = source.device.0.to_vec();
        next.sequence = source.seq;
        return Ok(true);
    }
    let epoch = span(&next.key_epoch, "Missing original epoch")?;
    if epoch.length_bytes != 32 || author.length_bytes != 32 {
        return Err(corrupted("Invalid original source identity length"));
    }
    if next.epoch_identity.is_empty() {
        let Some(epoch) = reader.read(epoch.offset_bytes, 32)? else {
            return Ok(false);
        };
        next.epoch_identity = epoch.to_vec();
    }
    if next.author_identity.is_empty() {
        let Some(author) = reader.read(author.offset_bytes, 32)? else {
            return Ok(false);
        };
        next.author_identity = author.to_vec();
    }
    Ok(true)
}

/// Local input metadata may select the authenticated selected record as fallback.
/// Its raw value must still be authenticated separately before source acceptance.
pub(super) fn advance_input_metadata<T: TxRead>(
    reader: &mut SourceReader<'_, T>,
    value: &mut pb::LocalVersionScan,
) -> Result<bool> {
    validate(value)?;
    if value.phase > SCAN_LOCAL || value.current.is_some() || value.own_protected.is_some() {
        return Err(corrupted("Invalid archival metadata cursor"));
    }
    let mut next = value.clone();
    initialize(reader, Table::Versions, reader.fingerprint(), &mut next)?;
    let mut remaining = INPUT_FIELD_BATCH_MAX_COUNT;
    let done = finish_local_metadata(reader, &mut next, None, &mut remaining, false)?;
    validate(&next)?;
    *value = next;
    Ok(done)
}

pub(super) fn advance_selected_reader<T: TxRead>(
    reader: &mut SourceReader<'_, T>,
    (table, key): (Table, &[u8]),
    selected: &VersionId,
    raw: &mut pb::LocalValueScan,
    value: &mut pb::LocalVersionScan,
) -> Result<bool> {
    if table != Table::CheckpointMergedOriginals {
        return advance_reader(reader, table, Some(selected), None, raw, value, false);
    }
    let mut next = value.clone();
    if next.phase == SCAN_FRESH {
        let Some(seeded) = seed_pooled(reader, key)? else {
            return Ok(false);
        };
        next = seeded;
    }
    let done = advance_reader(
        reader,
        Table::Versions,
        Some(selected),
        None,
        raw,
        &mut next,
        false,
    )?;
    *value = next;
    Ok(done)
}

fn seed_pooled<T: TxRead>(
    reader: &mut SourceReader<'_, T>,
    position: &[u8],
) -> Result<Option<pb::LocalVersionScan>> {
    let Some(header) = super::checkpoint_merge::reader::Header::read(reader, position)? else {
        return Ok(None);
    };
    let Some((time, _)) = header.metadata(reader)? else {
        return Ok(None);
    };
    seed_merged(reader, position, &header.epoch.0, time, &header.record).map(Some)
}

pub(super) fn advance_own_reader<T: TxRead>(
    reader: &mut SourceReader<'_, T>,
    selected: &VersionId,
    protected: bool,
    activation: bool,
    pooled_position: Option<&[u8]>,
    raw: &mut pb::LocalValueScan,
    value: &mut pb::LocalVersionScan,
) -> Result<bool> {
    validate(value)?;
    let mut next = value.clone();
    if next.phase == SCAN_FRESH {
        if let Some(position) = pooled_position {
            let Some(seeded) = seed_pooled(reader, position)? else {
                return Ok(false);
            };
            next = seeded;
        } else {
            next.phase = SCAN_LOCAL;
            next.source_fingerprint = reader.fingerprint().to_vec();
            push(&mut next, OWN, 0, reader.length_bytes())?;
        }
        next.own_protected = Some(protected);
    } else if next.own_protected != Some(protected) {
        return Err(corrupted("Own source protection changed"));
    }
    let complete = advance_reader(
        reader,
        Table::UnpublishedVersions,
        Some(selected),
        None,
        raw,
        &mut next,
        activation,
    )?;
    *value = next;
    Ok(complete)
}

pub(super) fn seed_merged<T: TxRead>(
    reader: &SourceReader<'_, T>,
    key: &[u8],
    epoch: &[u8; 32],
    time_epoch_ms: u64,
    record: &pb::LocalValueSpan,
) -> Result<pb::LocalVersionScan> {
    if key.len() != 44 || key[32..40] == [0; 8] {
        return Err(corrupted("Invalid merged original position"));
    }
    let end = record
        .offset_bytes
        .checked_add(record.length_bytes)
        .filter(|end| *end <= reader.length_bytes())
        .ok_or_else(|| corrupted("Merged original record range exceeds source"))?;
    let mut value = pb::LocalVersionScan {
        phase: SCAN_SHARED,
        source_fingerprint: reader.fingerprint().to_vec(),
        epoch_identity: epoch.to_vec(),
        author_identity: key[..32].to_vec(),
        sequence: u64::from_be_bytes(crate::core::helpers::try_bytes_into(&key[32..40])?),
        ordinal: u32::from_be_bytes(crate::core::helpers::try_bytes_into(&key[40..])?),
        time_epoch_ms,
        original_record: Some(record.clone()),
        ..Default::default()
    };
    push(&mut value, RECORD, record.offset_bytes, end)?;
    validate(&value)?;
    Ok(value)
}

/// Walk the exact merged source and derive its version identity.
pub(super) fn advance_merged_reader<T: TxRead>(
    reader: &mut SourceReader<'_, T>,
    raw: &mut pb::LocalValueScan,
    value: &mut pb::LocalVersionScan,
) -> Result<bool> {
    validate(value)?;
    if value.phase < SCAN_SHARED || value.current.is_some() || value.own_protected.is_some() {
        return Err(corrupted("Invalid merged version discovery cursor"));
    }
    advance_reader(reader, Table::Versions, None, None, raw, value, false)
}

fn discover<T: TxRead>(
    reader: &mut SourceReader<'_, T>,
    next: &mut pb::LocalVersionScan,
    target: Option<&VersionId>,
    remaining: &mut usize,
    allow_unprotected_own: bool,
) -> Result<bool> {
    if let Some(target) = target
        && !next.claimed_identity.is_empty()
        && next.claimed_identity != target.0
    {
        return Err(corrupted("Original discovery target changed"));
    }
    if next.phase == SCAN_LOCAL {
        if !finish_local_metadata(reader, next, target, remaining, allow_unprotected_own)? {
            return Ok(false);
        }
        let record = span(&next.original_record, "Missing original record")?;
        let (offset, end) = (
            record.offset_bytes,
            record.offset_bytes + record.length_bytes,
        );
        if end > reader.length_bytes() {
            return Err(corrupted("Original record exceeds source"));
        }
        next.phase = SCAN_SHARED;
        push(next, RECORD, offset, end)?;
    }
    if next.phase == SCAN_SHARED {
        if !parse(reader, next, remaining, target)? {
            return Ok(false);
        }
        if !next.record_seen || !next.has_preimage {
            return Err(corrupted("Incomplete original version envelope"));
        }
        next.claimed_identity = target.map_or_else(Vec::new, |id| id.0.to_vec());
        let body = next.preimage.get_or_insert_default();
        let record = span(&next.original_record, "Missing original record range")?;
        if body.offset_bytes < record.offset_bytes
            || body
                .offset_bytes
                .checked_add(body.length_bytes)
                .is_none_or(|end| end > record.offset_bytes + record.length_bytes)
        {
            // An absent data.body is the empty byte string; it still fails the
            // later required version semantic fields, after identity hashing.
            if body.length_bytes != 0 {
                return Err(corrupted("Original preimage exceeds envelope"));
            }
        }
        next.preimage_hash = Some(pb::LocalBlake3State {
            chunk_count: body
                .length_bytes
                .div_ceil(VERSION_HASH_CHUNK_BYTES as u64)
                .max(1),
            ..Default::default()
        });
        next.semantics = Some(super::original_semantics::fresh());
        next.phase = SCAN_HASH;
    }
    Ok(next.phase >= SCAN_HASH)
}

fn derived_identity(value: &pb::LocalVersionScan) -> Result<VersionId> {
    let hash = value
        .preimage_hash
        .as_ref()
        .ok_or_else(|| corrupted("Missing original identity hash"))?;
    let context = blake3::hazmat::hash_derive_key_context(crate::core::format::labels::VERSION_ID);
    let digest = if hash.chunk_count == 1 {
        crate::core::helpers::try_bytes_into(&hash.pending_hash)?
    } else {
        *pages::scan_hash_parts(
            &hash.pending_hash,
            &hash.hash_stack,
            blake3::hazmat::Mode::DeriveKeyMaterial(&context),
        )?
        .as_bytes()
    };
    Ok(VersionId(digest))
}

pub(super) fn require_target(value: &pb::LocalVersionScan, target: &VersionId) -> Result<()> {
    if derived_identity(value)? != *target {
        return Err(corrupted("Original VersionId digest mismatch"));
    }
    Ok(())
}

fn feed(
    value: &mut pb::LocalVersionScan,
    mut bytes: &[u8],
    target: Option<&VersionId>,
) -> Result<()> {
    if value.phase == SCAN_COMPLETE {
        if !bytes.is_empty() {
            return Err(corrupted(
                "Original identity received bytes after completion",
            ));
        }
        return target.map_or(Ok(()), |target| require_target(value, target));
    }
    let length = span(&value.preimage, "Missing original preimage")?.length_bytes;
    let hash = value
        .preimage_hash
        .as_mut()
        .ok_or_else(|| corrupted("Missing original identity hash"))?;
    validate_hash(hash, length)?;
    let consumed = hash
        .consumed_bytes
        .checked_add(bytes.len() as u64)
        .filter(|n| *n <= length)
        .ok_or_else(|| corrupted("Original identity prefix exceeds preimage"))?;
    let context = blake3::hazmat::hash_derive_key_context(crate::core::format::labels::VERSION_ID);
    let mode = blake3::hazmat::Mode::DeriveKeyMaterial(&context);
    if hash.chunk_count == 1 {
        hash.pending_input.extend_from_slice(bytes);
        if consumed == length {
            hash.pending_hash =
                blake3::derive_key(crate::core::format::labels::VERSION_ID, &hash.pending_input)
                    .to_vec();
            hash.pending_input.clear();
            hash.next_chunk = 1;
            hash.complete = true;
        }
    } else {
        if !hash.pending_input.is_empty() {
            let count = (VERSION_HASH_CHUNK_BYTES - hash.pending_input.len()).min(bytes.len());
            hash.pending_input.extend_from_slice(&bytes[..count]);
            bytes = &bytes[count..];
            if hash.pending_input.len() == VERSION_HASH_CHUNK_BYTES {
                pages::scan_subtree_parts(
                    &mut hash.next_chunk,
                    &mut hash.pending_hash,
                    &mut hash.hash_stack,
                    &hash.pending_input,
                    VERSION_HASH_CHUNK_BYTES as u64,
                    mode,
                )?;
                hash.pending_input.clear();
            }
        }
        while bytes.len() >= VERSION_HASH_CHUNK_BYTES {
            pages::scan_subtree_parts(
                &mut hash.next_chunk,
                &mut hash.pending_hash,
                &mut hash.hash_stack,
                &bytes[..VERSION_HASH_CHUNK_BYTES],
                VERSION_HASH_CHUNK_BYTES as u64,
                mode,
            )?;
            bytes = &bytes[VERSION_HASH_CHUNK_BYTES..];
        }
        hash.pending_input.extend_from_slice(bytes);
        if consumed == length {
            if !hash.pending_input.is_empty() {
                pages::scan_subtree_parts(
                    &mut hash.next_chunk,
                    &mut hash.pending_hash,
                    &mut hash.hash_stack,
                    &hash.pending_input,
                    VERSION_HASH_CHUNK_BYTES as u64,
                    mode,
                )?;
                hash.pending_input.clear();
            }
            hash.complete = true;
        }
    }
    hash.consumed_bytes = consumed;
    validate_hash(hash, length)?;
    if hash.complete {
        let actual = derived_identity(value)?;
        if target.is_some_and(|expected| expected != &actual)
            || (!value.claimed_identity.is_empty() && value.claimed_identity != actual.0)
        {
            return Err(corrupted("Original VersionId digest mismatch"));
        }
        value.claimed_identity = actual.0.to_vec();
        value.phase = SCAN_COMPLETE;
    }
    Ok(())
}

fn coverage(
    raw: &pb::LocalValueScan,
    value: &pb::LocalVersionScan,
    length_bytes: u64,
) -> Result<()> {
    if value.phase < SCAN_HASH {
        if raw.next_page != 0 {
            return Err(corrupted("Raw prefix precedes original discovery"));
        }
        return Ok(());
    }
    let body = span(&value.preimage, "Missing selected original range")?;
    let prefix = (raw.next_page * LOCAL_VALUE_PAGE_BYTES as u64).min(length_bytes);
    let expected = prefix
        .saturating_sub(body.offset_bytes)
        .min(body.length_bytes);
    if value
        .preimage_hash
        .as_ref()
        .is_none_or(|hash| hash.consumed_bytes != expected)
    {
        return Err(corrupted("Original raw and identity prefixes disagree"));
    }
    Ok(())
}

/// Discover final ranges, then feed raw and identity hashes from the same exact
/// authenticated pages. Both checkpoints publish together, only on success.
pub(super) fn advance_combined(
    tx: &impl TxRead,
    table: Table,
    key: &[u8],
    target: &VersionId,
    raw: &mut pb::LocalValueScan,
    value: &mut pb::LocalVersionScan,
    budget: &mut ByteBudget,
) -> Result<bool> {
    advance_impl(tx, table, key, target, None, raw, value, budget)
}

#[allow(clippy::too_many_arguments)]
fn advance_impl(
    tx: &impl TxRead,
    table: Table,
    key: &[u8],
    target: &VersionId,
    watched: Option<&VersionId>,
    raw: &mut pb::LocalValueScan,
    value: &mut pb::LocalVersionScan,
    budget: &mut ByteBudget,
) -> Result<bool> {
    pages::validate_scan(raw)?;
    validate(value)?;
    let opened = if raw.source_fingerprint.is_empty() {
        SourceReader::open_scan(tx, table, key, &[], budget)
    } else {
        SourceReader::open(tx, table, key, &raw.source_fingerprint, budget)
    };
    let Some(mut reader) = opened? else {
        return Ok(false);
    };
    if table == Table::CheckpointMergedOriginals {
        return advance_selected_reader(&mut reader, (table, key), target, raw, value);
    }
    advance_reader(&mut reader, table, Some(target), watched, raw, value, false)
}

pub(super) fn advance_watched_reader<T: TxRead>(
    reader: &mut SourceReader<'_, T>,
    selected: &VersionId,
    watched: &VersionId,
    raw: &mut pb::LocalValueScan,
    value: &mut pb::LocalVersionScan,
) -> Result<bool> {
    advance_reader(
        reader,
        Table::Entries,
        Some(selected),
        Some(watched),
        raw,
        value,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
fn advance_reader<T: TxRead>(
    reader: &mut SourceReader<'_, T>,
    table: Table,
    target: Option<&VersionId>,
    watched: Option<&VersionId>,
    raw: &mut pb::LocalValueScan,
    value: &mut pb::LocalVersionScan,
    allow_unprotected_own: bool,
) -> Result<bool> {
    pages::validate_scan(raw)?;
    validate(value)?;
    let mut next_raw = raw.clone();
    let mut next = value.clone();
    reader.prepare_scan(&mut next_raw)?;
    initialize(reader, table, &next_raw.source_fingerprint, &mut next)?;
    if !allow_unprotected_own && next.own_protected == Some(false) {
        return Err(corrupted("Own source is not accepted for protection"));
    }
    if table == Table::Entries {
        let current = next
            .current
            .as_mut()
            .ok_or_else(|| corrupted("Missing current entry scan"))?;
        let identity = watched.map_or(&[][..], |id| id.0.as_slice());
        if value.phase == SCAN_FRESH {
            current.watched_identity = identity.to_vec();
        } else if current.watched_identity != identity {
            return Err(corrupted("Current watched target changed"));
        }
    }
    coverage(&next_raw, &next, reader.length_bytes())?;
    let mut remaining = INPUT_FIELD_BATCH_MAX_COUNT;
    if discover(
        reader,
        &mut next,
        target,
        &mut remaining,
        allow_unprotected_own,
    )? {
        let body = span(&next.preimage, "Missing selected preimage")?.clone();
        let end = body.offset_bytes + body.length_bytes;
        let semantics = next
            .semantics
            .as_mut()
            .ok_or_else(|| corrupted("Missing original semantic fields"))?;
        if super::original_semantics::advance(reader, &body, semantics)? {
            if let Some(current) = &next.current {
                super::original_current::require_kind(current, semantics)?;
            }
            reader.advance_raw(&mut next_raw, |offset, data| {
                let start = offset.max(body.offset_bytes);
                let stop = (offset + data.len() as u64).min(end);
                let bytes = if start < stop {
                    &data[(start - offset) as usize..(stop - offset) as usize]
                } else {
                    &[]
                };
                feed(&mut next, bytes, target)
            })?;
        }
    }
    coverage(&next_raw, &next, reader.length_bytes())?;
    if next.phase == SCAN_COMPLETE
        && let Some(target) = target
    {
        require_target(&next, target)?;
    }
    if next_raw.complete && next.phase != SCAN_COMPLETE {
        return Err(corrupted("Raw original completed before its identity"));
    }
    pages::validate_scan(&next_raw)?;
    validate(&next)?;
    let complete = next_raw.complete && next.phase == SCAN_COMPLETE;
    *raw = next_raw;
    *value = next;
    Ok(complete)
}

pub(super) fn require_decoded(
    value: &pb::LocalVersionScan,
    input: &super::metadata_store::StoredVersion,
) -> Result<()> {
    validate(value)?;
    if value.phase != SCAN_COMPLETE
        || value.epoch_identity != input.epoch.0
        || value.author_identity != input.device.0
        || value.sequence != input.seq
        || value.ordinal != input.ordinal
        || value.time_epoch_ms != input.time_ms
        || value
            .original_record
            .as_ref()
            .is_none_or(|s| s.length_bytes != input.original_record_body.body().len() as u64)
        || value
            .preimage
            .as_ref()
            .is_none_or(|s| s.length_bytes != input.record.original_body().body().len() as u64)
    {
        return Err(corrupted(
            "Original discovery disagrees with decoded source",
        ));
    }
    super::original_semantics::require_decoded(
        value
            .semantics
            .as_ref()
            .ok_or_else(|| corrupted("Missing completed semantic fields"))?,
        input,
    )?;
    Ok(())
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod semantic_tests;

/// Derive the selected identity in bounded reads before validating the related
/// current row and its head relationship. This cursor carries no authority.
pub(super) fn peek_current_identity<T: TxRead>(
    reader: &mut SourceReader<'_, T>,
    value: &mut pb::LocalVersionScan,
) -> Result<Option<VersionId>> {
    validate(value)?;
    if value.current.is_some() {
        return Err(corrupted("Invalid identity-only discovery"));
    }
    if !value.source_fingerprint.is_empty() && value.source_fingerprint != reader.fingerprint() {
        return Err(corrupted("Identity discovery source changed"));
    }
    let mut next = value.clone();
    if next.phase == SCAN_FRESH {
        next.phase = SCAN_LOCAL;
        next.source_fingerprint = reader.fingerprint().to_vec();
        push(&mut next, CURRENT, 0, reader.length_bytes())?;
    }
    let mut remaining = INPUT_FIELD_BATCH_MAX_COUNT;
    if discover(reader, &mut next, None, &mut remaining, false)? && next.phase < SCAN_COMPLETE {
        let body = span(&next.preimage, "Missing selected preimage")?.clone();
        let semantics = next
            .semantics
            .as_mut()
            .ok_or_else(|| corrupted("Missing version semantic discovery"))?;
        if super::original_semantics::advance(reader, &body, semantics)? {
            while next.phase < SCAN_COMPLETE {
                let offset = next
                    .preimage_hash
                    .as_ref()
                    .ok_or_else(|| corrupted("Missing version digest discovery"))?
                    .consumed_bytes;
                let length = (body.length_bytes - offset).min(64 * 1024) as usize;
                let Some(bytes) = reader.read(body.offset_bytes + offset, length)? else {
                    break;
                };
                feed(&mut next, &bytes, None)?;
            }
        }
    }
    validate(&next)?;
    let selected = if next.phase == SCAN_COMPLETE {
        Some(VersionId(crate::core::helpers::try_bytes_into(
            &next.claimed_identity,
        )?))
    } else {
        None
    };
    *value = next;
    Ok(selected)
}
