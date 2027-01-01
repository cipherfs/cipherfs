//! Complete native proposal fields and one source-fenced target, without arrays.
use super::local_value_pages::{ByteBudget, LOCAL_VALUE_PAGE_BYTES, SourceReader};
use super::metadata_store::{Table, TxRead, WriteTx};
use crate::core::index::{RetirementId, VersionId};
use crate::core::wire::{WireValue, generated as shared, metadata_generated as pb};
use crate::core::{Error, Result};
use prost::Message;

const REQUEST_ORDINAL: i32 = pb::LocalProposalRequestKind::AuthoredTargetOrdinal as i32;
const REQUEST_TARGET: i32 = pb::LocalProposalRequestKind::ExactTargetMembership as i32;

const ROW: i32 = 1;
const IDENTITY: i32 = 3;
const AUTHOR: i32 = 4;
const TARGET: i32 = 5;
// Matches `crate::core::wire::primitives` MAX_PROTOBUF_DEPTH (64 nested levels + root).
const FRAME_MAX_COUNT: usize = 65;
const FIELD_BATCH_MAX_COUNT: usize = 131072;
const CHECKPOINT_MAX_BYTES: usize = 32768;
pub(in crate::core) const PREFIX: &[u8] = b"retirement-proposal-scan/v1/";

fn error(message: &str) -> Error {
    Error::Corrupted(message.into())
}

#[derive(Clone, Copy)]
pub(super) enum Request {
    Ordinal(u64),
    Target(VersionId),
}

#[derive(Clone)]
pub(super) struct View {
    pub(super) id: RetirementId,
    pub(super) target_count: u64,
    pub(super) target: Option<VersionId>,
    pub(super) metadata: pb::LocalProposalMetadata,
}
impl View {
    pub(super) fn effect_ms(&self) -> u64 {
        self.metadata
            .pending_since_epoch_ms
            .saturating_add(self.metadata.grace_ms)
    }
    pub(super) fn local_drop_margin_ms(&self) -> u64 {
        self.metadata.local_drop_margin_ms
    }
    pub(super) fn store_gc_delay_ms(&self) -> u64 {
        self.metadata.store_gc_delay_ms
    }
}

pub(super) fn validate_digest(value: &pb::LocalProposalDigest) -> Result<()> {
    if value.cached_value.len() > 32
        || value
            .value
            .as_ref()
            .is_some_and(|s| s.offset_bytes.checked_add(s.length_bytes).is_none())
        || (!value.cached_value.is_empty()
            && value.value.as_ref().is_none_or(|s| s.length_bytes != 32))
    {
        return Err(error("Invalid proposal digest cursor"));
    }
    Ok(())
}
const P_FRESH: i32 = pb::LocalProposalScanPhase::Fresh as i32;
const P_FIELDS: i32 = pb::LocalProposalScanPhase::NativeFieldsTargets as i32;
const P_HASH: i32 = pb::LocalProposalScanPhase::RawHash as i32;
const P_COMPLETE: i32 = pb::LocalProposalScanPhase::Complete as i32;

fn fresh() -> pb::LocalProposalScan {
    pb::LocalProposalScan {
        phase: P_FRESH,
        ..Default::default()
    }
}

fn validate(value: &pb::LocalProposalScan) -> Result<()> {
    if value.phase == P_FRESH {
        return if value == &fresh() {
            Ok(())
        } else {
            Err(error("Invalid fresh proposal scan"))
        };
    }
    let raw = value
        .input_bytes
        .as_ref()
        .ok_or_else(|| error("Missing proposal raw cursor"))?;
    super::local_value_pages::validate_scan(raw)?;
    if !(P_FIELDS..=P_COMPLETE).contains(&value.phase)
        || value.proposal_identity.len() != 32
        || value.metadata.is_none()
        || value.identity.is_none()
        || value.author.is_none()
        || value.frames.len() > FRAME_MAX_COUNT
        || value.row_seen_fields & !0x7fa != 0
        || value.nested_seen_fields & !0x6 != 0
        || value.frames.iter().any(|f| {
            !matches!(f.kind, ROW | IDENTITY | AUTHOR | TARGET) || f.offset_bytes > f.end_bytes
        })
        || !matches!(value.request_kind, Some(REQUEST_ORDINAL | REQUEST_TARGET))
        || (value.request_kind == Some(REQUEST_ORDINAL) && !value.requested_target.is_empty())
        || (value.request_kind == Some(REQUEST_TARGET) && value.requested_target.len() != 32)
        || (value.selected_ordinal.is_some() != !value.selected_target.is_empty())
        || value
            .selected_ordinal
            .is_some_and(|n| n >= value.target_count)
        || (value.pending_target.is_some() != value.frames.iter().any(|f| f.kind == TARGET))
        || (!value.selected_target.is_empty() && value.selected_target.len() != 32)
        || (value.target_count == 0) != value.last_target.is_empty()
        || (!value.last_target.is_empty() && value.last_target.len() != 32)
        || (value.phase == P_HASH && (!value.frames.is_empty() || value.pending_target.is_some()))
        || (value.phase < P_COMPLETE && raw.complete)
        || (value.phase == P_COMPLETE && !raw.complete)
        || (value.seek_complete && value.phase == P_COMPLETE && !value.frames.is_empty())
        || (value.seek_ordinal > value.target_count && value.phase == P_COMPLETE)
    {
        return Err(error("Invalid proposal checkpoint"));
    }
    for d in [&value.identity, &value.author, &value.pending_target]
        .into_iter()
        .flatten()
    {
        validate_digest(d)?;
    }
    if value.phase >= P_HASH {
        let meta = value
            .metadata
            .as_ref()
            .ok_or_else(|| error("Missing proposal fields"))?;
        if meta.identity != value.proposal_identity || meta.author.len() != 32 {
            return Err(error("Invalid complete proposal metadata"));
        }
        crate::core::wire::records::reason_from_proto(meta.reason)?;
    }
    Ok(())
}

#[cfg(test)]
#[cfg(feature = "work-metrics")]
mod tests;
impl WireValue for pb::LocalProposalScan {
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

fn push(value: &mut pb::LocalProposalScan, kind: i32, at: u64, end: u64) -> Result<()> {
    if value.frames.len() == FRAME_MAX_COUNT {
        return Err(error("Proposal protobuf recursion limit exceeded"));
    }
    value.frames.push(pb::LocalProtobufFrame {
        kind,
        offset_bytes: at,
        end_bytes: end,
    });
    Ok(())
}
fn digest_mut(
    value: &mut pb::LocalProposalScan,
    kind: i32,
) -> Result<&mut pb::LocalProposalDigest> {
    match kind {
        IDENTITY => value.identity.as_mut(),
        AUTHOR => value.author.as_mut(),
        TARGET => value.pending_target.as_mut(),
        _ => None,
    }
    .ok_or_else(|| error("Missing proposal digest state"))
}
pub(super) fn small<T: TxRead>(
    reader: &mut SourceReader<'_, T>,
    value: &mut pb::LocalProposalDigest,
) -> Result<bool> {
    let span = value
        .value
        .as_ref()
        .filter(|s| s.length_bytes == 32)
        .ok_or_else(|| error("Invalid proposal digest length"))?;
    while value.cached_value.len() < 32 {
        let at = span.offset_bytes + value.cached_value.len() as u64;
        let size = (32 - value.cached_value.len())
            .min(LOCAL_VALUE_PAGE_BYTES - at as usize % LOCAL_VALUE_PAGE_BYTES);
        let Some(bytes) = reader.read(at, size)? else {
            return Ok(false);
        };
        value.cached_value.extend_from_slice(&bytes);
    }
    Ok(true)
}
pub(super) fn identity(d: &pb::LocalProposalDigest, author: bool) -> Result<[u8; 32]> {
    if author {
        crate::core::wire::index::ed25519_from_proto(&shared::PublicKey {
            algorithm: d.algorithm as i32,
            value: d.cached_value.clone(),
        })
    } else {
        crate::core::wire::index::digest_from_proto(&shared::Digest {
            algorithm: d.algorithm as i32,
            value: d.cached_value.clone(),
        })
    }
}
fn matches(value: &pb::LocalProposalScan, ordinal: u64, id: &[u8]) -> bool {
    if value.request_kind == Some(REQUEST_ORDINAL) {
        ordinal == value.requested_ordinal
    } else {
        id == value.requested_target
    }
}
fn target_done<T: TxRead>(
    reader: &mut SourceReader<'_, T>,
    value: &mut pb::LocalProposalScan,
    end: u64,
    seeking: bool,
) -> Result<bool> {
    let pending = value
        .pending_target
        .as_mut()
        .ok_or_else(|| error("Missing pending proposal target"))?;
    if !small(reader, pending)? {
        return Ok(false);
    }
    let id = identity(pending, false)?;
    let ordinal = if seeking {
        value.seek_ordinal
    } else {
        value.target_count
    };
    if !seeking && !value.last_target.is_empty() && value.last_target.as_slice() >= id.as_slice() {
        return Err(error("Proposal targets are not strictly sorted and unique"));
    }
    if matches(value, ordinal, &id) {
        value.selected_target = id.to_vec();
        value.selected_ordinal = Some(ordinal);
        value.selected_next_offset_bytes = end;
        if seeking {
            value.seek_complete = true;
        }
    } else if seeking
        && value.request_kind == Some(REQUEST_TARGET)
        && id.as_slice() > value.requested_target.as_slice()
    {
        value.seek_complete = true;
    }
    if seeking {
        value.seek_ordinal = value
            .seek_ordinal
            .checked_add(1)
            .ok_or_else(|| error("Proposal seek overflow"))?;
    } else {
        value.target_count = value
            .target_count
            .checked_add(1)
            .ok_or_else(|| error("Proposal target count overflow"))?;
        value.last_target = id.to_vec();
    }
    value.pending_target = None;
    Ok(true)
}
fn parse<T: TxRead>(
    reader: &mut SourceReader<'_, T>,
    value: &mut pb::LocalProposalScan,
    seeking: bool,
) -> Result<bool> {
    let mut remaining = FIELD_BATCH_MAX_COUNT;
    while let Some(frame) = value.frames.last().cloned() {
        if frame.end_bytes > reader.length_bytes() {
            return Err(error("Proposal frame exceeds source"));
        }
        if frame.offset_bytes == frame.end_bytes {
            if frame.kind == TARGET && !target_done(reader, value, frame.end_bytes, seeking)? {
                return Ok(false);
            }
            value.frames.pop();
            if seeking && value.seek_complete {
                value.frames.clear();
                return Ok(true);
            }
            continue;
        }
        if remaining == 0 {
            return Ok(false);
        }
        let Some(field) =
            super::original_input_scan::field(reader, frame.offset_bytes, frame.end_bytes)?
        else {
            return Ok(false);
        };
        remaining -= 1;
        let expected = match (frame.kind, field.number) {
            (ROW, 1 | 2 | 6) | (IDENTITY | AUTHOR | TARGET, 2) => Some(2),
            (ROW, 3 | 4 | 5 | 7 | 8 | 9 | 10) | (IDENTITY | AUTHOR | TARGET, 1) => Some(0),
            _ => None,
        };
        if expected.is_some_and(|wire| wire != field.wire) {
            return Err(error("Proposal known field has wrong wire type"));
        }
        if expected.is_none() && value.frames.len() == FRAME_MAX_COUNT {
            return Err(error("Proposal unknown recursion limit exceeded"));
        }
        if expected.is_some() {
            let seen = match frame.kind {
                ROW if !seeking && field.number != 2 => Some(&mut value.row_seen_fields),
                IDENTITY | AUTHOR | TARGET => Some(&mut value.nested_seen_fields),
                _ => None,
            };
            if let Some(seen) = seen {
                let bit = 1u32 << field.number;
                if *seen & bit != 0 {
                    return Err(error("Duplicate proposal field"));
                }
                *seen |= bit;
            }
        }
        let mut nested = None;
        match (frame.kind, field.number) {
            (ROW, 2) => {
                value.pending_target = Some(Default::default());
                nested = Some(TARGET);
            }
            (ROW, 1) if !seeking => nested = Some(IDENTITY),
            (ROW, 6) if !seeking => {
                let d = digest_mut(value, AUTHOR)?;
                d.algorithm = 1;
                d.value = Some(field.span.clone());
                d.cached_value.clear();
            }
            (ROW, 3 | 4 | 5 | 7 | 8 | 9 | 10) if !seeking => {
                if field.number == 3 && field.scalar > i32::MAX as u64 {
                    return Err(error("Invalid proposal reason"));
                }
                let m = value
                    .metadata
                    .as_mut()
                    .ok_or_else(|| error("Missing proposal metadata"))?;
                match field.number {
                    3 => m.reason = field.scalar as u32,
                    4 => m.pending_since_epoch_ms = field.scalar,
                    5 => m.grace_ms = field.scalar,
                    7 => m.sequence = field.scalar,
                    8 => m.time_epoch_ms = field.scalar,
                    9 => m.local_drop_margin_ms = field.scalar,
                    10 => m.store_gc_delay_ms = field.scalar,
                    _ => {}
                }
            }
            (IDENTITY | AUTHOR | TARGET, 1) => {
                if field.scalar > i32::MAX as u64 {
                    return Err(error("Invalid proposal digest algorithm"));
                }
                digest_mut(value, frame.kind)?.algorithm = field.scalar as u32
            }
            (IDENTITY | AUTHOR | TARGET, 2) => {
                let d = digest_mut(value, frame.kind)?;
                d.value = Some(field.span.clone());
                d.cached_value.clear();
            }
            _ => {}
        }
        value
            .frames
            .last_mut()
            .ok_or_else(|| error("Missing proposal frame"))?
            .offset_bytes = field.next_bytes;
        if let Some(kind) = nested {
            value.nested_seen_fields = 0;
            push(value, kind, field.span.offset_bytes, field.next_bytes)?;
        }
    }
    if seeking {
        if value.seek_ordinal != value.target_count {
            return Err(error("Proposal seek target count disagrees"));
        }
        value.seek_complete = true;
    }
    Ok(true)
}

fn set_request(
    value: &mut pb::LocalProposalScan,
    request: Request,
    length_bytes: u64,
) -> Result<()> {
    let (kind, ordinal, target) = match request {
        Request::Ordinal(n) => (REQUEST_ORDINAL, n, Vec::new()),
        Request::Target(id) => (REQUEST_TARGET, 0, id.0.to_vec()),
    };
    if value.request_kind == Some(kind)
        && value.requested_ordinal == ordinal
        && value.requested_target == target
    {
        return Ok(());
    }
    if value.phase < P_COMPLETE && value.request_kind.is_some() {
        return Err(error("Pending proposal request changed"));
    }
    let start = value
        .selected_ordinal
        .filter(|n| {
            if kind == REQUEST_ORDINAL {
                ordinal > *n
            } else {
                target > value.selected_target
            }
        })
        .map(|n| (value.selected_next_offset_bytes, n + 1))
        .unwrap_or((0, 0));
    value.request_kind = Some(kind);
    value.requested_ordinal = ordinal;
    value.requested_target = target;
    value.selected_target.clear();
    value.selected_ordinal = None;
    value.selected_next_offset_bytes = 0;
    value.seek_complete = false;
    if value.phase == P_COMPLETE {
        value.frames.clear();
        value.pending_target = None;
        value.seek_ordinal = start.1;
        push(value, ROW, start.0, length_bytes)?;
    }
    Ok(())
}
fn advance<T: TxRead>(
    reader: &mut SourceReader<'_, T>,
    id: &RetirementId,
    request: Request,
    value: &mut pb::LocalProposalScan,
) -> Result<Option<View>> {
    validate(value)?;
    let mut next = value.clone();
    if next.phase == P_FRESH
        || next
            .input_bytes
            .as_ref()
            .is_some_and(|raw| raw.source_fingerprint != reader.fingerprint())
    {
        next = pb::LocalProposalScan {
            phase: P_FIELDS,
            proposal_identity: id.0.to_vec(),
            input_bytes: Some(Default::default()),
            metadata: Some(Default::default()),
            identity: Some(Default::default()),
            author: Some(Default::default()),
            ..Default::default()
        };
        push(&mut next, ROW, 0, reader.length_bytes())?;
    }
    if next.proposal_identity != id.0 {
        return Err(error("Proposal identity changed"));
    }
    set_request(&mut next, request, reader.length_bytes())?;
    reader.prepare_scan(
        next.input_bytes
            .as_mut()
            .ok_or_else(|| error("Missing proposal byte scan"))?,
    )?;
    if next.phase == P_FIELDS && parse(reader, &mut next, false)? {
        let ident = next
            .identity
            .as_mut()
            .ok_or_else(|| error("Missing proposal identity"))?;
        if !small(reader, ident)? {
            *value = next;
            return Ok(None);
        }
        let ident = identity(ident, false)?;
        let author = next
            .author
            .as_mut()
            .ok_or_else(|| error("Missing proposal author"))?;
        if !small(reader, author)? {
            *value = next;
            return Ok(None);
        }
        let author = identity(author, true)?;
        if ident != id.0 {
            return Err(error("Proposal row identity disagrees"));
        }
        let meta = next
            .metadata
            .as_mut()
            .ok_or_else(|| error("Missing proposal fields"))?;
        crate::core::wire::records::reason_from_proto(meta.reason)?;
        meta.identity = ident.to_vec();
        meta.author = author.to_vec();
        next.phase = P_HASH;
        next.seek_complete = true;
    }
    if next.phase == P_HASH
        && reader.advance_raw(
            next.input_bytes
                .as_mut()
                .ok_or_else(|| error("Missing proposal raw"))?,
            |_, _| Ok(()),
        )?
    {
        next.phase = P_COMPLETE;
    }
    if next.phase == P_COMPLETE && !next.seek_complete {
        parse(reader, &mut next, true)?;
    }
    validate(&next)?;
    let result = if next.phase == P_COMPLETE && next.seek_complete {
        Some(View {
            id: *id,
            metadata: next
                .metadata
                .clone()
                .ok_or_else(|| error("Missing complete proposal"))?,
            target_count: next.target_count,
            target: if next.selected_target.is_empty() {
                None
            } else {
                Some(VersionId(crate::core::helpers::try_bytes_into(
                    &next.selected_target,
                )?))
            },
        })
    } else {
        None
    };
    *value = next;
    Ok(result)
}

// This session never leaves one process_due call or changes its proposal sources.
// It retains one root/manifest and one physical page, and a new writer reopens it.
pub(super) struct Session<'tx, 'db> {
    tx: &'tx WriteTx<'db>,
    loaded: Option<(
        RetirementId,
        pb::LocalProposalScan,
        super::local_value_pages::SourceCache,
    )>,
}
impl<'tx, 'db> Session<'tx, 'db> {
    pub(super) fn new(tx: &'tx WriteTx<'db>) -> Self {
        Self { tx, loaded: None }
    }
    pub(super) fn read(
        &mut self,
        id: &RetirementId,
        request: Request,
        budget: &mut ByteBudget,
    ) -> Result<Option<View>> {
        let mut key = PREFIX.to_vec();
        key.extend_from_slice(&id.0);
        let cached = self.loaded.take().filter(|(loaded, _, _)| loaded == id);
        let (mut value, cached) = if let Some((_, value, reader)) = cached {
            (value, Some(reader))
        } else {
            let value =
                match self
                    .tx
                    .get_raw_bounded(Table::Settings, &key, CHECKPOINT_MAX_BYTES)?
                {
                    Some(sealed) => pb::LocalProposalScan::decode_wire(&self.tx.crypto().open(
                        Table::Settings.name(),
                        &key,
                        &sealed,
                    )?)?,
                    None => fresh(),
                };
            (value, None)
        };
        let old = value.clone();
        let mut reader = if let Some(cached) = cached {
            SourceReader::resume(self.tx, cached, budget)
        } else {
            let Some(reader) =
                SourceReader::open_scan(self.tx, Table::Retirements, &id.0, &[], budget)?
            else {
                return Ok(None);
            };
            reader
        };
        let result = advance(&mut reader, id, request, &mut value);
        let cache = reader.suspend();
        if result.is_ok() && value != old {
            self.tx.put_sealed(Table::Settings, &key, &value)?;
        }
        self.loaded = Some((*id, value, cache));
        result
    }
}

pub(super) fn reset(tx: &WriteTx<'_>) -> Result<()> {
    let mut start = PREFIX.to_vec();
    let mut end = start.clone();
    end.extend_from_slice(&[0xff; 33]);
    loop {
        let page = tx.range_raw(Table::Settings, &start, Some(&end), 512)?;
        if page.is_empty() {
            break;
        }
        for (key, _) in &page {
            if key.len() != PREFIX.len() + 32 {
                return Err(error("Invalid proposal checkpoint key"));
            }
            tx.remove_raw(Table::Settings, key)?;
        }
        start = page
            .last()
            .ok_or_else(|| error("Missing proposal checkpoint page"))?
            .0
            .clone();
        start.push(0);
    }
    Ok(())
}
