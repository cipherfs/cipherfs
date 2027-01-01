//! Complete native cancellation/outcome sources under the due byte allowance.
use super::local_value_pages::{ByteBudget, SourceCache, SourceReader};
use super::metadata_store::{Table, TxRead, WriteTx};
use super::proposal_input::{identity, small, validate_digest};
use crate::core::index::{RetirementId, VersionId};
use crate::core::wire::{WireValue, metadata_generated as pb};
use crate::core::{Error, Result};
use prost::Message;

const CANCEL: i32 = pb::LocalRetirementControlKind::CancellationList as i32;
const REJECTED: i32 = pb::LocalRetirementControlKind::SortedRejectedTargetSet as i32;
const LIST: i32 = 1;
const CANCELLATION: i32 = 2;
const AUTHOR: i32 = 3;
const DIGEST: i32 = 4;
// Matches `crate::core::wire::primitives` MAX_PROTOBUF_DEPTH (64 nested levels + root).
const FRAME_MAX_COUNT: usize = 65;
const FIELD_BATCH_MAX_COUNT: usize = 131072;
const CHECKPOINT_MAX_BYTES: usize = 32768;
pub(in crate::core) const PREFIX: &[u8] = b"retirement-control-scan/v1/";

#[cfg(test)]
#[cfg(feature = "work-metrics")]
mod tests;

fn error(message: &str) -> Error {
    Error::Corrupted(message.into())
}
fn table(kind: i32) -> Result<Table> {
    match kind {
        CANCEL => Ok(Table::RetirementCancels),
        REJECTED => Ok(Table::RetirementRejected),
        _ => Err(error("Invalid retirement control kind")),
    }
}
const C_FRESH: i32 = pb::LocalRetirementControlScanPhase::Fresh as i32;
const C_FIELDS: i32 = pb::LocalRetirementControlScanPhase::NativeFields as i32;
const C_HASH: i32 = pb::LocalRetirementControlScanPhase::CompleteRawHash as i32;
const C_COMPLETE: i32 = pb::LocalRetirementControlScanPhase::Complete as i32;

fn fresh() -> pb::LocalRetirementControlScan {
    pb::LocalRetirementControlScan {
        phase: C_FRESH,
        ..Default::default()
    }
}

fn validate(value: &pb::LocalRetirementControlScan) -> Result<()> {
    if value.phase == C_FRESH {
        return if value == &fresh() {
            Ok(())
        } else {
            Err(error("Invalid fresh retirement control scan"))
        };
    }
    table(
        value
            .kind
            .ok_or_else(|| error("Missing retirement control kind"))?,
    )?;
    let raw = value
        .input_bytes
        .as_ref()
        .ok_or_else(|| error("Missing control raw cursor"))?;
    super::local_value_pages::validate_scan(raw)?;
    if !(C_FIELDS..=C_COMPLETE).contains(&value.phase)
        || value.proposal_identity.len() != 32
        || value.cancellation_seen_fields & !0b1110 != 0
        || value.nested_seen_fields & !0b110 != 0
        || (value.cancellation.is_none() && value.cancellation_seen_fields != 0)
        || value.frames.len() > FRAME_MAX_COUNT
        || value
            .frames
            .iter()
            .any(|f| !(LIST..=DIGEST).contains(&f.kind) || f.offset_bytes > f.end_bytes)
        || value.cancellation.is_some() != value.frames.iter().any(|f| f.kind == CANCELLATION)
        || value.rejected_target.is_some() != value.frames.iter().any(|f| f.kind == DIGEST)
        || (value.phase == C_HASH
            && (!value.frames.is_empty()
                || value.cancellation.is_some()
                || value.rejected_target.is_some()))
        || (value.phase < C_COMPLETE && raw.complete)
        || (value.phase == C_COMPLETE && !raw.complete)
        || (value.phase == C_COMPLETE && value.query_complete && !value.frames.is_empty())
    {
        return Err(error("Invalid retirement control checkpoint"));
    }
    if value.kind == Some(CANCEL) {
        if value.rejected_target.is_some()
            || !value.last_target.is_empty()
            || !value.requested_target.is_empty()
            || value.found
            || !value.anchor_target.is_empty()
            || value.anchor_ordinal.is_some()
            || (value.record_count != 0) != value.minimum_time_epoch_ms.is_some()
        {
            return Err(error("Cancellation cursor contains outcome state"));
        }
    } else if value.cancellation.is_some()
        || value.minimum_time_epoch_ms.is_some()
        || value.requested_target.len() != 32
        || (value.record_count == 0) != value.last_target.is_empty()
        || (!value.last_target.is_empty() && value.last_target.len() != 32)
        || value.anchor_ordinal.is_some() != !value.anchor_target.is_empty()
        || (!value.anchor_target.is_empty() && value.anchor_target.len() != 32)
        || value
            .anchor_ordinal
            .is_some_and(|n| n >= value.record_count)
        || (value.phase == C_COMPLETE && value.seek_ordinal > value.record_count)
        || (value.found && value.anchor_target != value.requested_target)
    {
        return Err(error("Invalid rejected-target checkpoint"));
    }
    if let Some(c) = &value.cancellation {
        if let Some(d) = &c.author {
            validate_digest(d)?;
        }
    }
    if let Some(d) = &value.rejected_target {
        validate_digest(d)?;
    }
    Ok(())
}
impl WireValue for pb::LocalRetirementControlScan {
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
fn push(value: &mut pb::LocalRetirementControlScan, kind: i32, at: u64, end: u64) -> Result<()> {
    if value.frames.len() == FRAME_MAX_COUNT {
        return Err(error("Control protobuf recursion limit exceeded"));
    }
    value.frames.push(pb::LocalProtobufFrame {
        kind,
        offset_bytes: at,
        end_bytes: end,
    });
    Ok(())
}
fn pending_digest(
    value: &mut pb::LocalRetirementControlScan,
    frame: i32,
) -> Result<&mut pb::LocalProposalDigest> {
    if frame == AUTHOR {
        value.cancellation.as_mut().and_then(|c| c.author.as_mut())
    } else {
        value.rejected_target.as_mut()
    }
    .ok_or_else(|| error("Missing control digest state"))
}
fn finish<T: TxRead>(
    reader: &mut SourceReader<'_, T>,
    value: &mut pb::LocalRetirementControlScan,
    frame: &pb::LocalProtobufFrame,
    seeking: bool,
) -> Result<bool> {
    if frame.kind == CANCELLATION {
        let c = value
            .cancellation
            .as_mut()
            .ok_or_else(|| error("Missing cancellation state"))?;
        let author = c
            .author
            .as_mut()
            .ok_or_else(|| error("Missing cancellation author"))?;
        if !small(reader, author)? {
            return Ok(false);
        }
        identity(author, true)?;
        value.minimum_time_epoch_ms = Some(
            value
                .minimum_time_epoch_ms
                .map_or(c.time_epoch_ms, |old| old.min(c.time_epoch_ms)),
        );
        value.record_count = value
            .record_count
            .checked_add(1)
            .ok_or_else(|| error("Cancellation count overflow"))?;
        value.cancellation = None;
        value.cancellation_seen_fields = 0;
        value.nested_seen_fields = 0;
    } else if frame.kind == DIGEST {
        let digest = value
            .rejected_target
            .as_mut()
            .ok_or_else(|| error("Missing rejected target"))?;
        if !small(reader, digest)? {
            return Ok(false);
        }
        let id = identity(digest, false)?;
        let ordinal = if seeking {
            value.seek_ordinal
        } else {
            value.record_count
        };
        if !seeking
            && !value.last_target.is_empty()
            && value.last_target.as_slice() >= id.as_slice()
        {
            return Err(error("Unordered or duplicate rejected target"));
        }
        if id.as_slice() <= value.requested_target.as_slice() {
            value.anchor_target = id.to_vec();
            value.anchor_ordinal = Some(ordinal);
            value.anchor_next_offset_bytes = frame.end_bytes;
        }
        if id.as_slice() == value.requested_target.as_slice() {
            value.found = true;
        }
        if seeking {
            value.seek_ordinal = value
                .seek_ordinal
                .checked_add(1)
                .ok_or_else(|| error("Control seek overflow"))?;
            if id.as_slice() >= value.requested_target.as_slice() {
                value.query_complete = true;
            }
        } else {
            value.last_target = id.to_vec();
            value.record_count = value
                .record_count
                .checked_add(1)
                .ok_or_else(|| error("Rejected count overflow"))?;
        }
        value.rejected_target = None;
        value.nested_seen_fields = 0;
    }
    Ok(true)
}
fn parse<T: TxRead>(
    reader: &mut SourceReader<'_, T>,
    value: &mut pb::LocalRetirementControlScan,
    seeking: bool,
) -> Result<bool> {
    let mut remaining = FIELD_BATCH_MAX_COUNT;
    while let Some(frame) = value.frames.last().cloned() {
        if frame.end_bytes > reader.length_bytes() {
            return Err(error("Control frame exceeds source"));
        }
        if frame.offset_bytes == frame.end_bytes {
            if !finish(reader, value, &frame, seeking)? {
                return Ok(false);
            }
            value.frames.pop();
            if seeking && value.query_complete {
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
            (LIST | CANCELLATION, 1) | (AUTHOR | DIGEST, 2) => Some(2),
            (CANCELLATION, 2 | 3) | (AUTHOR | DIGEST, 1) => Some(0),
            _ => None,
        };
        if expected.is_some_and(|wire| wire != field.wire) {
            return Err(error("Known control field has wrong wire type"));
        }
        let seen = match (frame.kind, field.number) {
            (CANCELLATION, 1..=3) => Some(&mut value.cancellation_seen_fields),
            (AUTHOR | DIGEST, 1 | 2) => Some(&mut value.nested_seen_fields),
            _ => None,
        };
        if let Some(seen) = seen {
            let bit = 1u32 << field.number;
            if *seen & bit != 0 {
                return Err(error("Duplicate control field"));
            }
            *seen |= bit;
        }
        if matches!(frame.kind, AUTHOR | DIGEST)
            && field.number == 1
            && field.scalar > u32::MAX as u64
        {
            return Err(error("Control algorithm exceeds uint32"));
        }
        if expected.is_none() && value.frames.len() == FRAME_MAX_COUNT {
            return Err(error("Control unknown recursion limit exceeded"));
        }
        let mut nested = None;
        match (frame.kind, field.number) {
            (LIST, 1) if value.kind == Some(CANCEL) => {
                value.cancellation = Some(Default::default());
                nested = Some(CANCELLATION);
            }
            (LIST, 1) => {
                value.rejected_target = Some(Default::default());
                nested = Some(DIGEST);
            }
            (CANCELLATION, 1) => {
                let d = value
                    .cancellation
                    .as_mut()
                    .ok_or_else(|| error("Missing cancellation"))?
                    .author
                    .get_or_insert_default();
                d.algorithm = 1;
                d.value = Some(field.span.clone());
                d.cached_value.clear();
            }
            (CANCELLATION, 2) => {
                value
                    .cancellation
                    .as_mut()
                    .ok_or_else(|| error("Missing cancellation"))?
                    .sequence = field.scalar
            }
            (CANCELLATION, 3) => {
                value
                    .cancellation
                    .as_mut()
                    .ok_or_else(|| error("Missing cancellation"))?
                    .time_epoch_ms = field.scalar
            }
            (AUTHOR | DIGEST, 1) => {
                pending_digest(value, frame.kind)?.algorithm = field.scalar as u32
            }
            (AUTHOR | DIGEST, 2) => {
                let d = pending_digest(value, frame.kind)?;
                d.value = Some(field.span.clone());
                d.cached_value.clear();
            }
            _ => {}
        }
        value
            .frames
            .last_mut()
            .ok_or_else(|| error("Missing control frame"))?
            .offset_bytes = field.next_bytes;
        if let Some(kind) = nested {
            push(value, kind, field.span.offset_bytes, field.next_bytes)?;
        }
    }
    if seeking && value.seek_ordinal != value.record_count {
        return Err(error("Control seek count disagrees"));
    }
    value.query_complete = true;
    Ok(true)
}
fn request(
    value: &mut pb::LocalRetirementControlScan,
    target: Option<VersionId>,
    length_bytes: u64,
) -> Result<()> {
    if value.kind == Some(CANCEL) {
        return Ok(());
    }
    let target = target
        .ok_or_else(|| error("Missing rejected-target request"))?
        .0;
    if value.requested_target == target {
        return Ok(());
    }
    if value.phase < C_COMPLETE && !value.requested_target.is_empty() {
        return Err(error("Pending control membership request changed"));
    }
    value.requested_target = target.to_vec();
    value.found = false;
    value.query_complete = false;
    if value.phase == C_COMPLETE {
        value.frames.clear();
        value.rejected_target = None;
        if value.record_count == 0 || target.as_slice() > value.last_target.as_slice() {
            value.query_complete = true;
            return Ok(());
        }
        let (at, ordinal) = if !value.anchor_target.is_empty()
            && target.as_slice() >= value.anchor_target.as_slice()
        {
            if value.anchor_target == target {
                value.found = true;
                value.query_complete = true;
                return Ok(());
            }
            (
                value.anchor_next_offset_bytes,
                value
                    .anchor_ordinal
                    .ok_or_else(|| error("Missing control witness ordinal"))?
                    + 1,
            )
        } else {
            value.anchor_target.clear();
            value.anchor_ordinal = None;
            value.anchor_next_offset_bytes = 0;
            (0, 0)
        };
        value.seek_ordinal = ordinal;
        push(value, LIST, at, length_bytes)?;
    }
    Ok(())
}
fn advance<T: TxRead>(
    reader: &mut SourceReader<'_, T>,
    kind: i32,
    id: &RetirementId,
    target: Option<VersionId>,
    value: &mut pb::LocalRetirementControlScan,
) -> Result<bool> {
    validate(value)?;
    if value.phase != C_FRESH && (value.kind != Some(kind) || value.proposal_identity != id.0) {
        return Err(error("Control checkpoint scope changed"));
    }
    let mut next = value.clone();
    if next.phase == C_FRESH
        || next
            .input_bytes
            .as_ref()
            .is_some_and(|r| r.source_fingerprint != reader.fingerprint())
    {
        next = pb::LocalRetirementControlScan {
            phase: C_FIELDS,
            kind: Some(kind),
            proposal_identity: id.0.to_vec(),
            input_bytes: Some(Default::default()),
            ..Default::default()
        };
        push(&mut next, LIST, 0, reader.length_bytes())?;
    }
    request(&mut next, target, reader.length_bytes())?;
    reader.prepare_scan(
        next.input_bytes
            .as_mut()
            .ok_or_else(|| error("Missing control raw state"))?,
    )?;
    if next.phase == C_FIELDS && parse(reader, &mut next, false)? {
        next.phase = C_HASH;
    }
    if next.phase == C_HASH
        && reader.advance_raw(
            next.input_bytes
                .as_mut()
                .ok_or_else(|| error("Missing control bytes"))?,
            |_, _| Ok(()),
        )?
    {
        next.phase = C_COMPLETE;
    }
    if next.phase == C_COMPLETE && !next.query_complete {
        parse(reader, &mut next, true)?;
    }
    validate(&next)?;
    let complete = next.phase == C_COMPLETE && next.query_complete;
    *value = next;
    Ok(complete)
}

enum Cached {
    Absent(RetirementId),
    Present(RetirementId, pb::LocalRetirementControlScan, SourceCache),
}
// Proposal and control tables remain unchanged for the entire due-call session.
pub(super) struct Session<'tx, 'db> {
    tx: &'tx WriteTx<'db>,
    cancellations: Option<Cached>,
    rejected: Option<Cached>,
}
impl<'tx, 'db> Session<'tx, 'db> {
    pub(super) fn new(tx: &'tx WriteTx<'db>) -> Self {
        Self {
            tx,
            cancellations: None,
            rejected: None,
        }
    }
    fn read(
        &mut self,
        kind: i32,
        id: &RetirementId,
        target: Option<VersionId>,
        budget: &mut ByteBudget,
    ) -> Result<Option<(Option<u64>, bool)>> {
        let slot = if kind == CANCEL {
            &mut self.cancellations
        } else {
            &mut self.rejected
        };
        let cached = slot.take();
        if matches!(&cached, Some(Cached::Absent(old)) if old == id) {
            *slot = cached;
            return Ok(Some((None, false)));
        }
        let mut key = PREFIX.to_vec();
        key.push(kind as u8);
        key.extend_from_slice(&id.0);
        let (mut value, mut reader) =
            match cached.filter(|c| matches!(c, Cached::Present(old, _, _) if old == id)) {
                Some(Cached::Present(old, value, cache)) => {
                    let _ = old;
                    (value, SourceReader::resume(self.tx, cache, budget))
                }
                _ => {
                    let table = table(kind)?;
                    if self.tx.get_raw_prefix(table, &id.0, 1)?.is_none() {
                        *slot = Some(Cached::Absent(*id));
                        return Ok(Some((None, false)));
                    }
                    let Some(reader) = SourceReader::open_scan(self.tx, table, &id.0, &[], budget)?
                    else {
                        return Ok(None);
                    };
                    let value = match self.tx.get_raw_bounded(
                        Table::Settings,
                        &key,
                        CHECKPOINT_MAX_BYTES,
                    )? {
                        Some(sealed) => pb::LocalRetirementControlScan::decode_wire(
                            &self
                                .tx
                                .crypto()
                                .open(Table::Settings.name(), &key, &sealed)?,
                        )?,
                        None => fresh(),
                    };
                    (value, reader)
                }
            };
        let old = value.clone();
        let complete = advance(&mut reader, kind, id, target, &mut value);
        let cache = reader.suspend();
        if complete.is_ok() && value != old {
            self.tx.put_sealed(Table::Settings, &key, &value)?;
        }
        let result =
            complete.map(|ready| ready.then_some((value.minimum_time_epoch_ms, value.found)));
        *slot = Some(Cached::Present(*id, value, cache));
        result
    }
    /// Any authenticated cancellation of the proposal cancels it, whatever its
    /// timestamp, as `retirement::cancelled_at` decides (FORMAT.md section 8).
    pub(super) fn cancelled(
        &mut self,
        id: &RetirementId,
        budget: &mut ByteBudget,
    ) -> Result<Option<bool>> {
        Ok(self
            .read(CANCEL, id, None, budget)?
            .map(|(time, _)| time.is_some()))
    }
    pub(super) fn rejected(
        &mut self,
        id: &RetirementId,
        target: VersionId,
        budget: &mut ByteBudget,
    ) -> Result<Option<bool>> {
        let Some(found) = self
            .read(REJECTED, id, Some(target), budget)?
            .map(|(_, found)| found)
        else {
            return Ok(None);
        };
        Ok(Some(
            found || super::retirement_outcomes::contains(self.tx, id, &target)?,
        ))
    }
}

pub(super) fn reset(tx: &WriteTx<'_>) -> Result<()> {
    let mut start = PREFIX.to_vec();
    let mut end = start.clone();
    end.extend_from_slice(&[0xff; 34]);
    loop {
        let page = tx.range_raw(
            Table::Settings,
            &start,
            Some(&end),
            super::retirement_work::TARGET_PAGE_ENTRY_COUNT,
        )?;
        if page.is_empty() {
            break;
        }
        for (key, _) in &page {
            if key.len() != PREFIX.len() + 33 || !matches!(key[PREFIX.len()], 1 | 2) {
                return Err(error("Invalid control checkpoint key"));
            }
            tx.remove_raw(Table::Settings, key)?;
        }
        start = page
            .last()
            .ok_or_else(|| error("Missing control checkpoint page"))?
            .0
            .clone();
        start.push(0);
    }
    Ok(())
}
