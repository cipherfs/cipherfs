//! One-at-a-time parent/unit validation over authenticated original positions.
use super::local_value_pages::{ByteBudget, SourceReader};
use super::metadata_store::{Table, TxRead};
use super::original_input_scan::field;
use crate::core::index::{UnitRef, VersionId};
use crate::core::wire::metadata_generated as pb;
use crate::core::{Error, Result};

pub(super) const REFS_FRESH: i32 = pb::LocalOriginalReferencesPhase::Fresh as i32;
pub(super) const REFS_PARENTS: i32 = pb::LocalOriginalReferencesPhase::Parents as i32;
pub(super) const REFS_UNITS: i32 = pb::LocalOriginalReferencesPhase::Units as i32;
pub(super) const REFS_COMPLETE: i32 = pb::LocalOriginalReferencesPhase::Complete as i32;

fn fresh() -> pb::LocalOriginalReferences {
    pb::LocalOriginalReferences {
        phase: REFS_FRESH,
        ..Default::default()
    }
}

const ROOT: i32 = 1;
const CONTENT: i32 = 2;
const UNIT: i32 = 3;
const HASH: i32 = 4;
// Matches `crate::core::wire::primitives` MAX_PROTOBUF_DEPTH (64 nested levels + root).
const FRAME_MAX_COUNT: usize = 65;
const FIELD_LIMIT: usize = 131072;

fn error(message: &str) -> Error {
    Error::Corrupted(message.into())
}
fn push(frames: &mut Vec<pb::LocalProtobufFrame>, kind: i32, start: u64, end: u64) -> Result<()> {
    if frames.len() >= FRAME_MAX_COUNT || start > end {
        return Err(error("Invalid original reference frame"));
    }
    frames.push(pb::LocalProtobufFrame {
        kind,
        offset_bytes: start,
        end_bytes: end,
    });
    Ok(())
}

pub(super) fn validate(value: &pb::LocalOriginalReferences) -> Result<()> {
    if value.phase == REFS_FRESH {
        return if value == &fresh() {
            Ok(())
        } else {
            Err(error("Invalid fresh original reference iterator"))
        };
    }
    if !(REFS_PARENTS..=REFS_COMPLETE).contains(&value.phase)
        || (value.phase == REFS_COMPLETE && (!value.frames.is_empty() || value.pending.is_some()))
        || !matches!(value.watched_parent.len(), 0 | 32)
        || (value.watched_parent_ordinal.is_none() && !value.watched_parent.is_empty())
        || (value.phase == REFS_COMPLETE
            && value.watched_parent_ordinal.is_some()
            && value.watched_parent.len() != 32)
    {
        return Err(error("Invalid original reference phase"));
    }
    let valid_frames = |frames: &[pb::LocalProtobufFrame], allowed: &[i32]| {
        frames.len() <= FRAME_MAX_COUNT
            && frames
                .iter()
                .all(|f| allowed.contains(&f.kind) && f.offset_bytes <= f.end_bytes)
    };
    if !valid_frames(&value.frames, &[ROOT, CONTENT]) {
        return Err(error("Invalid original reference traversal"));
    }
    if let Some(p) = &value.pending {
        if !valid_frames(&p.frames, &[UNIT, HASH]) || !matches!(p.hash_value.len(), 0 | 32) {
            return Err(error("Invalid pending original occurrence"));
        }
        for span in [&p.hash].into_iter().flatten() {
            if span.offset_bytes.checked_add(span.length_bytes).is_none() {
                return Err(error("Original reference range overflow"));
            }
        }
    }
    Ok(())
}

fn next_field<T: TxRead>(
    reader: &mut SourceReader<'_, T>,
    frames: &mut Vec<pb::LocalProtobufFrame>,
    remaining: &mut usize,
) -> Result<Option<(i32, super::original_input_scan::Field)>> {
    loop {
        let Some(frame) = frames.last().cloned() else {
            return Ok(None);
        };
        if frame.end_bytes > reader.length_bytes() {
            return Err(error("Original reference exceeds source"));
        }
        if frame.offset_bytes == frame.end_bytes {
            frames.pop();
            continue;
        }
        if *remaining == 0 {
            return Ok(None);
        }
        let Some(f) = field(reader, frame.offset_bytes, frame.end_bytes)? else {
            return Ok(None);
        };
        *remaining -= 1;
        frames
            .last_mut()
            .ok_or_else(|| error("Missing reference frame"))?
            .offset_bytes = f.next_bytes;
        return Ok(Some((frame.kind, f)));
    }
}

fn finish_bytes<T: TxRead>(
    reader: &mut SourceReader<'_, T>,
    span: &Option<pb::LocalValueSpan>,
    count: usize,
) -> Result<Option<Vec<u8>>> {
    let span = span
        .as_ref()
        .ok_or_else(|| error("Missing required original reference value"))?;
    if span.length_bytes != count as u64 {
        return Err(error("Invalid original reference value length"));
    }
    Ok(reader.read(span.offset_bytes, count)?.map(|b| b.to_vec()))
}

fn advance_occurrence<T: TxRead>(
    reader: &mut SourceReader<'_, T>,
    p: &mut pb::LocalOriginalOccurrence,
    fields: &mut usize,
) -> Result<bool> {
    while let Some((kind, f)) = next_field(reader, &mut p.frames, fields)? {
        match (kind, f.number) {
            (UNIT, 1) => {
                if f.wire != 2 {
                    return Err(error("Invalid original unit digest wire type"));
                }
                p.has_hash = true;
                push(&mut p.frames, HASH, f.span.offset_bytes, f.next_bytes)?;
            }
            (UNIT, 2) => p.plaintext_length_bytes = f.scalar as u32,
            (HASH, 1) => p.hash_algorithm = f.scalar as u32,
            (HASH, 2) => p.hash = Some(f.span),
            _ => {}
        }
    }
    if !p.frames.is_empty() {
        return Ok(false);
    }
    if !p.has_hash || p.hash_algorithm != 1 {
        return Err(error("Invalid original reference hash algorithm"));
    }
    if p.hash_value.is_empty() {
        let Some(bytes) = finish_bytes(reader, &p.hash, 32)? else {
            return Ok(false);
        };
        p.hash_value = bytes;
    }
    Ok(true)
}

fn unit(p: &pb::LocalOriginalOccurrence, semantics: &pb::LocalVersionSemantics) -> Result<UnitRef> {
    // Reuse the native unit rules on one bounded occurrence.
    let mut body =
        crate::core::wire::records::decode_content_metadata(&semantics.content_projection)?;
    let unit = UnitRef {
        id: crate::core::helpers::try_bytes_into(&p.hash_value)?,
        plain_len: p.plaintext_length_bytes,
    };
    body.size = u64::from(unit.plain_len);
    body.units.push(unit.clone());
    body.validate()?;
    Ok(unit)
}

/// Units of a content root, read page by page by ordinal; the current leaf
/// stays in memory between ordinals of one call.
struct PageUnits<'a, T> {
    tx: &'a T,
    root: crate::core::index::manifest::ManifestPage,
    leaf: Option<(usize, Vec<UnitRef>)>,
}

impl<'a, T: TxRead> PageUnits<'a, T> {
    fn open(tx: &'a T, semantics: &pb::LocalVersionSemantics) -> Result<Option<Self>> {
        if semantics.content_root_value.is_empty() {
            return Ok(None);
        }
        let digest = crate::core::helpers::try_bytes_into(&semantics.content_root_value)?;
        let root = super::manifest_pages::get(tx, &digest)?
            .ok_or_else(|| Error::NotFound("Manifest page is not held".into()))?;
        Ok(Some(Self {
            tx,
            root,
            leaf: None,
        }))
    }

    fn unit(&mut self, ordinal: u64) -> Result<UnitRef> {
        use crate::core::index::manifest::{MANIFEST_LEAF_MAX_UNITS, ManifestPage};
        let ordinal = usize::try_from(ordinal).map_err(|_| error("Unit ordinal overflow"))?;
        let within = match &self.root {
            ManifestPage::Leaf(units) => {
                return units
                    .get(ordinal)
                    .copied()
                    .ok_or_else(|| error("Extra manifest unit"));
            }
            ManifestPage::Root(leaves) => {
                let page = ordinal / MANIFEST_LEAF_MAX_UNITS;
                let digest = leaves
                    .get(page)
                    .ok_or_else(|| error("Extra manifest unit"))?;
                if self.leaf.as_ref().map(|(held, _)| *held) != Some(page) {
                    let ManifestPage::Leaf(units) = super::manifest_pages::get(self.tx, digest)?
                        .ok_or_else(|| Error::NotFound("Manifest page is not held".into()))?
                    else {
                        return Err(error("A manifest root lists a root page"));
                    };
                    self.leaf = Some((page, units));
                }
                ordinal % MANIFEST_LEAF_MAX_UNITS
            }
        };
        self.leaf
            .as_ref()
            .and_then(|(_, units)| units.get(within))
            .copied()
            .ok_or_else(|| error("Extra manifest unit"))
    }
}

/// Authenticate each original ordinal before advancing. Handled faults preserve
/// both cursors; a byte-quota yield retains only positions and one small item.
#[allow(clippy::too_many_arguments)]
pub(super) fn advance<T: TxRead>(
    tx: &T,
    table: Table,
    key: &[u8],
    id: &VersionId,
    source: &pb::LocalVersionScan,
    row: &pb::LocalVersionLocation,
    scan: &mut pb::LocalReferenceScan,
    remaining: &mut usize,
    bytes: &mut ByteBudget,
) -> Result<bool> {
    super::original_input_scan::validate(source)?;
    if let Some(original) = &scan.original {
        validate(original)?;
    }
    let Some(mut reader) = SourceReader::open(tx, table, key, &source.source_fingerprint, bytes)?
    else {
        return Ok(false);
    };
    advance_on_reader(tx, &mut reader, id, source, row, scan, remaining)
}

pub(super) fn advance_on_reader<T: TxRead>(
    tx: &T,
    reader: &mut SourceReader<'_, T>,
    id: &VersionId,
    source: &pb::LocalVersionScan,
    row: &pb::LocalVersionLocation,
    scan: &mut pb::LocalReferenceScan,
    remaining: &mut usize,
) -> Result<bool> {
    advance_with_watch(tx, reader, id, source, row, scan, remaining, None)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn advance_parent_watched<T: TxRead>(
    tx: &T,
    reader: &mut SourceReader<'_, T>,
    id: &VersionId,
    source: &pb::LocalVersionScan,
    row: &pb::LocalVersionLocation,
    scan: &mut pb::LocalReferenceScan,
    remaining: &mut usize,
    ordinal: u64,
) -> Result<bool> {
    advance_with_watch(tx, reader, id, source, row, scan, remaining, Some(ordinal))
}

pub(super) enum Reference {
    Parent { ordinal: u64, parent: VersionId },
    Unit { ordinal: u64, unit: UnitRef },
}

struct WalkOptions {
    watch: Option<u64>,
    free_first: bool,
}

#[allow(clippy::too_many_arguments)]
fn advance_with_watch<T: TxRead>(
    tx: &T,
    reader: &mut SourceReader<'_, T>,
    id: &VersionId,
    source: &pb::LocalVersionScan,
    row: &pb::LocalVersionLocation,
    scan: &mut pb::LocalReferenceScan,
    remaining: &mut usize,
    watch: Option<u64>,
) -> Result<bool> {
    super::original_input_scan::validate(source)?;
    if source.phase != super::original_input_scan::SCAN_COMPLETE {
        return Err(error("References precede original authentication"));
    }
    let semantics = source
        .semantics
        .as_ref()
        .ok_or_else(|| error("Missing original semantics"))?;
    let count = usize::try_from(semantics.unit_count).map_err(|_| error("Unit count overflow"))?;
    super::reference_store::validate_shared_state(row, count)?;
    if row.shared_references_held
        && (!row.active || semantics.version_kind != super::original_semantics::KIND_CONTENT)
    {
        return Err(error("Invalid active original content ownership"));
    }
    let mut units = super::reference_store::SharedOccurrenceLookup::default();
    walk_on_reader(
        reader,
        id,
        source,
        scan,
        remaining,
        WalkOptions {
            watch,
            free_first: true,
        },
        |reference| match reference {
            Reference::Parent { ordinal, parent } => {
                super::version_children::require_parent(tx, id, &parent, ordinal)
            }
            Reference::Unit { ordinal, unit } => super::reference_store::require_shared_occurrence(
                tx, id, &unit, row, ordinal, &mut units,
            ),
        },
    )
}

/// Private retention uses a strict slot even for ordinal zero. Its callback
/// applies the same checked occurrence/parent factories as ordinary admission.
pub(super) fn advance_effects<T: TxRead>(
    reader: &mut SourceReader<'_, T>,
    id: &VersionId,
    source: &pb::LocalVersionScan,
    scan: &mut pb::LocalReferenceScan,
    remaining: &mut usize,
    apply: impl FnMut(Reference) -> Result<()>,
) -> Result<bool> {
    walk_on_reader(
        reader,
        id,
        source,
        scan,
        remaining,
        WalkOptions {
            watch: None,
            free_first: false,
        },
        apply,
    )
}

fn walk_on_reader<T: TxRead>(
    reader: &mut SourceReader<'_, T>,
    id: &VersionId,
    source: &pb::LocalVersionScan,
    scan: &mut pb::LocalReferenceScan,
    remaining: &mut usize,
    options: WalkOptions,
    mut apply: impl FnMut(Reference) -> Result<()>,
) -> Result<bool> {
    super::original_input_scan::validate(source)?;
    if source.phase != super::original_input_scan::SCAN_COMPLETE {
        return Err(error("References precede original authentication"));
    }
    super::original_input_scan::require_target(source, id)?;
    let semantics = source
        .semantics
        .as_ref()
        .ok_or_else(|| error("Missing original semantics"))?;
    let preimage = source
        .preimage
        .as_ref()
        .ok_or_else(|| error("Missing original preimage"))?;
    let end = preimage
        .offset_bytes
        .checked_add(preimage.length_bytes)
        .ok_or_else(|| error("Original preimage overflow"))?;
    let mut next = scan.clone();
    let mut refs = next.original.take().unwrap_or_else(fresh);
    validate(&refs)?;
    if next.parent_ordinal > semantics.parent_count
        || next.unit_ordinal > semantics.unit_count
        || (next.unit_ordinal > 0 && next.parent_ordinal != semantics.parent_count)
        || (next.complete != (refs.phase == REFS_COMPLETE))
        || (refs.phase == REFS_PARENTS
            && (next.unit_ordinal != 0 || refs.plaintext_total_bytes != 0))
        || (refs.phase >= REFS_UNITS && next.parent_ordinal != semantics.parent_count)
        || refs
            .frames
            .iter()
            .chain(refs.pending.iter().flat_map(|p| &p.frames))
            .any(|f| f.offset_bytes < preimage.offset_bytes || f.end_bytes > end)
        || (next.complete
            && (next.parent_ordinal != semantics.parent_count
                || next.unit_ordinal != semantics.unit_count
                || refs.phase != REFS_COMPLETE))
    {
        return Err(error("Streamed original reference cursor is out of range"));
    }
    if source.source_fingerprint != reader.fingerprint() {
        return Err(error("Original reference source changed"));
    }
    if refs.phase == REFS_FRESH {
        if next.parent_ordinal != 0 || next.unit_ordinal != 0 || next.complete {
            return Err(error("Missing streamed reference position"));
        }
        refs.phase = REFS_PARENTS;
        refs.watched_parent_ordinal = options.watch;
        push(&mut refs.frames, ROOT, preimage.offset_bytes, end)?;
    }
    if refs.watched_parent_ordinal != options.watch
        || options
            .watch
            .is_some_and(|ordinal| ordinal >= semantics.parent_count)
    {
        return Err(error(
            "Original watched parent ordinal changed or is out of range",
        ));
    }
    let mut fields = FIELD_LIMIT;
    let mut pages = PageUnits::open(reader.tx(), semantics)?;
    loop {
        let ordinal = if refs.phase == REFS_PARENTS {
            next.parent_ordinal
        } else {
            next.unit_ordinal
        };
        let charged = !options.free_first || ordinal > 0;
        if refs.phase == REFS_UNITS
            && let Some(pages) = pages.as_mut()
        {
            if ordinal == semantics.unit_count {
                if refs.plaintext_total_bytes != semantics.size_bytes {
                    return Err(error(
                        "Original units do not match the derived size and count",
                    ));
                }
                refs.phase = REFS_COMPLETE;
                next.complete = true;
                continue;
            }
            if charged && *remaining == 0 {
                break;
            }
            let unit = pages.unit(ordinal)?;
            apply(Reference::Unit { ordinal, unit })?;
            refs.plaintext_total_bytes = refs
                .plaintext_total_bytes
                .checked_add(u64::from(unit.plain_len))
                .ok_or_else(|| error("Original plaintext total overflow"))?;
            next.unit_ordinal += 1;
            if charged {
                *remaining -= 1;
            }
            continue;
        }
        if refs.pending.is_some() {
            if charged && *remaining == 0 {
                break;
            }
            let p = refs
                .pending
                .as_mut()
                .ok_or_else(|| error("Missing original occurrence"))?;
            if !advance_occurrence(reader, p, &mut fields)? {
                break;
            }
            if refs.phase == REFS_PARENTS {
                if ordinal >= semantics.parent_count {
                    return Err(error("Extra original parent"));
                }
                apply(Reference::Parent {
                    ordinal,
                    parent: VersionId(crate::core::helpers::try_bytes_into(&p.hash_value)?),
                })?;
                if refs.watched_parent_ordinal == Some(ordinal) {
                    refs.watched_parent = p.hash_value.clone();
                }
                next.parent_ordinal += 1;
            } else {
                if ordinal >= semantics.unit_count {
                    return Err(error("Extra original unit"));
                }
                let unit = unit(p, semantics)?;
                let plain_len = unit.plain_len;
                apply(Reference::Unit { ordinal, unit })?;
                refs.plaintext_total_bytes = refs
                    .plaintext_total_bytes
                    .checked_add(u64::from(plain_len))
                    .ok_or_else(|| error("Original plaintext total overflow"))?;
                next.unit_ordinal += 1;
            }
            if charged {
                *remaining -= 1;
            }
            refs.pending = None;
            continue;
        }
        if refs.phase == REFS_COMPLETE {
            break;
        }
        // Do not consume the next occurrence until a reference slot is available.
        let count = if refs.phase == REFS_PARENTS {
            semantics.parent_count
        } else {
            semantics.unit_count
        };
        if ordinal < count && charged && *remaining == 0 {
            break;
        }
        let Some((kind, f)) = next_field(reader, &mut refs.frames, &mut fields)? else {
            if !refs.frames.is_empty() {
                break;
            }
            if refs.phase == REFS_PARENTS {
                if next.parent_ordinal != semantics.parent_count {
                    return Err(error("Original parent count mismatch"));
                }
                refs.phase = REFS_UNITS;
                if semantics.version_kind == super::original_semantics::KIND_CONTENT
                    && semantics.content_root_value.is_empty()
                {
                    push(&mut refs.frames, ROOT, semantics.variant_start_bytes, end)?;
                }
            } else {
                if next.unit_ordinal != semantics.unit_count
                    || refs.plaintext_total_bytes != semantics.size_bytes
                {
                    return Err(error(
                        "Original units do not match the derived size and count",
                    ));
                }
                refs.phase = REFS_COMPLETE;
                next.complete = true;
            }
            continue;
        };
        if refs.phase == REFS_UNITS && kind == ROOT && f.number == 16 {
            push(&mut refs.frames, CONTENT, f.span.offset_bytes, f.next_bytes)?;
        } else if (refs.phase == REFS_PARENTS && kind == ROOT && f.number == 3)
            || (refs.phase == REFS_UNITS && kind == CONTENT && f.number == 17)
        {
            let mut p = pb::LocalOriginalOccurrence::default();
            let nested = if refs.phase == REFS_PARENTS {
                p.has_hash = true;
                HASH
            } else {
                UNIT
            };
            push(&mut p.frames, nested, f.span.offset_bytes, f.next_bytes)?;
            refs.pending = Some(p);
        }
    }
    validate(&refs)?;
    next.original = Some(refs);
    let done = next.complete;
    *scan = next;
    Ok(done)
}

/// Read at most one release page from saved original positions. No occurrence
/// effects are published here; the caller commits this cursor with its count plan.
#[allow(clippy::too_many_arguments)]
pub(super) fn unit_page<T: TxRead>(
    tx: &T,
    table: Table,
    key: &[u8],
    id: &VersionId,
    source: &pb::LocalVersionScan,
    cursor: &mut pb::LocalReferenceScan,
    maximum_count: usize,
    bytes: &mut ByteBudget,
) -> Result<Vec<UnitRef>> {
    if maximum_count == 0 || maximum_count > 512 {
        return Err(error("Invalid release page limit"));
    }
    super::original_input_scan::validate(source)?;
    if source.phase != super::original_input_scan::SCAN_COMPLETE {
        return Err(error("Release precedes original authentication"));
    }
    super::original_input_scan::require_target(source, id)?;
    let semantics = source
        .semantics
        .as_ref()
        .ok_or_else(|| error("Missing release semantics"))?;
    let preimage = source
        .preimage
        .as_ref()
        .ok_or_else(|| error("Missing release preimage"))?;
    if semantics.version_kind != super::original_semantics::KIND_CONTENT {
        return Err(error("Non-content input cannot release units"));
    }
    let end = preimage
        .offset_bytes
        .checked_add(preimage.length_bytes)
        .ok_or_else(|| error("Release preimage overflow"))?;
    let mut next = cursor.clone();
    let mut pages = PageUnits::open(tx, semantics)?;
    if next.original.is_none() {
        if next != pb::LocalReferenceScan::default() {
            return Err(error("Missing release position"));
        }
        let mut refs = pb::LocalOriginalReferences {
            phase: REFS_UNITS,
            ..Default::default()
        };
        if pages.is_none() {
            push(&mut refs.frames, ROOT, semantics.variant_start_bytes, end)?;
        }
        next.parent_ordinal = semantics.parent_count;
        next.original = Some(refs);
    }
    let refs = next
        .original
        .as_mut()
        .ok_or_else(|| error("Missing release iterator"))?;
    validate(refs)?;
    if !matches!(refs.phase, REFS_UNITS | REFS_COMPLETE)
        || next.parent_ordinal != semantics.parent_count
        || next.unit_ordinal > semantics.unit_count
        || next.complete != (refs.phase == REFS_COMPLETE)
        || refs
            .frames
            .iter()
            .chain(refs.pending.iter().flat_map(|p| &p.frames))
            .any(|f| f.offset_bytes < preimage.offset_bytes || f.end_bytes > end)
    {
        return Err(error("Invalid release iterator position"));
    }
    let Some(mut reader) = SourceReader::open(tx, table, key, &source.source_fingerprint, bytes)?
    else {
        return Ok(Vec::new());
    };
    let mut units = Vec::with_capacity(maximum_count);
    let mut fields = FIELD_LIMIT;
    loop {
        if refs.phase == REFS_COMPLETE {
            break;
        }
        if let Some(pages) = pages.as_mut() {
            if next.unit_ordinal == semantics.unit_count {
                if refs.plaintext_total_bytes != semantics.size_bytes {
                    return Err(error("Release unit total mismatch"));
                }
                refs.phase = REFS_COMPLETE;
                next.complete = true;
                break;
            }
            if units.len() == maximum_count {
                break;
            }
            let unit = pages.unit(next.unit_ordinal)?;
            refs.plaintext_total_bytes = refs
                .plaintext_total_bytes
                .checked_add(u64::from(unit.plain_len))
                .ok_or_else(|| error("Release plaintext total overflow"))?;
            units.push(unit);
            next.unit_ordinal += 1;
            continue;
        }
        if let Some(p) = &mut refs.pending {
            if units.len() == maximum_count {
                break;
            }
            if !advance_occurrence(&mut reader, p, &mut fields)? {
                break;
            }
            if next.unit_ordinal >= semantics.unit_count {
                return Err(error("Extra release unit"));
            }
            let unit = unit(p, semantics)?;
            refs.plaintext_total_bytes = refs
                .plaintext_total_bytes
                .checked_add(u64::from(unit.plain_len))
                .ok_or_else(|| error("Release plaintext total overflow"))?;
            units.push(unit);
            next.unit_ordinal += 1;
            refs.pending = None;
            continue;
        }
        if units.len() == maximum_count && next.unit_ordinal < semantics.unit_count {
            break;
        }
        let Some((kind, f)) = next_field(&mut reader, &mut refs.frames, &mut fields)? else {
            if !refs.frames.is_empty() {
                break;
            }
            if next.unit_ordinal != semantics.unit_count
                || refs.plaintext_total_bytes != semantics.size_bytes
            {
                return Err(error("Release unit total mismatch"));
            }
            refs.phase = REFS_COMPLETE;
            next.complete = true;
            break;
        };
        if kind == ROOT && f.number == 16 {
            push(&mut refs.frames, CONTENT, f.span.offset_bytes, f.next_bytes)?;
        } else if kind == CONTENT && f.number == 17 {
            let mut pending = pb::LocalOriginalOccurrence::default();
            push(&mut pending.frames, UNIT, f.span.offset_bytes, f.next_bytes)?;
            refs.pending = Some(pending);
        }
    }
    validate(refs)?;
    if next.unit_ordinal == semantics.unit_count
        && refs.plaintext_total_bytes != semantics.size_bytes
    {
        return Err(error("Release final plaintext total mismatch"));
    }
    *cursor = next;
    Ok(units)
}

#[cfg(test)]
mod phase_tests {
    use super::*;
    #[test]
    fn unspecified_phase_is_rejected() {
        assert!(validate(&pb::LocalOriginalReferences::default()).is_err());
        assert!(validate(&fresh()).is_ok());
    }
}
