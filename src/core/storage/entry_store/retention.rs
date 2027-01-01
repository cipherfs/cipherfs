//! Fenced private retention of one original, one parent/occurrence at a time.
use super::*;
use crate::core::storage::local_value_pages::replacement;
use crate::core::storage::{checkpoint_input, local_value_pages, original_references};
use crate::core::storage::{reference_store, retirement_outcomes, version_children};

pub(in crate::core) const MAX_BYTES: usize = 6144;

pub(in crate::core) const RETAIN_SOURCES: i32 =
    pb::LocalCheckpointVersionRetentionPhase::RetirementSources as i32;
pub(in crate::core) const RETAIN_PARENTS: i32 =
    pb::LocalCheckpointVersionRetentionPhase::Parents as i32;
pub(in crate::core) const RETAIN_UNITS: i32 =
    pb::LocalCheckpointVersionRetentionPhase::Units as i32;
pub(in crate::core) const RETAIN_REPLACEMENT: i32 =
    pb::LocalCheckpointVersionRetentionPhase::Replacement as i32;
pub(in crate::core) const RETAIN_READY: i32 =
    pb::LocalCheckpointVersionRetentionPhase::Complete as i32;

#[derive(Clone)]
pub(in crate::core) struct Progress(pub(in crate::core) pb::LocalCheckpointVersionRetention);

fn invalid() -> Error {
    Error::Corrupted("Original retention cursor or source differs".into())
}
impl WireValue for Progress {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        let p = &self.0;
        if p.source_position.len() != 44
            || p.source_position[32..40] == [0; 8]
            || u32::from_be_bytes(try_bytes_into(&p.source_position[40..])?) as usize
                >= crate::core::storage::unpublished::SOURCE_RECORD_MAX_COUNT
            || p.version_id.len() != 32
            || p.original_record_hash.len() != 32
            || !matches!(p.source_fingerprint.len(), 0 | 32)
            || !matches!(p.location_hash.len(), 0 | 32)
            || p.after_retirement_id
                .as_ref()
                .is_some_and(|v| v.len() != 32)
            || !(RETAIN_SOURCES..=RETAIN_READY).contains(&p.phase)
            || p.next_parent_ordinal > p.parent_count
            || p.next_unit_ordinal > p.unit_count
            || (p.was_active && p.location_hash.is_empty())
            || (p.phase == RETAIN_SOURCES
                && (!p.location_hash.is_empty() || p.next_parent_ordinal != 0))
            || (p.phase <= RETAIN_PARENTS && p.next_unit_ordinal != 0)
            || (p.phase >= RETAIN_UNITS && p.next_parent_ordinal != p.parent_count)
            || (p.phase >= RETAIN_REPLACEMENT && p.next_unit_ordinal != p.unit_count)
            || p.replacement_target_index > 2
            || (p.phase < RETAIN_REPLACEMENT
                && (p.replacement.is_some() || p.replacement_target_index != 0))
            || (p.location_hash.is_empty()
                && (p.retirement_source_count == 0) != p.after_retirement_id.is_none())
        {
            return Err(invalid());
        }
        if let Some(value) = &p.replacement {
            replacement::Progress(value.clone()).encode_wire()?;
            if p.phase == RETAIN_READY
                && value.phase != super::super::local_value_pages::replacement::REPLACE_COMPLETE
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
fn position(version: &StoredVersion) -> Vec<u8> {
    let mut key = super::super::metadata_store::segment_key(&version.device, version.seq).to_vec();
    key.extend_from_slice(&version.ordinal.to_be_bytes());
    key
}
fn location_hash(
    tx: &impl TxRead,
    id: &VersionId,
    row: Option<&pb::LocalVersionLocation>,
) -> Vec<u8> {
    row.map_or_else(Vec::new, |row| {
        tx.crypto()
            .lookup(
                "checkpoint-retention-location/v1",
                &[id.0.as_slice(), row.encode_to_vec().as_slice()].concat(),
            )
            .to_vec()
    })
}
pub(in crate::core) fn fresh(
    tx: &WriteTx<'_>,
    version: &StoredVersion,
    selected: bool,
    children: Option<&version_children::counting::Count>,
) -> Result<Progress> {
    version.validate_original()?;
    let row = location(tx, &version.record.id)?;
    if row
        .as_ref()
        .is_some_and(|r| r.file_id != version.record.file.0)
    {
        return Err(invalid());
    }
    if let Some(row) = &row {
        reference_store::validate_shared_state(
            row,
            version.record.content().map_or(0, |b| b.units.len()),
        )?;
        if row.shared_release_next_ordinal.is_some() && tx.retired(&version.record.id)?.is_none() {
            return Err(invalid());
        }
        if version.record.content().is_none()
            && (row.shared_references_held || row.shared_release_next_ordinal.is_some())
        {
            return Err(invalid());
        }
    }
    let children_count = match &row {
        Some(row) => row.children_count,
        None => version_children::counting::require_source(children.ok_or_else(invalid)?, version)?,
    };
    let p = Progress(pb::LocalCheckpointVersionRetention {
        source_position: position(version),
        version_id: version.record.id.0.to_vec(),
        location_hash: location_hash(tx, &version.record.id, row.as_ref()),
        phase: if row.is_some() {
            RETAIN_PARENTS
        } else {
            RETAIN_SOURCES
        },
        parent_count: version.record.parents.len() as u64,
        unit_count: version.record.content().map_or(0, |b| b.units.len() as u64),
        selected,
        was_active: row.as_ref().is_some_and(|r| r.active),
        children_count,
        retirement_source_count: row.as_ref().map_or(0, |r| r.retirement_source_count),
        original_record_hash: blake3::hash(version.original_record_body.body())
            .as_bytes()
            .to_vec(),
        ..Default::default()
    });
    p.encode_wire()?;
    Ok(p)
}
fn require(
    tx: &WriteTx<'_>,
    version: &StoredVersion,
    p: &Progress,
) -> Result<Option<pb::LocalVersionLocation>> {
    p.encode_wire()?;
    version.validate_original()?;
    let row = location(tx, &version.record.id)?;
    if p.0.source_position != position(version)
        || p.0.version_id != version.record.id.0
        || p.0.original_record_hash != blake3::hash(version.original_record_body.body()).as_bytes()
        || p.0.parent_count != version.record.parents.len() as u64
        || p.0.unit_count != version.record.content().map_or(0, |b| b.units.len() as u64)
        || p.0.location_hash != location_hash(tx, &version.record.id, row.as_ref())
    {
        return Err(invalid());
    }
    Ok(row)
}

/// Check only the fixed cursor and captured location during a light state read.
pub(in crate::core) fn check_context(tx: &impl TxRead, p: &Progress) -> Result<()> {
    p.encode_wire()?;
    let id = VersionId(try_bytes_into(&p.0.version_id)?);
    let row = location(tx, &id)?;
    if p.0.location_hash != location_hash(tx, &id, row.as_ref()) {
        return Err(invalid());
    }
    Ok(())
}

/// One effect over a completed, physically fenced immutable source. The full
/// source was checked when selection and this retention cursor were captured.
pub(in crate::core) fn advance_streamed(
    tx: &WriteTx<'_>,
    sources: &impl TxRead,
    input: &mut checkpoint_input::Progress,
    p: &mut Progress,
    maximum_source_count: u64,
    maximum_bytes: usize,
) -> Result<(usize, bool)> {
    p.encode_wire()?;
    input.encode_wire()?;
    let id = input.version_id()?.ok_or_else(invalid)?;
    let version = input.0.version.as_ref().ok_or_else(invalid)?;
    let semantics = version.semantics.as_ref().ok_or_else(invalid)?;
    let raw = input.0.source.as_ref().ok_or_else(invalid)?;
    if p.0.phase >= RETAIN_REPLACEMENT
        || p.0.source_position != input.0.source_position
        || p.0.version_id != id.0
        || p.0.source_fingerprint.len() != 32
        || p.0.source_fingerprint != raw.source_fingerprint
        || p.0.parent_count != semantics.parent_count
        || p.0.unit_count != semantics.unit_count
        || p.0.retirement_source_count > maximum_source_count
    {
        return Err(invalid());
    }
    let row = location(tx, &id)?;
    if p.0.location_hash != location_hash(tx, &id, row.as_ref())
        || row
            .as_ref()
            .is_some_and(|row| row.file_id != semantics.file_identity)
    {
        return Err(invalid());
    }
    let mut next = p.clone();
    let mut next_input = input.clone();
    let mut used = 0;
    if next.0.phase == RETAIN_SOURCES {
        advance_retirement_sources(tx, &id, &mut next, maximum_source_count)?;
    } else {
        let mut references = next_input.0.references.clone().unwrap_or_default();
        if references.parent_ordinal != next.0.next_parent_ordinal
            || references.unit_ordinal != next.0.next_unit_ordinal
        {
            return Err(invalid());
        }
        let maximum = maximum_bytes.min(4 * local_value_pages::LOCAL_VALUE_PAGE_BYTES);
        let mut budget = local_value_pages::ByteBudget::limited(maximum);
        let Some(mut reader) = local_value_pages::SourceReader::open_activation_scan(
            sources,
            Table::CheckpointMergedOriginals,
            &next.0.source_position,
            &next.0.source_fingerprint,
            &mut budget,
        )?
        else {
            return Ok((0, false));
        };
        let previous = row.as_ref().map_or((false, None), |row| {
            (row.shared_references_held, row.shared_release_next_ordinal)
        });
        let activate = next.0.selected && !next.0.was_active;
        let complete = original_references::advance_effects(
            &mut reader,
            &id,
            version,
            &mut references,
            &mut 1,
            |reference| match reference {
                original_references::Reference::Parent { ordinal, parent } => {
                    version_children::retain_parent(tx, &id, &parent, ordinal)
                }
                original_references::Reference::Unit { ordinal, unit } => {
                    let held =
                        activate || previous.0 || previous.1.is_some_and(|start| ordinal >= start);
                    let ordinal = usize::try_from(ordinal).map_err(|_| invalid())?;
                    let plan = reference_store::prepare_shared_page(
                        tx,
                        &id,
                        std::slice::from_ref(&unit),
                        Some(previous),
                        held,
                        ordinal,
                    )?;
                    reference_store::apply_shared(tx, plan)
                }
            },
        )?;
        drop(reader);
        used = budget.used_from(maximum);
        next.0.next_parent_ordinal = references.parent_ordinal;
        next.0.next_unit_ordinal = references.unit_ordinal;
        next.0.phase = if complete {
            RETAIN_REPLACEMENT
        } else if references
            .original
            .as_ref()
            .is_some_and(|r| r.phase >= super::super::original_references::REFS_UNITS)
        {
            RETAIN_UNITS
        } else {
            RETAIN_PARENTS
        };
        next_input.0.references = Some(references);
    }
    next.encode_wire()?;
    next_input.encode_wire()?;
    let changed = next.encode_wire()? != p.encode_wire()?
        || next_input.encode_wire()? != input.encode_wire()?;
    *p = next;
    *input = next_input;
    Ok((used, changed))
}

#[cfg(all(test, feature = "work-metrics"))]
pub(in crate::core) fn advance(
    tx: &WriteTx<'_>,
    version: &StoredVersion,
    p: &mut Progress,
    maximum_source_count: u64,
) -> Result<()> {
    let (_, changed) = advance_bounded(
        tx,
        version,
        p,
        maximum_source_count,
        4 * crate::core::storage::local_value_pages::LOCAL_VALUE_PAGE_BYTES,
    )?;
    if !changed && p.0.phase != RETAIN_READY {
        return Err(invalid());
    }
    Ok(())
}

fn advance_retirement_sources(
    tx: &WriteTx<'_>,
    id: &VersionId,
    next: &mut Progress,
    maximum_source_count: u64,
) -> Result<()> {
    let mut start = id.0.to_vec();
    if let Some(after) = &next.0.after_retirement_id {
        start.extend_from_slice(after);
        start.push(0);
    }
    let mut end = id.0.to_vec();
    end.extend_from_slice(&[0xff; 33]);
    if let Some((key, sealed)) =
        tx.first_raw_bounded(Table::RetireTargets, &start, Some(&end), 64, 128)?
    {
        if key.len() != 64 || key[..32] != id.0 {
            return Err(invalid());
        }
        retirement_outcomes::open_slot(tx, &key, &sealed)?;
        next.0.retirement_source_count = next
            .0
            .retirement_source_count
            .checked_add(1)
            .filter(|n| *n <= maximum_source_count)
            .ok_or_else(invalid)?;
        next.0.after_retirement_id = Some(key[32..].to_vec());
    } else {
        next.0.phase = RETAIN_PARENTS;
    }
    Ok(())
}

/// One reference effect or bounded original-value replacement operation.
/// The input root switches before the complete version header is published.
pub(in crate::core) fn advance_bounded(
    tx: &WriteTx<'_>,
    version: &StoredVersion,
    p: &mut Progress,
    maximum_source_count: u64,
    maximum_bytes: usize,
) -> Result<(usize, bool)> {
    let row = require(tx, version, p)?;
    if p.0.retirement_source_count > maximum_source_count {
        return Err(invalid());
    }
    let mut next = p.clone();
    let mut used = 0;
    let mut changed = true;
    if next.0.phase == RETAIN_SOURCES {
        advance_retirement_sources(tx, &version.record.id, &mut next, maximum_source_count)?;
    } else if next.0.phase < RETAIN_REPLACEMENT {
        if next.0.next_parent_ordinal < next.0.parent_count {
            let ordinal = usize::try_from(next.0.next_parent_ordinal).map_err(|_| invalid())?;
            version_children::retain_parent(
                tx,
                &version.record.id,
                &version.record.parents[ordinal],
                ordinal as u64,
            )?;
            next.0.next_parent_ordinal += 1;
        } else {
            next.0.phase = RETAIN_UNITS;
            if next.0.next_unit_ordinal < next.0.unit_count {
                let ordinal = usize::try_from(next.0.next_unit_ordinal).map_err(|_| invalid())?;
                let unit = &version.record.content().ok_or_else(invalid)?.units[ordinal];
                let previous = row.as_ref().map_or((false, None), |r| {
                    (r.shared_references_held, r.shared_release_next_ordinal)
                });
                let activate = next.0.selected && !next.0.was_active;
                let held = activate
                    || previous.0
                    || previous.1.is_some_and(|start| ordinal as u64 >= start);
                let plan = reference_store::prepare_shared_page(
                    tx,
                    &version.record.id,
                    std::slice::from_ref(unit),
                    Some(previous),
                    held,
                    ordinal,
                )?;
                reference_store::apply_shared(tx, plan)?;
                next.0.next_unit_ordinal += 1;
            }
            if next.0.next_unit_ordinal == next.0.unit_count {
                next.0.phase = RETAIN_REPLACEMENT;
            }
        }
    } else if next.0.phase == RETAIN_REPLACEMENT {
        let row = row.unwrap_or_else(|| pb::LocalVersionLocation {
            file_id: version.record.file.0.to_vec(),
            children_count: next.0.children_count,
            retirement_source_count: next.0.retirement_source_count,
            ..Default::default()
        });
        let plan = input_plan(
            tx,
            version,
            next.0.selected && !next.0.was_active,
            &row,
            true,
        )?;
        let index = next.0.replacement_target_index as usize;
        if index > plan.changes.len() {
            return Err(invalid());
        }
        if index == plan.changes.len() {
            next.0.phase = RETAIN_READY;
        } else {
            let target = &plan.changes[index];
            if target.table != Table::Versions {
                return Err(invalid());
            }
            let fresh = next.0.replacement.is_none();
            let mut value = next
                .0
                .replacement
                .clone()
                .map(replacement::Progress)
                .map(Ok)
                .unwrap_or_else(|| replacement::fresh(&target.key, target.value.as_deref()))?;
            if value.0.destination_key != target.key {
                return Err(invalid());
            }
            let result =
                replacement::advance(tx, target.value.as_deref(), &mut value, maximum_bytes)?;
            used = result.0;
            changed = fresh || result.1;
            if value.0.phase == super::super::local_value_pages::replacement::REPLACE_COMPLETE {
                next.0.replacement_target_index += 1;
                if next.0.replacement_target_index as usize == plan.changes.len() {
                    next.0.phase = RETAIN_READY;
                    next.0.replacement = Some(value.0);
                } else {
                    next.0.replacement = None;
                }
            } else {
                next.0.replacement = Some(value.0);
            }
        }
    } else {
        return Ok((0, false));
    }
    next.encode_wire()?;
    *p = next;
    Ok((used, changed))
}

/// Nonserializable completion is confined to the writer which publishes input
/// and ownership. The caller consumes it when updating the shared projection.
pub(in crate::core) struct Prepared<'tx, 'db> {
    tx: &'tx WriteTx<'db>,
    version: StoredVersion,
    selected: bool,
    was_active: bool,
}
impl<'tx, 'db> Prepared<'tx, 'db> {
    pub(in crate::core) fn into_parts(self) -> (&'tx WriteTx<'db>, StoredVersion, bool, bool) {
        (self.tx, self.version, self.selected, self.was_active)
    }
}
pub(in crate::core) fn finish<'tx, 'db>(
    tx: &'tx WriteTx<'db>,
    version: StoredVersion,
    p: &Progress,
) -> Result<Prepared<'tx, 'db>> {
    let old = require(tx, &version, p)?;
    if p.0.phase != RETAIN_READY {
        return Err(invalid());
    }
    let mut row = old.unwrap_or_else(|| pb::LocalVersionLocation {
        file_id: version.record.file.0.to_vec(),
        children_count: p.0.children_count,
        retirement_source_count: p.0.retirement_source_count,
        ..Default::default()
    });
    let activate = p.0.selected && !p.0.was_active;
    if activate {
        tx.audit_fact(
            Some(version.record.file),
            Some(version.record.id),
            version.record.content().map(|b| b.size),
            Some(false),
            version.record.content().is_some(),
        )?;
    }
    let plan = input_plan(tx, &version, activate, &row, true)?;
    if p.0.replacement_target_index as usize != plan.changes.len() {
        return Err(invalid());
    }
    for (index, target) in plan.changes.iter().enumerate() {
        if target.table != Table::Versions {
            return Err(invalid());
        }
        if index + 1 == plan.changes.len() {
            let completed = replacement::Progress(p.0.replacement.clone().ok_or_else(invalid)?);
            if completed.0.destination_key != target.key {
                return Err(invalid());
            }
            replacement::verify_complete(tx, target.value.as_deref(), &completed)?;
        } else {
            replacement::verify_value(tx, &target.key, target.value.as_deref())?;
        }
    }
    register_retained_input(tx, &version)?;
    row.active |= activate;
    row.has_archived_input = plan.has_archived_input;
    if activate {
        row.shared_references_held = version.record.content().is_some();
        row.shared_release_next_ordinal = None;
    }
    tx.put_sealed(Table::VersionIndex, &version.record.id.0, &row)?;
    if activate {
        super::super::policy_candidates::register(tx, &version, None)?;
    }
    Ok(Prepared {
        tx,
        version,
        selected: p.0.selected,
        was_active: p.0.was_active,
    })
}
