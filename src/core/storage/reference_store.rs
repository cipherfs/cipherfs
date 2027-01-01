//! Typed content occurrences and transactional ownership of local-only entries.
use super::metadata_store::{Table, TxRead, WriteTx};
use super::unit_index;
use crate::core::index::{FileId, UnitRef, VersionId};
use crate::core::wire::{WireValue, metadata_generated as pb};
use crate::core::{Error, Result};
use std::collections::BTreeMap;

const SHARED: u8 = 1;
const LOCAL: u8 = 2;
const REFERENCE_PAGE_ENTRY_COUNT: usize = 512;

#[derive(Clone, Copy)]
pub(in crate::core) enum Owner {
    Shared(VersionId),
    Local(FileId),
}

fn key(hash: &[u8; 32], kind: u8, owner: &[u8; 32], ordinal: u32) -> [u8; 69] {
    let mut key = [0; 69];
    key[..32].copy_from_slice(hash);
    key[32] = kind;
    key[33..65].copy_from_slice(owner);
    key[65..].copy_from_slice(&ordinal.to_be_bytes());
    key
}

pub(in crate::core) fn decode(
    key: &[u8],
    row: &pb::LocalUnitReference,
) -> Result<([u8; 32], Owner, u32)> {
    if key.len() != 69 || i32::from(key[32]) != row.kind {
        return Err(Error::Corrupted(
            "Invalid content occurrence identity".into(),
        ));
    }
    let owner = match key[32] {
        SHARED => Owner::Shared(VersionId(crate::core::helpers::try_bytes_into(
            &key[33..65],
        )?)),
        LOCAL if key[49..65] == [0; 16] => {
            Owner::Local(FileId(crate::core::helpers::try_bytes_into(&key[33..49])?))
        }
        _ => return Err(Error::Corrupted("Invalid content occurrence origin".into())),
    };
    Ok((
        crate::core::helpers::try_bytes_into(&key[..32])?,
        owner,
        u32::from_be_bytes(crate::core::helpers::try_bytes_into(&key[65..])?),
    ))
}

fn inline_key(hash: &[u8; 32], reference: &unit_index::SharedReference) -> [u8; 69] {
    let mut key = [0; 69];
    key[..32].copy_from_slice(hash);
    key[32] = SHARED;
    key[33..].copy_from_slice(reference);
    key
}

pub(in crate::core) fn occurrence(
    tx: &impl TxRead,
    key: &[u8],
) -> Result<Option<pb::LocalUnitReference>> {
    if key.len() == 69 && key[32] == SHARED {
        let hash = crate::core::helpers::try_bytes_into(&key[..32])?;
        if unit_index::read(tx, &hash)?
            .first_shared_reference
            .is_some_and(|first| first == key[33..])
        {
            if tx.get_raw_prefix(Table::UnitRefs, key, 0)?.is_some() {
                return Err(Error::Corrupted(
                    "Duplicate inline shared occurrence".into(),
                ));
            }
            return Ok(Some(pb::LocalUnitReference {
                kind: i32::from(SHARED),
            }));
        }
    }
    tx.get_sealed_bounded(Table::UnitRefs, key, 512)
}

pub(in crate::core) fn count(tx: &impl TxRead) -> Result<u64> {
    tx.row_count(Table::UnitRefs)?
        .checked_add(unit_index::first_reference_count(tx)?)
        .ok_or_else(|| Error::Corrupted("Content occurrence count overflow".into()))
}

type OccurrenceRow = (Vec<u8>, Vec<u8>);

pub(in crate::core) fn occurrence_page(
    tx: &impl TxRead,
    start: &[u8],
    end: Option<&[u8]>,
    limit: usize,
) -> Result<Vec<OccurrenceRow>> {
    let mut rows = tx.range_raw_bounded(Table::UnitRefs, start, end, limit, 69, 0)?;
    if limit == 0 {
        return Ok(rows);
    }
    // Physical overflow already provides enough candidates when it fills the page.
    let last_overflow = (rows.len() == limit)
        .then(|| rows.last().map(|(key, _)| key.clone()))
        .flatten();
    let mut selected = 0;
    let start_hash = &start[..start.len().min(32)];
    tx.visit_raw_while(Table::UnitIndex, start_hash, None, |hash, encoded| {
        if end.is_some_and(|end| hash >= end)
            || last_overflow
                .as_ref()
                .is_some_and(|last| hash > last.as_slice())
        {
            return Ok(false);
        }
        let hash = crate::core::helpers::try_bytes_into(hash)?;
        if let Some(reference) = unit_index::UnitRow::decode_wire(encoded)?.first_shared_reference {
            let key = inline_key(&hash, &reference);
            if key.as_slice() >= start && end.is_none_or(|end| key.as_slice() < end) {
                rows.push((key.to_vec(), Vec::new()));
                selected += 1;
            }
        }
        Ok(selected < limit)
    })?;
    rows.sort_unstable_by(|left, right| left.0.cmp(&right.0));
    if rows.windows(2).any(|pair| pair[0].0 == pair[1].0) {
        return Err(Error::Corrupted(
            "Duplicate inline shared occurrence".into(),
        ));
    }
    rows.truncate(limit);
    Ok(rows)
}

pub(in crate::core) fn visit_occurrences(
    tx: &impl TxRead,
    start: &[u8],
    end: Option<&[u8]>,
    mut visit: impl FnMut(&[u8], pb::LocalUnitReference) -> Result<()>,
) -> Result<()> {
    let mut cursor = start.to_vec();
    loop {
        let rows = occurrence_page(tx, &cursor, end, REFERENCE_PAGE_ENTRY_COUNT)?;
        for (key, bytes) in &rows {
            visit(key, tx.open_sealed(Table::UnitRefs, key, bytes)?)?;
        }
        if rows.len() < REFERENCE_PAGE_ENTRY_COUNT {
            return Ok(());
        }
        let (last, _) = rows
            .last()
            .ok_or_else(|| Error::Corrupted("Missing occurrence page end".into()))?;
        cursor = last.clone();
        cursor.push(0);
    }
}

fn shared_key_parts(key: &[u8]) -> Result<([u8; 32], unit_index::SharedReference)> {
    if key.len() != 69 || key[32] != SHARED {
        return Err(Error::Corrupted("Invalid shared occurrence".into()));
    }
    Ok((
        crate::core::helpers::try_bytes_into(&key[..32])?,
        crate::core::helpers::try_bytes_into(&key[33..])?,
    ))
}

pub(in crate::core) fn put_shared_occurrence(tx: &WriteTx<'_>, key: &[u8]) -> Result<()> {
    let (hash, reference) = shared_key_parts(key)?;
    let row = unit_index::read(tx, &hash)?;
    match row.first_shared_reference {
        Some(first) if first == reference => Ok(()),
        Some(first) if first < reference => tx.put_raw(Table::UnitRefs, key, &[]),
        Some(first) => {
            let displaced = inline_key(&hash, &first);
            if tx.get_raw_prefix(Table::UnitRefs, &displaced, 0)?.is_some() {
                return Err(Error::Corrupted(
                    "Duplicate inline shared occurrence".into(),
                ));
            }
            tx.put_raw(Table::UnitRefs, &displaced, &[])?;
            unit_index::set_first_reference(tx, &hash, row, Some(reference))
        }
        None => {
            unit_index::set_first_reference(tx, &hash, row, Some(reference))?;
            tx.note_reference_source_change()
        }
    }
}

pub(in crate::core) fn remove_shared_occurrence(tx: &WriteTx<'_>, key: &[u8]) -> Result<()> {
    let (hash, reference) = shared_key_parts(key)?;
    let row = unit_index::read(tx, &hash)?;
    if row.first_shared_reference != Some(reference) {
        return tx.remove_raw(Table::UnitRefs, key);
    }
    let start = [hash.as_slice(), &[SHARED]].concat();
    let end = [hash.as_slice(), &[SHARED + 1]].concat();
    let next = tx.first_raw_bounded(Table::UnitRefs, &start, Some(&end), 69, 0)?;
    if let Some((next, _)) = next {
        let (_, promoted) = shared_key_parts(&next)?;
        if promoted <= reference {
            return Err(Error::Corrupted(
                "Overflow shared occurrence is out of order".into(),
            ));
        }
        unit_index::set_first_reference(tx, &hash, row, Some(promoted))?;
        tx.remove_raw(Table::UnitRefs, &next)
    } else {
        unit_index::set_first_reference(tx, &hash, row, None)?;
        tx.note_reference_source_change()
    }
}

pub(in crate::core) fn has_shared_unit_reference(
    tx: &impl TxRead,
    hash: &[u8; 32],
) -> Result<bool> {
    unit_has_shared_version(tx, hash, |_| Ok(true))
}

pub(in crate::core) fn unit_has_shared_version(
    tx: &impl TxRead,
    hash: &[u8; 32],
    mut covered: impl FnMut(VersionId) -> Result<bool>,
) -> Result<bool> {
    let mut found = false;
    let mut sources = super::maintenance::SourceValidator::default();
    let mut test = |key: &[u8], row: pb::LocalUnitReference| -> Result<bool> {
        if let (_, Owner::Shared(version), ordinal) = decode(key, &row)? {
            sources.validate(tx, *hash, Owner::Shared(version), ordinal)?;
            return covered(version);
        }
        Ok(false)
    };
    let first = unit_index::read(tx, hash)?.first_shared_reference;
    if let Some(reference) = first {
        let key = inline_key(hash, &reference);
        if tx.get_raw_prefix(Table::UnitRefs, &key, 0)?.is_some() {
            return Err(Error::Corrupted(
                "Duplicate inline shared occurrence".into(),
            ));
        }
        if test(
            &key,
            pb::LocalUnitReference {
                kind: i32::from(SHARED),
            },
        )? {
            return Ok(true);
        }
    }
    let start = [hash.as_slice(), &[SHARED]].concat();
    let end = [hash.as_slice(), &[SHARED + 1]].concat();
    tx.visit_raw_while(Table::UnitRefs, &start, Some(&end), |key, sealed| {
        let (_, reference) = shared_key_parts(key)?;
        if first.is_some_and(|first| reference <= first) {
            return Err(Error::Corrupted(
                "Overflow shared occurrence is out of order".into(),
            ));
        }
        found = test(key, tx.open_sealed(Table::UnitRefs, key, sealed)?)?;
        Ok(!found)
    })?;
    Ok(found)
}

pub(in crate::core) fn unit_single_file(
    tx: &impl TxRead,
    hash: &[u8; 32],
) -> Result<Option<FileId>> {
    let end = crate::core::helpers::prefix_end(hash);
    let mut file = None;
    let mut mixed = false;
    let mut sources = super::maintenance::SourceValidator::default();
    visit_occurrences(
        tx,
        hash,
        (!end.is_empty()).then_some(end.as_slice()),
        |key, row| {
            if !mixed {
                let (hash, owner, ordinal) = decode(key, &row)?;
                sources.validate(tx, hash, owner, ordinal)?;
                let referenced_file = match owner {
                    Owner::Shared(version) => {
                        tx.version(&version)?.map(|stored| stored.record.file)
                    }
                    Owner::Local(file) => Some(file),
                };
                mixed = referenced_file.is_none() || (file.is_some() && file != referenced_file);
                file = referenced_file;
            }
            Ok(())
        },
    )?;
    Ok(if mixed { None } else { file })
}

pub(in crate::core) fn unit_has_uncovered_reference(
    tx: &impl TxRead,
    hash: &[u8; 32],
    mut covered: impl FnMut(VersionId) -> Result<bool>,
) -> Result<bool> {
    let end = crate::core::helpers::prefix_end(hash);
    let mut found = false;
    visit_occurrences(
        tx,
        hash,
        (!end.is_empty()).then_some(end.as_slice()),
        |key, row| {
            if !found {
                found = match decode(key, &row)?.1 {
                    Owner::Shared(version) => !covered(version)?,
                    Owner::Local(_) => true,
                };
            }
            Ok(())
        },
    )?;
    Ok(found)
}

fn expected_at(state: (bool, Option<u64>), ordinal: usize) -> bool {
    state.0 || state.1.is_some_and(|next| ordinal as u64 >= next)
}

pub(super) fn validate_shared_state(
    row: &pb::LocalVersionLocation,
    unit_count: usize,
) -> Result<()> {
    if let Some(next) = row.shared_release_next_ordinal {
        if row.shared_references_held || !row.active || row.current || next >= unit_count as u64 {
            return Err(Error::Corrupted(format!(
                "Invalid retired occurrence suffix: next ordinal {next} of {unit_count} units, \
                 held {}, active {}, current {}",
                row.shared_references_held, row.active, row.current
            )));
        }
    }
    Ok(())
}

pub(super) struct SharedPlan {
    rows: Vec<([u8; 69], bool)>,
    counts: Vec<([u8; 32], u32)>,
}

pub(super) fn require_shared<T: TxRead + ?Sized>(
    tx: &T,
    version: &VersionId,
    units: &[UnitRef],
    row: &pb::LocalVersionLocation,
) -> Result<()> {
    validate_shared_state(row, units.len())?;
    require_shared_range(tx, version, units, row, 0, units.len())
}

/// Reuse the unit's inline address while verifying one immutable source page.
#[derive(Default)]
pub(super) struct SharedOccurrenceLookup {
    last: Option<([u8; 32], Option<unit_index::SharedReference>)>,
}

impl SharedOccurrenceLookup {
    fn get(
        &mut self,
        tx: &impl TxRead,
        hash: [u8; 32],
        key: &[u8; 69],
    ) -> Result<Option<pb::LocalUnitReference>> {
        if self.last.as_ref().is_none_or(|(last, _)| *last != hash) {
            self.last = Some((hash, unit_index::read(tx, &hash)?.first_shared_reference));
        }
        if self
            .last
            .and_then(|(_, first)| first)
            .is_some_and(|first| first == key[33..])
        {
            return Ok(Some(pb::LocalUnitReference {
                kind: i32::from(SHARED),
            }));
        }
        tx.get_sealed_bounded(Table::UnitRefs, key, 512)
    }
}

pub(super) fn require_shared_range<T: TxRead + ?Sized>(
    tx: &T,
    version: &VersionId,
    units: &[UnitRef],
    row_state: &pb::LocalVersionLocation,
    start: usize,
    end: usize,
) -> Result<()> {
    let mut lookup = SharedOccurrenceLookup::default();
    for (ordinal, unit) in units.iter().enumerate().take(end).skip(start) {
        require_shared_occurrence(tx, version, unit, row_state, ordinal as u64, &mut lookup)?;
    }
    Ok(())
}

pub(super) fn require_shared_occurrence<T: TxRead + ?Sized>(
    tx: &T,
    version: &VersionId,
    unit: &UnitRef,
    row_state: &pb::LocalVersionLocation,
    ordinal: u64,
    lookup: &mut SharedOccurrenceLookup,
) -> Result<()> {
    let ordinal = u32::try_from(ordinal)
        .map_err(|_| Error::Corrupted("Unit occurrence ordinal overflow".into()))?;
    let key = key(&unit.id, SHARED, &version.0, ordinal);
    let row = lookup.get(tx, unit.id, &key)?;
    if let Some(row) = &row {
        decode(&key, row)?;
    }
    if row.is_some()
        != expected_at(
            (
                row_state.shared_references_held,
                row_state.shared_release_next_ordinal,
            ),
            ordinal as usize,
        )
    {
        return Err(Error::Corrupted(
            "Shared occurrence disagrees with held ownership".into(),
        ));
    }
    Ok(())
}

pub(super) fn prepare_shared(
    tx: &WriteTx<'_>,
    version: &VersionId,
    units: &[UnitRef],
    previous: Option<(bool, Option<u64>)>,
    held: bool,
) -> Result<SharedPlan> {
    prepare_shared_range(tx, version, units, previous, held, 0..units.len())
}

fn prepare_shared_range(
    tx: &WriteTx<'_>,
    version: &VersionId,
    units: &[UnitRef],
    previous: Option<(bool, Option<u64>)>,
    held: bool,
    range: std::ops::Range<usize>,
) -> Result<SharedPlan> {
    let page = units
        .get(range.clone())
        .ok_or_else(|| Error::Corrupted("Invalid occurrence range".into()))?;
    prepare_shared_page(tx, version, page, previous, held, range.start)
}

pub(super) fn prepare_shared_page(
    tx: &WriteTx<'_>,
    version: &VersionId,
    units: &[UnitRef],
    previous: Option<(bool, Option<u64>)>,
    held: bool,
    start: usize,
) -> Result<SharedPlan> {
    let mut rows = Vec::new();
    let mut lookup = SharedOccurrenceLookup::default();
    let mut delta = BTreeMap::<[u8; 32], i64>::new();
    for (offset, unit) in units.iter().enumerate() {
        let ordinal = start
            .checked_add(offset)
            .ok_or_else(|| Error::Corrupted("Unit occurrence ordinal overflow".into()))?;
        let ordinal = u32::try_from(ordinal)
            .map_err(|_| Error::Corrupted("Unit occurrence ordinal overflow".into()))?;
        let key = key(&unit.id, SHARED, &version.0, ordinal);
        let row = lookup.get(tx, unit.id, &key)?;
        if let Some(row) = &row {
            decode(&key, row)?;
        }
        if previous.is_some_and(|state| row.is_some() != expected_at(state, ordinal as usize)) {
            return Err(Error::Corrupted(
                "Shared occurrence disagrees with held ownership".into(),
            ));
        }
        if row.is_some() != held {
            *delta.entry(unit.id).or_default() += if held { 1 } else { -1 };
            rows.push((key, held));
        }
    }
    let counts = super::cas::prepare_shared_reference_counts(tx, &delta)?;
    Ok(SharedPlan { rows, counts })
}

/// Transfer one bounded authenticated page and its exact ordinal suffix atomically.
pub(super) fn release_page(
    tx: &WriteTx<'_>,
    version: &VersionId,
    units: &[UnitRef],
    start: u64,
    total_count: u64,
) -> Result<()> {
    let mut row = super::entry_store::location(tx, version)?
        .ok_or_else(|| Error::Corrupted("Release owner is missing".into()))?;
    validate_shared_state(
        &row,
        usize::try_from(total_count)
            .map_err(|_| Error::Corrupted("Release unit count overflow".into()))?,
    )?;
    let end = start
        .checked_add(units.len() as u64)
        .ok_or_else(|| Error::Corrupted("Release ordinal overflow".into()))?;
    if units.is_empty()
        || units.len() > REFERENCE_PAGE_ENTRY_COUNT
        || end > total_count
        || row.shared_release_next_ordinal != Some(start)
        || tx.retired(version)?.is_none()
    {
        return Err(Error::Corrupted("Release page disagrees with owner".into()));
    }
    let plan = prepare_shared_page(
        tx,
        version,
        units,
        Some((false, Some(start))),
        false,
        usize::try_from(start).map_err(|_| Error::Corrupted("Release ordinal overflow".into()))?,
    )?;
    apply_shared(tx, plan)?;
    row.shared_release_next_ordinal = (end < total_count).then_some(end);
    tx.put_sealed(Table::VersionIndex, &version.0, &row)
}

pub(super) fn apply_shared(tx: &WriteTx<'_>, plan: SharedPlan) -> Result<()> {
    super::cas::apply_shared_reference_counts(tx, plan.counts)?;
    for (key, held) in plan.rows {
        if held {
            put_shared_occurrence(tx, &key)?;
        } else {
            remove_shared_occurrence(tx, &key)?;
        }
    }
    Ok(())
}

#[cfg(test)]
pub(in crate::core) fn put_shared(
    tx: &WriteTx<'_>,
    version: &VersionId,
    units: &[UnitRef],
) -> Result<()> {
    let plan = prepare_shared(tx, version, units, None, true)?;
    apply_shared(tx, plan)
}

/// Change a version's occurrence ownership and completeness flag in one writer.
pub(in crate::core) fn set_shared_held(
    tx: &WriteTx<'_>,
    version: &VersionId,
    held: bool,
) -> Result<()> {
    let mut row = super::entry_store::location(tx, version)?
        .ok_or_else(|| Error::Corrupted("Shared owner location is missing".into()))?;
    let input = super::entry_store::read_input(tx, version, &row, false)?;
    let Some(body) = input.record.content() else {
        if held || row.shared_references_held {
            return Err(Error::Corrupted(
                "Non-content version owns shared units".into(),
            ));
        }
        return Ok(());
    };
    if held && !row.active {
        return Err(Error::Corrupted(
            "Inactive version cannot own shared units".into(),
        ));
    }
    let plan = prepare_shared(
        tx,
        version,
        &body.units,
        Some((row.shared_references_held, row.shared_release_next_ordinal)),
        held,
    )?;
    apply_shared(tx, plan)?;
    if row.shared_references_held != held || row.shared_release_next_ordinal.is_some() {
        row.shared_references_held = held;
        row.shared_release_next_ordinal = None;
        tx.put_sealed(Table::VersionIndex, &version.0, &row)?;
    }
    Ok(())
}

/// Authority replay resets shared projections while preserving local ownership.
pub(in crate::core) fn clear_shared(tx: &WriteTx<'_>) -> Result<()> {
    // Validate every held body before releasing any occurrence. No table cursor
    // remains open while cross-index validation opens the same table.
    let mut after = None;
    loop {
        let page = super::entry_store::location_page(
            tx,
            after.as_ref().map(|key: &[u8; 32]| key.as_slice()),
            REFERENCE_PAGE_ENTRY_COUNT,
        )?;
        if page.is_empty() {
            break;
        }
        for (key, row, _) in page {
            super::entry_store::read_input(tx, &VersionId(key), &row, false)?;
            after = Some(key);
        }
    }
    // Compare complete hash groups to the independent count and protection
    // rows before changing any counts. The original bodies above account for
    // each held shared occurrence, and an injected extra row fails this check.
    let mut start = Vec::new();
    let mut group: Option<([u8; 32], u64, u64)> = None;
    loop {
        let page = occurrence_page(tx, &start, None, REFERENCE_PAGE_ENTRY_COUNT)?;
        if page.is_empty() {
            break;
        }
        for (key, value) in &page {
            let row = tx.open_sealed::<pb::LocalUnitReference>(Table::UnitRefs, key, value)?;
            let (hash, owner, _) = decode(key, &row)?;
            if let Some((previous, shared, local)) = group
                && previous != hash
            {
                super::cas::validate_reference_reset_group(tx, &previous, shared, local)?;
                group = None;
            }
            let (_, shared, local) = group.get_or_insert((hash, 0, 0));
            let count = match owner {
                Owner::Shared(_) => shared,
                Owner::Local(_) => local,
            };
            *count = count
                .checked_add(1)
                .ok_or_else(|| Error::Corrupted("Reference group count overflow".into()))?;
        }
        start = page
            .last()
            .ok_or_else(|| Error::Corrupted("Missing reference page end".into()))?
            .0
            .clone();
        start.push(0);
    }
    if let Some((hash, shared, local)) = group {
        super::cas::validate_reference_reset_group(tx, &hash, shared, local)?;
    }
    let mut start = Vec::new();
    loop {
        let page = occurrence_page(tx, &start, None, REFERENCE_PAGE_ENTRY_COUNT)?;
        if page.is_empty() {
            break;
        }
        let mut delta = BTreeMap::<[u8; 32], i64>::new();
        let mut removed = Vec::new();
        for (key, value) in &page {
            let row = tx.open_sealed::<pb::LocalUnitReference>(Table::UnitRefs, key, value)?;
            let (hash, owner, _) = decode(key, &row)?;
            if matches!(owner, Owner::Shared(_)) {
                *delta.entry(hash).or_default() -= 1;
                removed.push(key);
            }
        }
        let counts = super::cas::prepare_shared_reference_counts(tx, &delta)?;
        super::cas::apply_shared_reference_counts(tx, counts)?;
        for key in removed {
            remove_shared_occurrence(tx, key)?;
        }
        start = page
            .last()
            .ok_or_else(|| Error::Corrupted("Missing reference page end".into()))?
            .0
            .clone();
        start.push(0);
    }
    let mut after = None;
    loop {
        let page = super::entry_store::location_page(
            tx,
            after.as_ref().map(|key: &[u8; 32]| key.as_slice()),
            REFERENCE_PAGE_ENTRY_COUNT,
        )?;
        if page.is_empty() {
            break;
        }
        for (key, mut row, _) in page {
            if row.shared_references_held || row.shared_release_next_ordinal.is_some() {
                row.shared_references_held = false;
                row.shared_release_next_ordinal = None;
                tx.put_sealed(Table::VersionIndex, &key, &row)?;
            }
            after = Some(key);
        }
    }
    Ok(())
}

fn local_owner(id: &FileId) -> [u8; 32] {
    let mut owner = [0; 32];
    owner[..16].copy_from_slice(&id.0);
    owner
}

fn local_key(id: &FileId, ordinal: u32, hash: &[u8; 32]) -> [u8; 52] {
    let mut key = [0; 52];
    key[..16].copy_from_slice(&id.0);
    key[16..20].copy_from_slice(&ordinal.to_be_bytes());
    key[20..].copy_from_slice(hash);
    key
}

fn local_row(key: &[u8]) -> Result<(FileId, u32, [u8; 32])> {
    if key.len() != 52 {
        return Err(Error::Corrupted("Invalid local occurrence index".into()));
    }
    Ok((
        FileId(crate::core::helpers::try_bytes_into(&key[..16])?),
        u32::from_be_bytes(crate::core::helpers::try_bytes_into(&key[16..20])?),
        crate::core::helpers::try_bytes_into(&key[20..])?,
    ))
}

/// Validate both indices and the previous body before publishing an ownership delta.
pub(in crate::core) fn replace_local(
    tx: &WriteTx<'_>,
    id: &FileId,
    previous: &[UnitRef],
    next: &[UnitRef],
) -> Result<()> {
    u32::try_from(next.len())
        .map_err(|_| Error::Corrupted("Local occurrence count overflow".into()))?;
    let mut end = id.0.to_vec();
    end.extend_from_slice(&[0xff; 37]);
    let owner = local_owner(id);
    let mut old = Vec::new();
    tx.visit_sealed::<()>(Table::LocalUnitRefs, &id.0, Some(&end), |stored_key, ()| {
        let (file, ordinal, hash) = local_row(stored_key)?;
        if file != *id
            || ordinal as usize != old.len()
            || previous.get(old.len()).is_none_or(|unit| unit.id != hash)
        {
            return Err(Error::Corrupted(
                "Local occurrence index disagrees with its entry".into(),
            ));
        }
        let primary = key(&hash, LOCAL, &owner, ordinal);
        let row = tx
            .get_sealed::<pb::LocalUnitReference>(Table::UnitRefs, &primary)?
            .ok_or_else(|| Error::Corrupted("Local occurrence is missing".into()))?;
        if !matches!(decode(&primary, &row)?.1, Owner::Local(file) if file == *id) {
            return Err(Error::Corrupted("Local occurrence owner mismatch".into()));
        }
        old.push((stored_key.to_vec(), primary, hash));
        Ok(())
    })?;
    if old.len() != previous.len() {
        return Err(Error::Corrupted(
            "Local entry occurrences are incomplete".into(),
        ));
    }
    if previous.len() == next.len() && previous.iter().zip(next).all(|(a, b)| a.id == b.id) {
        return Ok(());
    }
    let mut delta = BTreeMap::<[u8; 32], i64>::new();
    for (_, _, hash) in &old {
        *delta.entry(*hash).or_default() -= 1;
    }
    for unit in next {
        *delta.entry(unit.id).or_default() += 1;
    }
    super::cas::adjust_reference_counts(tx, &delta)?;
    for (local, primary, _) in old {
        tx.remove_raw(Table::LocalUnitRefs, &local)?;
        tx.remove_raw(Table::UnitRefs, &primary)?;
    }
    for (ordinal, unit) in next.iter().enumerate() {
        let ordinal = u32::try_from(ordinal)
            .map_err(|_| Error::Corrupted("Local occurrence ordinal overflow".into()))?;
        tx.put_sealed(
            Table::UnitRefs,
            &key(&unit.id, LOCAL, &owner, ordinal),
            &pb::LocalUnitReference {
                kind: pb::LocalUnitReferenceKind::LocalEntry as i32,
            },
        )?;
        tx.put_sealed(Table::LocalUnitRefs, &local_key(id, ordinal, &unit.id), &())?;
    }
    Ok(())
}

pub(super) fn require_local_index_occurrence(
    tx: &impl TxRead,
    file: &FileId,
    hash: &[u8; 32],
    ordinal: u32,
) -> Result<()> {
    if tx
        .get_sealed::<()>(Table::LocalUnitRefs, &local_key(file, ordinal, hash))?
        .is_none()
    {
        return Err(Error::Corrupted(
            "Local occurrence has no matching owner index".into(),
        ));
    }
    Ok(())
}

pub(in crate::core) fn local_hashes(tx: &impl TxRead) -> Result<Vec<[u8; 32]>> {
    let mut hashes = Vec::new();
    tx.visit_sealed::<()>(Table::LocalUnitRefs, &[], None, |key, ()| {
        hashes.push(local_row(key)?.2);
        Ok(())
    })?;
    Ok(hashes)
}

pub(in crate::core) fn require_local(
    tx: &impl TxRead,
    file: &FileId,
    units: &[UnitRef],
) -> Result<()> {
    let owner = local_owner(file);
    for (ordinal, unit) in units.iter().enumerate() {
        let ordinal = u32::try_from(ordinal)
            .map_err(|_| Error::Corrupted("Local unit ordinal overflow".into()))?;
        if tx
            .get_sealed::<()>(Table::LocalUnitRefs, &local_key(file, ordinal, &unit.id))?
            .is_none()
        {
            return Err(Error::Corrupted("Local occurrence index is missing".into()));
        }
        let primary = key(&unit.id, LOCAL, &owner, ordinal);
        let row = tx
            .get_sealed::<pb::LocalUnitReference>(Table::UnitRefs, &primary)?
            .ok_or_else(|| Error::Corrupted("Local occurrence is missing".into()))?;
        decode(&primary, &row)?;
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::core::storage::{ContentAddressedStorage, MetadataStore};

    fn unit(hash: [u8; 32]) -> UnitRef {
        UnitRef {
            id: hash,
            plain_len: 1,
        }
    }

    #[test]
    fn inline_shared_occurrence_promotion_keeps_counts_cache_and_overflow_atomic() -> Result<()> {
        let root = tempfile::tempdir()?;
        let mut store = MetadataStore::create(root.path().join("metadata.redb"))?;
        store.unlock(&[9; 32], false)?;
        let cas = ContentAddressedStorage::unlocated_fixture(root.path(), &store)?;
        let unit = unit([7; 32]);
        let units = std::slice::from_ref(&unit);
        let owners = [VersionId([4; 32]), VersionId([2; 32]), VersionId([9; 32])];
        let tx = store.write()?;
        for owner in owners {
            put_shared(&tx, &owner, units)?;
        }
        let mut state = unit_index::read(&tx, &unit.id)?;
        state.cache_present = true;
        unit_index::write(&tx, &unit.id, &state)?;
        tx.commit()?;
        assert_eq!(cas.get_ref_count(&unit.id)?, 3);

        let remove_first = |tx: &WriteTx<'_>| {
            let plan = prepare_shared(tx, &owners[1], units, None, false)?;
            apply_shared(tx, plan)
        };
        {
            let tx = store.write()?;
            remove_first(&tx)?;
            assert_eq!(count(&tx)?, 2);
        }
        assert_eq!(cas.get_ref_count(&unit.id)?, 3);

        let tx = store.write()?;
        remove_first(&tx)?;
        assert_eq!(tx.row_count(Table::UnitRefs)?, 1);
        assert_eq!(count(&tx)?, 2);
        let state = unit_index::read(&tx, &unit.id)?;
        assert!(state.cache_present);
        assert_eq!(state.reference_count, 2);
        let first = state.first_shared_reference.ok_or(Error::Aborted)?;
        assert_eq!(
            inline_key(&unit.id, &first),
            key(&unit.id, SHARED, &owners[0].0, 0)
        );
        let list = occurrence_page(&tx, &[], None, 3)?;
        assert_eq!(list[0].0, key(&unit.id, SHARED, &owners[0].0, 0));
        assert_eq!(list[1].0, key(&unit.id, SHARED, &owners[2].0, 0));
        tx.commit()?;
        assert_eq!(cas.get_ref_count(&unit.id)?, 2);
        Ok(())
    }

    #[cfg(feature = "work-metrics")]
    #[test]
    fn inline_shared_occurrence_cold_lookup_validates_the_original_unit() -> Result<()> {
        use crate::core::index::{
            ContentBody, DeviceId, IndexRecord, KeyEpoch, SubtreeId, VersionBody, VersionRecord,
        };
        use crate::core::storage::metadata_store::StoredVersion;
        use crate::core::work_metrics::WorkMeasurement;

        let root = tempfile::tempdir()?;
        let mut store = MetadataStore::create(root.path().join("metadata.redb"))?;
        store.unlock(&[9; 32], false)?;
        let unit = unit([7; 32]);
        let device = DeviceId([9; 32]);
        let version = VersionRecord::new(
            FileId([8; 16]),
            vec![],
            "file".into(),
            VersionBody::Content(ContentBody {
                size: 1,
                mtime_ns: 0,
                executable: false,
                is_symlink: false,
                subtree: SubtreeId::ROOT,
                units: vec![unit.clone()],
                content_type: "application/octet-stream".into(),
                attributes: vec![],
            }),
        )?;
        let original_record_body =
            crate::core::index::encode_record_body(&IndexRecord::Version(version.clone()), device)?;
        let writer = store.write()?;
        writer.put_version(&StoredVersion {
            record: version,
            device,
            seq: 1,
            ordinal: 0,
            epoch: KeyEpoch([0; 32]),
            time_ms: 1,
            original_record_body,
        })?;
        assert_eq!(writer.row_count(Table::UnitRefs)?, 0);
        writer.commit()?;

        let reader = store.read()?;
        let observation = std::env::var_os("CIPHERFS_MEASURE_FIRST_SHARED_REFERENCE")
            .map(|_| WorkMeasurement::begin_thread())
            .transpose()?;
        assert!(has_shared_unit_reference(&reader, &unit.id)?);
        if let Some(observation) = observation {
            let work = observation.finish();
            assert!(work.metadata_value_read_bytes <= 1024, "{work:?}");
            println!(
                "Cold shared-owner lookup read {} metadata value bytes",
                work.metadata_value_read_bytes
            );
        }
        Ok(())
    }

    #[test]
    fn shared_occurrences_own_counts_idempotently_and_roll_back_with_replay() {
        let root = tempfile::tempdir().unwrap();
        let mut store = MetadataStore::create(root.path().join("metadata.redb")).unwrap();
        store.unlock(&[9; 32], false).unwrap();
        let cas = ContentAddressedStorage::unlocated_fixture(root.path(), &store).unwrap();
        let version = VersionId([4; 32]);
        let units = vec![unit([7; 32]); REFERENCE_PAGE_ENTRY_COUNT + 1];
        {
            let tx = store.write().unwrap();
            put_shared(&tx, &version, &units).unwrap();
        }
        assert_eq!(cas.get_ref_count(&[7; 32]).unwrap(), 0);
        let tx = store.write().unwrap();
        put_shared(&tx, &version, &units).unwrap();
        put_shared(&tx, &version, &units).unwrap();
        tx.commit().unwrap();
        assert_eq!(cas.get_ref_count(&[7; 32]).unwrap(), units.len() as u32);
        {
            let tx = store.write().unwrap();
            clear_shared(&tx).unwrap();
        }
        assert_eq!(cas.get_ref_count(&[7; 32]).unwrap(), units.len() as u32);
        let tx = store.write().unwrap();
        clear_shared(&tx).unwrap();
        tx.commit().unwrap();
        assert_eq!(cas.get_ref_count(&[7; 32]).unwrap(), 0);
        assert!(
            store
                .read()
                .unwrap()
                .range_raw(Table::UnitRefs, &[], None, 1)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn shared_occurrences_validate_all_counts_before_a_handled_error_is_committed() {
        let root = tempfile::tempdir().unwrap();
        let mut store = MetadataStore::create(root.path().join("metadata.redb")).unwrap();
        store.unlock(&[9; 32], false).unwrap();
        let cas = ContentAddressedStorage::unlocated_fixture(root.path(), &store).unwrap();
        let version = VersionId([4; 32]);
        let units = [unit([7; 32]), unit([8; 32])];
        // A later malformed count or overflow must not publish the earlier row.
        for corrupt in [
            vec![0x08],
            super::super::unit_index::UnitRow {
                reference_count: u32::MAX,
                ..Default::default()
            }
            .encode_wire()
            .unwrap(),
        ] {
            let tx = store.write().unwrap();
            tx.coordinated_transaction()
                .unwrap()
                .open_table(super::super::cas::REF_COUNTS_TABLE)
                .unwrap()
                .insert(units[1].id.as_slice(), corrupt.as_slice())
                .unwrap();
            assert!(put_shared(&tx, &version, &units).is_err());
            tx.commit().unwrap();
            assert_eq!(cas.get_ref_count(&units[0].id).unwrap(), 0);
            assert!(
                store
                    .read()
                    .unwrap()
                    .range_raw(Table::UnitRefs, &[], None, 1)
                    .unwrap()
                    .is_empty()
            );
        }
        let tx = store.write().unwrap();
        tx.coordinated_transaction()
            .unwrap()
            .open_table(super::super::cas::REF_COUNTS_TABLE)
            .unwrap()
            .remove(units[1].id.as_slice())
            .unwrap();
        put_shared(&tx, &version, &units).unwrap();
        tx.commit().unwrap();
        for protection in [false, true] {
            let tx = store.write().unwrap();
            let mut row = unit_index::read(&tx, &units[1].id).unwrap();
            row.reference_count = u32::from(protection);
            unit_index::write(&tx, &units[1].id, &row).unwrap();
            if protection {
                // A shared release may never consume a local-only owner's floor.
                tx.coordinated_transaction()
                    .unwrap()
                    .open_table(super::super::cas::PROTECT_COUNTS_TABLE)
                    .unwrap()
                    .insert(units[1].id.as_slice(), &[0x08, 1][..])
                    .unwrap();
            }
            assert!(clear_shared(&tx).is_err());
            tx.commit().unwrap();
            assert_eq!(cas.get_ref_count(&units[0].id).unwrap(), 1);
            assert_eq!(
                occurrence_page(&store.read().unwrap(), &[], None, 3)
                    .unwrap()
                    .len(),
                2
            );
        }
    }

    #[test]
    fn shared_occurrences_fence_corruption_cannot_partly_publish_new_owners() {
        let root = tempfile::tempdir().unwrap();
        let mut store = MetadataStore::create(root.path().join("metadata.redb")).unwrap();
        store.unlock(&[9; 32], false).unwrap();
        let cas = ContentAddressedStorage::unlocated_fixture(root.path(), &store).unwrap();
        let version = VersionId([4; 32]);
        let units = [unit([7; 32]), unit([8; 32])];
        let tx = store.write().unwrap();
        put_shared(&tx, &version, &units).unwrap();
        clear_shared(&tx).unwrap();
        tx.coordinated_transaction()
            .unwrap()
            .open_table(super::super::cas::RETIRED_UNITS_TABLE)
            .unwrap()
            .insert(units[1].id.as_slice(), &[1][..])
            .unwrap();
        assert!(put_shared(&tx, &version, &units).is_err());
        tx.commit().unwrap();
        assert_eq!(cas.get_ref_count(&units[0].id).unwrap(), 0);
        assert_eq!(cas.get_ref_count(&units[1].id).unwrap(), 0);
        assert!(
            store
                .read()
                .unwrap()
                .range_raw(Table::UnitRefs, &[], None, 1)
                .unwrap()
                .is_empty()
        );
        assert!(cas.get_chunk(&units[1].id).is_err());
        let tx = store.write().unwrap();
        tx.coordinated_transaction()
            .unwrap()
            .open_table(super::super::cas::RETIRED_UNITS_TABLE)
            .unwrap()
            .insert(units[1].id.as_slice(), &[][..])
            .unwrap();
        put_shared(&tx, &version, &units).unwrap();
        for unit in &units {
            assert!(
                tx.coordinated_transaction()
                    .unwrap()
                    .open_table(super::super::cas::RETIRED_UNITS_TABLE)
                    .unwrap()
                    .get(unit.id.as_slice())
                    .unwrap()
                    .is_none()
            );
        }
        tx.commit().unwrap();
        assert_eq!(cas.get_ref_count(&units[0].id).unwrap(), 1);
        assert_eq!(cas.get_ref_count(&units[1].id).unwrap(), 1);
    }

    #[test]
    fn typed_owners_cannot_alias_and_replay_preserves_local_occurrences() {
        let root = tempfile::tempdir().unwrap();
        let mut store = MetadataStore::create(root.path().join("metadata.redb")).unwrap();
        store.unlock(&[9; 32], false).unwrap();
        let cas = ContentAddressedStorage::unlocated_fixture(root.path(), &store).unwrap();
        let file = FileId([3; 16]);
        let version = VersionId(local_owner(&file));
        let units = vec![unit([7; 32]); REFERENCE_PAGE_ENTRY_COUNT + 1];
        let tx = store.write().unwrap();
        put_shared(&tx, &version, &units).unwrap();
        replace_local(&tx, &file, &[], &units).unwrap();
        assert_eq!(count(&tx).unwrap() as usize, units.len() * 2);
        clear_shared(&tx).unwrap();
        let rows = tx
            .range_raw(Table::UnitRefs, &[], None, usize::MAX)
            .unwrap();
        assert_eq!(rows.len(), units.len());
        assert_eq!(local_hashes(&tx).unwrap(), vec![[7; 32]; units.len()]);
        for (key, sealed) in rows {
            let row = tx
                .open_sealed::<pb::LocalUnitReference>(Table::UnitRefs, &key, &sealed)
                .unwrap();
            assert!(matches!(decode(&key, &row).unwrap().1, Owner::Local(id) if id == file));
        }
        tx.commit().unwrap();
        assert_eq!(cas.get_ref_count(&[7; 32]).unwrap(), units.len() as u32);
    }

    #[test]
    fn malformed_identity_and_missing_reverse_rows_are_rejected_without_delta() {
        let file = FileId([3; 16]);
        let row = pb::LocalUnitReference {
            kind: pb::LocalUnitReferenceKind::LocalEntry as i32,
        };
        let mut identity = key(&[7; 32], LOCAL, &local_owner(&file), 0);
        assert!(decode(&identity[..68], &row).is_err());
        assert!(
            decode(
                &identity,
                &pb::LocalUnitReference {
                    kind: pb::LocalUnitReferenceKind::SharedVersion as i32
                }
            )
            .is_err()
        );
        identity[49] = 1;
        assert!(decode(&identity, &row).is_err());
        identity[32] = 3;
        assert!(decode(&identity, &pb::LocalUnitReference { kind: 3 }).is_err());

        let root = tempfile::tempdir().unwrap();
        let mut store = MetadataStore::create(root.path().join("metadata.redb")).unwrap();
        store.unlock(&[9; 32], false).unwrap();
        let cas = ContentAddressedStorage::unlocated_fixture(root.path(), &store).unwrap();
        let old = unit([7; 32]);
        let next = unit([8; 32]);
        let tx = store.write().unwrap();
        replace_local(&tx, &file, &[], std::slice::from_ref(&old)).unwrap();
        tx.commit().unwrap();
        let tx = store.write().unwrap();
        tx.remove_raw(Table::LocalUnitRefs, &local_key(&file, 0, &old.id))
            .unwrap();
        assert!(replace_local(&tx, &file, &[old], &[next]).is_err());
        // Even committing a handled validation error must not apply a partial delta.
        tx.commit().unwrap();
        assert_eq!(cas.get_ref_count(&[7; 32]).unwrap(), 1);
        assert_eq!(cas.get_ref_count(&[8; 32]).unwrap(), 0);
    }

    #[test]
    fn forged_shared_occurrence_cannot_confirm_pack_or_release_replay_references() {
        let root = tempfile::tempdir().unwrap();
        let mut store = MetadataStore::create(root.path().join("metadata.redb")).unwrap();
        store.unlock(&[9; 32], false).unwrap();
        let cas = ContentAddressedStorage::unlocated_fixture(root.path(), &store).unwrap();
        let held = unit([7; 32]);
        let tx = store.write().unwrap();
        put_shared(&tx, &VersionId([4; 32]), std::slice::from_ref(&held)).unwrap();
        let unrelated = [8; 32];
        assert!(!has_shared_unit_reference(&tx, &unrelated).unwrap());
        tx.put_raw(Table::UnitRefs, &key(&unrelated, SHARED, &[5; 32], 0), &[])
            .unwrap();
        assert!(has_shared_unit_reference(&tx, &unrelated).is_err());
        tx.put_raw(Table::UnitRefs, &key(&held.id, SHARED, &[5; 32], 0), &[])
            .unwrap();
        let mut consulted = false;
        assert!(
            unit_has_shared_version(&tx, &unrelated, |_| {
                consulted = true;
                Ok(true)
            })
            .is_err()
        );
        assert!(!consulted);
        assert!(clear_shared(&tx).is_err());
        tx.commit().unwrap();
        assert_eq!(cas.get_ref_count(&held.id).unwrap(), 1);
    }

    #[test]
    fn forged_local_occurrence_marker_cannot_release_a_real_unit() {
        let root = tempfile::tempdir().unwrap();
        let mut store = MetadataStore::create(root.path().join("metadata.redb")).unwrap();
        store.unlock(&[9; 32], false).unwrap();
        let cas = ContentAddressedStorage::unlocated_fixture(root.path(), &store).unwrap();
        let file = FileId([3; 16]);
        let held = unit([7; 32]);
        let forged = unit([8; 32]);
        let tx = store.write().unwrap();
        replace_local(&tx, &file, &[], std::slice::from_ref(&held)).unwrap();
        let reverse = local_key(&file, 0, &held.id);
        assert_eq!(
            tx.get_raw(Table::LocalUnitRefs, &reverse).unwrap(),
            Some(Vec::new())
        );
        let primary = key(&held.id, LOCAL, &local_owner(&file), 0);
        assert_eq!(
            tx.get_raw(Table::UnitRefs, &primary).unwrap(),
            Some(Vec::new())
        );
        tx.put_raw(Table::LocalUnitRefs, &local_key(&file, 0, &forged.id), &[])
            .unwrap();
        tx.put_raw(
            Table::UnitRefs,
            &key(&forged.id, LOCAL, &local_owner(&file), 0),
            &[],
        )
        .unwrap();
        assert!(replace_local(&tx, &file, std::slice::from_ref(&held), &[]).is_err());
        tx.commit().unwrap();
        assert_eq!(cas.get_ref_count(&held.id).unwrap(), 1);
        assert_eq!(cas.get_ref_count(&forged.id).unwrap(), 0);
        assert_eq!(
            store
                .read()
                .unwrap()
                .get_raw(Table::UnitRefs, &primary)
                .unwrap(),
            Some(Vec::new())
        );
    }

    #[test]
    fn malformed_count_does_not_partially_release_previous_occurrences() {
        let root = tempfile::tempdir().unwrap();
        let mut store = MetadataStore::create(root.path().join("metadata.redb")).unwrap();
        store.unlock(&[9; 32], false).unwrap();
        let cas = ContentAddressedStorage::unlocated_fixture(root.path(), &store).unwrap();
        let file = FileId([3; 16]);
        let old = unit([7; 32]);
        let next = unit([8; 32]);
        let tx = store.write().unwrap();
        replace_local(&tx, &file, &[], std::slice::from_ref(&old)).unwrap();
        tx.coordinated_transaction()
            .unwrap()
            .open_table(crate::core::storage::kv::TableDef::new("unit_index"))
            .unwrap()
            .insert(next.id.as_slice(), &[0x08][..])
            .unwrap();
        tx.commit().unwrap();
        let tx = store.write().unwrap();
        assert!(replace_local(&tx, &file, &[old], &[next]).is_err());
        tx.commit().unwrap();
        assert_eq!(cas.get_ref_count(&[7; 32]).unwrap(), 1);
        assert!(cas.get_ref_count(&[8; 32]).is_err());
        assert_eq!(local_hashes(&store.read().unwrap()).unwrap(), [[7; 32]]);
    }

    #[test]
    fn selected_cache_discard_preserves_referenced_and_staged_units() {
        let root = tempfile::tempdir().unwrap();
        let mut store = MetadataStore::create(root.path().join("metadata.redb")).unwrap();
        store.unlock(&[9; 32], false).unwrap();
        let cas = ContentAddressedStorage::unlocated_fixture(root.path(), &store).unwrap();
        let hash = |bytes: Vec<u8>| <[u8; 32]>::try_from(bytes).unwrap();
        let referenced = hash(cas.put_chunk(b"retained ciphertext").unwrap());
        let reusable = hash(cas.put_chunk(b"reusable staged ciphertext").unwrap());
        let orphan = hash(cas.put_chunk(b"unowned packed ciphertext").unwrap());
        let loose = hash(cas.put_chunk(&vec![7; 100_000]).unwrap());
        let staged = *blake3::hash(b"new staged ciphertext").as_bytes();
        cas.put_staged_chunk(&staged, b"new staged ciphertext")
            .unwrap();
        let tx = store.write().unwrap();
        for hash in [reusable, orphan, loose] {
            tx.coordinated_transaction()
                .unwrap()
                .open_table(super::super::cas::REF_COUNTS_TABLE)
                .unwrap()
                .remove(hash.as_slice())
                .unwrap();
        }
        tx.commit().unwrap();
        cas.retain_staged_chunks(&[reusable]).unwrap();
        assert!(cas.get_cached_chunk(&orphan).unwrap().is_some());
        assert!(cas.get_cached_chunk(&loose).unwrap().is_some());
        cas.discard_unreferenced_chunks(&[referenced, reusable, orphan, loose, staged, orphan])
            .unwrap();
        assert!(cas.get_cached_chunk(&referenced).unwrap().is_some());
        assert_eq!(cas.get_ref_count(&referenced).unwrap(), 1);
        assert!(cas.get_cached_chunk(&reusable).unwrap().is_some());
        assert!(cas.get_cached_chunk(&staged).unwrap().is_some());
        assert!(cas.get_cached_chunk(&orphan).unwrap().is_none());
        assert!(cas.get_cached_chunk(&loose).unwrap().is_none());
        cas.release_staged_chunk(&reusable).unwrap();
        cas.release_staged_chunk(&staged).unwrap();
    }

    #[test]
    fn runtime_pins_validate_all_deltas_and_survive_rebuild_and_eviction() {
        let root = tempfile::tempdir().unwrap();
        let mut store = MetadataStore::create(root.path().join("metadata.redb")).unwrap();
        store.unlock(&[9; 32], false).unwrap();
        let cas = ContentAddressedStorage::unlocated_fixture(root.path(), &store).unwrap();
        let hash: [u8; 32] = cas
            .put_chunk(b"runtime protection")
            .unwrap()
            .try_into()
            .unwrap();
        let missing = [8; 32];
        cas.pin_runtime_chunks(&[hash, hash, missing]).unwrap();
        assert_eq!(cas.get_ref_count(&hash).unwrap(), 3);
        cas.rebuild_index_reference_counts(&Default::default())
            .unwrap();
        assert_eq!(cas.get_ref_count(&hash).unwrap(), 2);
        cas.reclaim_unreferenced_chunks().unwrap();
        assert_eq!(
            cas.evict_to_budget(0, &Default::default())
                .unwrap()
                .evicted_units,
            0
        );
        assert!(cas.get_cached_chunk(&hash).unwrap().is_some());
        assert!(cas.unpin_runtime_chunks(&[hash, missing, missing]).is_err());
        assert_eq!(cas.get_ref_count(&hash).unwrap(), 2);
        assert_eq!(cas.get_ref_count(&missing).unwrap(), 1);
        let malformed = [9; 32];
        let tx = store.write().unwrap();
        tx.coordinated_transaction()
            .unwrap()
            .open_table(super::super::cas::REF_COUNTS_TABLE)
            .unwrap()
            .insert(malformed.as_slice(), &[0x08][..])
            .unwrap();
        tx.commit().unwrap();
        assert!(cas.pin_runtime_chunks(&[hash, malformed]).is_err());
        assert_eq!(cas.get_ref_count(&hash).unwrap(), 2);
        cas.unpin_runtime_chunks(&[hash, hash, missing]).unwrap();
        assert_eq!(cas.get_ref_count(&hash).unwrap(), 0);
        assert_eq!(cas.get_ref_count(&missing).unwrap(), 0);
        assert!(cas.get_cached_chunk(&hash).unwrap().is_none());
    }

    #[test]
    fn malformed_or_zero_protection_does_not_partially_change_ownership() {
        let root = tempfile::tempdir().unwrap();
        let mut store = MetadataStore::create(root.path().join("metadata.redb")).unwrap();
        store.unlock(&[9; 32], false).unwrap();
        let cas = ContentAddressedStorage::unlocated_fixture(root.path(), &store).unwrap();
        let file = FileId([3; 16]);
        let old = unit([7; 32]);
        let next = unit([8; 32]);
        let tx = store.write().unwrap();
        replace_local(&tx, &file, &[], std::slice::from_ref(&old)).unwrap();
        tx.commit().unwrap();
        for bytes in [&[0x08][..], &[][..]] {
            let tx = store.write().unwrap();
            tx.coordinated_transaction()
                .unwrap()
                .open_table(super::super::cas::PROTECT_COUNTS_TABLE)
                .unwrap()
                .insert(next.id.as_slice(), bytes)
                .unwrap();
            tx.commit().unwrap();
            let tx = store.write().unwrap();
            assert!(
                replace_local(
                    &tx,
                    &file,
                    std::slice::from_ref(&old),
                    std::slice::from_ref(&next)
                )
                .is_err()
            );
            tx.commit().unwrap();
            assert_eq!(cas.get_ref_count(&old.id).unwrap(), 1);
            assert_eq!(cas.get_ref_count(&next.id).unwrap(), 0);
            assert_eq!(local_hashes(&store.read().unwrap()).unwrap(), [old.id]);
        }
    }
}
