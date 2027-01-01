//! Streaming authenticated occurrence and durable count checks.

use super::metadata_store::{ReadTx, StoredVersion, Table, TxRead};
use super::{ContentAddressedStorage, entry_store, local_entries::LocalEntry, reference_store};
use crate::core::wire::metadata_generated as pb;
use crate::core::{Error, Result};
use serde::{Deserialize, Serialize};

/// Counts from an explicit local integrity check. Missing ciphertext is valid on Partial devices.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FsckReport {
    /// In-process references to unpublished ciphertext, including reusable units.
    pub staged_reference_count: u64,
    /// Locally committed originals checked before their signed publication.
    pub pending_record_count: u64,
    /// Live shared namespace identities checked against their current owners.
    pub namespace_entry_count: u64,
    /// Shared directory aggregate rows checked against distinct live paths.
    pub directory_count: u64,
    /// Local-only identities with complete path and child projections.
    pub local_entry_count: u64,
    /// Original retained version identities checked.
    pub version_count: u64,
    /// Stored signed segments checked.
    pub segment_count: u64,
    /// Live shared ciphertext ownership occurrences checked.
    pub shared_occurrence_count: u64,
    /// Local-only ciphertext ownership occurrences checked.
    pub local_occurrence_count: u64,
    /// Distinct referenced ciphertext identities checked.
    pub unit_count: u64,
    /// Referenced units absent from the local cache; no fetch is performed.
    pub missing_unit_count: u64,
    /// Cached ciphertext bytes actually read and hash-verified.
    pub verified_ciphertext_bytes: u64,
}

fn add(value: &mut u64, count: u64) -> Result<()> {
    *value = value
        .checked_add(count)
        .ok_or_else(|| Error::Corrupted("Integrity check count overflow".into()))?;
    Ok(())
}

fn finish_unit(
    tx: &ReadTx<'_>,
    cas: &ContentAddressedStorage,
    hash: &[u8; 32],
    shared: u64,
    local: u64,
    verify_data: bool,
    report: &mut FsckReport,
) -> Result<()> {
    // Counts come from the same snapshot as the occurrences they must match.
    if u64::from(crate::core::storage::cas::read_reference_count(
        tx.native(),
        hash,
    )?) != shared + local
        || u64::from(crate::core::storage::cas::read_protection_count(
            tx.native(),
            hash,
        )?) != local
    {
        return Err(Error::Corrupted(
            "Durable content counts disagree with authenticated occurrences".into(),
        ));
    }
    add(&mut report.unit_count, 1)?;
    if verify_data {
        match cas.verify_cached_ciphertext(hash)? {
            Some(bytes) => add(&mut report.verified_ciphertext_bytes, bytes)?,
            None => add(&mut report.missing_unit_count, 1)?,
        }
    } else if !cas.has_cached_chunk(hash)? {
        add(&mut report.missing_unit_count, 1)?;
    }
    Ok(())
}

pub(in crate::core) fn check(
    tx: &ReadTx<'_>,
    cas: &ContentAddressedStorage,
    verify_data: bool,
    mut verify_original: impl FnMut(&StoredVersion) -> Result<()>,
    mut verify_comparison: impl FnMut(&StoredVersion, &pb::LocalVersionComparison) -> Result<()>,
) -> Result<FsckReport> {
    let mut report = FsckReport::default();
    let mut current_count = 0u64;
    entry_store::visit_versions(tx, true, |_, archival| {
        verify_original(&archival)?;
        add(&mut report.version_count, 1)?;
        let row = entry_store::location(tx, &archival.record.id)?
            .ok_or_else(|| Error::Corrupted("Integrity version location is missing".into()))?;
        if row.current {
            add(&mut current_count, 1)?;
        }
        if row.active {
            let selected = if row.has_archived_input {
                let selected = entry_store::read_input(tx, &archival.record.id, &row, false)?;
                verify_original(&selected)?;
                selected
            } else {
                archival
            };
            if let Some(source) = &row.comparison_source {
                super::version_order::candidate(tx, &selected)?;
                verify_comparison(&selected, source)?;
            }
            if let Some(body) = selected.record.content() {
                reference_store::require_shared(tx, &selected.record.id, &body.units, &row)?;
                let count = if row.shared_references_held {
                    body.units.len() as u64
                } else {
                    row.shared_release_next_ordinal
                        .map_or(0, |next| body.units.len() as u64 - next)
                };
                add(&mut report.shared_occurrence_count, count)?;
            }
        }
        Ok(())
    })?;
    if current_count != tx.row_count(Table::Entries)? {
        return Err(Error::Corrupted(
            "Current entries disagree with version locations".into(),
        ));
    }
    tx.visit_sealed::<LocalEntry>(Table::LocalEntries, &[], None, |key, entry| {
        if key != entry.id.0 {
            return Err(Error::Corrupted("Local entry identity differs".into()));
        }
        if let Some(body) = entry.body {
            reference_store::require_local(tx, &entry.id, &body.units)?;
            add(&mut report.local_occurrence_count, body.units.len() as u64)?;
        }
        Ok(())
    })?;
    let expected = report
        .shared_occurrence_count
        .checked_add(report.local_occurrence_count)
        .ok_or_else(|| Error::Corrupted("Integrity occurrence total overflow".into()))?;
    if reference_store::count(tx)? != expected
        || tx.row_count(Table::LocalUnitRefs)? != report.local_occurrence_count
    {
        return Err(Error::Corrupted(
            "Content occurrence cardinality disagrees with original owners".into(),
        ));
    }
    let mut previous = None;
    let (mut shared, mut local) = (0u64, 0u64);
    reference_store::visit_occurrences(tx, &[], None, |key, row| {
        let (hash, owner, _) = reference_store::decode(key, &row)?;
        if previous != Some(hash) {
            if let Some(previous) = previous {
                finish_unit(tx, cas, &previous, shared, local, verify_data, &mut report)?;
            }
            previous = Some(hash);
            shared = 0;
            local = 0;
        }
        match owner {
            reference_store::Owner::Shared(_) => add(&mut shared, 1)?,
            reference_store::Owner::Local(_) => add(&mut local, 1)?,
        }
        Ok(())
    })?;
    if let Some(previous) = previous {
        finish_unit(tx, cas, &previous, shared, local, verify_data, &mut report)?;
    }
    if crate::core::storage::cas::read_reference_totals(tx.native())?
        != (expected, report.local_occurrence_count)
    {
        return Err(Error::Corrupted(
            "Durable content counts include unmatched owners".into(),
        ));
    }
    let namespace = super::namespace_index::fsck::check(tx)?;
    report.namespace_entry_count = namespace.namespace_entry_count;
    report.directory_count = namespace.directory_count;
    report.local_entry_count = namespace.local_entry_count;
    super::pack_slots::check(tx)?;
    Ok(report)
}
