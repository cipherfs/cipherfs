//! Which packs are dead at an anchor's cut, by full scans of local state.
use super::cut::{ArchivedOriginal, Cut, retained_units_at_anchor};
use crate::core::index::PackId;
use crate::core::index::finality::AnchorCandidate;
use crate::core::storage::metadata_store::{Table, TxRead};
use crate::core::{Error, Result};
use std::collections::{BTreeMap, BTreeSet};

const SHARED: u8 = 1;

/// What a signer can say about one pack at a cut.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::core) enum PackClass {
    /// Published inside the cut and no unit of it is live.
    Dead,
    /// A unit of it is referenced by a retained version.
    Live,
    /// No unit is live, but a unit may be referenced from outside the cut.
    Unclassifiable,
}

fn proof_hash_valid(
    tx: &impl TxRead,
    proof: crate::core::index::SegmentRef,
    cut: &Cut,
) -> Result<bool> {
    if let Some(hash) = tx.segment_hash(&proof.device, proof.seq)? {
        return Ok(hash == proof.hash);
    }
    // Under FORMAT.md §6.4 base-anchor pruning, SegmentMeta for seq <= base_cut[device]
    // may be omitted from checkpoints and pruned locally. A PackLocator carried forward
    // from an admitted base anchor has already had its proof verified when installed.
    let Some(head) = crate::core::storage::anchor_archive::head(tx)? else {
        return Ok(false);
    };
    let genesis = tx.identity()?.trust_anchor.genesis_hash;
    for anchor in [
        head.proof.candidate.hash()?,
        head.proof.candidate.previous_anchor,
    ] {
        if anchor == genesis {
            continue;
        }
        if let Ok(base) = crate::core::storage::anchor_archive::frontier_for_anchor(tx, anchor)
            && base
                .iter()
                .any(|tip| tip.device == proof.device && proof.seq <= tip.seq)
            && base.iter().all(|tip| {
                cut.through
                    .get(&tip.device)
                    .is_some_and(|seq| *seq >= tip.seq)
            })
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The local intern identity of a pack published inside the cut by an author
/// that was authorized there, if it is.
fn publication_in_cut(
    tx: &impl TxRead,
    cut: &Cut,
    membership: &crate::core::index::MembershipView,
    pack: PackId,
) -> Result<Option<u64>> {
    let Some((prepared, proof, ordinal, _)) =
        crate::core::storage::pack_slots::publication(tx, pack)?
    else {
        return Ok(None);
    };
    Ok((cut.contains(proof.device, proof.seq, ordinal)
        && membership.can_write_at(&proof.device, proof.seq)
        && proof_hash_valid(tx, proof, cut)?)
    .then_some(prepared.intern_id))
}

/// Of `packs`, those published inside the candidate's cut (or already
/// compacted in `compacted_packs_pages`), in the order given.
pub(in crate::core) fn published_in_cut(
    tx: &impl TxRead,
    candidate: &AnchorCandidate,
    packs: &[PackId],
) -> Result<Vec<PackId>> {
    let cut = Cut::at_frontier(tx, &candidate.frontier)?;
    let membership = cut.membership(tx)?;
    let candidate_hash = candidate.hash().ok();
    let mut published = Vec::new();
    for pack in packs {
        if publication_in_cut(tx, &cut, &membership, *pack)?.is_some()
            || crate::core::storage::anchor_archive::compacted_pack(
                tx,
                candidate.previous_anchor,
                *pack,
            )?
            || candidate_hash.is_some_and(|hash| {
                crate::core::storage::anchor_archive::compacted_pack(tx, hash, *pack)
                    .unwrap_or(false)
            })
        {
            published.push(*pack);
        }
    }
    Ok(published)
}

/// Classify each pack for `candidate`, in the order given.
///
/// A unit is live when a version retained at the candidate references it. A
/// unit is unclassifiable when a version outside the cut, or a local-only
/// entry, references it and no retained version does. A pack already in
/// `previous_anchor`'s `compacted_packs_pages` is directly classified as
/// `PackClass::Dead` without requiring its pruned `PackLocator` (`FORMAT.md §7.6`).
/// A pack without a publication inside the cut (and not compacted) is refused.
pub(in crate::core) fn classify_packs(
    tx: &impl TxRead,
    candidate: &AnchorCandidate,
    packs: &[PackId],
    archive: Option<ArchivedOriginal<'_>>,
) -> Result<Vec<(PackId, PackClass)>> {
    let mut compacted = BTreeSet::new();
    let mut live_check = Vec::new();
    for pack in packs {
        if crate::core::storage::anchor_archive::compacted_pack(
            tx,
            candidate.previous_anchor,
            *pack,
        )? {
            compacted.insert(*pack);
        } else {
            live_check.push(*pack);
        }
    }
    let state = if live_check.is_empty() {
        None
    } else {
        Some(pack_units_at_cut(tx, candidate, &live_check, archive)?)
    };
    Ok(packs
        .iter()
        .map(|pack| {
            if compacted.contains(pack) {
                return (*pack, PackClass::Dead);
            }
            let class = match state.as_ref().and_then(|state| state.units.get(pack)) {
                Some(units)
                    if units
                        .iter()
                        .any(|unit| state.as_ref().is_some_and(|s| s.live.contains(unit))) =>
                {
                    PackClass::Live
                }
                Some(units)
                    if units
                        .iter()
                        .all(|unit| state.as_ref().is_none_or(|s| !s.unclear.contains(unit))) =>
                {
                    PackClass::Dead
                }
                _ => PackClass::Unclassifiable,
            };
            (*pack, class)
        })
        .collect())
}

pub(in crate::core) struct PackUnits {
    pub units: BTreeMap<PackId, Vec<[u8; 32]>>,
    pub live: BTreeSet<[u8; 32]>,
    pub unclear: BTreeSet<[u8; 32]>,
}

pub(in crate::core) fn pack_units_at_cut(
    tx: &impl TxRead,
    candidate: &AnchorCandidate,
    packs: &[PackId],
    archive: Option<ArchivedOriginal<'_>>,
) -> Result<PackUnits> {
    let cut = Cut::at_frontier(tx, &candidate.frontier)?;
    let membership = cut.membership(tx)?;
    let mut interns = BTreeMap::new();
    for pack in packs {
        let intern = publication_in_cut(tx, &cut, &membership, *pack)?
            .ok_or_else(|| Error::InvalidConfig("Pack is not published inside the cut".into()))?;
        interns.insert(intern, *pack);
    }
    let (in_cut, retained) = retained_units_at_anchor(
        tx,
        &candidate.frontier,
        candidate.finalized_epoch_ms,
        candidate.previous_anchor,
        archive,
    )?;
    let mut units: BTreeMap<PackId, Vec<[u8; 32]>> = BTreeMap::new();
    crate::core::storage::unit_index::visit_all_ranges(tx, |hash, intern, _| {
        if let Some(pack) = interns.get(&intern) {
            units.entry(*pack).or_default().push(hash);
        }
        Ok(())
    })?;
    for ranges in units.values_mut() {
        ranges.sort_unstable();
    }
    let wanted = units.values().flatten().copied().collect::<BTreeSet<_>>();
    // Liveness is read from the records of the retained versions, never from
    // the derived reference rows, which a deadline or a reset may have dropped.
    let live = retained
        .values()
        .flatten()
        .filter(|unit| wanted.contains(*unit))
        .copied()
        .collect::<BTreeSet<_>>();
    let mut unclear = BTreeSet::new();
    crate::core::storage::reference_store::visit_occurrences(tx, &[], None, |key, _| {
        if key.len() != 69 {
            return Err(Error::Corrupted("Invalid content occurrence key".into()));
        }
        let unit: [u8; 32] = crate::core::helpers::try_bytes_into(&key[..32])?;
        if !wanted.contains(&unit) {
            return Ok(());
        }
        if key[32] != SHARED {
            unclear.insert(unit);
            return Ok(());
        }
        let version =
            crate::core::index::VersionId(crate::core::helpers::try_bytes_into(&key[33..65])?);
        if !in_cut.contains(&version)
            && !crate::core::storage::anchor_archive::compacted_version(
                tx,
                candidate.previous_anchor,
                version,
            )?
        {
            unclear.insert(unit);
        }
        Ok(())
    })?;
    Ok(PackUnits {
        units,
        live,
        unclear,
    })
}

/// Prove that each repacked pack keeps its live units in eligible store ranges,
/// and give the survivor ciphertext bytes those ranges hold; `None` rejects.
///
/// A plan's survivor names a unit and a pack, never a range or an encryption:
/// a unit appears at most once in a pack, so the authorized locator of the
/// survivor pack inside the cut gives the range, and its group the scheme,
/// key epoch and subtree the range is checked under. The local catalogue row
/// of the pack, which voters and executors read both from, must say the same. A
/// survivor's ciphertext need not have the length of the source's, since a
/// unit is named by its plaintext and its copies may differ in encryption.
pub(in crate::core) fn check_repacked(
    tx: &impl TxRead,
    candidate: &AnchorCandidate,
    verified: &crate::core::index::finality::reclamation_pages::Verified,
    archive: Option<ArchivedOriginal<'_>>,
) -> Result<Option<u64>> {
    use crate::core::index::{IndexRecord, ObjectName, apply::IndexEvent};
    use crate::core::storage::{anchor_locks, pack_slots, source_index};

    if verified.repacked.is_empty() {
        return Ok(Some(0));
    }
    let packs = verified
        .repacked
        .iter()
        .map(|entry| entry.pack)
        .collect::<Vec<_>>();
    let state = match pack_units_at_cut(tx, candidate, &packs, archive) {
        Ok(state) => state,
        Err(Error::InvalidConfig(_)) => return Ok(None),
        Err(error) => return Err(error),
    };
    let cut = Cut::at_frontier(tx, &candidate.frontier)?;
    let membership = cut.membership(tx)?;
    // Only what an admitted anchor released counts. A candidate that was never
    // admitted leaves its fences on the devices that signed it, and on no other.
    let deletes = verified.pack_ids().collect::<BTreeSet<_>>();
    let mut needed = BTreeMap::new();
    let mut bytes = 0u64;
    for entry in &verified.repacked {
        let Some(catalogue) = state.units.get(&entry.pack) else {
            return Ok(None);
        };
        if !catalogue
            .iter()
            .filter(|hash| state.live.contains(*hash))
            .copied()
            .eq(entry.units.iter().map(|unit| unit.hash))
        {
            return Ok(None);
        }
        if catalogue.iter().any(|hash| {
            state.unclear.contains(hash)
                && entry
                    .units
                    .binary_search_by_key(hash, |unit| unit.hash)
                    .is_err()
        }) {
            return Err(Error::Locked(
                "A repacked unit has a reference outside the cut".into(),
            ));
        }
        for unit in &entry.units {
            let name = ObjectName::pack_slot(unit.pack);
            if deletes.contains(&unit.pack) || anchor_locks::is_released(tx, &name)? {
                return Ok(None);
            }
            let Some((_, proof, ordinal, _)) = pack_slots::publication(tx, unit.pack)? else {
                return Ok(None);
            };
            if !cut.contains(proof.device, proof.seq, ordinal)
                || !membership.can_write_at(&proof.device, proof.seq)
                || !proof_hash_valid(tx, proof, &cut)?
            {
                return Ok(None);
            }
            let Some((_, offset, length, encryption)) =
                crate::core::storage::unit_index::located(tx, unit.pack, &unit.hash)?
            else {
                return Ok(None);
            };
            bytes = bytes.saturating_add(length);
            needed
                .entry(proof.device)
                .or_insert_with(Vec::new)
                .push((name, unit.hash, offset, length, encryption));
        }
    }

    for (owner, requirements) in needed {
        let end = crate::core::helpers::prefix_end(&owner.0);
        let pack_keys = requirements
            .iter()
            .map(|(name, ..)| blake3::hash(name.to_string().as_bytes()))
            .collect::<std::collections::HashSet<_>>();
        let mut missing = requirements.iter().copied().collect::<BTreeSet<_>>();
        tx.visit_raw(Table::AuthorIndex, &owner.0, Some(&end), |key, _| {
            if key.get(44) != Some(&16) {
                return Ok(());
            }
            let pack_key =
                blake3::Hash::from_bytes(crate::core::helpers::try_bytes_into(&key[45..])?);
            if !pack_keys.contains(&pack_key) {
                return Ok(());
            }
            let seq = u64::from_be_bytes(crate::core::helpers::try_bytes_into(&key[32..40])?);
            let ordinal = u32::from_be_bytes(crate::core::helpers::try_bytes_into(&key[40..44])?);
            if !cut.contains(owner, seq, ordinal) || !membership.can_write_at(&owner, seq) {
                return Ok(());
            }
            let event = tx
                .get_sealed::<IndexEvent>(Table::IndexEvents, &key[..44])?
                .ok_or_else(|| {
                    Error::Corrupted("Survivor evidence is missing its original".into())
                })?;
            source_index::require_record(tx, &owner, seq, ordinal, &event.record)?;
            match &event.record {
                IndexRecord::PackLocator(locator) => {
                    for (hash, offset, length, encryption) in locator.located_units() {
                        missing.remove(&(locator.pack, hash, offset, length, encryption));
                    }
                }
                _ => {
                    return Err(Error::Corrupted(
                        "Survivor hint differs from original".into(),
                    ));
                }
            }
            Ok(())
        })?;
        if !missing.is_empty() {
            return Ok(None);
        }
    }
    Ok(Some(bytes))
}
