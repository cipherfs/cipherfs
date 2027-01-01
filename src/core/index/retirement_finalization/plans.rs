//! Reclamation plan records inside an anchor's cut.
use super::cut::Cut;
use crate::core::index::finality::{AnchorCandidate, ReclamationPlan};
use crate::core::index::{DeviceId, IndexRecord, SegmentRef, apply::IndexEvent};
use crate::core::storage::metadata_store::{Table, TxRead};
use crate::core::{Error, Result};
use std::collections::{BTreeMap, BTreeSet};

/// Hint kind of a plan record in the author index.
const PLAN_HINT: u8 = 32;

/// Plan records inside the candidate's cut and outside the previous anchor's
/// cut, written by authors that were authorized there, in causal order with commit time and identity as tie breakers.
pub(in crate::core) fn plans_in_cut(
    tx: &impl TxRead,
    candidate: &AnchorCandidate,
    previous_frontier: &[SegmentRef],
) -> Result<Vec<([u8; 32], DeviceId, ReclamationPlan)>> {
    let cut = Cut::at_frontier(tx, &candidate.frontier)?;
    let earlier = Cut::at_frontier(tx, previous_frontier)?;
    let membership = cut.membership(tx)?;
    let mut keys = Vec::new();
    tx.visit_raw(Table::AuthorIndex, &[], None, |key, _| {
        if key.len() < 45 || key[44] != PLAN_HINT {
            return Ok(());
        }
        if key.len() != 93 {
            return Err(Error::Corrupted("Plan hint has invalid width".into()));
        }
        let device = DeviceId(crate::core::helpers::try_bytes_into(&key[..32])?);
        let seq = u64::from_be_bytes(crate::core::helpers::try_bytes_into(&key[32..40])?);
        let ordinal = u32::from_be_bytes(crate::core::helpers::try_bytes_into(&key[40..44])?);
        if cut.contains(device, seq, ordinal)
            && !earlier.contains(device, seq, ordinal)
            && membership.can_write_at(&device, seq)
        {
            keys.push(key.to_vec());
        }
        Ok(())
    })?;
    let mut plans = BTreeMap::new();
    let mut seen_sources = BTreeSet::new();
    for key in keys {
        let event = tx
            .get_sealed::<IndexEvent>(Table::IndexEvents, &key[..44])?
            .ok_or_else(|| Error::Corrupted("Plan original is missing".into()))?;
        let IndexRecord::ReclamationPlan(plan) = &event.record else {
            return Err(Error::Corrupted("Plan hint differs from original".into()));
        };
        crate::core::storage::source_index::require_record(
            tx,
            &event.device,
            event.seq,
            event.ordinal,
            &event.record,
        )?;
        seen_sources.insert((event.device, event.seq));
        let identity = plan.identity()?;
        if let std::collections::btree_map::Entry::Vacant(entry) = plans.entry(identity) {
            entry.insert((Cut::before_event(tx, &event)?, event.clone(), plan.clone()));
        }
    }
    // Plans imported via checkpoint `SegmentDescriptors.proof_source` live in
    // `Table::Segments` without `Table::AuthorIndex`/`Table::IndexEvents` rows.
    // Scan suffix segments in `(earlier, cut]` so live and shadow-imported signers
    // discover the exact same plan set.
    let mut epoch_keys: Option<
        BTreeMap<crate::core::index::KeyEpoch, zeroize::Zeroizing<[u8; 32]>>,
    > = None;
    let mut genesis_epoch: Option<crate::core::index::KeyEpoch> = None;
    for tip in &candidate.frontier {
        let prev_seq = previous_frontier
            .binary_search_by_key(&tip.device, |p| p.device)
            .ok()
            .map_or(0, |idx| previous_frontier[idx].seq);
        if tip.seq <= prev_seq {
            continue;
        }
        for seq in (prev_seq + 1)..=tip.seq {
            if seen_sources.contains(&(tip.device, seq))
                || !membership.can_write_at(&tip.device, seq)
            {
                continue;
            }
            let pos = crate::core::storage::metadata_store::segment_key(&tip.device, seq);
            let Some(wire) = tx.get_plain::<Vec<u8>>(Table::Segments, &pos)? else {
                continue;
            };
            let header = crate::core::index::segment::peek_header(&wire)?;
            let Some(index_key) = tx.proof_index_key(header.epoch) else {
                continue;
            };
            let keys_map = if let Some(map) = epoch_keys.as_ref() {
                map
            } else {
                let loaded: BTreeMap<_, _> = tx.epoch_keys()?.into_iter().collect();
                genesis_epoch = Some(tx.identity()?.genesis_key_epoch);
                epoch_keys.insert(loaded)
            };
            let decoded = crate::core::index::segment::decode_from_epoch_keys(
                &wire,
                &index_key,
                genesis_epoch,
                keys_map,
                &crate::core::index::manifest::UnresolvedPages,
            )?;
            for (ordinal, record) in decoded.records.iter().enumerate() {
                let IndexRecord::ReclamationPlan(plan) = record else {
                    continue;
                };
                let ordinal_u32 = ordinal as u32;
                if !cut.contains(decoded.device, decoded.seq, ordinal_u32)
                    || earlier.contains(decoded.device, decoded.seq, ordinal_u32)
                {
                    continue;
                }
                let event = IndexEvent {
                    record: record.clone(),
                    record_body: decoded.record_body(ordinal)?.clone(),
                    device: decoded.device,
                    seq: decoded.seq,
                    ordinal: ordinal_u32,
                    time_ms: decoded.record_commit(ordinal)?.commit_time_ms,
                };
                let identity = plan.identity()?;
                let pos_key = (event.device, event.seq, event.ordinal);
                match plans.entry(identity) {
                    std::collections::btree_map::Entry::Vacant(entry) => {
                        entry.insert((Cut::before_event(tx, &event)?, event, plan.clone()));
                    }
                    std::collections::btree_map::Entry::Occupied(mut entry) => {
                        let cur = &entry.get().1;
                        if pos_key < (cur.device, cur.seq, cur.ordinal) {
                            entry.insert((Cut::before_event(tx, &event)?, event, plan.clone()));
                        }
                    }
                }
            }
        }
    }
    let plans = plans.into_iter().collect::<Vec<_>>();
    let mut successors = vec![Vec::new(); plans.len()];
    let mut remaining = vec![0usize; plans.len()];
    for (later, (_, (before, _, _))) in plans.iter().enumerate() {
        for (earlier, (_, (_, event, _))) in plans.iter().enumerate() {
            if before.contains(event.device, event.seq, event.ordinal) {
                successors[earlier].push(later);
                remaining[later] += 1;
            }
        }
    }

    let priority = |index: usize| (plans[index].1.1.time_ms, plans[index].0, index);
    let mut ready = remaining
        .iter()
        .enumerate()
        .filter(|(_, count)| **count == 0)
        .map(|(index, _)| priority(index))
        .collect::<BTreeSet<_>>();
    let mut ordered = Vec::with_capacity(plans.len());
    while let Some((_, identity, index)) = ready.pop_first() {
        ordered.push((identity, plans[index].1.1.device, plans[index].1.2.clone()));
        for &later in &successors[index] {
            remaining[later] -= 1;
            if remaining[later] == 0 {
                ready.insert(priority(later));
            }
        }
    }
    if ordered.len() != plans.len() {
        return Err(Error::Corrupted("Plan sources have a causal cycle".into()));
    }
    Ok(ordered)
}

/// The plans of a window that a candidate judges, at most `limit`, in the
/// order of `plans`.
///
/// Authors take turns in device-ID order, starting at the first whose key is
/// at least `previous_anchor` and wrapping, each giving its next plan in
/// identity order. The choice depends only on the plans and their authors,
/// never on pages or verdicts, so every signer computes the same list.
pub(in crate::core) fn select_plans<T>(
    plans: Vec<([u8; 32], DeviceId, T)>,
    previous_anchor: &[u8; 32],
    limit: usize,
) -> Vec<([u8; 32], DeviceId, T)> {
    let mut by_author = BTreeMap::<DeviceId, Vec<[u8; 32]>>::new();
    for (identity, author, _) in &plans {
        by_author.entry(*author).or_default().push(*identity);
    }
    for identities in by_author.values_mut() {
        identities.sort_unstable();
        identities.dedup();
    }
    let authors = by_author.iter().collect::<Vec<_>>();
    let start = authors.partition_point(|(author, _)| author.0 < *previous_anchor);
    let mut chosen = BTreeSet::new();
    let mut round = 0;
    'rounds: while chosen.len() < limit {
        let mut taken = false;
        for offset in 0..authors.len() {
            let (_, identities) = authors[(start + offset) % authors.len()];
            if let Some(identity) = identities.get(round) {
                taken = true;
                chosen.insert(*identity);
                if chosen.len() == limit {
                    break 'rounds;
                }
            }
        }
        if !taken {
            break;
        }
        round += 1;
    }
    plans
        .into_iter()
        .filter(|(identity, _, _)| chosen.contains(identity))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plan(author: u8, index: u8) -> ([u8; 32], DeviceId, ()) {
        let mut identity = [index; 32];
        identity[0] = author;
        (identity, DeviceId([author; 32]), ())
    }

    fn chosen(plans: &[([u8; 32], DeviceId, ())], previous: u8, limit: usize) -> Vec<[u8; 32]> {
        select_plans(plans.to_vec(), &[previous; 32], limit)
            .into_iter()
            .map(|(identity, _, _)| identity)
            .collect()
    }

    #[test]
    fn selection_takes_authors_in_turn_and_plans_in_identity_order() {
        let plans = [
            plan(1, 3),
            plan(1, 1),
            plan(1, 2),
            plan(2, 9),
            plan(3, 5),
            plan(3, 4),
        ];
        // Round one takes each author's smallest plan, round two the next.
        let selected = chosen(&plans, 0, 5);
        assert_eq!(
            selected,
            vec![
                plan(1, 1).0,
                plan(1, 2).0,
                plan(2, 9).0,
                plan(3, 5).0,
                plan(3, 4).0
            ]
        );
        assert!(!selected.contains(&plan(1, 3).0));
        // The order of the input never changes the choice, only the output order.
        let mut reversed = plans.to_vec();
        reversed.reverse();
        let mut a = chosen(&reversed, 0, 5);
        let mut b = selected.clone();
        a.sort();
        b.sort();
        assert_eq!(a, b);
        // Under the cap every plan is kept, in the order given.
        assert_eq!(
            chosen(&plans, 0, 512),
            plans.iter().map(|plan| plan.0).collect::<Vec<_>>()
        );
    }

    #[test]
    fn selection_starts_at_the_previous_anchor_and_wraps() {
        let plans = [plan(1, 1), plan(1, 2), plan(2, 1), plan(2, 2), plan(3, 1)];
        // Authors at or above the anchor go first: 2, 3, then 1.
        let mut selected = chosen(&plans, 2, 3);
        selected.sort();
        assert_eq!(selected, vec![plan(1, 1).0, plan(2, 1).0, plan(3, 1).0]);
        let mut selected = chosen(&plans, 2, 4);
        selected.sort();
        assert_eq!(
            selected,
            vec![plan(1, 1).0, plan(2, 1).0, plan(2, 2).0, plan(3, 1).0]
        );
        // A start between keys begins at the next author.
        let mut start = [2; 32];
        start[31] = 3;
        let selected = select_plans(plans.to_vec(), &start, 1);
        assert_eq!(selected[0].0, plan(3, 1).0);
        // Past every key the turn wraps to the first author.
        assert_eq!(chosen(&plans, 4, 1), vec![plan(1, 1).0]);
        assert_eq!(chosen(&plans, 0, 1), vec![plan(1, 1).0]);
    }

    #[test]
    fn selection_stops_at_the_cap() {
        let plans = (0..40u8)
            .flat_map(|author| (0..20u8).map(move |index| plan(author, index)))
            .collect::<Vec<_>>();
        let selected = select_plans(plans.clone(), &[0; 32], 512);
        assert_eq!(selected.len(), 512);
        // 12 full rounds of 40 authors, then the first 32 authors once more.
        for author in 0..40u8 {
            let count = selected
                .iter()
                .filter(|(_, device, _)| *device == DeviceId([author; 32]))
                .count();
            assert_eq!(count, if author < 32 { 13 } else { 12 });
        }
        assert!(select_plans(plans, &[0; 32], 0).is_empty());
        assert!(select_plans(Vec::<([u8; 32], DeviceId, ())>::new(), &[0; 32], 512).is_empty());
    }
}
