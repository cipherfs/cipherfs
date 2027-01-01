//! Fixed order used only after all candidate and fence checks succeed.
use super::*;

/// Whether a new cut and identity are later than the previously locked one.
/// Equal sequence numbers with different hashes are rejected as a fork.
pub(in crate::core) fn is_later(old: &AnchorCandidate, new: &AnchorCandidate) -> Result<bool> {
    if old.previous_anchor != new.previous_anchor {
        return Err(invalid("Candidates do not share a predecessor"));
    }
    old.canonical_bytes()?;
    new.canonical_bytes()?;
    let devices: std::collections::BTreeSet<_> = old
        .frontier
        .iter()
        .map(|p| p.device)
        .chain(new.frontier.iter().map(|p| p.device))
        .collect();
    for device in devices {
        let a = old.frontier.iter().find(|p| p.device == device);
        let b = new.frontier.iter().find(|p| p.device == device);
        if let (Some(a), Some(b)) = (a, b) {
            if a.seq == b.seq && a.hash != b.hash {
                return Err(invalid("Candidate cuts fork at one position"));
            }
        }
    }
    // A bounded frontier of u64 positions fits in u128 without saturation.
    let rank = |candidate: &AnchorCandidate| {
        candidate
            .frontier
            .iter()
            .map(|tip| u128::from(tip.seq))
            .sum::<u128>()
    };
    Ok((rank(new), new.hash()?) > (rank(old), old.hash()?))
}

/// Detect a signer whose authenticated own-log order moves backwards.
#[allow(dead_code)]
pub(in crate::core) fn votes_against_order(
    tx: &impl crate::core::storage::metadata_store::TxRead,
    first_candidate: &AnchorCandidate,
    second_candidate: &AnchorCandidate,
    author: DeviceId,
) -> Result<bool> {
    if first_candidate.vault_id != second_candidate.vault_id
        || first_candidate.hash()? == second_candidate.hash()?
    {
        return Err(invalid(
            "Votes do not identify distinct candidates in one vault",
        ));
    }
    let later = is_later(first_candidate, second_candidate)?;
    let first = crate::core::storage::anchor_events::vote(tx, first_candidate.hash()?, author)?
        .ok_or_else(|| invalid("First signed vote is unavailable"))?;
    let second = crate::core::storage::anchor_events::vote(tx, second_candidate.hash()?, author)?
        .ok_or_else(|| invalid("Second signed vote is unavailable"))?;
    let crate::core::index::IndexRecord::AnchorVoteV1(first_vote) = &first.record else {
        return Err(invalid("First source is not an anchor vote"));
    };
    let crate::core::index::IndexRecord::AnchorVoteV1(second_vote) = &second.record else {
        return Err(invalid("Second source is not an anchor vote"));
    };
    if first_vote.previous_anchor != first_candidate.previous_anchor
        || second_vote.previous_anchor != second_candidate.previous_anchor
        || first_vote.candidate_hash != first_candidate.hash()?
        || second_vote.candidate_hash != second_candidate.hash()?
    {
        return Err(invalid("Vote identities differ from their candidates"));
    }
    first_vote.verify(first_candidate.vault_id)?;
    second_vote.verify(second_candidate.vault_id)?;
    let first_position = (first.seq, first.ordinal);
    let second_position = (second.seq, second.ordinal);
    if first_position == second_position {
        return Err(invalid("Distinct votes occupy one source position"));
    }
    Ok(if later {
        second_position < first_position
    } else {
        first_position < second_position
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn candidate(frontier: Vec<SegmentRef>, time: u64) -> AnchorCandidate {
        AnchorCandidate {
            vault_id: VaultId([1; 16]),
            previous_anchor: [2; 32],
            height: 1,
            checkpoint: ObjectName::Checkpoint {
                publisher: DeviceId([3; 32]),
                publication_seq: 1,
                hash: [4; 32],
                len: 5,
            },
            frontier,
            authority_tips: Vec::new(),
            configuration_digest: [6; 32],
            finalized_epoch_ms: time,
            compacted_versions: Vec::new(),
            head_bitmap_pages: Default::default(),
            retired_bitmap_pages: Default::default(),
            released_bitmap_pages: Default::default(),
            compacted_packs: Vec::new(),
            plans: Vec::new(),
            upgrade_to_format: 0,
            listed: Default::default(),
        }
    }
    fn tip(device: u8, seq: u64) -> SegmentRef {
        SegmentRef {
            device: DeviceId([device; 32]),
            seq,
            hash: [device; 32],
        }
    }
    #[test]
    fn later_order_handles_dominance_equal_and_incomparable_cuts() -> Result<()> {
        let x = candidate(vec![tip(3, 1)], 10);
        let later = candidate(vec![tip(3, 2)], 10);
        assert!(is_later(&x, &later)?);
        assert!(!is_later(&later, &x)?);
        let equal_cut = candidate(vec![tip(3, 1)], 11);
        assert_eq!(is_later(&x, &equal_cut)?, equal_cut.hash()? > x.hash()?);
        let left = candidate(vec![tip(3, 2), tip(4, 1)], 10);
        let right = candidate(vec![tip(3, 1), tip(4, 2)], 10);
        assert_eq!(is_later(&left, &right)?, right.hash()? > left.hash()?);
        let mut fork = x.clone();
        fork.frontier[0].hash[0] ^= 1;
        assert!(is_later(&x, &fork).is_err());
        Ok(())
    }

    /// The rank sums the complete cut, never the signed lists. With a
    /// preceding cut of A = 100 and B = 1, moving only A to 101 ranks 102 and
    /// moving only B to 3 ranks 103; the lists alone (101 against 3) would
    /// order them the other way round.
    #[test]
    fn later_order_sums_the_complete_cut_not_the_signed_list() -> Result<()> {
        let previous = crate::core::index::BaseCut {
            frontier: vec![tip(10, 100), tip(11, 1)],
            authority_tips: Vec::new(),
        };
        let a_moved = candidate(vec![tip(10, 101), tip(11, 1)], 10).relative_to(&previous)?;
        let b_moved = candidate(vec![tip(10, 100), tip(11, 3)], 10).relative_to(&previous)?;
        assert_eq!(a_moved.listed.frontier, vec![tip(10, 101)]);
        assert_eq!(b_moved.listed.frontier, vec![tip(11, 3)]);
        assert!(is_later(&a_moved, &b_moved)?);
        assert!(!is_later(&b_moved, &a_moved)?);
        let signed = b_moved.signed()?;
        let resolved = AnchorCandidate::resolve(&signed, &previous)?;
        assert_eq!(resolved.frontier, b_moved.frontier);
        assert!(is_later(&a_moved, &resolved)?);
        Ok(())
    }
}
