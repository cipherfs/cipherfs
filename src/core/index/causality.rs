//! Exact complete causal past, independent of arrival order and mutable frontiers.

use super::{DeviceId, Segment, SegmentRef};
use crate::core::{Error, Result};
use std::collections::BTreeMap;

/// Most authors one signed list may name: a segment's, candidate's or
/// attestation's list holds only authors whose position moved past its base.
pub const MAX_LISTED_AUTHORS: usize = 16_384;

/// Most devices a vault admits over its lifetime, revoked, retired and dormant
/// ones included. A checkpoint manifest keeps one cut position, authority tip
/// and author root for each, about 240 bytes, inside its 32 MiB bound.
pub const MAX_VAULT_AUTHORS: usize = 98_304;

/// Most parents one version names.
pub const MAX_VERSION_PARENTS: usize = 16_384;

/// Most unrevoked members a writer admits. Every anchor needs a vote from each
/// active writing member, and one anchor holds at most 16,384 votes. Readers do
/// not check this number; they check only the lifetime author count.
pub const MAX_UNREVOKED_MEMBERS: usize = 16_384;

fn invalid(message: &str) -> Error {
    Error::Corrupted(message.into())
}

/// A signed list: strictly ordered, nonzero, at most 16,384 entries.
pub(in crate::core) fn validate_frontier(frontier: &[SegmentRef]) -> Result<()> {
    if frontier.len() > MAX_LISTED_AUTHORS {
        return Err(invalid("Author list names more than 16,384 authors"));
    }
    validate_frontier_entries(frontier)
}

/// A complete cut: strictly ordered and nonzero, bounded only by the lifetime author count.
pub(in crate::core) fn validate_complete(frontier: &[SegmentRef]) -> Result<()> {
    if frontier.len() > MAX_VAULT_AUTHORS {
        return Err(invalid(
            "Complete cut names more authors than a vault admits",
        ));
    }
    validate_frontier_entries(frontier)
}

fn add(map: &mut BTreeMap<DeviceId, SegmentRef>, reference: SegmentRef) -> Result<()> {
    if reference.seq == 0 {
        return Err(invalid("Causal parent sequence is zero"));
    }
    if let Some(current) = map.get(&reference.device) {
        if current.seq == reference.seq && current.hash != reference.hash {
            return Err(invalid(
                "Causal past contains a fork at the same author position",
            ));
        }
        if current.seq >= reference.seq {
            return Ok(());
        }
    }
    map.insert(reference.device, reference);
    Ok(())
}

/// The signed parents a reader applies first: the author's predecessor and
/// every listed position. Positions inside the base cut are already applied.
pub(in crate::core) fn direct_parents(segment: &Segment) -> Result<Vec<SegmentRef>> {
    parents_of(
        segment.device,
        segment.seq,
        segment.prev,
        &segment.causality.listed,
    )
}

/// The author's predecessor joined with `foreign` positions of other authors.
pub(in crate::core) fn parents_of(
    device: DeviceId,
    seq: u64,
    prev: Option<[u8; 32]>,
    foreign: &[SegmentRef],
) -> Result<Vec<SegmentRef>> {
    let mut parents = BTreeMap::new();
    if seq == 0 || (seq == 1) != prev.is_none() {
        return Err(invalid("Causal author predecessor is malformed"));
    }
    if let Some(hash) = prev {
        add(
            &mut parents,
            SegmentRef {
                device,
                seq: seq - 1,
                hash,
            },
        )?;
    }
    for reference in foreign {
        if reference.device == device || parents.contains_key(&reference.device) {
            return Err(invalid(
                "Causal sparse dependencies repeat or name their author",
            ));
        }
        add(&mut parents, *reference)?;
    }
    Ok(parents.into_values().collect())
}

/// The union of `parents` and their complete pasts, as a writer computes it.
pub(in crate::core) fn complete_past(
    device: DeviceId,
    seq: u64,
    parents: &[SegmentRef],
    mut parent_clock: impl FnMut(SegmentRef) -> Result<Vec<SegmentRef>>,
) -> Result<Vec<SegmentRef>> {
    let mut result = BTreeMap::new();
    for parent in parents {
        let past = parent_clock(*parent)?;
        validate_complete(&past)?;
        add(&mut result, *parent)?;
        for reference in past {
            add(&mut result, reference)?;
        }
    }
    if result
        .get(&device)
        .is_some_and(|reference| reference.seq >= seq)
    {
        return Err(invalid(
            "Causal past contains the current author position or its future",
        ));
    }
    Ok(result.into_values().collect())
}

/// The complete cut and authority tips of a base anchor; empty for genesis.
/// Author lists of segments, candidates and attestations name only what moved past it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BaseCut {
    /// Complete cut in strict author order.
    pub frontier: Vec<SegmentRef>,
    /// Complete authority tips in strict author order.
    pub authority_tips: Vec<super::AuthorityRef>,
}

fn validate_frontier_entries(frontier: &[SegmentRef]) -> Result<()> {
    let mut previous = None;
    for reference in frontier {
        if reference.seq == 0 || previous.is_some_and(|device| device >= reference.device) {
            return Err(invalid(
                "Author list is not strictly ordered with nonzero positions",
            ));
        }
        previous = Some(reference.device);
    }
    Ok(())
}

fn validate_tips(tips: &[super::AuthorityRef]) -> Result<()> {
    if tips.windows(2).any(|pair| pair[0].device >= pair[1].device) {
        return Err(invalid("Authority tips are not strictly author ordered"));
    }
    Ok(())
}

/// The positions of `full` that lie past `base`, never naming `author`.
/// `full` must cover every base position it shares an author with.
pub(in crate::core) fn list_past(
    full: &[SegmentRef],
    base: &[SegmentRef],
    author: Option<DeviceId>,
) -> Result<Vec<SegmentRef>> {
    validate_frontier_entries(full)?;
    let mut listed = Vec::new();
    for reference in full {
        if Some(reference.device) == author {
            continue;
        }
        match base
            .binary_search_by_key(&reference.device, |tip| tip.device)
            .ok()
            .map(|index| base[index])
        {
            Some(tip) if tip.seq > reference.seq => {
                return Err(invalid("Causal past falls behind its base anchor's cut"));
            }
            Some(tip) if tip.seq == reference.seq => {
                if tip.hash != reference.hash {
                    return Err(invalid("Causal past forks from its base anchor's cut"));
                }
            }
            _ => listed.push(*reference),
        }
    }
    if listed.len() > MAX_LISTED_AUTHORS {
        return Err(invalid("Author list names more than 16,384 authors"));
    }
    Ok(listed)
}

/// Check a signed list against its base and merge both into the complete cut.
/// Each listed position must lie strictly past the base; `author` is never listed.
pub(in crate::core) fn restore_past(
    base: &[SegmentRef],
    listed: &[SegmentRef],
    author: Option<DeviceId>,
) -> Result<Vec<SegmentRef>> {
    validate_frontier(listed)?;
    let mut result: BTreeMap<_, _> = base.iter().map(|tip| (tip.device, *tip)).collect();
    for reference in listed {
        if Some(reference.device) == author {
            return Err(invalid("Author list names its own author"));
        }
        if let Some(tip) = result.get(&reference.device) {
            if tip.seq >= reference.seq {
                return Err(invalid(
                    "Author list names a position inside its base anchor's cut",
                ));
            }
        }
        result.insert(reference.device, *reference);
    }
    Ok(result.into_values().collect())
}

/// The complete past of a segment: its base cut, its list and its own predecessor.
pub(in crate::core) fn segment_past(segment: &Segment, base: &BaseCut) -> Result<Vec<SegmentRef>> {
    past(
        segment.device,
        segment.seq,
        segment.prev,
        &base.frontier,
        &segment.causality.listed,
    )
}

/// Join a base cut, a signed list and the author's own predecessor.
pub(in crate::core) fn past(
    device: DeviceId,
    seq: u64,
    prev: Option<[u8; 32]>,
    base: &[SegmentRef],
    listed: &[SegmentRef],
) -> Result<Vec<SegmentRef>> {
    if seq == 0 || (seq == 1) != prev.is_none() {
        return Err(invalid("Causal author predecessor is malformed"));
    }
    let mut past = restore_past(base, listed, Some(device))?;
    let own = past.binary_search_by_key(&device, |tip| tip.device);
    match (prev, own) {
        (Some(hash), Ok(index)) => {
            let tip = past[index];
            if tip.seq >= seq || (tip.seq == seq - 1 && tip.hash != hash) {
                return Err(invalid(
                    "Base anchor cut places the author past its own predecessor",
                ));
            }
            past[index] = SegmentRef {
                device,
                seq: seq - 1,
                hash,
            };
        }
        (Some(hash), Err(index)) => past.insert(
            index,
            SegmentRef {
                device,
                seq: seq - 1,
                hash,
            },
        ),
        (None, Ok(_)) => {
            return Err(invalid("Base anchor cut names a first segment's author"));
        }
        (None, Err(_)) => {}
    }
    validate_complete(&past)?;
    Ok(past)
}

/// Foreign authority tips of `full` past the base tips, never naming `author`.
pub(in crate::core) fn list_tips(
    full: &[super::AuthorityRef],
    base: &[super::AuthorityRef],
    author: Option<DeviceId>,
) -> Result<Vec<super::AuthorityRef>> {
    validate_tips(full)?;
    let mut listed = Vec::new();
    for tip in full {
        if Some(tip.device) == author {
            continue;
        }
        match base
            .binary_search_by_key(&tip.device, |value| value.device)
            .ok()
            .map(|index| base[index])
        {
            Some(old) if old.authority_seq > tip.authority_seq => {
                return Err(invalid("Authority tips fall behind their base anchor"));
            }
            Some(old) if old.authority_seq == tip.authority_seq => {
                if old != *tip {
                    return Err(invalid("Authority tips fork from their base anchor"));
                }
            }
            _ => listed.push(*tip),
        }
    }
    if listed.len() > MAX_LISTED_AUTHORS {
        return Err(invalid("Authority list names more than 16,384 authors"));
    }
    Ok(listed)
}

/// Check signed tips against the base tips and merge both, leaving out `author`.
pub(in crate::core) fn restore_tips(
    base: &[super::AuthorityRef],
    listed: &[super::AuthorityRef],
    author: Option<DeviceId>,
) -> Result<Vec<super::AuthorityRef>> {
    validate_tips(listed)?;
    if listed.len() > MAX_LISTED_AUTHORS {
        return Err(invalid("Authority list names more than 16,384 authors"));
    }
    let mut result: BTreeMap<_, _> = base
        .iter()
        .filter(|tip| Some(tip.device) != author)
        .map(|tip| (tip.device, *tip))
        .collect();
    for tip in listed {
        if Some(tip.device) == author {
            return Err(invalid("Authority list names its own author"));
        }
        if let Some(old) = result.get(&tip.device) {
            if old.authority_seq >= tip.authority_seq || old.segment_seq >= tip.segment_seq {
                return Err(invalid("Authority list names a tip inside its base anchor"));
            }
        }
        result.insert(tip.device, *tip);
    }
    Ok(result.into_values().collect())
}

/// Join two pasts, keeping the later position of each author.
pub(in crate::core) fn merge_max(a: &[SegmentRef], b: &[SegmentRef]) -> Result<Vec<SegmentRef>> {
    let mut result = BTreeMap::new();
    for reference in a.iter().chain(b) {
        add(&mut result, *reference)?;
    }
    Ok(result.into_values().collect())
}

/// Whether `past` holds `position` or a later position of the same author.
/// The same sequence with another hash is a fork.
pub(in crate::core) fn covers(past: &[SegmentRef], position: SegmentRef) -> Result<bool> {
    match past.binary_search_by_key(&position.device, |tip| tip.device) {
        Ok(index) => {
            let tip = past[index];
            if tip.seq == position.seq && tip.hash != position.hash {
                return Err(invalid(
                    "Causal past contains a fork at the same author position",
                ));
            }
            Ok(tip.seq >= position.seq)
        }
        Err(_) => Ok(false),
    }
}

/// Whether `past` covers every position of `other`.
pub(in crate::core) fn covers_all(past: &[SegmentRef], other: &[SegmentRef]) -> Result<bool> {
    for position in other {
        if !covers(past, *position)? {
            return Ok(false);
        }
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frontier(authors: usize) -> Vec<SegmentRef> {
        (0..authors)
            .map(|index| {
                let mut device = [0; 32];
                device[..8].copy_from_slice(&(index as u64).to_be_bytes());
                SegmentRef {
                    device: DeviceId(device),
                    seq: 1,
                    hash: [1; 32],
                }
            })
            .collect()
    }

    #[test]
    fn a_list_names_at_most_16384_authors() {
        assert!(validate_frontier(&frontier(MAX_LISTED_AUTHORS)).is_ok());
        assert!(validate_frontier(&frontier(MAX_LISTED_AUTHORS + 1)).is_err());
    }
}
