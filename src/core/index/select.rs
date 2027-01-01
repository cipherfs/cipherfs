//! The current-version rule shared by file heads and path contention.
//!
//! 0. A candidate whose content has expired never beats one that has not.
//! 1. A causally later candidate wins. 2. Among concurrent candidates, content
//! beats a tombstone. 3. Otherwise the larger `(time_ms, VersionId)` wins.
//! The rule only chooses what is shown; every head is kept.
//!
//! A file whose heads changed different things shows both changes: [`present`]
//! may take its path and its content from different heads.

use super::ids::{DeviceId, VersionId};
use super::records::{ContentBody, DirectoryBody, VersionBody, VersionRecord};
use crate::core::{Error, Result};
use std::collections::{BTreeMap, BTreeSet, btree_map::Entry};

/// A version competing to be shown.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Candidate {
    /// The version.
    pub version: VersionId,
    /// Authoring device.
    pub device: DeviceId,
    /// Segment sequence number of the authoring device.
    pub seq: u64,
    /// Original record position within the canonical source segment.
    pub ordinal: u32,
    /// Canonical original record commit time.
    pub time_ms: u64,
    /// Whether the version deletes its file.
    pub is_tombstone: bool,
    /// Whether the applied index gives a unit of its content no location
    /// any admitted anchor keeps.
    pub expired: bool,
}

/// Causal order between authored segments.
pub trait CausalOrder {
    /// Whether `earlier` was applied by `later`'s author before `later` was written.
    fn happened_before(&self, earlier: &Candidate, later: &Candidate) -> bool;
}

/// Step (2) of the rule: one author by position, else whether the complete past
/// of the later segment covers the earlier position, which `covers` answers.
pub(in crate::core) fn precedes(
    earlier: &Candidate,
    later: &Candidate,
    covers: impl FnOnce() -> bool,
) -> bool {
    if earlier.device == later.device {
        (earlier.seq, earlier.ordinal) < (later.seq, later.ordinal)
    } else {
        covers()
    }
}

/// Pick the shown candidate. Returns `(winner index, other indices)`, or
/// `None` for an empty slice.
pub fn select_current(
    candidates: &[Candidate],
    order: &dyn CausalOrder,
) -> Option<(usize, Vec<usize>)> {
    if candidates.is_empty() {
        return None;
    }
    let pool = unexpired_pool(candidates);
    let superseded = |index: usize| {
        pool.iter().any(|&other| {
            other != index
                && candidates[other].version != candidates[index].version
                && order.happened_before(&candidates[index], &candidates[other])
        })
    };
    let mut maximal: Vec<usize> = pool.iter().copied().filter(|&i| !superseded(i)).collect();
    if maximal.is_empty() {
        // A cycle cannot arise from causal delivery; fall back to the pool.
        maximal = pool.clone();
    }
    let key = |index: &usize| {
        let candidate = &candidates[*index];
        (
            !candidate.is_tombstone,
            candidate.time_ms,
            candidate.version,
        )
    };
    let winner = maximal.iter().copied().max_by_key(key)?;
    let others = (0..candidates.len()).filter(|&i| i != winner).collect();
    Some((winner, others))
}

/// An expired version is never preferred over a readable one, whatever their
/// causal order; among expired versions only the usual order decides.
fn unexpired_pool(candidates: &[Candidate]) -> Vec<usize> {
    let readable: Vec<usize> = (0..candidates.len())
        .filter(|&i| !candidates[i].expired)
        .collect();
    if readable.is_empty() {
        (0..candidates.len()).collect()
    } else {
        readable
    }
}

/// What the merge needs to know about a version below the heads.
pub(in crate::core) struct Ancestor {
    pub(in crate::core) parents: Vec<VersionId>,
    pub(in crate::core) time_ms: u64,
}

/// What a file with these heads shows (`FORMAT.md §7.1`), as indices into them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::core) struct Presentation {
    /// The head that the current-version rule selects.
    pub(in crate::core) winner: usize,
    /// The common ancestor the heads were compared with, if they were merged.
    pub(in crate::core) base: Option<VersionId>,
    /// The head whose content is shown.
    pub(in crate::core) content: usize,
    /// The head whose path is shown.
    pub(in crate::core) path: usize,
}

/// Merge the live heads of one file that step (1) keeps: a head that changed the
/// path or the content since their common base gives that attribute, so a
/// concurrent edit follows a moved file instead of resurrecting its old path.
/// Several heads that changed the same attribute compete by the usual order.
///
/// `ancestor` gives `None` where ancestry ends: at a version of another file and
/// at one the admitted anchor compacted, whether or not this device holds it, so
/// a merge never depends on which device cleaned up. Only the base is loaded.
pub(in crate::core) fn present(
    candidates: &[Candidate],
    heads: &[&VersionRecord],
    order: &dyn CausalOrder,
    ancestor: impl FnMut(&VersionId) -> Result<Option<Ancestor>>,
    load: impl FnOnce(&VersionId) -> Result<VersionRecord>,
) -> Result<Option<Presentation>> {
    let Some((winner, _)) = select_current(candidates, order) else {
        return Ok(None);
    };
    let mut shown = Presentation {
        winner,
        base: None,
        content: winner,
        path: winner,
    };
    let mut members = unexpired_pool(candidates);
    members.retain(|&index| !candidates[index].is_tombstone);
    if candidates[winner].is_tombstone || members.len() < 2 {
        return Ok(Some(shown));
    }
    let Some(base_id) = common_base(members.iter().map(|&index| heads[index]), ancestor)? else {
        return Ok(Some(shown));
    };
    let base = load(&base_id)?;
    let select_among = |changed: &dyn Fn(&VersionRecord) -> bool| {
        let changed: Vec<usize> = members
            .iter()
            .copied()
            .filter(|&index| changed(heads[index]))
            .collect();
        let rivals: Vec<Candidate> = changed.iter().map(|&index| candidates[index]).collect();
        select_current(&rivals, order).map(|(index, _)| changed[index])
    };
    shown.base = Some(base_id);
    shown.content = select_among(&|head| !same_content(&head.body, &base.body)).unwrap_or(winner);
    shown.path = select_among(&|head| head.path != base.path).unwrap_or(shown.content);
    Ok(Some(shown))
}

/// The common ancestor of these heads that no other common ancestor cites; time
/// and ID break ties between concurrent ones.
fn common_base<'a>(
    heads: impl Iterator<Item = &'a VersionRecord>,
    mut ancestor: impl FnMut(&VersionId) -> Result<Option<Ancestor>>,
) -> Result<Option<VersionId>> {
    let mut graph: BTreeMap<VersionId, Option<Ancestor>> = BTreeMap::new();
    let mut common: Option<BTreeSet<VersionId>> = None;
    for head in heads {
        let mut found = BTreeSet::from([head.id]);
        let mut pending = head.parents.clone();
        while let Some(id) = pending.pop() {
            if found.contains(&id) {
                continue;
            }
            let node = match graph.entry(id) {
                Entry::Occupied(entry) => entry.into_mut(),
                Entry::Vacant(entry) => entry.insert(ancestor(&id)?),
            };
            if let Some(node) = node {
                found.insert(id);
                pending.extend(node.parents.iter().copied());
            }
        }
        common = Some(match common {
            None => found,
            Some(common) => common.intersection(&found).copied().collect(),
        });
    }
    let common = common.unwrap_or_default();
    if common.is_empty() {
        return Ok(None);
    }
    // At least two heads differ, so a walk has met every common ancestor.
    let nodes = || {
        common
            .iter()
            .filter_map(|id| Some((*id, graph.get(id)?.as_ref()?)))
    };
    let cited: BTreeSet<VersionId> = nodes()
        .flat_map(|(_, node)| node.parents.iter().copied())
        .collect();
    nodes()
        .filter(|(id, _)| !cited.contains(id))
        .max_by_key(|(id, node)| (node.time_ms, *id))
        .map(|(id, _)| Some(id))
        .ok_or_else(|| Error::Corrupted("Common version ancestry contains a cycle".into()))
}

/// Whether two versions have the same content. The compared fields are closed in
/// Format 1 (`FORMAT.md §7.1`): a field added to these types later must be left
/// out here by name, or programs of different ages would show different files.
pub(in crate::core) fn same_content(left: &VersionBody, right: &VersionBody) -> bool {
    match (left, right) {
        (VersionBody::Content(left), VersionBody::Content(right)) => {
            // `size` follows from the units.
            let ContentBody {
                size: _,
                mtime_ns,
                executable,
                is_symlink,
                subtree,
                units,
                content_type,
                attributes,
            } = left;
            *mtime_ns == right.mtime_ns
                && *executable == right.executable
                && *is_symlink == right.is_symlink
                && *subtree == right.subtree
                && *units == right.units
                && *content_type == right.content_type
                && *attributes == right.attributes
        }
        (VersionBody::Directory(left), VersionBody::Directory(right)) => {
            let DirectoryBody { attributes } = left;
            *attributes == right.attributes
        }
        (VersionBody::FileTombstone, VersionBody::FileTombstone)
        | (VersionBody::DirectoryTombstone, VersionBody::DirectoryTombstone) => true,
        _ => false,
    }
}

/// Order by authoring device and per-device sequence only; for callers that
/// have no vector clock, such as tests.
pub struct SameDeviceOrder;

impl CausalOrder for SameDeviceOrder {
    fn happened_before(&self, earlier: &Candidate, later: &Candidate) -> bool {
        earlier.device == later.device && earlier.seq < later.seq
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    struct Clock(BTreeMap<(u8, u64), BTreeMap<u8, u64>>);

    impl CausalOrder for Clock {
        fn happened_before(&self, earlier: &Candidate, later: &Candidate) -> bool {
            if earlier.device == later.device {
                return earlier.seq < later.seq;
            }
            self.0
                .get(&(later.device.0[0], later.seq))
                .and_then(|deps| deps.get(&earlier.device.0[0]))
                .is_some_and(|seen| *seen >= earlier.seq)
        }
    }

    fn candidate(device: u8, seq: u64, time_ms: u64, id: u8, is_tombstone: bool) -> Candidate {
        Candidate {
            ordinal: 0,
            version: VersionId([id; 32]),
            device: DeviceId([device; 32]),
            seq,
            time_ms,
            is_tombstone,
            expired: false,
        }
    }

    #[test]
    fn causally_later_wins_even_with_an_older_clock_or_as_a_tombstone() {
        let earlier = candidate(1, 1, 500, 9, false);
        let later = candidate(2, 1, 100, 1, true);
        let clock = Clock([((2, 1), [(1, 1)].into())].into());
        let (winner, others) = select_current(&[earlier, later], &clock).unwrap();
        assert_eq!(winner, 1);
        assert_eq!(others, vec![0]);
        let (winner, _) = select_current(&[later, earlier], &clock).unwrap();
        assert_eq!(winner, 0);
    }

    #[test]
    fn concurrent_content_beats_delete_then_time_then_id() {
        let clock = Clock(BTreeMap::new());
        let content = candidate(1, 1, 100, 1, false);
        let delete = candidate(2, 1, 900, 2, true);
        assert_eq!(select_current(&[delete, content], &clock).unwrap().0, 1);
        let newer = candidate(3, 1, 200, 0, false);
        assert_eq!(
            select_current(&[content, newer, delete], &clock).unwrap().0,
            1
        );
        let tied = candidate(3, 1, 100, 7, false);
        assert_eq!(select_current(&[tied, content], &clock).unwrap().0, 0);
        assert!(select_current(&[], &clock).is_none());
    }

    #[test]
    fn a_superseded_candidate_cannot_win_through_a_concurrent_third() {
        // a -> b, c concurrent with both; b and c compete, a never wins.
        let a = candidate(1, 1, 999, 9, false);
        let b = candidate(1, 2, 10, 1, false);
        let c = candidate(2, 1, 20, 2, false);
        let clock = Clock(BTreeMap::new());
        assert_eq!(select_current(&[a, b, c], &clock).unwrap().0, 2);
        assert_eq!(select_current(&[a, b], &SameDeviceOrder).unwrap().0, 1);
    }

    #[test]
    fn an_expired_candidate_never_beats_a_readable_one() {
        let readable = candidate(1, 1, 100, 1, false);
        let mut expired = candidate(2, 1, 900, 2, false);
        expired.expired = true;
        // Even causally later and newer, in either input order.
        let clock = Clock([((2, 1), [(1, 1)].into())].into());
        let (winner, _) = select_current(&[readable, expired], &clock).unwrap();
        assert_eq!(winner, 0);
        let (winner, _) = select_current(&[expired, readable], &clock).unwrap();
        assert_eq!(winner, 1);
        // Among expired candidates only the usual order decides.
        let mut older = readable;
        older.expired = true;
        let (winner, _) = select_current(&[older, expired], &clock).unwrap();
        assert_eq!(winner, 1);
    }
}
