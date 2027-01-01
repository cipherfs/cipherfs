//! Cold recovery compares complete verified paths before importing any one head.
use super::*;
use std::collections::BTreeSet;

type Identity = [u8; 32];

struct Link {
    id: Identity,
    weight: u128,
    time: u64,
    voters: BTreeSet<DeviceId>,
    successor_voters: BTreeSet<DeviceId>,
}

pub(crate) struct RecoveryPath {
    links: Vec<Link>,
    revoked: BTreeMap<DeviceId, BTreeSet<DeviceId>>,
}

impl RecoveryPath {
    pub(in crate::core::vault) fn verified(
        chain: &crate::core::storage::anchor_archive::ArchivedChain,
        revoked: BTreeMap<DeviceId, BTreeSet<DeviceId>>,
    ) -> Result<Self> {
        let proofs = chain.candidates().map(|candidate| {
            chain
                .proof_at_height(candidate.height)
                .ok_or(Error::Aborted)
        });
        Self::from_verified_proofs(proofs, revoked)
    }

    pub(in crate::core::vault) fn from_verified_proofs<'a>(
        proofs: impl Iterator<
            Item = Result<&'a crate::core::index::finality::format_anchor::FormatAnchor>,
        >,
        revoked: BTreeMap<DeviceId, BTreeSet<DeviceId>>,
    ) -> Result<Self> {
        let mut links = Vec::new();
        for proof in proofs {
            let proof = proof?;
            let candidate = &proof.candidate;
            links.push(Link {
                id: candidate.hash()?,
                weight: candidate
                    .frontier
                    .iter()
                    .map(|tip| u128::from(tip.seq))
                    .sum(),
                time: candidate.finalized_epoch_ms,
                successor_voters: BTreeSet::new(),
                voters: proof.votes.iter().map(|(author, _)| *author).collect(),
            });
        }
        Ok(Self { links, revoked })
    }

    // A vote authenticates both the parent and the candidate digest even
    // when the other votes needed to admit that candidate never arrive.
    #[cfg(feature = "sync")]
    pub(crate) fn collect_votes(
        source: &crate::core::index::Segment,
        votes: &mut BTreeSet<(Identity, DeviceId)>,
    ) {
        Self::collect_votes_from(
            source.vault_id,
            source.device,
            source.causality.base,
            &source.records,
            votes,
        );
    }

    #[cfg(feature = "sync")]
    pub(in crate::core) fn collect_anchor_votes(
        source: &crate::core::index::segment::AnchorSource,
        votes: &mut BTreeSet<(Identity, DeviceId)>,
    ) {
        Self::collect_votes_from(
            source.vault_id,
            source.device,
            source.base,
            &source.anchor_records,
            votes,
        );
    }

    #[cfg(feature = "sync")]
    fn collect_votes_from(
        vault_id: crate::core::index::VaultId,
        device: DeviceId,
        base: crate::core::index::SourceBase,
        records: &[IndexRecord],
        votes: &mut BTreeSet<(Identity, DeviceId)>,
    ) {
        for record in records {
            if let IndexRecord::AnchorVoteV1(vote) = record
                && base == crate::core::index::SourceBase::Anchor(vote.previous_anchor)
                && vote
                    .format_vote(device)
                    .and_then(|format| format.verify(vault_id, device))
                    .is_ok()
            {
                votes.insert((vote.previous_anchor, device));
            }
        }
    }

    #[cfg(feature = "sync")]
    pub(crate) fn record_votes(&mut self, votes: &BTreeSet<(Identity, DeviceId)>) {
        for link in &mut self.links {
            link.successor_voters.extend(
                votes
                    .iter()
                    .filter_map(|(parent, author)| (*parent == link.id).then_some(*author)),
            );
        }
    }

    pub(crate) fn height(&self) -> u64 {
        self.links.len() as u64
    }

    pub(crate) fn includes(&self, id: Identity) -> bool {
        self.links.iter().any(|link| link.id == id)
    }

    pub(crate) fn choose<'a>(
        paths: impl Iterator<Item = &'a Self>,
        selected: Option<Identity>,
    ) -> Result<Option<Identity>> {
        let mut paths: Vec<_> = paths.collect();
        if let Some(id) = selected
            && !paths.iter().any(|path| path.includes(id))
        {
            return Err(Error::Locked("Selected anchor has no verified path".into()));
        }
        let mut depth = 0;
        while paths.len() > 1 {
            let mut groups = BTreeMap::<Identity, Vec<&Self>>::new();
            for path in &paths {
                if let Some(link) = path.links.get(depth) {
                    groups.entry(link.id).or_default().push(path);
                }
            }
            if groups.is_empty() {
                break;
            }
            if groups.len() > 1 {
                let selected_branch = selected.and_then(|id| {
                    groups.iter().find_map(|(key, paths)| {
                        paths
                            .iter()
                            .any(|path| path.links[depth..].iter().any(|link| link.id == id))
                            .then_some(*key)
                    })
                });
                let mut invalid = BTreeSet::new();
                let mut conflicts = BTreeSet::new();
                for (id, group) in &groups {
                    let first = &group[0].links[depth];
                    for (other, opposite) in &groups {
                        if id == other {
                            continue;
                        }
                        for path in opposite {
                            for (offset, link) in path.links[depth..].iter().enumerate() {
                                for branch in group {
                                    if selected_branch.is_some() {
                                        continue;
                                    }
                                    for target in &link.voters {
                                        let Some(authors) = branch.revoked.get(target) else {
                                            continue;
                                        };
                                        let opposite = &path.links[depth];
                                        let devices = |ids: &BTreeSet<DeviceId>| {
                                            ids.iter()
                                                .map(|id| hex::encode(id.0))
                                                .collect::<Vec<_>>()
                                                .join(", ")
                                        };
                                        conflicts.insert(format!(
                                            "{} at {} ms signed by [{}], [{}] revokes {} on {} at {} ms signed by [{}] (vote on {})",
                                            hex::encode(id),
                                            first.time,
                                            devices(&first.voters),
                                            devices(authors),
                                            hex::encode(target.0),
                                            hex::encode(other),
                                            opposite.time,
                                            devices(&opposite.voters),
                                            hex::encode(link.id)
                                        ));
                                    }
                                }
                                if (offset > 0 && !first.voters.is_disjoint(&link.voters))
                                    || !first.voters.is_disjoint(&link.successor_voters)
                                {
                                    invalid.insert(*id);
                                }
                            }
                        }
                    }
                }
                if !conflicts.is_empty() {
                    return Err(Error::Locked(format!(
                        "Recovery fork: {}",
                        conflicts.into_iter().collect::<Vec<_>>().join(" / ")
                    )));
                }
                groups.retain(|id, _| {
                    !invalid.contains(id) && selected_branch.is_none_or(|key| key == *id)
                });
            }
            paths = groups
                .into_values()
                .max_by_key(|group| {
                    let link = &group[0].links[depth];
                    (link.weight, link.id)
                })
                .ok_or_else(|| {
                    Error::Locked("All recovery branches have cross-signatures".into())
                })?;
            depth += 1;
        }
        Ok(paths
            .first()
            .and_then(|path| path.links.last())
            .map(|link| link.id))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn link(id: u8, weight: u128, voters: &[u8]) -> Link {
        Link {
            id: [id; 32],
            weight,
            time: u64::from(id),
            successor_voters: BTreeSet::new(),
            voters: voters.iter().map(|v| DeviceId([*v; 32])).collect(),
        }
    }

    fn path(links: Vec<Link>, revoked: &[u8]) -> RecoveryPath {
        RecoveryPath {
            links: std::iter::once(link(1, 1, &[1, 2, 3]))
                .chain(links)
                .collect(),
            revoked: revoked
                .iter()
                .map(|v| (DeviceId([*v; 32]), BTreeSet::from([DeviceId([8; 32])])))
                .collect(),
        }
    }

    #[test]
    fn revocation_at_any_depth_precedes_rank_and_time() -> Result<()> {
        for later in [false, true] {
            for mutual in [false, true] {
                let mut honest = path(vec![link(9, 4, &[1, 3])], &[2]);
                if later {
                    honest.links.push(link(10, 5, &[1, 3]));
                }
                let mut other = path(vec![link(2, 100, &[2])], if mutual { &[1, 3] } else { &[] });
                for _ in 0..3 {
                    for paths in [[&honest, &other], [&other, &honest]] {
                        assert!(matches!(
                            RecoveryPath::choose(paths.into_iter(), None),
                            Err(Error::Locked(message)) if message.contains("Recovery fork")
                        ));
                        assert_eq!(
                            RecoveryPath::choose(paths.into_iter(), Some([9; 32]))?,
                            Some([if later { 10 } else { 9 }; 32])
                        );
                        assert!(RecoveryPath::choose(paths.into_iter(), Some([1; 32])).is_err());
                    }
                    other
                        .links
                        .push(link(other.links.len() as u8 + 1, 150, &[2]));
                }
            }
        }
        Ok(())
    }

    #[test]
    fn first_fork_controls_rank_and_descendant_votes_exclude_a_branch() -> Result<()> {
        let left = path(vec![link(3, 5, &[1, 3])], &[]);
        let mut right = path(vec![link(4, 4, &[2]), link(5, 900, &[2])], &[]);
        let choose = |right: &RecoveryPath, selected| {
            RecoveryPath::choose([&left, right].into_iter(), selected)
        };
        assert_eq!(choose(&right, None)?, Some([3; 32]));
        right.links[1].weight = 5;
        assert_eq!(choose(&right, None)?, Some([5; 32]));
        right.links[1].weight = 4;
        right.links[2].successor_voters.insert(DeviceId([1; 32]));
        assert_eq!(choose(&right, None)?, Some([5; 32]));
        assert!(choose(&right, Some([3; 32])).is_err());
        right.links[2].successor_voters.clear();
        right.links.push(link(6, 901, &[1, 2]));
        assert_eq!(choose(&right, None)?, Some([6; 32]));
        assert!(choose(&right, Some([3; 32])).is_err());
        assert!(choose(&right, Some([7; 32])).is_err());
        Ok(())
    }
}
