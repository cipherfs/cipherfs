//! Independently verified candidate and ordinary-log voter proofs.
use super::{format_vote::FormatVote, *};

/// Derive the canonical identity of an independently reconstructed signer set.
pub(in crate::core) fn configuration_digest(
    vault: VaultId,
    signers: &[DeviceId],
) -> Result<[u8; 32]> {
    if signers.is_empty() || signers.windows(2).any(|p| p[0] >= p[1]) {
        return Err(invalid("Anchor configuration is empty or unordered"));
    }
    let mut digest =
        blake3::Hasher::new_derive_key(crate::core::format::labels::ANCHOR_CONFIGURATION);
    digest.update(&vault.0);
    digest.update(&crate::core::helpers::length_u32be(signers.len()));
    for signer in signers {
        digest.update(&signer.0);
    }
    Ok(*digest.finalize().as_bytes())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::core) struct FormatAnchor {
    pub candidate: AnchorCandidate,
    /// Each identity is the authenticated author of the carrying segment.
    pub votes: Vec<(DeviceId, FormatVote)>,
}

impl FormatAnchor {
    /// Preserve the exact canonical candidate and independent vote signatures.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        let authors = self
            .votes
            .iter()
            .map(|(author, _)| *author)
            .collect::<Vec<_>>();
        if authors.windows(2).any(|pair| pair[0] >= pair[1]) {
            return Err(invalid("Anchor vote authors are unordered or duplicated"));
        }
        let hash = self.candidate.hash()?;
        for (author, vote) in &self.votes {
            if vote.previous_anchor != self.candidate.previous_anchor || vote.candidate != hash {
                return Err(invalid("Anchor vote identity differs"));
            }
            vote.verify(self.candidate.vault_id, *author)?;
        }
        let candidate = crate::core::wire::decode_message(&self.candidate.canonical_bytes()?)?;
        let votes = self
            .votes
            .iter()
            .map(|(author, vote)| {
                Ok(crate::core::wire::generated::AnchorVoteProof {
                    author_device_id: values::device_to_bytes(*author),
                    signature: Some(pb::Signature {
                        algorithm: 1,
                        value: vote.signature.to_vec(),
                    }),
                    survivors_verified: vote.survivors_verified,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let bytes = crate::core::wire::generated::AnchorArchive {
            candidate: Some(candidate),
            votes,
        }
        .encode_to_vec();
        if bytes.len() > 32 * 1024 * 1024 {
            return Err(invalid("Local anchor archive exceeds its bound"));
        }
        Ok(bytes)
    }

    /// Decode a closed archive against its predecessor's complete cut and
    /// recheck every signature before exposing it.
    pub fn from_canonical_bytes(
        bytes: &[u8],
        previous: &crate::core::index::BaseCut,
    ) -> Result<Self> {
        Self::from_canonical_with(bytes, |signed| AnchorCandidate::resolve(signed, previous))
    }

    /// The predecessor's identity, read from exact archive bytes before the
    /// predecessor's cut is known.
    pub fn signed_candidate(bytes: &[u8]) -> Result<super::SignedCandidate> {
        if bytes.len() > 32 * 1024 * 1024 {
            return Err(invalid("Local anchor archive exceeds its bound"));
        }
        let archive: crate::core::wire::generated::AnchorArchive =
            crate::core::wire::decode_message(bytes)?;
        super::SignedCandidate::from_canonical_bytes(
            &required(archive.candidate.as_ref(), "archived anchor candidate")?.encode_to_vec(),
        )
    }

    /// Decode a closed archive whose candidate the caller resolves.
    pub(in crate::core) fn from_canonical_with(
        bytes: &[u8],
        resolve: impl FnOnce(&super::SignedCandidate) -> Result<AnchorCandidate>,
    ) -> Result<Self> {
        if bytes.len() > 32 * 1024 * 1024 {
            return Err(invalid("Local anchor archive exceeds its bound"));
        }
        let archive: crate::core::wire::generated::AnchorArchive =
            crate::core::wire::decode_message(bytes)?;
        let candidate = resolve(&super::SignedCandidate::from_canonical_bytes(
            &required(archive.candidate.as_ref(), "archived anchor candidate")?.encode_to_vec(),
        )?)?;
        let candidate_hash = candidate.hash()?;
        let votes = archive
            .votes
            .iter()
            .map(|proof| {
                let signature = required(proof.signature.as_ref(), "archived vote signature")?;
                if signature.algorithm != 1 {
                    return Err(invalid("Unsupported archived vote signature"));
                }
                Ok((
                    values::device_from_bytes(&proof.author_device_id)?,
                    FormatVote {
                        candidate: candidate_hash,
                        previous_anchor: candidate.previous_anchor,
                        signature: crate::core::helpers::try_bytes_into(&signature.value)?,
                        survivors_verified: proof.survivors_verified,
                    },
                ))
            })
            .collect::<Result<Vec<_>>>()?;
        let result = Self { candidate, votes };
        if result.canonical_bytes()? != bytes {
            return Err(invalid("Noncanonical local anchor archive"));
        }
        Ok(result)
    }

    /// Check the exact required set, each independent signature and both identities.
    pub fn verify(&self, required_signers: &[DeviceId]) -> Result<()> {
        if required_signers.is_empty() || required_signers.windows(2).any(|p| p[0] >= p[1]) {
            return Err(invalid("Anchor required signer set is empty or unordered"));
        }
        if self.votes.len() != required_signers.len() {
            return Err(invalid("Anchor vote set is incomplete"));
        }
        let hash = self.candidate.hash()?;
        for ((author, vote), required) in self.votes.iter().zip(required_signers) {
            if author != required
                || vote.previous_anchor != self.candidate.previous_anchor
                || vote.candidate != hash
            {
                return Err(invalid("Anchor vote identity or author differs"));
            }
            vote.verify(self.candidate.vault_id, *author)?;
        }
        self.verify_survivor_declarations(required_signers)
    }

    /// Every accepted plan needs a vote declaring its survivors verified
    /// from a required signer other than the plan's author. When the author
    /// is the only required signer, its own vote must declare.
    fn verify_survivor_declarations(&self, required_signers: &[DeviceId]) -> Result<()> {
        for decision in self.candidate.plans.iter().filter(|plan| plan.accepted) {
            let alone = required_signers
                .iter()
                .all(|signer| *signer == decision.author);
            let declared = self.votes.iter().any(|(author, vote)| {
                vote.survivors_verified && (alone || *author != decision.author)
            });
            if !declared {
                return Err(invalid(
                    "Anchor accepts a plan without a vote declaring its survivors verified",
                ));
            }
        }
        Ok(())
    }

    /// Find common signers after verifying both distinct successor proofs.
    pub fn common_signers(
        &self,
        other: &Self,
        self_required: &[DeviceId],
        other_required: &[DeviceId],
    ) -> Result<Vec<DeviceId>> {
        self.verify(self_required)?;
        other.verify(other_required)?;
        if self.candidate.previous_anchor != other.candidate.previous_anchor
            || self.candidate.hash()? == other.candidate.hash()?
        {
            return Err(invalid("Anchors do not represent distinct successors"));
        }
        let other_authors: std::collections::BTreeSet<_> =
            other.votes.iter().map(|(author, _)| *author).collect();
        Ok(self
            .votes
            .iter()
            .filter_map(|(author, _)| other_authors.contains(author).then_some(*author))
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::crypto::DeviceKey;

    fn candidate(device: DeviceId, time: u64) -> AnchorCandidate {
        AnchorCandidate {
            vault_id: VaultId([1; 16]),
            previous_anchor: [2; 32],
            height: 1,
            checkpoint: ObjectName::Checkpoint {
                publisher: device,
                publication_seq: 1,
                hash: [3; 32],
                len: 4,
            },
            frontier: vec![SegmentRef {
                device,
                seq: 1,
                hash: [5; 32],
            }],
            authority_tips: Vec::new(),
            configuration_digest: [6; 32],
            finalized_epoch_ms: time,
            compacted_versions: Vec::new(),
            head_bitmap_pages: super::retained_state::PageList::default(),
            retired_bitmap_pages: super::retained_state::PageList::default(),
            released_bitmap_pages: super::retained_state::PageList::default(),
            compacted_packs: Vec::new(),
            plans: Vec::new(),
            upgrade_to_format: 0,
            listed: Default::default(),
        }
    }
    #[test]
    fn anchor_requires_exact_signers_and_finds_common_voters() -> Result<()> {
        let a = DeviceKey::from_seed(&[11; 32])?;
        let b = DeviceKey::from_seed(&[12; 32])?;
        let mut signers = [a.device_id(), b.device_id()];
        signers.sort();
        let x = candidate(a.device_id(), 10);
        let y = candidate(a.device_id(), 11);
        let make = |c: AnchorCandidate| -> Result<FormatAnchor> {
            let hash = c.hash()?;
            let mut votes = vec![
                (
                    a.device_id(),
                    FormatVote::sign(&a, c.vault_id, c.previous_anchor, hash, false)?,
                ),
                (
                    b.device_id(),
                    FormatVote::sign(&b, c.vault_id, c.previous_anchor, hash, false)?,
                ),
            ];
            votes.sort_by_key(|(author, _)| *author);
            Ok(FormatAnchor {
                candidate: c,
                votes,
            })
        };
        let x = make(x)?;
        let y = make(y)?;
        x.verify(&signers)?;
        assert_eq!(
            FormatAnchor::from_canonical_bytes(&x.canonical_bytes()?, &Default::default())?,
            x
        );
        y.verify(&signers)?;
        assert_eq!(x.common_signers(&y, &signers, &signers)?, signers);
        assert!(x.verify(&signers[..1]).is_err());
        let mut forged = x.clone();
        forged.votes[0].1.candidate[0] ^= 1;
        assert!(forged.verify(&signers).is_err());
        Ok(())
    }

    #[test]
    fn an_accepted_plan_needs_a_declared_vote_from_another_signer() -> Result<()> {
        let a = DeviceKey::from_seed(&[11; 32])?;
        let b = DeviceKey::from_seed(&[12; 32])?;
        let mut signers = vec![a.device_id(), b.device_id()];
        signers.sort();
        let anchor = |plans: Vec<super::super::PlanDecision>,
                      voters: &[(&DeviceKey, bool)]|
         -> Result<FormatAnchor> {
            let mut c = candidate(a.device_id(), 10);
            c.plans = plans;
            let hash = c.hash()?;
            let mut votes = voters
                .iter()
                .map(|(key, declared)| {
                    Ok((
                        key.device_id(),
                        FormatVote::sign(key, c.vault_id, c.previous_anchor, hash, *declared)?,
                    ))
                })
                .collect::<Result<Vec<_>>>()?;
            votes.sort_by_key(|(author, _)| *author);
            Ok(FormatAnchor {
                candidate: c,
                votes,
            })
        };
        let plan = |accepted| super::super::PlanDecision {
            plan: [9; 32],
            accepted,
            author: a.device_id(),
        };
        // Only the author declares: refused.
        assert!(
            anchor(vec![plan(true)], &[(&a, true), (&b, false)])?
                .verify(&signers)
                .is_err()
        );
        // Another signer declares: admitted.
        anchor(vec![plan(true)], &[(&a, false), (&b, true)])?.verify(&signers)?;
        // A rejected plan needs no declaration.
        anchor(vec![plan(false)], &[(&a, false), (&b, false)])?.verify(&signers)?;
        // The author alone must declare itself.
        let alone = [a.device_id()];
        assert!(
            anchor(vec![plan(true)], &[(&a, false)])?
                .verify(&alone)
                .is_err()
        );
        anchor(vec![plan(true)], &[(&a, true)])?.verify(&alone)?;
        Ok(())
    }
}
