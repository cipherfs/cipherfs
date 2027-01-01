//! Closed format-1 candidate encoding; semantic claims require independent verification.
use super::retained_state::PageList;
use super::*;

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
/// Explicit decision for one immutable reclamation plan.
pub struct PlanDecision {
    /// Identity of the exact reclamation plan.
    pub plan: [u8; 32],
    /// Whether the plan is accepted.
    pub accepted: bool,
    /// The device that published the plan. An accepted plan needs a vote
    /// declaring its survivors verified from a signer other than this one.
    pub author: DeviceId,
}

/// Positions and tips a candidate signs: only those past its predecessor's cut.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ListedCut {
    /// Cut positions past the preceding anchor's cut, in strict author order.
    pub frontier: Vec<SegmentRef>,
    /// Authority tips past the preceding anchor's tips, in strict author order.
    pub authority_tips: Vec<AuthorityRef>,
    /// Whether the lists were computed; a first anchor lists its complete cut.
    pub listed: bool,
}

/// A format-1 candidate exactly as signed: its lists name only what moved
/// past the preceding anchor. `AnchorCandidate::resolve` joins it with that cut.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SignedCandidate {
    /// Exact vault identity.
    pub vault_id: VaultId,
    /// Identity of the preceding admitted anchor.
    pub previous_anchor: [u8; 32],
    /// Height of this successor.
    pub height: u64,
    /// Complete checkpoint manifest object.
    pub checkpoint: ObjectName,
    /// Cut positions past the preceding anchor's cut.
    pub frontier: Vec<SegmentRef>,
    /// Authority tips past the preceding anchor's tips.
    pub authority_tips: Vec<AuthorityRef>,
    /// Digest of the successor signer configuration.
    pub configuration_digest: [u8; 32],
    /// Deterministic finalization time in Unix epoch milliseconds.
    pub finalized_epoch_ms: u64,
    /// Compacted-version Fenwick generations (`PageKind = 33`); empty when none.
    pub compacted_versions: Vec<super::retained_state::CompactedGeneration>,
    /// Head bitmap over checkpoint `Entries` (`PageKind = 34`); empty when absent.
    pub head_bitmap_pages: PageList,
    /// Retired bitmap over checkpoint `Entries` (`PageKind = 35`); empty when absent.
    pub retired_bitmap_pages: PageList,
    /// Released-pack bitmap over checkpoint `Locators` (`PageKind = 36`); empty when absent.
    pub released_bitmap_pages: PageList,
    /// Compacted-pack Fenwick generations (`PageKind = 37`); empty when none.
    pub compacted_packs: Vec<super::retained_state::CompactedGeneration>,
    /// Plan identities and their explicit verdicts.
    pub plans: Vec<PlanDecision>,
    /// Target format number `>= 2` for a unanimous upgrade anchor; `0` for normal anchors.
    pub upgrade_to_format: u32,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
/// Format-1 anchor candidate with its complete cut, before independent semantic verification.
pub struct AnchorCandidate {
    /// Exact vault identity.
    pub vault_id: VaultId,
    /// Identity of the preceding admitted anchor.
    pub previous_anchor: [u8; 32],
    /// Height of this successor.
    pub height: u64,
    /// Complete checkpoint manifest object.
    pub checkpoint: ObjectName,
    /// Complete cut in strict author order.
    pub frontier: Vec<SegmentRef>,
    /// Complete authority tips at the cut.
    pub authority_tips: Vec<AuthorityRef>,
    /// Digest of the successor signer configuration.
    pub configuration_digest: [u8; 32],
    /// Deterministic finalization time in Unix epoch milliseconds.
    pub finalized_epoch_ms: u64,
    /// Compacted-version Fenwick generations (`PageKind = 33`); empty when none.
    pub compacted_versions: Vec<super::retained_state::CompactedGeneration>,
    /// Head bitmap over checkpoint `Entries` (`PageKind = 34`); empty when absent.
    pub head_bitmap_pages: PageList,
    /// Retired bitmap over checkpoint `Entries` (`PageKind = 35`); empty when absent.
    pub retired_bitmap_pages: PageList,
    /// Released-pack bitmap over checkpoint `Locators` (`PageKind = 36`); empty when absent.
    pub released_bitmap_pages: PageList,
    /// Compacted-pack Fenwick generations (`PageKind = 37`); empty when none.
    pub compacted_packs: Vec<super::retained_state::CompactedGeneration>,
    /// Plan identities and their explicit verdicts.
    pub plans: Vec<PlanDecision>,
    /// Target format number `>= 2` for a unanimous upgrade anchor; `0` for normal anchors.
    pub upgrade_to_format: u32,
    /// What the signed bytes list; set by `relative_to` or `resolve`.
    pub listed: ListedCut,
}

impl PartialEq for AnchorCandidate {
    fn eq(&self, other: &Self) -> bool {
        self.vault_id == other.vault_id
            && self.previous_anchor == other.previous_anchor
            && self.height == other.height
            && self.checkpoint == other.checkpoint
            && self.frontier == other.frontier
            && self.authority_tips == other.authority_tips
            && self.configuration_digest == other.configuration_digest
            && self.finalized_epoch_ms == other.finalized_epoch_ms
            && self.compacted_versions == other.compacted_versions
            && self.head_bitmap_pages == other.head_bitmap_pages
            && self.retired_bitmap_pages == other.retired_bitmap_pages
            && self.released_bitmap_pages == other.released_bitmap_pages
            && self.compacted_packs == other.compacted_packs
            && self.plans == other.plans
            && self.upgrade_to_format == other.upgrade_to_format
    }
}
impl Eq for AnchorCandidate {}

impl AnchorCandidate {
    /// Compute the signed lists against the preceding anchor's complete cut.
    /// The cut must cover that predecessor.
    pub fn relative_to(mut self, previous: &super::super::BaseCut) -> Result<Self> {
        self.listed = ListedCut {
            frontier: super::super::causality::list_past(&self.frontier, &previous.frontier, None)?,
            authority_tips: super::super::causality::list_tips(
                &self.authority_tips,
                &previous.authority_tips,
                None,
            )?,
            listed: true,
        };
        for tip in &previous.frontier {
            if !super::super::causality::covers(&self.frontier, *tip)? {
                return Err(invalid("Anchor cut does not cover its predecessor"));
            }
        }
        Ok(self)
    }

    /// Join a signed candidate with its predecessor's complete cut.
    pub fn resolve(signed: &SignedCandidate, previous: &super::super::BaseCut) -> Result<Self> {
        signed.canonical_bytes()?;
        let frontier =
            super::super::causality::restore_past(&previous.frontier, &signed.frontier, None)?;
        super::super::causality::validate_complete(&frontier)?;
        let authority_tips = super::super::causality::restore_tips(
            &previous.authority_tips,
            &signed.authority_tips,
            None,
        )?;
        Ok(Self {
            vault_id: signed.vault_id,
            previous_anchor: signed.previous_anchor,
            height: signed.height,
            checkpoint: signed.checkpoint.clone(),
            frontier,
            authority_tips,
            configuration_digest: signed.configuration_digest,
            finalized_epoch_ms: signed.finalized_epoch_ms,
            compacted_versions: signed.compacted_versions.clone(),
            head_bitmap_pages: signed.head_bitmap_pages,
            retired_bitmap_pages: signed.retired_bitmap_pages,
            released_bitmap_pages: signed.released_bitmap_pages,
            compacted_packs: signed.compacted_packs.clone(),
            plans: signed.plans.clone(),
            upgrade_to_format: signed.upgrade_to_format,
            listed: ListedCut {
                frontier: signed.frontier.clone(),
                authority_tips: signed.authority_tips.clone(),
                listed: true,
            },
        })
    }

    /// Decode exact signed bytes against the predecessor's complete cut.
    pub fn decode(bytes: &[u8], previous: &super::super::BaseCut) -> Result<Self> {
        Self::resolve(&SignedCandidate::from_canonical_bytes(bytes)?, previous)
    }

    /// Rebuild a locally retained candidate from its signed bytes and the
    /// complete cut kept beside them; the lists must be part of that cut.
    pub(in crate::core) fn from_retained(
        bytes: &[u8],
        frontier: Vec<SegmentRef>,
        authority_tips: Vec<AuthorityRef>,
    ) -> Result<Self> {
        let signed = SignedCandidate::from_canonical_bytes(bytes)?;
        super::super::causality::validate_complete(&frontier)?;
        if !signed
            .frontier
            .iter()
            .all(|p| frontier.binary_search(p).is_ok())
            || !signed.authority_tips.iter().all(|p| {
                authority_tips
                    .binary_search_by_key(&p.device, |t| t.device)
                    .ok()
                    .is_some_and(|i| authority_tips[i] == *p)
            })
            || (signed.height == 1
                && (signed.frontier != frontier || signed.authority_tips != authority_tips))
        {
            return Err(invalid("Retained anchor cut differs from its signed lists"));
        }
        let mut result = Self::resolve(&signed, &Default::default())?;
        result.frontier = frontier;
        result.authority_tips = authority_tips;
        Ok(result)
    }

    /// The exact signed form.
    pub fn signed(&self) -> Result<SignedCandidate> {
        let (frontier, authority_tips) = if self.listed.listed {
            (
                self.listed.frontier.clone(),
                self.listed.authority_tips.clone(),
            )
        } else if self.height == 1 {
            (self.frontier.clone(), self.authority_tips.clone())
        } else {
            return Err(invalid(
                "Anchor candidate lists were not computed against its predecessor",
            ));
        };
        Ok(SignedCandidate {
            vault_id: self.vault_id,
            previous_anchor: self.previous_anchor,
            height: self.height,
            checkpoint: self.checkpoint.clone(),
            frontier,
            authority_tips,
            configuration_digest: self.configuration_digest,
            finalized_epoch_ms: self.finalized_epoch_ms,
            compacted_versions: self.compacted_versions.clone(),
            head_bitmap_pages: self.head_bitmap_pages,
            retired_bitmap_pages: self.retired_bitmap_pages,
            released_bitmap_pages: self.released_bitmap_pages,
            compacted_packs: self.compacted_packs.clone(),
            plans: self.plans.clone(),
            upgrade_to_format: self.upgrade_to_format,
        })
    }

    /// The complete cut this candidate fixes.
    pub fn cut(&self) -> super::super::BaseCut {
        super::super::BaseCut {
            frontier: self.frontier.clone(),
            authority_tips: self.authority_tips.clone(),
        }
    }

    /// Encode the closed signed candidate with its 3 MiB size bound.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        if self.frontier.is_empty() {
            return Err(invalid("Invalid format-1 anchor candidate"));
        }
        self.signed()?.canonical_bytes()
    }

    /// Derive the candidate identity from its exact canonical bytes.
    pub fn hash(&self) -> Result<[u8; 32]> {
        Ok(blake3::derive_key(
            crate::core::format::labels::ANCHOR_CANDIDATE,
            &self.canonical_bytes()?,
        ))
    }
}

impl SignedCandidate {
    /// Encode the closed candidate with its 3 MiB size bound.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        if self.height == 0
            || self.previous_anchor == [0; 32]
            || (self.height == 1 && self.frontier.is_empty())
            || !matches!(self.checkpoint, ObjectName::Checkpoint { .. })
            || self.upgrade_to_format == 1
        {
            return Err(invalid("Invalid format-1 anchor candidate"));
        }
        super::super::causality::validate_frontier(&self.frontier)?;
        if self.authority_tips.len() > super::super::MAX_LISTED_AUTHORS
            || self
                .authority_tips
                .windows(2)
                .any(|p| p[0].device >= p[1].device)
        {
            return Err(invalid("Anchor authority tips are not strictly ordered"));
        }
        if self.plans.len() > CANDIDATE_MAX_PLANS {
            return Err(invalid("Anchor candidate lists more than 512 plans"));
        }
        if self
            .plans
            .windows(2)
            .any(|pair| pair[0].plan >= pair[1].plan)
        {
            return Err(invalid(
                "Anchor plans are not strictly ordered by plan identity",
            ));
        }
        super::retained_state::generations::validate_schedule(
            self.height,
            &self.compacted_versions,
        )?;
        super::retained_state::generations::validate_schedule(self.height, &self.compacted_packs)?;
        let candidate = pb::AnchorCandidate {
            format: 1,
            vault_id: self.vault_id.0.to_vec(),
            previous_anchor: Some(values::digest_to_proto(&self.previous_anchor)),
            height: self.height,
            checkpoint: Some(values::checkpoint_manifest_object_to_proto(
                &self.checkpoint,
            )?),
            author_list: self
                .frontier
                .iter()
                .map(values::segment_ref_to_proto)
                .collect(),
            authority_tips: self
                .authority_tips
                .iter()
                .copied()
                .map(AuthorityRef::to_proto)
                .collect::<Result<_>>()?,
            configuration_digest: Some(values::digest_to_proto(&self.configuration_digest)),
            finalized_epoch_ms: self.finalized_epoch_ms,
            compacted_versions: self
                .compacted_versions
                .iter()
                .map(super::retained_state::CompactedGeneration::to_proto)
                .collect::<Result<_>>()?,
            head_bitmap_pages: self.head_bitmap_pages.to_proto()?,
            retired_bitmap_pages: self.retired_bitmap_pages.to_proto()?,
            released_bitmap_pages: self.released_bitmap_pages.to_proto()?,
            compacted_packs: self
                .compacted_packs
                .iter()
                .map(super::retained_state::CompactedGeneration::to_proto)
                .collect::<Result<_>>()?,
            plans: self
                .plans
                .iter()
                .map(|p| pb::AnchorPlanDecision {
                    plan: Some(values::digest_to_proto(&p.plan)),
                    verdict: if p.accepted { 1 } else { 2 },
                    author_device_id: values::device_to_bytes(p.author),
                })
                .collect(),
            upgrade_to_format: self.upgrade_to_format,
        };
        let bytes = candidate.encode_to_vec();
        if bytes.len() > CANDIDATE_MAX_BYTES {
            return Err(invalid("Format-1 candidate exceeds 3 MiB"));
        }
        Ok(bytes)
    }

    /// Decode only an exact canonical format-1 candidate.
    ///
    /// Peeks protobuf field 1 (`format`) before enforcing the Format-1 3 MiB
    /// size cap or closed-message profile so a newer-format candidate reports
    /// `Error::Unsupported` instead of `Error::Corrupted` (`FORMAT.md §7.6`).
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self> {
        if let Some(format) = peek_candidate_format(bytes)
            && format > 1
        {
            crate::core::wire::require_container_version(format, 1, "anchor candidate format")?;
        }
        if bytes.len() > CANDIDATE_MAX_BYTES {
            return Err(invalid("Format-1 candidate exceeds 3 MiB"));
        }
        let p: pb::AnchorCandidate = crate::core::wire::decode_message(bytes)?;
        crate::core::wire::require_container_version(p.format, 1, "anchor candidate format")?;
        if p.upgrade_to_format == 1 {
            return Err(invalid("Invalid anchor candidate upgrade_to_format"));
        }
        let candidate = Self {
            vault_id: VaultId(crate::core::helpers::try_bytes_into(&p.vault_id)?),
            previous_anchor: values::digest_from_proto(required(
                p.previous_anchor.as_ref(),
                "anchor previous anchor",
            )?)?,
            height: p.height,
            checkpoint: values::checkpoint_manifest_object_from_proto(required(
                p.checkpoint.as_ref(),
                "anchor checkpoint",
            )?)?,
            frontier: p
                .author_list
                .iter()
                .map(values::segment_ref_from_proto)
                .collect::<Result<_>>()?,
            authority_tips: p
                .authority_tips
                .iter()
                .map(AuthorityRef::from_proto)
                .collect::<Result<_>>()?,
            configuration_digest: values::digest_from_proto(required(
                p.configuration_digest.as_ref(),
                "anchor configuration digest",
            )?)?,
            finalized_epoch_ms: p.finalized_epoch_ms,
            compacted_versions: p
                .compacted_versions
                .iter()
                .map(super::retained_state::CompactedGeneration::from_proto)
                .collect::<Result<_>>()?,
            head_bitmap_pages: PageList::from_proto(p.head_bitmap_pages.as_ref())?,
            retired_bitmap_pages: PageList::from_proto(p.retired_bitmap_pages.as_ref())?,
            released_bitmap_pages: PageList::from_proto(p.released_bitmap_pages.as_ref())?,
            compacted_packs: p
                .compacted_packs
                .iter()
                .map(super::retained_state::CompactedGeneration::from_proto)
                .collect::<Result<_>>()?,
            plans: p
                .plans
                .iter()
                .map(|decision| {
                    Ok(PlanDecision {
                        plan: values::digest_from_proto(required(
                            decision.plan.as_ref(),
                            "anchor plan identity",
                        )?)?,
                        accepted: match decision.verdict {
                            1 => true,
                            2 => false,
                            _ => return Err(invalid("Invalid anchor plan verdict")),
                        },
                        author: values::device_from_bytes(&decision.author_device_id)?,
                    })
                })
                .collect::<Result<_>>()?,
            upgrade_to_format: p.upgrade_to_format,
        };
        if candidate.canonical_bytes()? != bytes {
            return Err(invalid("Noncanonical format-1 candidate"));
        }
        Ok(candidate)
    }

    /// Derive the candidate identity from its exact canonical bytes.
    pub fn hash(&self) -> Result<[u8; 32]> {
        Ok(blake3::derive_key(
            crate::core::format::labels::ANCHOR_CANDIDATE,
            &self.canonical_bytes()?,
        ))
    }
}

/// Peek field 1 (`uint32 format`) from raw `AnchorCandidate` bytes before
/// applying Format-1 size or closed-message checks (`FORMAT.md §7.6`).
/// Uses minimal-varint decoding so overlong varints fall through as `Corrupted`.
fn peek_candidate_format(bytes: &[u8]) -> Option<u32> {
    let mut cursor = bytes;
    let tag = crate::core::wire::decode_minimal_varint(&mut cursor).ok()?;
    if tag != 0x08 {
        return None;
    }
    let value = crate::core::wire::decode_minimal_varint(&mut cursor).ok()?;
    u32::try_from(value).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn candidate_round_trip_is_closed_and_bounded() -> Result<()> {
        let candidate = AnchorCandidate {
            vault_id: VaultId([1; 16]),
            previous_anchor: [2; 32],
            height: 1,
            checkpoint: ObjectName::Checkpoint {
                publisher: DeviceId([3; 32]),
                publication_seq: 1,
                hash: [4; 32],
                len: 5,
            },
            frontier: vec![SegmentRef {
                device: DeviceId([3; 32]),
                seq: 1,
                hash: [6; 32],
            }],
            authority_tips: Vec::new(),
            configuration_digest: [7; 32],
            finalized_epoch_ms: 8,
            compacted_versions: Vec::new(),
            head_bitmap_pages: PageList::default(),
            retired_bitmap_pages: PageList::default(),
            released_bitmap_pages: PageList::default(),
            compacted_packs: Vec::new(),
            plans: vec![PlanDecision {
                plan: [11; 32],
                accepted: true,
                author: crate::core::crypto::DeviceKey::from_seed(&[13; 32])?.device_id(),
            }],
            upgrade_to_format: 0,
            listed: Default::default(),
        };
        let bytes = candidate.canonical_bytes()?;
        assert_eq!(
            AnchorCandidate::decode(&bytes, &Default::default())?,
            candidate
        );
        assert_eq!(
            candidate.hash()?,
            blake3::derive_key(crate::core::format::labels::ANCHOR_CANDIDATE, &bytes)
        );
        let mut unknown = bytes.clone();
        unknown.extend_from_slice(&[0x98, 0x06, 1]);
        assert!(SignedCandidate::from_canonical_bytes(&unknown).is_err());
        assert!(SignedCandidate::from_canonical_bytes(&vec![0; CANDIDATE_MAX_BYTES + 1]).is_err());
        let mut duplicate = candidate.clone();
        duplicate.plans.push(duplicate.plans[0].clone());
        assert!(duplicate.canonical_bytes().is_err());
        let mut unordered = candidate.clone();
        unordered.plans.insert(
            0,
            PlanDecision {
                plan: [12; 32],
                accepted: false,
                author: crate::core::crypto::DeviceKey::from_seed(&[13; 32])?.device_id(),
            },
        );
        assert!(unordered.canonical_bytes().is_err());
        unordered.plans.swap(0, 1);
        assert_eq!(
            AnchorCandidate::decode(&unordered.canonical_bytes()?, &Default::default())?,
            unordered
        );
        let decision = |index: u16| {
            let mut plan = [0; 32];
            plan[..2].copy_from_slice(&index.to_be_bytes());
            PlanDecision {
                plan,
                accepted: false,
                author: candidate.plans[0].author,
            }
        };
        let mut full = candidate.clone();
        full.plans = (0..CANDIDATE_MAX_PLANS as u16).map(decision).collect();
        let bytes = full.canonical_bytes()?;
        assert_eq!(AnchorCandidate::decode(&bytes, &Default::default())?, full);
        let mut over = full.clone();
        over.plans.push(decision(CANDIDATE_MAX_PLANS as u16));
        assert!(over.canonical_bytes().is_err());
        // Nor is a list over the cap read from bytes.
        let mut wire: pb::AnchorCandidate = crate::core::wire::decode_message(&bytes)?;
        wire.plans.push(pb::AnchorPlanDecision {
            plan: Some(values::digest_to_proto(&[0xff; 32])),
            verdict: 2,
            author_device_id: values::device_to_bytes(candidate.plans[0].author),
        });
        assert!(SignedCandidate::from_canonical_bytes(&wire.encode_to_vec()).is_err());
        Ok(())
    }
}

#[cfg(test)]
mod version_tests {
    use super::*;

    #[test]
    fn newer_anchor_candidate_format_is_unsupported() {
        let bytes = pb::AnchorCandidate {
            format: 2,
            ..Default::default()
        }
        .encode_to_vec();
        assert!(matches!(
            SignedCandidate::from_canonical_bytes(&bytes),
            Err(Error::Unsupported(_))
        ));
        // Even with unknown fields and > 3 MiB length, format > 1 reports Unsupported.
        let mut oversized_v2 = vec![0x08, 0x02];
        oversized_v2.extend_from_slice(&[0x98, 0x06, 0x01]);
        oversized_v2.resize(CANDIDATE_MAX_BYTES + 16, 0);
        assert!(matches!(
            SignedCandidate::from_canonical_bytes(&oversized_v2),
            Err(Error::Unsupported(_))
        ));
        // Overlong non-minimal varint for field 1 (`format = 2`) must be Corrupted,
        // matching `FORMAT.md §2.1 #2` and `recover.py`.
        let non_minimal_v2 = [0x08u8, 0x82, 0x00];
        assert!(matches!(
            SignedCandidate::from_canonical_bytes(&non_minimal_v2),
            Err(Error::Corrupted(_))
        ));
    }
}
