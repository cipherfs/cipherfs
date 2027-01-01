//! Recovery claims use the historical view at their causal position. A later
//! claimant revocation cannot take an existing member's right to object away.

use super::membership::{AuthorityEvent, MembershipView, TrustAnchor};
use super::{DeviceId, IndexRecord, SegmentRef};
use crate::core::Result;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::core) struct ClaimAuthority {
    pub(in crate::core) event: AuthorityEvent,
    pub(in crate::core) notice_ms: u64,
    pub(in crate::core) electorate: BTreeSet<DeviceId>,
    pub(in crate::core) objected: bool,
    pub(in crate::core) objections: Vec<AuthorityEvent>,
    pub(in crate::core) activation: Option<AuthorityEvent>,
}

pub(super) struct FrozenClaims<'a> {
    pub(super) view: &'a MembershipView,
    pub(super) originals: &'a [AuthorityEvent],
    pub(super) cut: &'a BTreeMap<DeviceId, u64>,
}

impl FrozenClaims<'_> {
    fn includes(&self, event: &AuthorityEvent) -> bool {
        self.cut
            .get(&event.device)
            .is_some_and(|seq| event.seq <= *seq)
    }
}

impl AuthorityEvent {
    pub(in crate::core) fn reference(&self) -> SegmentRef {
        SegmentRef {
            device: self.device,
            seq: self.seq,
            hash: self.hash,
        }
    }
}

impl MembershipView {
    pub(super) fn prepare_claims<'a>(
        anchor: &TrustAnchor,
        events: impl Iterator<Item = &'a AuthorityEvent> + Clone,
        order: &[&'a AuthorityEvent],
        ignored: &BTreeSet<(DeviceId, u64)>,
        frozen: Option<&FrozenClaims<'_>>,
    ) -> Result<BTreeMap<SegmentRef, ClaimAuthority>> {
        // Evaluate earlier claims first. Their globally effective objections
        // also invalidate grants in later historical views, even when the veto
        // was delivered after those views were authored. No recursive replay.
        let directly_changed = frozen.map_or_else(BTreeSet::new, |frozen| {
            order
                .iter()
                .filter(|event| {
                    !frozen.includes(event) && !ignored.contains(&(event.device, event.seq))
                })
                .filter_map(|event| match &event.record {
                    IndexRecord::RecoveryClaimActivation { claim, .. }
                    | IndexRecord::RecoveryObjection { claim, .. }
                        if frozen
                            .cut
                            .get(&claim.device)
                            .is_some_and(|seq| claim.seq <= *seq) =>
                    {
                        Some(*claim)
                    }
                    _ => None,
                })
                .collect()
        });
        if let Some(frozen) = frozen
            && directly_changed.is_empty()
            && !order.iter().any(|event| {
                matches!(event.record, IndexRecord::RecoveryClaim { .. })
                    && !frozen.includes(event)
                    && !ignored.contains(&(event.device, event.seq))
            })
        {
            return Ok(frozen.view.claims.clone());
        }
        let mut claims = BTreeMap::new();
        let mut claim_ordinals = BTreeMap::<_, BTreeSet<_>>::new();
        let mut activation_events = BTreeMap::<_, Vec<_>>::new();
        let mut objection_events = BTreeMap::<_, Vec<_>>::new();
        for event in events.clone() {
            match &event.record {
                IndexRecord::RecoveryClaim { .. } => {
                    claim_ordinals
                        .entry((event.device, event.seq))
                        .or_default()
                        .insert(event.ordinal);
                }
                IndexRecord::RecoveryClaimActivation { claim, .. }
                    if !ignored.contains(&(event.device, event.seq)) =>
                {
                    activation_events.entry(*claim).or_default().push(event);
                }
                IndexRecord::RecoveryObjection { claim, .. }
                    if !ignored.contains(&(event.device, event.seq)) =>
                {
                    objection_events.entry(*claim).or_default().push(event);
                }
                _ => {}
            }
        }
        let mut affected_frozen: Vec<&AuthorityEvent> = Vec::new();
        for &event in order {
            if ignored.contains(&(event.device, event.seq)) {
                continue;
            }
            let IndexRecord::RecoveryClaim = &event.record else {
                continue;
            };
            let device = &event.device;
            let reference = event.reference();
            let affected_past = affected_frozen.iter().any(|prior| prior.precedes(event));
            let mut cached_eligibility = None;
            if let Some(frozen) = frozen
                && frozen.includes(event)
            {
                if !affected_past && !directly_changed.contains(&reference) {
                    if let Some(claim) = frozen.view.claims.get(&reference) {
                        claims.insert(reference, claim.clone());
                    }
                    continue;
                }
                // An affected claim can influence later claims only if they
                // observe it. Frozen originals cannot observe suffix claims.
                affected_frozen.push(event);
                if !affected_past {
                    let Some(claim) = frozen.view.claims.get(&reference) else {
                        continue;
                    };
                    cached_eligibility = Some((claim.notice_ms, claim.electorate.clone()));
                }
            }
            // A segment reference must identify exactly one claim.
            if claim_ordinals[&(event.device, event.seq)].len() != 1 {
                continue;
            }
            let (notice_ms, electorate) = if let Some(eligibility) = cached_eligibility {
                eligibility
            } else {
                let historical = events.clone().filter(|prior| prior.precedes(event));
                let past = if let Some(frozen) = frozen
                    && !affected_past
                    && frozen.view.ignored_sources == *ignored
                    && historical
                        .clone()
                        .filter(|prior| {
                            frozen.includes(prior)
                                || !matches!(prior.record, IndexRecord::MemberUpdate { .. })
                        })
                        .eq(frozen.originals)
                {
                    // Eligibility, notice policy and the electorate do not use
                    // dormancy, display names, storage roles or format capabilities.
                    std::borrow::Cow::Borrowed(frozen.view)
                } else {
                    let historical = historical.cloned().collect::<Vec<_>>();
                    if !historical.iter().any(|prior| {
                        prior.device == anchor.genesis_device
                            && prior.seq == 1
                            && prior.hash == anchor.genesis_hash
                            && matches!(prior.record, IndexRecord::Genesis)
                    }) {
                        continue;
                    }
                    let prior_claims = claims
                        .iter()
                        .filter(|(_, claim)| claim.event.precedes(event))
                        .map(|(reference, claim)| (*reference, claim.clone()))
                        .collect();
                    std::borrow::Cow::Owned(Self::rebuild_validated_with_claims(
                        anchor,
                        &historical,
                        prior_claims,
                        ignored,
                        false,
                    )?)
                };
                let eligible = past.members.get(device).is_some_and(|member| {
                    member.added_by == *device && !member.recovery_proof.is_empty()
                }) && past.is_authorized(device, u64::MAX)
                    && !past.can_manage_devices(device)
                    && past.admissions.contains_key(device)
                    && !past.claims.values().any(|claim| {
                        claim.event.device == *device
                            && !claim
                                .objections
                                .iter()
                                .any(|objection| objection.precedes(event))
                    });
                if !eligible {
                    continue;
                }
                let electorate = past
                    .members
                    .keys()
                    .filter(|member| {
                        past.can_rotate_epoch(member)
                            && past
                                .admissions
                                .get(member)
                                .is_some_and(|intro| intro.precedes(event))
                    })
                    .copied()
                    .collect::<BTreeSet<_>>();
                (past.vault_policy.recovery_notice_ms, electorate)
            };
            let Some(deadline) = event.time_ms.checked_add(notice_ms) else {
                continue;
            };
            let activations = activation_events
                .get(&reference)
                .into_iter()
                .flatten()
                .copied()
                .filter(|activation| {
                    matches!(
                        &activation.record,
                        IndexRecord::RecoveryClaimActivation { .. }
                    ) && activation.device == *device
                        && activation.time_ms >= deadline
                        && event.precedes(activation)
                })
                .collect::<Vec<_>>();
            let objections = objection_events
                .get(&reference)
                .into_iter()
                .flatten()
                .copied()
                .filter(|objection| {
                    electorate.contains(&objection.device)
                        && event.precedes(objection)
                        && !activations
                            .iter()
                            .any(|activation| activation.precedes(objection))
                })
                .cloned()
                .collect::<Vec<_>>();
            let objected = !objections.is_empty();
            let activation = activations
                .into_iter()
                .min_by_key(|activation| (activation.seq, activation.ordinal))
                .cloned();
            claims.insert(
                reference,
                ClaimAuthority {
                    event: event.clone(),
                    notice_ms,
                    electorate,
                    objected,
                    objections,
                    activation,
                },
            );
        }
        Ok(claims)
    }
}
