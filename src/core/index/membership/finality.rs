//! Frozen authority facts survive every unfinalized suffix reconstruction.
use super::*;

/// Derive required and successor writers from authenticated membership at two cuts.
/// Neither configuration is chosen by the candidate author.
#[allow(dead_code)]
pub(in crate::core) fn required_signers(
    anchor: &TrustAnchor,
    previous_signers: &[DeviceId],
    previous_frontier: &[SegmentRef],
    frontier: &[SegmentRef],
    events: &[AuthorityEvent],
) -> Result<(Vec<DeviceId>, Vec<DeviceId>)> {
    required_signers_with_history(
        anchor,
        previous_signers,
        previous_frontier,
        frontier,
        events,
        &[],
    )
}

/// Reconstruct both signer views while preserving every already admitted cut.
#[allow(dead_code)]
pub(in crate::core) fn required_signers_with_history(
    anchor: &TrustAnchor,
    previous_signers: &[DeviceId],
    previous_frontier: &[SegmentRef],
    frontier: &[SegmentRef],
    events: &[AuthorityEvent],
    boundaries: &[Vec<SegmentRef>],
) -> Result<(Vec<DeviceId>, Vec<DeviceId>)> {
    required_signers_cached(
        anchor,
        previous_signers,
        previous_frontier,
        frontier,
        events,
        boundaries,
        &mut FrozenMembershipCache::default(),
    )
}

pub(in crate::core) fn required_signers_cached(
    anchor: &TrustAnchor,
    previous_signers: &[DeviceId],
    previous_frontier: &[SegmentRef],
    frontier: &[SegmentRef],
    events: &[AuthorityEvent],
    boundaries: &[Vec<SegmentRef>],
    cache: &mut FrozenMembershipCache,
) -> Result<(Vec<DeviceId>, Vec<DeviceId>)> {
    super::super::causality::validate_frontier(previous_frontier)?;
    super::super::causality::validate_frontier(frontier)?;
    if previous_signers.is_empty() || previous_signers.windows(2).any(|p| p[0] >= p[1]) {
        return Err(Error::Corrupted(
            "Previous signer configuration is empty or unordered".into(),
        ));
    }
    if boundaries
        .last()
        .is_some_and(|boundary| boundary != previous_frontier)
    {
        return Err(Error::Corrupted(
            "Previous anchor boundary differs from its cut".into(),
        ));
    }
    for boundary in boundaries {
        super::super::causality::validate_frontier(boundary)?;
    }
    for pair in boundaries.windows(2) {
        for prior in &pair[0] {
            let next = pair[1]
                .iter()
                .find(|tip| tip.device == prior.device)
                .ok_or_else(|| Error::Corrupted("Anchor history omits a previous author".into()))?;
            if next.seq < prior.seq || (next.seq == prior.seq && next.hash != prior.hash) {
                return Err(Error::Corrupted(
                    "Anchor history does not extend its previous cut".into(),
                ));
            }
        }
    }
    for prior in previous_frontier {
        let current = frontier
            .iter()
            .find(|tip| tip.device == prior.device)
            .ok_or_else(|| Error::Corrupted("Candidate cut omits a previous author".into()))?;
        if current.seq < prior.seq || (current.seq == prior.seq && current.hash != prior.hash) {
            return Err(Error::Corrupted(
                "Candidate cut does not extend the previous cut".into(),
            ));
        }
    }
    let previous_positions = cut_positions(previous_frontier);
    let current_positions = cut_positions(frontier);
    let old_events = events
        .iter()
        .filter(|event| position_in_cut(&previous_positions, event))
        .cloned()
        .collect::<Vec<_>>();
    let cut_events = events
        .iter()
        .filter(|event| position_in_cut(&current_positions, event))
        .cloned()
        .collect::<Vec<_>>();
    let mut frozen = boundaries.to_vec();
    if frozen.is_empty() {
        frozen.push(previous_frontier.to_vec());
    }
    let mut previous =
        MembershipView::rebuild_finalized_cached(anchor, &old_events, &frozen, Some(cache))?;
    dormancy_at_cut(&mut previous, anchor, &old_events, previous_frontier)?;
    let mut current =
        MembershipView::rebuild_finalized_cached(anchor, &cut_events, &frozen, Some(cache))?;
    dormancy_at_cut(&mut current, anchor, &cut_events, frontier)?;
    signer_sets(previous_signers, &previous, &current)
}

/// Active read-only members at a cut. They sign nothing and are not required,
/// yet they stay members whose later records an anchor vote must not refuse.
pub(in crate::core) fn read_only_members_at_cut(
    anchor: &TrustAnchor,
    previous_frontier: &[SegmentRef],
    frontier: &[SegmentRef],
    events: &[AuthorityEvent],
    boundaries: &[Vec<SegmentRef>],
    cache: &mut FrozenMembershipCache,
) -> Result<Vec<DeviceId>> {
    let positions = cut_positions(frontier);
    let cut_events = events
        .iter()
        .filter(|event| position_in_cut(&positions, event))
        .cloned()
        .collect::<Vec<_>>();
    let mut frozen = boundaries.to_vec();
    if frozen.is_empty() {
        frozen.push(previous_frontier.to_vec());
    }
    let mut view =
        MembershipView::rebuild_finalized_cached(anchor, &cut_events, &frozen, Some(cache))?;
    dormancy_at_cut(&mut view, anchor, &cut_events, frontier)?;
    Ok(view
        .members
        .values()
        .filter(|member| {
            member.access_role == super::super::AccessRole::ReadOnly
                && !view.accepted_through.contains_key(&member.device)
                && !view.dormant.contains_key(&member.device)
        })
        .map(|member| member.device)
        .collect())
}

fn dormancy_at_cut(
    view: &mut MembershipView,
    anchor: &TrustAnchor,
    events: &[AuthorityEvent],
    frontier: &[SegmentRef],
) -> Result<()> {
    let closes_at_cut = |event: &AuthorityEvent| {
        let IndexRecord::MemberDormant(value) = &event.record else {
            return true;
        };
        let closed = if value.device == event.device {
            event.reference()
        } else {
            value.last_position
        };
        frontier.iter().find(|point| point.device == value.device) == Some(&closed)
    };
    // Removing other declarations cannot change a winner that already closes
    // at the cut. Returns and historical policy inputs are identical.
    if view.dormant.values().all(closes_at_cut) {
        return Ok(());
    }
    let order = causal_order(events)?;
    let ignored = view.ignored_sources.clone();
    let effective: Vec<_> = order
        .into_iter()
        .filter(|event| !ignored.contains(&(event.device, event.seq)) && closes_at_cut(event))
        .collect();
    view.apply_dormancy(anchor, events.iter(), &effective, &ignored)
}

/// Valid declarations that take effect at this exact cut.
pub(in crate::core) fn effective_dormancy_at_cut(
    anchor: &TrustAnchor,
    frontier: &[SegmentRef],
    events: &[AuthorityEvent],
    boundaries: &[Vec<SegmentRef>],
    cache: Option<&mut FrozenMembershipCache>,
) -> Result<Vec<AuthorityEvent>> {
    let cut_events: Vec<_> = events
        .iter()
        .filter(|event| included(frontier, event))
        .cloned()
        .collect();
    let mut view =
        MembershipView::rebuild_finalized_cached(anchor, &cut_events, boundaries, cache)?;
    dormancy_at_cut(&mut view, anchor, &cut_events, frontier)?;
    Ok(view.dormant.into_values().collect())
}

fn signer_sets(
    previous_signers: &[DeviceId],
    previous: &MembershipView,
    current: &MembershipView,
) -> Result<(Vec<DeviceId>, Vec<DeviceId>)> {
    let active = |view: &MembershipView, device: &DeviceId| {
        view.is_member(device)
            && !view.accepted_through.contains_key(device)
            && !view.dormant.contains_key(device)
    };
    let writers = |view: &MembershipView| -> BTreeSet<DeviceId> {
        view.members
            .values()
            .filter(|member| {
                active(view, &member.device)
                    && matches!(
                        member.access_role,
                        super::super::AccessRole::ReadWrite | super::super::AccessRole::Admin
                    )
            })
            .map(|member| member.device)
            .collect()
    };
    let old = writers(previous);
    if old.iter().copied().collect::<Vec<_>>() != previous_signers {
        return Err(Error::Corrupted(
            "Previous signer configuration differs from its cut".into(),
        ));
    }
    let next = writers(current);
    let mut required = previous_signers
        .iter()
        .copied()
        .filter(|device| active(current, device))
        .collect::<BTreeSet<_>>();
    required.extend(
        next.iter()
            .copied()
            // A writer returning after a closed cut joins through set A.
            .filter(|device| !previous.is_member(device) || !active(previous, device)),
    );
    if required.is_empty() || next.is_empty() {
        return Err(Error::Corrupted(
            "Anchor signer configuration is empty".into(),
        ));
    }
    Ok((required.into_iter().collect(), next.into_iter().collect()))
}

fn included(frontier: &[SegmentRef], event: &AuthorityEvent) -> bool {
    frontier
        .iter()
        .any(|p| p.device == event.device && event.seq <= p.seq)
}

fn cut_positions(frontier: &[SegmentRef]) -> BTreeMap<DeviceId, u64> {
    let mut positions = BTreeMap::<DeviceId, u64>::new();
    for position in frontier {
        let sequence = positions.entry(position.device).or_default();
        *sequence = (*sequence).max(position.seq);
    }
    positions
}

fn position_in_cut(positions: &BTreeMap<DeviceId, u64>, event: &AuthorityEvent) -> bool {
    positions
        .get(&event.device)
        .is_some_and(|seq| event.seq <= *seq)
}

fn authorization_floors(view: &MembershipView, frontier: &[SegmentRef]) -> BTreeMap<DeviceId, u64> {
    let mut tips = BTreeMap::new();
    for position in frontier {
        tips.entry(position.device).or_insert(position.seq);
    }
    view.admissions
        .keys()
        .filter_map(|device| {
            let cutoff = view
                .accepted_through
                .get(device)
                .copied()
                .unwrap_or(u64::MAX);
            let mut floor = tips.get(device).copied().unwrap_or(0).min(cutoff);
            while floor != 0 && view.ignored_sources.contains(&(*device, floor)) {
                floor -= 1;
            }
            (floor != 0).then_some((*device, floor))
        })
        .collect()
}

fn preserves(
    frozen: &MembershipView,
    next: &MembershipView,
    floors: &BTreeMap<DeviceId, u64>,
    preserves_management: impl FnOnce() -> bool,
) -> bool {
    for (device, admission) in &frozen.admissions {
        if frozen.members.contains_key(device) && next.admissions.get(device) != Some(admission) {
            return false;
        }
        if frozen.members.contains_key(device) && !next.members.contains_key(device) {
            return false;
        }
        if floors
            .get(device)
            .is_some_and(|floor| !next.is_authorized(device, *floor))
        {
            return false;
        }
        if let Some(old) = frozen.accepted_through.get(device) {
            if next
                .accepted_through
                .get(device)
                .is_none_or(|new| new > old)
            {
                return false;
            }
        }
    }
    for (epoch, authority) in &frozen.epochs {
        if next.epochs.get(epoch) != Some(authority) {
            return false;
        }
    }
    for (id, claim) in &frozen.claims {
        if !claim.objected && claim.activation.is_some() {
            if next
                .claims
                .get(id)
                .is_none_or(|new| new.objected || new.activation != claim.activation)
            {
                return false;
            }
        }
    }
    // Management lineage can only visit members of the frozen view when the
    // admissions, grants and cutoffs it followed there are still identical.
    let unchanged_lineage = next.ignored_sources == frozen.ignored_sources
        && frozen.members.iter().all(|(device, member)| {
            next.members.get(device) == Some(member)
                && next.admissions.get(device) == frozen.admissions.get(device)
                && next.accepted_through.get(device) == frozen.accepted_through.get(device)
                && next.activations.get(device) == frozen.activations.get(device)
                && next.ratifications.get(device) == frozen.ratifications.get(device)
        });
    unchanged_lineage || preserves_management()
}

#[derive(Default)]
pub(in crate::core) struct FrozenMembershipCache {
    entry: Option<FrozenMembership>,
}

struct FrozenMembership {
    anchor: TrustAnchor,
    author_limit: usize,
    boundaries: Vec<Vec<SegmentRef>>,
    positions: BTreeMap<DeviceId, u64>,
    events: Vec<AuthorityEvent>,
    causal_order: Option<frozen_order::FrozenOrder>,
    prepared: std::cell::OnceCell<MembershipView>,
    management_positions: std::cell::OnceCell<Vec<usize>>,
    epoch_positions: BTreeMap<KeyEpoch, Vec<usize>>,
    revocation_positions: Vec<usize>,
    dormancy_positions: BTreeMap<DeviceId, Vec<usize>>,
    policy_positions: Vec<usize>,
    dependencies: BTreeMap<DeviceId, u64>,
    supports_revocation_suffix: bool,
    simple_admission_history: bool,
    view: MembershipView,
    // Keep just the latest suffix and its evaluated view. Repeated imports
    // can carry ordinary records without adding any authority input.
    live: Option<LiveMembership>,
}

struct LiveMembership {
    events: Vec<AuthorityEvent>,
    order: Vec<(DeviceId, u64)>,
    view: MembershipView,
}

// Every input used by the cached replay must be covered by its last cut.
fn cuts_fit_in_last(
    boundaries: &[Vec<SegmentRef>],
    last_positions: &BTreeMap<DeviceId, u64>,
) -> bool {
    boundaries.iter().flatten().all(|position| {
        last_positions
            .get(&position.device)
            .is_some_and(|seq| *seq >= position.seq)
    })
}

impl MembershipView {
    /// Rebuild original authority with monotonically frozen admitted cuts. An
    /// offending carrier retains its complete authenticated position but none of
    /// its effects; sparse authority clocks still include that original carrier.
    pub(in crate::core) fn rebuild_finalized(
        anchor: &TrustAnchor,
        events: &[AuthorityEvent],
        boundaries: &[Vec<SegmentRef>],
    ) -> Result<Self> {
        Self::rebuild_finalized_cached(anchor, events, boundaries, None)
    }

    pub(in crate::core) fn rebuild_finalized_cached(
        anchor: &TrustAnchor,
        events: &[AuthorityEvent],
        boundaries: &[Vec<SegmentRef>],
        mut cache: Option<&mut FrozenMembershipCache>,
    ) -> Result<Self> {
        if boundaries.is_empty() {
            return Self::rebuild(anchor, events);
        }
        let mut ignored = BTreeSet::new();
        let mut baseline: Option<(Self, Vec<SegmentRef>)> = None;
        let author_limit = super::author_limit();
        let start = match cache.as_mut().and_then(|cache| cache.entry.as_mut()) {
            Some(entry)
                if entry.anchor == *anchor
                    && entry.author_limit == author_limit
                    && boundaries.starts_with(&entry.boundaries)
                    && events
                        .iter()
                        .filter(|event| entry.includes(event))
                        .eq(&entry.events) =>
            {
                if boundaries.len() == entry.boundaries.len() && events.len() == entry.events.len()
                {
                    return Ok(entry.view.clone());
                }
                if boundaries.len() == entry.boundaries.len()
                    && let Some(live) = &entry.live
                    && events
                        .iter()
                        .filter(|event| !entry.includes(event))
                        .eq(&live.events)
                {
                    return Ok(live.view.clone());
                }
                if boundaries.len() == entry.boundaries.len()
                    && let Some(live) = entry.apply_projection_suffix(events, true)?
                {
                    let view = live.view.clone();
                    entry.live = Some(live);
                    return Ok(view);
                }
                ignored.clone_from(&entry.view.ignored_sources);
                baseline = Some((entry.view.clone(), entry.frontier().to_vec()));
                entry.boundaries.len()
            }
            _ => 0,
        };
        let validated_prefix = cache
            .as_ref()
            .and_then(|cache| cache.entry.as_ref())
            .filter(|_| start != 0);
        Self::validate_authority_events(
            events
                .iter()
                .filter(|event| validated_prefix.is_none_or(|entry| !entry.includes(event))),
        )?;
        for (index, target) in boundaries
            .iter()
            .map(Some)
            .chain(std::iter::once(None))
            .enumerate()
            .skip(start)
        {
            // The preceding iteration resolved and cached the last finalized cut.
            // Try its suffix projection before allocating inputs for the live cut.
            if index > start
                && target.is_none()
                && let Some(entry) = cache.as_mut().and_then(|cache| cache.entry.as_mut())
                && entry.boundaries == boundaries
                && let Some(live) = entry.apply_projection_suffix(events, true)?
            {
                let view = live.view.clone();
                entry.live = Some(live);
                return Ok(view);
            }
            let target_positions = target.map(|frontier| cut_positions(frontier));
            let inputs = events
                .iter()
                .filter(|event| {
                    target_positions
                        .as_ref()
                        .is_none_or(|positions| position_in_cut(positions, event))
                })
                .cloned()
                .collect::<Vec<_>>();
            let mut suffix_order = Vec::new();
            let mut final_candidate = None;
            let mut input_order = None;
            let mut frozen_claims = None;
            let mut prepared = None;
            if index == start
                && start != 0
                && let Some(entry) = cache.as_ref().and_then(|cache| cache.entry.as_ref())
                && let Some(positions) = &target_positions
                && cuts_fit_in_last(&entry.boundaries, positions)
                && let Some(live) = entry.apply_projection_suffix(&inputs, false)?
            {
                final_candidate = Some(live.view);
            }
            if final_candidate.is_none()
                && let Some((frozen, prior)) = &baseline
            {
                let prior_positions = cut_positions(prior);
                let mut frozen_sources = Vec::new();
                let mut groups = BTreeMap::<(DeviceId, u64), Vec<&AuthorityEvent>>::new();
                for event in &inputs {
                    if position_in_cut(&prior_positions, event) {
                        frozen_sources.push(event);
                    } else {
                        groups
                            .entry((event.device, event.seq))
                            .or_default()
                            .push(event);
                    }
                }
                if groups.is_empty() {
                    if target.is_none() {
                        return Ok(frozen.clone());
                    }
                    if target_positions.as_ref().is_some_and(|positions| {
                        cuts_fit_in_last(std::slice::from_ref(prior), positions)
                    }) {
                        final_candidate = Some(frozen.clone());
                    }
                } else {
                    let cached_frozen = cache
                        .as_ref()
                        .and_then(|cache| cache.entry.as_ref())
                        .filter(|entry| {
                            index == start
                                && start != 0
                                && frozen_sources.iter().copied().eq(&entry.events)
                        });
                    let mut frozen_order = None;
                    if let Some(entry) = cached_frozen
                        && groups.values().flatten().all(|event| {
                            entry
                                .dependencies
                                .get(&event.device)
                                .is_none_or(|sequence| *sequence < event.authority.sequence)
                        })
                    {
                        frozen_order = entry.causal_order.as_ref();
                        if let Some(order) = frozen_order {
                            let ordered: Vec<_> = order
                                .originals(&entry.events)
                                .filter(|event| {
                                    !entry
                                        .view
                                        .ignored_sources
                                        .contains(&(event.device, event.seq))
                                })
                                .collect();
                            prepared = Some(PreparedAuthority {
                                view: &entry.view,
                                cache: &entry.prepared,
                                order: ordered,
                            });
                        }
                        // No frozen original depends on the suffix. Claim
                        // preparation accounts for late activation and veto.
                        frozen_claims = Some(FrozenClaims {
                            view: &entry.view,
                            originals: &entry.events,
                            cut: &entry.positions,
                        });
                    }
                    let floors = authorization_floors(frozen, prior);
                    let frozen_management = std::cell::OnceCell::new();
                    let collect_frozen_management = || {
                        if let Some(entry) = cached_frozen {
                            entry
                                .management_positions
                                .get_or_init(|| {
                                    entry
                                        .events
                                        .iter()
                                        .enumerate()
                                        .filter_map(|(index, event)| {
                                            entry.view.management_at(event).then_some(index)
                                        })
                                        .collect()
                                })
                                .iter()
                                .map(|&index| &entry.events[index])
                                .collect::<Vec<_>>()
                        } else {
                            frozen_sources
                                .iter()
                                .copied()
                                .filter(|event| frozen.management_at(event))
                                .collect()
                        }
                    };
                    let mut growing = None;
                    let mut pending = Vec::new();
                    let frozen_count = frozen_sources.len();
                    let live = (target.is_none() && start == boundaries.len())
                        .then(|| cache.as_ref()?.entry.as_ref()?.live.as_ref())
                        .flatten();
                    let mut previous_groups = BTreeMap::<_, Vec<_>>::new();
                    if let Some(live) = live {
                        for event in &live.events {
                            previous_groups
                                .entry((event.device, event.seq))
                                .or_default()
                                .push(event);
                        }
                    }
                    let mut previous_order = live.into_iter().flat_map(|live| &live.order);
                    let mut same_prefix = live.is_some();
                    let merged_order = match frozen_order {
                        Some(order) => order.merge(
                            &frozen_sources,
                            groups.values().flatten().copied().collect(),
                        )?,
                        None => None,
                    };
                    let mut profile_prefix = merged_order.is_some();
                    let order = input_order.insert(match merged_order {
                        Some(order) => order,
                        None => causal_order(&inputs)?,
                    });
                    for event in order.iter() {
                        let position = (event.device, event.seq);
                        let Some(group) = groups.remove(&position) else {
                            continue;
                        };
                        if target.is_none() {
                            suffix_order.push(position);
                        }
                        same_prefix = same_prefix
                            && previous_order.next() == Some(&position)
                            && previous_groups.get(&position) == Some(&group);
                        profile_prefix = profile_prefix
                            && group.iter().all(|event| {
                                matches!(event.record, IndexRecord::MemberUpdate { .. })
                            });
                        pending.extend(group);
                        if same_prefix && let Some(live) = live {
                            if live.view.ignored_sources.contains(&position) {
                                ignored.insert(position);
                            }
                            continue;
                        }
                        if profile_prefix && !groups.is_empty() {
                            // The frozen order has no dependency on the suffix.
                            // These profiles cannot change historical authority,
                            // and later candidates still receive their originals.
                            continue;
                        }
                        let candidate_inputs = if groups.is_empty() {
                            growing.insert(inputs.iter().collect::<Vec<_>>())
                        } else {
                            let growing = growing.get_or_insert_with(|| frozen_sources.clone());
                            growing.append(&mut pending);
                            growing
                        };
                        let intermediate_order = match frozen_order {
                            Some(order) if !groups.is_empty() => order.merge(
                                &frozen_sources,
                                candidate_inputs[frozen_count..].to_vec(),
                            )?,
                            _ => None,
                        };
                        let candidate_order = groups
                            .is_empty()
                            .then_some(order.as_slice())
                            .or(intermediate_order.as_deref());
                        let candidate = Self::rebuild_effects_in_order(
                            anchor,
                            candidate_inputs.iter().copied(),
                            &ignored,
                            true,
                            candidate_order,
                            frozen_claims.as_ref(),
                            prepared.as_ref(),
                        )?;
                        if !preserves(frozen, &candidate, &floors, || {
                            frozen_management
                                .get_or_init(collect_frozen_management)
                                .iter()
                                .all(|event| candidate.management_at(event))
                        }) {
                            ignored.insert(position);
                        } else if groups.is_empty() {
                            // The candidate already evaluated the complete cut with the final exclusions.
                            final_candidate = Some(candidate);
                        }
                    }
                }
            }
            let view = match final_candidate {
                Some(candidate) => candidate,
                None => Self::rebuild_effects_in_order(
                    anchor,
                    inputs.iter(),
                    &ignored,
                    true,
                    input_order.as_deref(),
                    frozen_claims.as_ref(),
                    prepared.as_ref(),
                )?,
            };
            if let Some(frontier) = target {
                if index + 1 == boundaries.len()
                    && let Some(cache) = cache.as_deref_mut()
                    && let Some(positions) = target_positions
                    // Historical cut queries must keep the newer cached prefix.
                    && !cache.entry.as_ref().is_some_and(|entry| {
                        entry.anchor == *anchor
                            && entry.author_limit == author_limit
                            && entry.boundaries.len() > boundaries.len()
                            && entry.boundaries.starts_with(boundaries)
                    })
                {
                    if cuts_fit_in_last(boundaries, &positions) {
                        let mut dependencies = BTreeMap::<DeviceId, u64>::new();
                        for reference in inputs
                            .iter()
                            .flat_map(|event| &event.authority.dependencies)
                        {
                            let sequence = dependencies.entry(reference.device).or_default();
                            *sequence = (*sequence).max(reference.authority_seq);
                        }
                        let supports_revocation_suffix =
                            inputs.iter().all(|event| match &event.record {
                                IndexRecord::Genesis
                                | IndexRecord::MemberUpdate { .. }
                                | IndexRecord::VaultPolicy(_)
                                | IndexRecord::RetentionPolicy(_)
                                | IndexRecord::MemberActive
                                | IndexRecord::MemberDormant(_)
                                | IndexRecord::EpochWrap { .. }
                                | IndexRecord::Revoke { .. } => true,
                                IndexRecord::Member(member) => member.recovery_proof.is_empty(),
                                IndexRecord::EpochKeys { epoch, .. } => {
                                    view.epochs.get(epoch).is_some_and(|entry| {
                                        entry.device == event.device
                                            && entry.seq == event.seq
                                            && entry.ordinal == event.ordinal
                                            && entry.record == event.record
                                    })
                                }
                                _ => false,
                            });
                        let mut epoch_positions = BTreeMap::<_, Vec<_>>::new();
                        let mut revocation_positions = Vec::new();
                        let mut dormancy_positions = BTreeMap::<_, Vec<_>>::new();
                        let simple_admission_history = view.ignored_sources.is_empty()
                            && inputs.iter().all(|event| match &event.record {
                                IndexRecord::Genesis | IndexRecord::MemberUpdate { .. } => true,
                                IndexRecord::Member(member) => {
                                    member.recovery_proof.is_empty()
                                        && view.admissions.get(&member.device) == Some(event)
                                }
                                _ => false,
                            });
                        for (index, event) in inputs.iter().enumerate() {
                            match &event.record {
                                IndexRecord::Genesis => {
                                    epoch_positions.entry(event.epoch).or_default().push(index);
                                }
                                IndexRecord::EpochKeys { epoch, .. } => {
                                    epoch_positions.entry(*epoch).or_default().push(index);
                                }
                                IndexRecord::Revoke { .. } => revocation_positions.push(index),
                                IndexRecord::MemberDormant(value) => {
                                    dormancy_positions
                                        .entry(value.device)
                                        .or_default()
                                        .push(index);
                                }
                                _ => {}
                            }
                        }
                        cache.entry = Some(FrozenMembership {
                            anchor: *anchor,
                            author_limit,
                            boundaries: boundaries.to_vec(),
                            positions,
                            supports_revocation_suffix,
                            simple_admission_history,
                            policy_positions: inputs
                                .iter()
                                .enumerate()
                                .filter_map(|(index, event)| {
                                    matches!(
                                        event.record,
                                        IndexRecord::VaultPolicy(_)
                                            | IndexRecord::RetentionPolicy(_)
                                    )
                                    .then_some(index)
                                })
                                .collect(),
                            causal_order: frozen_order::FrozenOrder::from_events(&inputs)?,
                            prepared: std::cell::OnceCell::new(),
                            management_positions: std::cell::OnceCell::new(),
                            epoch_positions,
                            revocation_positions,
                            dormancy_positions,
                            events: inputs,
                            dependencies,
                            view: view.clone(),
                            live: None,
                        });
                    }
                }
                baseline = Some((view, frontier.clone()));
            } else {
                if let Some(cache) = cache
                    && let Some(entry) = &mut cache.entry
                    && entry.boundaries == boundaries
                {
                    let suffix = inputs
                        .into_iter()
                        .filter(|event| !entry.includes(event))
                        .collect();
                    entry.live = Some(LiveMembership {
                        events: suffix,
                        order: suffix_order,
                        view: view.clone(),
                    });
                }
                return Ok(view);
            }
        }
        unreachable!()
    }
}

impl FrozenMembership {
    fn frontier(&self) -> &[SegmentRef] {
        self.boundaries
            .last()
            .map(Vec::as_slice)
            .unwrap_or_default()
    }

    fn includes(&self, event: &AuthorityEvent) -> bool {
        position_in_cut(&self.positions, event)
    }

    fn project_full_membership_admission(
        &self,
        suffix: &[AuthorityEvent],
    ) -> Result<Option<MembershipView>> {
        if !self.simple_admission_history || self.view.members.len() != self.author_limit {
            return Ok(None);
        }
        let mut source_authorities = BTreeMap::new();
        let mut admission_sources = BTreeSet::new();
        for event in suffix {
            let source = (event.device, event.seq);
            // A group is introduced at its first record. Shared dependencies
            // ensure no later group can reorder one of its other records.
            if *source_authorities.entry(source).or_insert(&event.authority) != &event.authority {
                return Ok(None);
            }
            match &event.record {
                IndexRecord::Member(member)
                    if !self.view.members.contains_key(&member.device)
                        && self.view.management_at(event)
                        && self.view.valid_admission_bundle(event, member)
                        && admission_sources.insert(source) => {}
                IndexRecord::MemberUpdate { .. } => {}
                _ => return Ok(None),
            }
        }
        if admission_sources.is_empty() {
            return Ok(None);
        }
        let Some(order) = &self.causal_order else {
            return Ok(None);
        };
        let frozen = self.events.iter().collect::<Vec<_>>();
        let Some(merged) = order.merge(&frozen, suffix.iter().collect())? else {
            return Ok(None);
        };
        // Every frozen introduction is unique and effective. An authorized
        // new introduction before the last one takes its slot, so finality
        // must reject the whole source group along with its profile updates.
        let Some(last_frozen_admission) = merged.iter().rposition(|event| {
            self.includes(event) && matches!(event.record, IndexRecord::Member(_))
        }) else {
            return Ok(None);
        };
        let mut view = self.view.clone();
        for event in &merged[..last_frozen_admission] {
            if !self.includes(event) && matches!(event.record, IndexRecord::Member(_)) {
                view.ignored_sources.insert((event.device, event.seq));
            }
        }
        // An introduction after the last frozen one has no available slot,
        // but its carrier still applies otherwise valid profile updates.
        for event in merged.into_iter().filter(|event| !self.includes(event)) {
            view.apply_member_update(event);
        }
        Ok(Some(view))
    }

    fn project_revocation(&self, suffix: &[AuthorityEvent]) -> Option<MembershipView> {
        if !self.supports_revocation_suffix || !self.view.ignored_sources.is_empty() {
            return None;
        }
        let mut authority = suffix
            .iter()
            .filter(|event| !matches!(event.record, IndexRecord::MemberUpdate { .. }));
        let (Some(revoke), Some(epoch), None) =
            (authority.next(), authority.next(), authority.next())
        else {
            return None;
        };
        let IndexRecord::Revoke { device } = &revoke.record else {
            return None;
        };
        let observed = revoke.deps.iter().find(|point| point.device == *device);
        let accepted_through_seq = observed.map_or(0, |point| point.seq);
        if revoke.reference() != epoch.reference()
            || revoke.authority != epoch.authority
            || revoke.ordinal >= epoch.ordinal
            || *device == revoke.device
            || !self.view.is_member(device)
            || !self.view.management_at(revoke)
            || accepted_through_seq < self.positions.get(device).copied().unwrap_or(0)
            || self
                .view
                .accepted_through
                .iter()
                .any(|(author, cutoff)| *cutoff < self.positions.get(author).copied().unwrap_or(0))
            || self
                .revocation_positions
                .iter()
                .any(|&index| !self.events[index].precedes(revoke))
        {
            return None;
        }
        let mut candidate = self.project_epoch(&self.view, epoch, &[revoke, epoch])?;
        if let IndexRecord::EpochKeys { wraps, .. } = &candidate.record {
            if wraps.iter().any(|(wrapped, _)| wrapped == device) {
                return None;
            }
        }
        candidate.excluded.insert(*device);
        let new_epoch = candidate.epoch;
        // The cutoff keeps every frozen source authorized, including the
        // revoking signer's introducers. The new epoch extends existing ones.
        let mut view = self.view.clone();
        view.accepted_through
            .entry(*device)
            .and_modify(|cutoff| *cutoff = (*cutoff).min(accepted_through_seq))
            .or_insert(accepted_through_seq);
        // The full replay records each accepted revocation's signer.
        view.revokers
            .entry(*device)
            .or_default()
            .insert(revoke.device);
        view.epochs.insert(new_epoch, candidate);
        Some(view)
    }

    fn project_epoch(
        &self,
        view: &MembershipView,
        event: &AuthorityEvent,
        order: &[&AuthorityEvent],
    ) -> Option<EpochAuthority> {
        let IndexRecord::EpochKeys { epoch, parents, .. } = &event.record else {
            return None;
        };
        if view.epochs.contains_key(epoch)
            || !parents.iter().all(|parent| {
                view.epochs.get(parent).is_some_and(|entry| {
                    if entry.device == event.device {
                        return entry.precedes_authority_event(event);
                    }
                    self.epoch_positions
                        .get(parent)
                        .into_iter()
                        .flatten()
                        .map(|&index| &self.events[index])
                        .chain(order.iter().copied())
                        .any(|prior| {
                            prior.device == entry.device
                                && prior.seq == entry.seq
                                && prior.ordinal == entry.ordinal
                                && prior.record == entry.record
                                && prior.precedes(event)
                        })
                })
            })
        {
            return None;
        }
        view.epoch_candidate(&self.anchor, event, order)
    }

    fn apply_projection_suffix(
        &self,
        events: &[AuthorityEvent],
        live_cut: bool,
    ) -> Result<Option<LiveMembership>> {
        let suffix = events
            .iter()
            .filter(|event| !self.includes(event))
            .cloned()
            .collect::<Vec<_>>();
        if let Some(mut view) = self.project_revocation(&suffix)
            && suffix.iter().all(|event| {
                self.dependencies
                    .get(&event.device)
                    .is_none_or(|sequence| *sequence < event.authority.sequence)
            })
        {
            MembershipView::validate_authority_events(&suffix)?;
            for event in causal_order(&suffix)? {
                view.apply_member_update(event);
            }
            return Ok(Some(LiveMembership {
                events: suffix,
                order: Vec::new(),
                view,
            }));
        }
        // A new record must not change an existing event's historical view,
        // such as a recovery claim reading its notice policy.
        // Repeated positions still require the full replay's input tie-break.
        let mut positions = BTreeSet::new();
        let mut epoch_sources = None;
        let supports_authority_suffix = self.supports_revocation_suffix
            && self.revocation_positions.is_empty()
            && self.dormancy_positions.is_empty();
        if suffix.iter().any(|event| {
            let supported = match &event.record {
                IndexRecord::MemberUpdate { .. }
                | IndexRecord::VaultPolicy(_)
                | IndexRecord::RetentionPolicy(_)
                | IndexRecord::MemberActive
                | IndexRecord::MemberDormant(_)
                | IndexRecord::EpochWrap { .. } => true,
                IndexRecord::Member(member) => {
                    supports_authority_suffix
                        && member.device != event.device
                        && member.added_by == event.device
                        && member.recovery_proof.is_empty()
                }
                IndexRecord::EpochKeys {
                    recovery_rotation, ..
                } => supports_authority_suffix && recovery_rotation.is_none(),
                IndexRecord::Revoke { .. } => {
                    // A cutoff requires a new epoch from the same source.
                    // A revoke also affects that epoch's rotation authority.
                    !epoch_sources
                        .get_or_insert_with(|| {
                            suffix
                                .iter()
                                .filter(|event| {
                                    matches!(event.record, IndexRecord::EpochKeys { .. })
                                })
                                .map(|event| (event.device, event.seq))
                                .collect::<BTreeSet<_>>()
                        })
                        .contains(&(event.device, event.seq))
                }
                _ => false,
            };
            !supported
                || !positions.insert((event.device, event.seq, event.ordinal))
                || self
                    .dependencies
                    .get(&event.device)
                    .is_some_and(|sequence| *sequence >= event.authority.sequence)
        }) {
            return Ok(None);
        }
        MembershipView::validate_authority_events(&suffix)?;
        if live_cut && let Some(view) = self.project_full_membership_admission(&suffix)? {
            return Ok(Some(LiveMembership {
                events: suffix,
                order: Vec::new(),
                view,
            }));
        }
        let mut view = self.view.clone();
        let order = causal_order(&suffix)?;
        if order
            .iter()
            .any(|event| matches!(event.record, IndexRecord::MemberDormant(_)))
            && order
                .iter()
                .any(|event| matches!(event.record, IndexRecord::MemberActive))
        {
            return Ok(None);
        }
        for event in &order {
            let IndexRecord::Member(member) = &event.record else {
                continue;
            };
            // Competing or over-limit admissions require canonical order
            // against the frozen originals to adjudicate the entire carrier.
            if view.members.contains_key(&member.device)
                || view.members.len() >= self.author_limit
                || !view.management_at(event)
            {
                return Ok(None);
            }
            view.members.insert(member.device, member.clone());
            view.admissions.insert(member.device, (*event).clone());
        }
        for event in &order {
            let IndexRecord::EpochKeys { epoch, .. } = &event.record else {
                continue;
            };
            let Some(candidate) = self.project_epoch(&view, event, &order) else {
                return Ok(None);
            };
            view.epochs.insert(*epoch, candidate);
        }
        if order
            .iter()
            .any(|event| matches!(event.record, IndexRecord::VaultPolicy(_)))
        {
            view.apply_vault_policy(
                self.policy_positions
                    .iter()
                    .map(|&index| &self.events[index])
                    .chain(order.iter().copied()),
            );
        }
        if order
            .iter()
            .any(|event| matches!(event.record, IndexRecord::RetentionPolicy(_)))
        {
            view.apply_retention_policy(
                self.policy_positions
                    .iter()
                    .map(|&index| &self.events[index])
                    .chain(order.iter().copied()),
            );
        }
        // The frozen graph cannot depend on this suffix, and profile updates
        // on different authors commute. The suffix order still checks cycles
        // and preserves each author's ordinary sequence and ordinal order.
        for event in &order {
            if let IndexRecord::MemberDormant(value) = &event.record
                && view.accepts_dormancy_declaration(event, value)
            {
                // The declaration's policy is evaluated in its causal past.
                // With no policy originals there, the default is sufficient.
                if self
                    .policy_positions
                    .iter()
                    .map(|&index| &self.events[index])
                    .chain(order.iter().copied())
                    .any(|prior| {
                        matches!(prior.record, IndexRecord::VaultPolicy(_)) && prior.precedes(event)
                    })
                    || view
                        .dormant
                        .get(&value.device)
                        .is_some_and(|prior| !prior.precedes(event))
                {
                    return Ok(None);
                }
                if value.offline_member_max_ms
                    == super::super::VaultPolicy::default().offline_member_max_ms
                {
                    view.dormant.insert(value.device, (*event).clone());
                }
            }
            if view.is_dormancy_return(event)
                && view
                    .dormant
                    .get(&event.device)
                    .is_some_and(|declaration| declaration.precedes(event))
            {
                // Clearing the selected declaration could expose an older one
                // the returning member did not observe.
                if self
                    .dormancy_positions
                    .get(&event.device)
                    .into_iter()
                    .flatten()
                    .any(|&index| !self.events[index].precedes(event))
                {
                    return Ok(None);
                }
                view.dormant.remove(&event.device);
            }
            view.apply_member_update(event);
        }
        Ok(Some(LiveMembership {
            events: suffix,
            // This path does not establish the order of source groups in the full graph.
            order: Vec::new(),
            view,
        }))
    }
}

#[cfg(test)]
mod signer_tests {
    use super::*;
    use crate::core::index::{AccessRole, KeyEpoch, Role};

    #[test]
    fn finalized_revocations_project_cutoffs_covering_the_frozen_target() -> Result<()> {
        let (anchor, mut events) = super::super::tests::admission_chain(1, true)?;
        let initial_epoch = super::super::tests::genesis_epoch();
        let admin_tip = events[2].reference();
        let target = events[3].reference();
        let boundaries = [vec![admin_tip, target]];
        let parent_epoch = KeyEpoch::for_key(&[18; 32]);
        let mut parent = events[2].clone();
        parent.ordinal += 1;
        parent.record = IndexRecord::EpochKeys {
            epoch: parent_epoch,
            parents: vec![initial_epoch],
            recovery_pk: None,
            recovery_verify_pk: None,
            recovery_rotation: None,
            wraps: vec![],
            recovery_wrap: vec![],
            historical_key_epochs: vec![],
            prev_key_under_new: crate::core::vault::devices::seal_previous_keys(
                &[18; 32],
                &BTreeMap::from([(initial_epoch, zeroize::Zeroizing::new([0; 32]))]),
                &anchor.vault_id,
                parent_epoch,
            )?,
        };
        parent.record_body =
            super::super::super::encode_record_body(&parent.record, parent.device)?;
        events.push(parent);
        let mut dormant = events[3].clone();
        dormant.ordinal += 1;
        dormant.record = IndexRecord::MemberDormant(crate::core::index::finality::MemberDormant {
            device: target.device,
            last_position: target,
            last_position_epoch_ms: 0,
            observed_epoch_ms: 0,
            offline_member_max_ms: super::super::super::VaultPolicy::default()
                .offline_member_max_ms,
        });
        dormant.record_body =
            super::super::super::encode_record_body(&dormant.record, dormant.device)?;
        events.push(dormant);
        let mut cache = FrozenMembershipCache::default();
        MembershipView::rebuild_finalized_cached(&anchor, &events, &boundaries, Some(&mut cache))?;
        let new_epoch = KeyEpoch::for_key(&[19; 32]);
        let mut revoke = events[2].clone();
        revoke.seq += 1;
        revoke.hash = [19; 32];
        revoke.deps = vec![target];
        revoke.authority.sequence += 1;
        revoke.authority.previous = Some(super::super::super::AuthorityRef {
            device: admin_tip.device,
            segment_seq: admin_tip.seq,
            authority_seq: admin_tip.seq,
            hash: admin_tip.hash,
        });
        revoke.record = IndexRecord::Revoke {
            device: target.device,
        };
        revoke.record_body =
            super::super::super::encode_record_body(&revoke.record, revoke.device)?;
        let mut epoch = revoke.clone();
        epoch.ordinal += 1;
        epoch.record = IndexRecord::EpochKeys {
            epoch: new_epoch,
            parents: vec![parent_epoch],
            recovery_pk: None,
            recovery_verify_pk: None,
            recovery_rotation: None,
            wraps: vec![],
            recovery_wrap: vec![],
            historical_key_epochs: vec![],
            prev_key_under_new: crate::core::vault::devices::seal_previous_keys(
                &[19; 32],
                &BTreeMap::from([(parent_epoch, zeroize::Zeroizing::new([18; 32]))]),
                &anchor.vault_id,
                new_epoch,
            )?,
        };
        epoch.record_body = super::super::super::encode_record_body(&epoch.record, epoch.device)?;
        events.extend([revoke.clone(), epoch.clone()]);
        let expected = MembershipView::rebuild_finalized(&anchor, &events, &boundaries)?;
        assert_eq!(expected.accepted_through(&target.device), Some(target.seq));
        assert!(expected.is_dormant(&target.device));
        let frozen = cache.entry.as_ref().expect("cached latest cut");
        let projected = frozen
            .apply_projection_suffix(&events, true)?
            .expect("projected revocation");
        assert_eq!(projected.view, expected);
        let projected_at_anchor = frozen
            .apply_projection_suffix(&events, false)?
            .expect("projected revocation at the advancing anchor");
        assert_eq!(projected_at_anchor.view, expected);

        let revocation_tip = revoke.reference();
        let boundaries = [boundaries[0].clone(), vec![revocation_tip, target]];
        MembershipView::rebuild_finalized_cached(&anchor, &events, &boundaries, Some(&mut cache))?;
        let successor = KeyEpoch::for_key(&[20; 32]);
        for event in [&mut revoke, &mut epoch] {
            event.seq += 1;
            event.hash = [20; 32];
            event.authority.sequence += 1;
            event.authority.previous = Some(super::super::super::AuthorityRef {
                device: revocation_tip.device,
                segment_seq: revocation_tip.seq,
                authority_seq: revocation_tip.seq,
                hash: revocation_tip.hash,
            });
        }
        if let IndexRecord::EpochKeys { epoch, parents, .. } = &mut epoch.record {
            *epoch = successor;
            *parents = vec![new_epoch];
        }
        for event in [&mut revoke, &mut epoch] {
            event.record_body =
                super::super::super::encode_record_body(&event.record, event.device)?;
        }
        let mut valid_profile = revoke.clone();
        valid_profile.ordinal = epoch.ordinal + 1;
        valid_profile.record = IndexRecord::MemberUpdate {
            name: Some("revoking member".into()),
            role: None,
            max_format: None,
            readable_content_schemes: None,
        };
        valid_profile.record_body =
            super::super::super::encode_record_body(&valid_profile.record, valid_profile.device)?;
        let mut revoked_profile = events[3].clone();
        revoked_profile.seq += 1;
        revoked_profile.hash = [21; 32];
        revoked_profile.authority.sequence += 1;
        revoked_profile.authority.previous = Some(super::super::super::AuthorityRef {
            device: target.device,
            segment_seq: target.seq,
            authority_seq: target.seq,
            hash: target.hash,
        });
        revoked_profile.record = IndexRecord::MemberUpdate {
            name: Some("after cutoff".into()),
            role: None,
            max_format: None,
            readable_content_schemes: None,
        };
        revoked_profile.record_body =
            super::super::super::encode_record_body(&revoked_profile.record, target.device)?;
        events.extend([revoke, epoch, valid_profile, revoked_profile]);
        let expected = MembershipView::rebuild_finalized(&anchor, &events, &boundaries)?;
        let frozen = cache.entry.as_ref().expect("cached latest cut");
        let projected = frozen
            .apply_projection_suffix(&events, true)?
            .expect("projected successor revocation");
        assert_eq!(projected.view, expected);
        assert!(projected.view.epochs.contains_key(&successor));
        assert_eq!(
            projected.view.members[&anchor.genesis_device].name,
            "revoking member"
        );
        assert_eq!(projected.view.members[&target.device].name, "renamed");
        Ok(())
    }

    #[test]
    fn historical_dormancy_query_retains_latest_frozen_membership() -> Result<()> {
        let (anchor, events) = super::super::tests::admission_chain(2, false)?;
        let boundaries = [vec![events[2].reference()], vec![events[3].reference()]];
        let mut cache = FrozenMembershipCache::default();
        let latest = MembershipView::rebuild_finalized_cached(
            &anchor,
            &events,
            &boundaries,
            Some(&mut cache),
        )?;

        let historical = effective_dormancy_at_cut(
            &anchor,
            &boundaries[0],
            &events,
            &boundaries[..1],
            Some(&mut cache),
        )?;
        assert_eq!(
            historical,
            effective_dormancy_at_cut(&anchor, &boundaries[0], &events, &boundaries[..1], None)?
        );
        let retained = cache.entry.as_ref().expect("cached latest cut");
        assert_eq!(retained.boundaries, boundaries);
        assert_eq!(retained.view, latest);
        Ok(())
    }

    fn member(device: DeviceId, access_role: AccessRole) -> MemberRecord {
        MemberRecord {
            device,
            name: String::new(),
            kx_pk: crate::core::crypto::hybrid_kem::recipient_public_key(&[0; 32]),
            role: Role::Full,
            owner_label: "default".into(),
            access_role,
            added_by: device,
            sealed_epoch_key_bundle: super::super::tests::synthetic_admission_bundle(),
            recovery_proof: Vec::new(),
            enrollment_epoch: super::super::tests::genesis_epoch(),
            max_format: 1,
            readable_content_schemes: Some(vec![1, 2]),
        }
    }

    #[test]
    fn signer_sets_include_cut_admissions_and_respect_cut_revocations() -> Result<()> {
        let a = DeviceId([1; 32]);
        let b = DeviceId([2; 32]);
        let c = DeviceId([3; 32]);
        let mut previous = MembershipView::default();
        previous.members.insert(a, member(a, AccessRole::Admin));
        previous.members.insert(b, member(b, AccessRole::ReadWrite));
        let mut cut = previous.clone();
        // Admission outside the cut is absent from this view.
        assert_eq!(
            signer_sets(&[a, b], &previous, &cut)?,
            (vec![a, b], vec![a, b])
        );
        cut.members.insert(c, member(c, AccessRole::ReadWrite));
        assert_eq!(
            signer_sets(&[a, b], &previous, &cut)?,
            (vec![a, b, c], vec![a, b, c])
        );
        cut.accepted_through.insert(b, 1);
        assert_eq!(
            signer_sets(&[a, b], &previous, &cut)?,
            (vec![a, c], vec![a, c])
        );
        cut.members
            .get_mut(&a)
            .ok_or_else(|| Error::Corrupted("missing member".into()))?
            .access_role = AccessRole::ReadOnly;
        assert_eq!(
            signer_sets(&[a, b], &previous, &cut)?,
            (vec![a, c], vec![c])
        );
        cut.accepted_through.insert(a, 1);
        cut.accepted_through.insert(c, 1);
        assert!(signer_sets(&[a, b], &previous, &cut).is_err());
        Ok(())
    }

    #[test]
    fn returned_writer_joins_required_set_only_inside_cut() -> Result<()> {
        use crate::core::index::finality::MemberDormant;
        let a = DeviceId([1; 32]);
        let b = DeviceId([2; 32]);
        let mut previous = MembershipView::default();
        previous.members.insert(a, member(a, AccessRole::Admin));
        previous.members.insert(b, member(b, AccessRole::ReadWrite));
        let record = IndexRecord::MemberDormant(MemberDormant {
            device: b,
            last_position: SegmentRef {
                device: b,
                seq: 1,
                hash: [3; 32],
            },
            last_position_epoch_ms: 0,
            observed_epoch_ms: 0,
            offline_member_max_ms: crate::core::DAY_MS,
        });
        previous.dormant.insert(
            b,
            AuthorityEvent {
                authority: Default::default(),
                record_body: super::super::super::encode_record_body(&record, b)?,
                record,
                device: b,
                seq: 2,
                epoch: super::super::tests::genesis_epoch(),
                time_ms: 0,
                hash: [4; 32],
                deps: vec![],
                ordinal: 0,
            },
        );
        let outside_cut = previous.clone();
        assert_eq!(
            signer_sets(&[a], &previous, &outside_cut)?,
            (vec![a], vec![a])
        );
        let dormant_event = previous.dormant.get(&b).unwrap().clone();
        let active_record = IndexRecord::MemberActive;
        let active_event = AuthorityEvent {
            record_body: super::super::super::encode_record_body(&active_record, b)?,
            record: active_record,
            seq: 3,
            hash: [6; 32],
            ..dormant_event.clone()
        };
        let mut inside_cut = outside_cut;
        let anchor = TrustAnchor {
            vault_id: crate::core::index::VaultId([1; 16]),
            genesis_device: a,
            genesis_hash: [2; 32],
        };
        inside_cut.apply_dormancy(
            &anchor,
            std::iter::empty(),
            &[&dormant_event, &active_event],
            &BTreeSet::new(),
        )?;
        assert_eq!(
            signer_sets(&[a], &previous, &inside_cut)?,
            (vec![a, b], vec![a, b])
        );
        Ok(())
    }
}
