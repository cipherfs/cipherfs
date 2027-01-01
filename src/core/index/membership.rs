//! Deterministic authorization from genesis and original authority events.

use super::membership_claims::{ClaimAuthority, FrozenClaims};
mod dormancy;
pub(in crate::core) mod finality;
mod frozen_order;
use super::{AccessRole, DeviceId, IndexRecord, KeyEpoch, MemberRecord, Role, SegmentRef, VaultId};
use crate::core::{
    Error, Result,
    wire::{HashedBytes, SignedBytes},
};
use prost::Message;
use serde::{Deserialize, Serialize};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};

/// Public init trust anchor. Its genesis hash must be saved independently of stores.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustAnchor {
    /// Vault identity.
    pub vault_id: VaultId,
    /// Genesis signer.
    pub genesis_device: DeviceId,
    /// Hash of the authenticated genesis segment.
    #[serde(with = "crate::core::crypto::text::blake3")]
    pub genesis_hash: [u8; 32],
}

impl std::fmt::Debug for TrustAnchor {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TrustAnchor")
            .field("vault_id", &self.vault_id)
            .field("genesis_device", &self.genesis_device)
            .field(
                "genesis_hash",
                &format_args!(
                    "b3-{}",
                    crate::core::crypto::encode_id_text(&self.genesis_hash)
                ),
            )
            .finish()
    }
}

/// Original, authenticated authority input, also retained after revocation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::core) struct AuthorityEvent {
    pub(in crate::core) authority: super::SegmentAuthority,
    pub(in crate::core) record: IndexRecord,
    pub(in crate::core) record_body: HashedBytes,
    pub(in crate::core) device: DeviceId,
    pub(in crate::core) seq: u64,
    pub(in crate::core) epoch: KeyEpoch,
    pub(in crate::core) time_ms: u64,
    pub(in crate::core) hash: [u8; 32],
    pub(in crate::core) deps: Vec<SegmentRef>,
    pub(in crate::core) ordinal: u32,
}

#[derive(Serialize, Deserialize)]
struct OriginalAuthorityEvent {
    authority: super::SegmentAuthority,
    record_body: HashedBytes,
    device: DeviceId,
    seq: u64,
    epoch: KeyEpoch,
    time_ms: u64,
    #[serde(with = "crate::core::crypto::text::blake3")]
    hash: [u8; 32],
    deps: Vec<SegmentRef>,
    ordinal: u32,
}

impl Serialize for AuthorityEvent {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        super::validate_record_body(&self.record_body, &self.record, self.device)
            .map_err(serde::ser::Error::custom)?;
        OriginalAuthorityEvent {
            authority: self.authority.clone(),
            record_body: self.record_body.clone(),
            device: self.device,
            seq: self.seq,
            epoch: self.epoch,
            time_ms: self.time_ms,
            hash: self.hash,
            deps: self.deps.clone(),
            ordinal: self.ordinal,
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for AuthorityEvent {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = OriginalAuthorityEvent::deserialize(deserializer)?;
        let record = super::decode_record_body(&value.record_body, value.device)
            .map_err(serde::de::Error::custom)?;
        Ok(Self {
            authority: value.authority,
            record,
            record_body: value.record_body,
            device: value.device,
            seq: value.seq,
            epoch: value.epoch,
            time_ms: value.time_ms,
            hash: value.hash,
            deps: value.deps,
            ordinal: value.ordinal,
        })
    }
}

impl AuthorityEvent {
    /// The membership inputs of an authenticated source. `past` and
    /// `authority` are its complete past and permission context, rebuilt from
    /// the signed base cut and lists. An event keeps the full permission
    /// context and, for a revocation, the revoked device's position in that
    /// past; nothing else of the past is needed to order membership.
    pub(in crate::core) fn from_source(
        source: &super::Segment,
        hash: [u8; 32],
        past: &[SegmentRef],
        authority: &super::SegmentAuthority,
    ) -> Result<Vec<Self>> {
        let mut events = Vec::new();
        for (ordinal, record) in source.records.iter().enumerate() {
            if !is_membership_input(record) {
                continue;
            }
            let deps = match record {
                IndexRecord::Revoke { device, .. } => past
                    .binary_search_by_key(device, |reference| reference.device)
                    .ok()
                    .map(|index| vec![past[index]])
                    .unwrap_or_default(),
                _ => Vec::new(),
            };
            events.push(Self {
                authority: authority.clone(),
                record: record.clone(),
                record_body: source.record_body(ordinal)?.clone(),
                device: source.device,
                seq: source.seq,
                epoch: source.epoch,
                time_ms: source.record_commit(ordinal)?.commit_time_ms,
                hash,
                deps,
                ordinal: ordinal as u32,
            });
        }
        Ok(events)
    }

    pub(in crate::core) fn precedes(&self, other: &Self) -> bool {
        if self.device == other.device {
            (self.seq, self.ordinal) < (other.seq, other.ordinal)
        } else {
            other
                .authority
                .dependencies
                .iter()
                .any(|d| d.device == self.device && d.authority_seq >= self.authority.sequence)
        }
    }
}

/// Description of an authenticated key branch. Keys themselves stay device-local.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::core) struct EpochAuthority {
    pub(in crate::core) epoch: KeyEpoch,
    pub(in crate::core) generation: u64,
    pub(in crate::core) device: DeviceId,
    pub(in crate::core) seq: u64,
    ordinal: u32,
    pub(in crate::core) time_ms: u64,
    pub(in crate::core) excluded: BTreeSet<DeviceId>,
    pub(in crate::core) recovery_pk: Option<crate::core::crypto::hybrid_kem::RecipientKey>,
    pub(in crate::core) recovery_verify_pk: Option<[u8; 32]>,
    pub(in crate::core) has_verified_rotation: bool,
    pub(in crate::core) record: IndexRecord,
}

impl EpochAuthority {
    pub(in crate::core) fn rank(&self) -> (u64, u64, DeviceId, KeyEpoch) {
        (self.generation, self.time_ms, self.device, self.epoch)
    }

    /// An epoch opening is itself a sparse authority carrier.
    fn precedes_authority_event(&self, event: &AuthorityEvent) -> bool {
        if self.device == event.device {
            (self.seq, self.ordinal) < (event.seq, event.ordinal)
        } else {
            event
                .authority
                .dependencies
                .iter()
                .any(|tip| tip.device == self.device && tip.segment_seq >= self.seq)
        }
    }
}

/// Members and sequence cutoffs, rebuilt from authenticated original inputs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MembershipView {
    pub(super) ignored_sources: BTreeSet<(DeviceId, u64)>,
    pub(in crate::core) genesis_epoch: Option<KeyEpoch>,
    dormant: BTreeMap<DeviceId, AuthorityEvent>,
    pub(super) members: BTreeMap<DeviceId, MemberRecord>,
    accepted_through: BTreeMap<DeviceId, u64>,
    /// Diagnostic provenance of accepted revocations, keyed by target.
    pub(in crate::core) revokers: BTreeMap<DeviceId, BTreeSet<DeviceId>>,
    ratifications: BTreeMap<DeviceId, AuthorityEvent>,
    pub(super) admissions: BTreeMap<DeviceId, AuthorityEvent>,
    pub(in crate::core) epochs: BTreeMap<KeyEpoch, EpochAuthority>,
    pub(in crate::core) recovery_pk: Option<crate::core::crypto::hybrid_kem::RecipientKey>,
    pub(in crate::core) recovery_verify_pk: Option<[u8; 32]>,
    pub(in crate::core) vault_policy: super::VaultPolicy,
    pub(in crate::core) vault_policy_unknown_fields: Vec<u8>,
    pub(in crate::core) retention_policy: super::RetentionPolicy,
    pub(in crate::core) retention_policy_unknown_fields: Vec<u8>,
    pub(in crate::core) claims: BTreeMap<SegmentRef, ClaimAuthority>,
    activations: BTreeMap<DeviceId, AuthorityEvent>,
}

struct PreparedAuthority<'a> {
    view: &'a MembershipView,
    cache: &'a std::cell::OnceCell<MembershipView>,
    order: Vec<&'a AuthorityEvent>,
}

impl PreparedAuthority<'_> {
    fn extend_if_unchanged(
        &self,
        anchor: &TrustAnchor,
        order: &[&AuthorityEvent],
        claims: &BTreeMap<SegmentRef, ClaimAuthority>,
        ignored: &BTreeSet<(DeviceId, u64)>,
    ) -> Result<Option<MembershipView>> {
        if self.view.ignored_sources != *ignored {
            return Ok(None);
        }
        if self.view.claims != *claims {
            // In a mixed revocation candidate, claim outcomes can change
            // without changing any activation read during preparation.
            let has_revocation = order
                .iter()
                .any(|event| matches!(event.record, IndexRecord::Revoke { .. }));
            let changes_frozen_activation = self.order.iter().any(|event| {
                let IndexRecord::RecoveryClaimActivation { claim, .. } = &event.record else {
                    return false;
                };
                MembershipView::selects_activation(&self.view.claims, claim, event)
                    != MembershipView::selects_activation(claims, claim, event)
            });
            if !has_revocation || changes_frozen_activation {
                return Ok(None);
            }
        }
        let suffix_start = if order.starts_with(&self.order) {
            self.order.len()
        } else {
            // These records have no effect during authority preparation.
            // Their full order is still used for the final projections.
            let affects_preparation = |event: &AuthorityEvent| {
                !matches!(
                    event.record,
                    IndexRecord::MemberUpdate { .. }
                        | IndexRecord::VaultPolicy(_)
                        | IndexRecord::RetentionPolicy(_)
                        | IndexRecord::MemberDormant(_)
                        | IndexRecord::MemberActive
                        | IndexRecord::EpochWrap { .. }
                )
            };
            let mut authority = order
                .iter()
                .enumerate()
                .filter(|(_, event)| affects_preparation(event));
            let mut end = 0;
            for frozen in self.order.iter().filter(|event| affects_preparation(event)) {
                let Some((index, _)) = authority.next().filter(|(_, event)| *event == frozen)
                else {
                    return Ok(None);
                };
                end = index + 1;
            }
            end
        };
        let mut view = match self.cache.get() {
            Some(prepared) => prepared.clone(),
            None => {
                let prepared = MembershipView::prepare_ordered_authority(
                    anchor,
                    self.view.claims.clone(),
                    ignored,
                    &self.order,
                )?;
                let _ = self.cache.set(prepared.clone());
                prepared
            }
        };
        if view.claims != *claims {
            view.claims.clone_from(claims);
        }
        view.extend_ordered_authority(anchor, order, &order[suffix_start..]);
        Ok(Some(view))
    }
}

pub(in crate::core) fn is_authority(record: &IndexRecord) -> bool {
    matches!(
        record,
        IndexRecord::Genesis
            | IndexRecord::Member(_)
            | IndexRecord::MemberDormant(_)
            | IndexRecord::MemberActive
            | IndexRecord::EpochKeys { .. }
            | IndexRecord::EpochWrap { .. }
            | IndexRecord::Revoke { .. }
            | IndexRecord::RecoveryRatification { .. }
            | IndexRecord::RecoveryClaim
            | IndexRecord::RecoveryObjection { .. }
            | IndexRecord::RecoveryClaimActivation { .. }
            | IndexRecord::VaultPolicy(_)
    )
}

pub(in crate::core) fn is_membership_input(record: &IndexRecord) -> bool {
    is_authority(record)
        || matches!(
            record,
            IndexRecord::MemberUpdate { .. } | IndexRecord::RetentionPolicy(_)
        )
}

/// Bytes signed by a recovery secret to enroll a specific device in a specific epoch.
pub(in crate::core) fn enrollment_message(
    vault: VaultId,
    member: &MemberRecord,
) -> Result<Vec<u8>> {
    member.validate_declarations()?;
    if member.max_format == 0 {
        return Err(Error::Corrupted(
            "Member format capability must be at least 1".into(),
        ));
    }
    let readable_content_schemes = member.readable_content_schemes.as_ref().map(|schemes| {
        crate::core::wire::generated::ContentSchemeSet {
            schemes: schemes.clone(),
        }
    });
    Ok(crate::core::wire::generated::RecoveryEnrollmentBody {
        vault_id: vault.0.to_vec(),
        device_id: crate::core::wire::index::device_to_bytes(member.device),
        key_exchange_public_key: Some(crate::core::wire::index::recipient_key_to_proto(
            &member.kx_pk,
        )),
        name: member.name.clone(),
        storage_role: crate::core::wire::index::role_to_proto(member.role),
        enrollment_key_epoch: Some(crate::core::wire::index::epoch_to_proto(
            member.enrollment_epoch,
        )),
        max_format: member.max_format,
        owner_label: member.owner_label.clone(),
        access_role: crate::core::wire::index::access_role_to_proto(member.access_role),
        readable_content_schemes,
    }
    .encode_to_vec())
}

fn recovery_proof(vault: VaultId, member: &MemberRecord, public: &Option<[u8; 32]>) -> bool {
    let Some(public) = public else {
        return false;
    };
    let Ok(proof) = SignedBytes::decode_protobuf_with_domain(
        crate::core::format::labels::RECOVERY_ENROLLMENT,
        &member.recovery_proof,
    ) else {
        return false;
    };
    let Ok(expected) = crate::core::crypto::PublicKey::new(
        crate::core::crypto::PublicKeyAlgorithm::Ed25519,
        public,
    ) else {
        return false;
    };
    if proof.signer() != &expected {
        return false;
    }
    let Ok(value) = crate::core::wire::decode_message::<
        crate::core::wire::generated::RecoveryEnrollmentBody,
    >(proof.body()) else {
        return false;
    };
    let schemes = value
        .readable_content_schemes
        .as_ref()
        .map(|set| set.schemes.clone());
    value.vault_id.as_slice() == vault.0.as_slice()
        && crate::core::wire::index::device_from_bytes(&value.device_id).ok() == Some(member.device)
        && value
            .key_exchange_public_key
            .as_ref()
            .and_then(|value| crate::core::wire::index::recipient_key_from_proto(value).ok())
            == Some(member.kx_pk)
        && value.name == member.name
        && crate::core::wire::index::role_from_proto(value.storage_role).ok() == Some(member.role)
        && value
            .enrollment_key_epoch
            .as_ref()
            .and_then(|value| crate::core::wire::index::epoch_from_proto(value).ok())
            == Some(member.enrollment_epoch)
        && value.max_format == member.max_format
        && value.owner_label == member.owner_label
        && crate::core::wire::index::access_role_from_proto(value.access_role).ok()
            == Some(member.access_role)
        && schemes == member.readable_content_schemes
        && member.validate_declarations().is_ok()
        && member.max_format >= 1
}

#[cfg(test)]
thread_local! {
    static AUTHOR_LIMIT: std::cell::Cell<usize> =
        const { std::cell::Cell::new(super::MAX_VAULT_AUTHORS) };
    static UNREVOKED_LIMIT: std::cell::Cell<usize> =
        const { std::cell::Cell::new(super::MAX_UNREVOKED_MEMBERS) };
    static LIST_LIMIT: std::cell::Cell<usize> =
        const { std::cell::Cell::new(super::MAX_LISTED_AUTHORS) };
}

/// Most unrevoked members a writer admits, `MAX_UNREVOKED_MEMBERS`.
pub(in crate::core) fn unrevoked_limit() -> usize {
    #[cfg(test)]
    return UNREVOKED_LIMIT.with(std::cell::Cell::get);
    #[cfg(not(test))]
    super::MAX_UNREVOKED_MEMBERS
}

/// Most authors a writer lets its own next list name, `MAX_LISTED_AUTHORS`.
pub(in crate::core) fn list_limit() -> usize {
    #[cfg(test)]
    return LIST_LIMIT.with(std::cell::Cell::get);
    #[cfg(not(test))]
    super::MAX_LISTED_AUTHORS
}

/// Lower the writer's unrevoked-member and list limits on this thread.
#[cfg(test)]
pub(in crate::core) fn set_writer_limits_for_test(unrevoked: usize, listed: usize) {
    UNREVOKED_LIMIT.with(|cell| cell.set(unrevoked));
    LIST_LIMIT.with(|cell| cell.set(listed));
}

/// Total key identities an opening may carry in its chain bundle.
pub(in crate::core) const MAX_EPOCH_CHAIN_KEYS: usize = 16_384;

/// Most devices a vault admits over its lifetime, `MAX_VAULT_AUTHORS`.
pub(in crate::core) fn author_limit() -> usize {
    #[cfg(test)]
    return AUTHOR_LIMIT.with(std::cell::Cell::get);
    #[cfg(not(test))]
    super::MAX_VAULT_AUTHORS
}

/// Lower the admission limit on this thread so partition tests stay small.
#[cfg(test)]
pub(in crate::core) fn set_author_limit_for_test(limit: usize) {
    AUTHOR_LIMIT.with(|cell| cell.set(limit));
}

pub(super) fn causal_order(events: &[AuthorityEvent]) -> Result<Vec<&AuthorityEvent>> {
    causal_order_from(events.iter())
}

fn causal_order_from<'a>(
    events: impl Iterator<Item = &'a AuthorityEvent> + Clone,
) -> Result<Vec<&'a AuthorityEvent>> {
    let position = |event: &AuthorityEvent| (event.device, event.seq, event.ordinal);
    let mut positions: Vec<_> = events.clone().collect();
    positions.sort_unstable_by_key(|event| position(event));
    if positions
        .windows(2)
        .any(|pair| position(pair[0]) == position(pair[1]))
    {
        return causal_order_with_repeated_positions(events);
    }

    // A sparse dependency includes every event by its author through the
    // named authority counter. Waiting for the latest ordinary position in
    // that set also covers all the earlier positions on that author's chain.
    let mut authors = BTreeMap::<DeviceId, Vec<(u64, usize)>>::new();
    for (index, event) in positions.iter().enumerate() {
        authors
            .entry(event.device)
            .or_default()
            .push((event.authority.sequence, index));
    }
    for counters in authors.values_mut() {
        counters.sort_unstable();
        let mut latest = 0;
        for (_, index) in counters {
            latest = latest.max(*index);
            *index = latest;
        }
    }

    let mut predecessors = vec![0usize; positions.len()];
    let mut successors = vec![Vec::new(); positions.len()];
    let mut ready = BinaryHeap::new();
    for (index, event) in positions.iter().enumerate() {
        let mut wait_for = |previous: usize| {
            predecessors[index] += 1;
            successors[previous].push(index);
        };
        if index > 0 && positions[index - 1].device == event.device {
            wait_for(index - 1);
        }
        for reference in &event.authority.dependencies {
            if reference.device == event.device {
                continue;
            }
            if let Some(counters) = authors.get(&reference.device) {
                let end = counters.partition_point(|(seq, _)| *seq <= reference.authority_seq);
                if end > 0 {
                    wait_for(counters[end - 1].1);
                }
            }
        }
        if predecessors[index] == 0 {
            ready.push(Reverse((event.time_ms, index)));
        }
    }

    let mut order = Vec::with_capacity(positions.len());
    while let Some(Reverse((_, index))) = ready.pop() {
        order.push(positions[index]);
        for &successor in &successors[index] {
            predecessors[successor] -= 1;
            if predecessors[successor] == 0 {
                ready.push(Reverse((positions[successor].time_ms, successor)));
            }
        }
    }
    if order.len() != positions.len() {
        return Err(Error::Corrupted("Authority dependencies cycle".into()));
    }
    Ok(order)
}

// Repeated ordinary positions have no causal order relative to one another.
// Retain the input-order tie break for exact duplicates and competing inputs.
fn causal_order_with_repeated_positions<'a>(
    events: impl Iterator<Item = &'a AuthorityEvent>,
) -> Result<Vec<&'a AuthorityEvent>> {
    let mut pending: Vec<_> = events.collect();
    let mut order = Vec::with_capacity(pending.len());
    while !pending.is_empty() {
        let ready = pending
            .iter()
            .enumerate()
            .filter(|(_, e)| !pending.iter().any(|p| p.precedes(e)))
            .min_by_key(|(_, e)| (e.time_ms, e.device, e.seq, e.ordinal))
            .map(|(index, _)| index);
        let Some(index) = ready else {
            return Err(Error::Corrupted("Authority dependencies cycle".into()));
        };
        order.push(pending.remove(index));
    }
    Ok(order)
}

struct EpochSources<'a> {
    rotations: Vec<&'a AuthorityEvent>,
    sources: BTreeMap<(DeviceId, u64), Vec<&'a AuthorityEvent>>,
}

impl<'a> EpochSources<'a> {
    fn new(anchor: &TrustAnchor, order: &[&'a AuthorityEvent]) -> Self {
        let mut sources: BTreeMap<_, Vec<_>> = order
            .iter()
            .filter(|event| matches!(event.record, IndexRecord::EpochKeys { .. }))
            .map(|event| ((event.device, event.seq), Vec::new()))
            .collect();
        if !sources.is_empty() {
            for &event in order {
                if let Some(group) = sources.get_mut(&(event.device, event.seq)) {
                    group.push(event);
                }
            }
        }
        // A rotation without a valid recovery-key self-signature has no effect.
        let rotations: Vec<_> = order
            .iter()
            .copied()
            .filter(|event| match &event.record {
                IndexRecord::EpochKeys {
                    epoch,
                    recovery_pk: Some(pk),
                    recovery_verify_pk: Some(verify),
                    recovery_rotation: Some(sig),
                    ..
                } => {
                    let Ok(sig) = crate::core::helpers::try_bytes_into::<64>(sig) else {
                        return false;
                    };
                    super::recovery_binding::verify_rotation_signature(
                        anchor, pk, verify, *epoch, &sig,
                    )
                }
                _ => false,
            })
            .collect();
        Self { rotations, sources }
    }

    fn source(&self, rotation: &EpochAuthority) -> &[&AuthorityEvent] {
        self.sources
            .get(&(rotation.device, rotation.seq))
            .map_or(&[], Vec::as_slice)
    }
}

// A self admission may use the current recovery authority, or be ratified by
// an independent accepted member. Its own epochs (and those of identities it
// introduced) cannot ratify it or change the authority used to admit it.
fn stale_recovery_admissions(
    anchor: &TrustAnchor,
    rotations: &EpochSources<'_>,
    view: &MembershipView,
    epochs: &BTreeMap<KeyEpoch, EpochAuthority>,
    candidates: &BTreeMap<DeviceId, MemberRecord>,
    rooted_only: bool,
) -> BTreeSet<DeviceId> {
    let mut invalid = BTreeSet::new();
    let mut recovery_members = candidates
        .values()
        .filter(|m| m.device == m.added_by && m.device != anchor.genesis_device)
        .peekable();
    if recovery_members.peek().is_none() {
        return invalid;
    }
    let mut ordered_epochs: Vec<_> = epochs.values().collect();
    ordered_epochs.sort_unstable_by_key(|epoch| epoch.generation);
    let mut live_epochs = BTreeSet::new();
    for epoch in ordered_epochs {
        if view.is_authorized(&epoch.device, epoch.seq)
            && match &epoch.record {
                IndexRecord::EpochKeys { parents, .. } => {
                    parents.iter().all(|id| live_epochs.contains(id))
                }
                _ => true,
            }
        {
            live_epochs.insert(epoch.epoch);
        }
    }
    let mut children = BTreeMap::<DeviceId, Vec<DeviceId>>::new();
    for member in view.members.values() {
        let parent = if member.device != member.added_by {
            Some(member.added_by)
        } else {
            epochs.get(&member.enrollment_epoch).map(|e| e.device)
        };
        if let Some(parent) = parent {
            children.entry(parent).or_default().push(member.device);
        }
    }
    for member in recovery_members {
        let mut descendants = BTreeSet::from([member.device]);
        let mut pending = vec![member.device];
        while let Some(parent) = pending.pop() {
            for &child in children.get(&parent).into_iter().flatten() {
                if descendants.insert(child) {
                    pending.push(child);
                }
            }
        }
        let independent = |e: &EpochAuthority| {
            // A later recovery grant cannot invalidate an earlier independent
            // grant through its own fake rotation. The priority comes from the
            // existing signer's authenticated grant, never a new identity's clock.
            let priority = view.management_priority(e.device);
            let subject = view.management_priority(member.device);
            let rooted = priority.is_some_and(|p| subject.is_none_or(|s| p <= s));
            !descendants.contains(&e.device)
                && (!rooted_only || rooted)
                && live_epochs.contains(&e.epoch)
                && rotations.source(e).iter().any(|event| {
                    matches!(event.record, IndexRecord::EpochKeys { epoch, .. } if epoch == e.epoch)
                        && view.management_at(event)
                })
        };
        let latest_rotation = rotations
            .rotations
            .iter()
            .filter_map(|event| match &event.record {
                IndexRecord::EpochKeys {
                    epoch,
                    recovery_pk,
                    recovery_verify_pk,
                    ..
                } => epochs.get(epoch).filter(|e| {
                    independent(e)
                        && e.has_verified_rotation
                        && e.device == event.device
                        && e.seq == event.seq
                        && e.recovery_pk == *recovery_pk
                        && e.recovery_verify_pk == *recovery_verify_pk
                }),
                _ => None,
            })
            .max_by_key(|e| e.rank());
        let verify = latest_rotation.and_then(|e| e.recovery_verify_pk);
        let proof = epochs.get(&member.enrollment_epoch).is_some_and(|e| {
            let current = e.recovery_verify_pk == verify
                || rooted_only
                    && !descendants.contains(&e.device)
                    && live_epochs.contains(&e.epoch)
                    && e.generation > latest_rotation.map_or(0, |r| r.generation);
            live_epochs.contains(&e.epoch)
                && current
                && recovery_proof(anchor.vault_id, member, &e.recovery_verify_pk)
        });
        // A historical admission survives a rotation only when the independent
        // approval is in that rotation's causal past. An old-epoch approval
        // concurrent with a newer recovery authority cannot revive a stale proof.
        let ratified = view.ratifications.get(&member.device).is_some_and(|grant| {
            view.management_at(grant)
                && view.independent_of(grant.device, member.device)
                && latest_rotation.is_none_or(|rotation| {
                    epochs.get(&grant.epoch).is_some_and(|epoch| {
                        epoch.recovery_verify_pk == rotation.recovery_verify_pk
                    }) || rotations
                        .source(rotation)
                        .iter()
                        .any(|event| grant.precedes(event))
                })
        });
        let activated = view.activations.get(&member.device).is_some_and(|grant| {
            latest_rotation.is_none_or(|rotation| {
                rotation.device == member.device
                    || rotations
                        .source(rotation)
                        .iter()
                        .any(|event| grant.precedes(event))
            })
        });
        if !proof && !ratified && !activated {
            invalid.insert(member.device);
        }
    }
    invalid
}

fn cutoff_preserves_admission(
    anchor: &TrustAnchor,
    introductions: &BTreeMap<(DeviceId, DeviceId), &AuthorityEvent>,
    view: &MembershipView,
    author: DeviceId,
    target: DeviceId,
    through: u64,
) -> bool {
    // Revoking a causal ancestor below the position that granted our own
    // authority would erase the authorization for the revocation itself.
    if target == anchor.genesis_device && through < 1 {
        return false;
    }
    let mut pending = vec![author];
    let mut visited = BTreeSet::new();
    while let Some(device) = pending.pop() {
        if !visited.insert(device) {
            continue;
        }
        let Some(member) = view.members.get(&device) else {
            return false;
        };
        if member.device != member.added_by {
            let Some(intro) = introductions.get(&(device, member.added_by)) else {
                return false;
            };
            if intro.device == target && intro.seq > through {
                return false;
            }
            pending.push(member.added_by);
        } else if device != anchor.genesis_device {
            if view.activations.contains_key(&device) {
                continue;
            }
            let Some(grant) = view.ratifications.get(&device) else {
                return false;
            };
            if grant.device == target && grant.seq > through {
                return false;
            }
            pending.push(grant.device);
            let Some(epoch) = view.epochs.get(&member.enrollment_epoch) else {
                return false;
            };
            if epoch.device == target && epoch.seq > through {
                return false;
            }
            pending.push(epoch.device);
        }
    }
    true
}

impl MembershipView {
    /// A fresh delegated admission cannot change any prior authorization.
    pub(in crate::core) fn extends_with_member(&self, prior: &Self, device: DeviceId) -> bool {
        let Some(member) = self.members.get(&device) else {
            return false;
        };
        if prior.members.contains_key(&device)
            || member.added_by == device
            || !member.recovery_proof.is_empty()
        {
            return false;
        }
        let mut unchanged = self.clone();
        unchanged.members.remove(&device);
        unchanged.admissions.remove(&device);
        unchanged == *prior
    }

    fn management_priority(&self, device: DeviceId) -> Option<(u64, DeviceId, u64)> {
        let mut current = device;
        let mut visited = BTreeSet::new();
        let mut priority = (0, device, 0);
        while visited.insert(current) {
            let member = self.members.get(&current)?;
            if member.device != member.added_by {
                current = member.added_by;
                continue;
            }
            if member.recovery_proof.is_empty() {
                return Some(priority.max((0, current, 0)));
            }
            if let Some(grant) = self.activations.get(&current) {
                return Some(priority.max((grant.time_ms, grant.device, grant.seq)));
            }
            let grant = self.ratifications.get(&current)?;
            priority = priority.max((grant.time_ms, grant.device, grant.seq));
            current = grant.device;
        }
        None
    }

    fn independent_of(&self, signer: DeviceId, target: DeviceId) -> bool {
        let mut pending = vec![signer];
        let mut visited = BTreeSet::new();
        while let Some(device) = pending.pop() {
            if device == target {
                return false;
            }
            if !visited.insert(device) {
                continue;
            }
            let Some(member) = self.members.get(&device) else {
                return false;
            };
            if member.device != member.added_by {
                pending.push(member.added_by);
            } else if !member.recovery_proof.is_empty() {
                if let Some(grant) = self.ratifications.get(&device) {
                    pending.push(grant.device);
                }
                if let Some(epoch) = self.epochs.get(&member.enrollment_epoch) {
                    pending.push(epoch.device);
                }
            }
        }
        true
    }

    pub(in crate::core) fn recovery_admissions_for_ratification(
        &self,
        vault: VaultId,
        signer: DeviceId,
    ) -> Vec<(DeviceId, SegmentRef)> {
        if !self.can_manage_devices(&signer) {
            return vec![];
        }
        self.members
            .values()
            .filter_map(|member| {
                let intro = self.admissions.get(&member.device)?;
                let IndexRecord::Member(original) = &intro.record else {
                    return None;
                };
                if member.device != member.added_by
                    || member.recovery_proof.is_empty()
                    || self.can_manage_devices(&member.device)
                    || !self.is_authorized(&member.device, u64::MAX)
                    || !self.independent_of(signer, member.device)
                    || !recovery_proof(vault, original, &self.recovery_verify_pk)
                {
                    return None;
                }
                Some((
                    member.device,
                    SegmentRef {
                        device: intro.device,
                        seq: intro.seq,
                        hash: intro.hash,
                    },
                ))
            })
            .collect()
    }

    pub(in crate::core) fn can_manage_devices(&self, device: &DeviceId) -> bool {
        self.is_admin(device) && self.can_rotate_epoch(device)
    }

    pub(in crate::core) fn can_rotate_epoch(&self, device: &DeviceId) -> bool {
        self.can_write_at(device, u64::MAX) && self.management_priority(*device).is_some()
    }

    fn is_admin(&self, device: &DeviceId) -> bool {
        self.members
            .get(device)
            .is_some_and(|member| member.access_role == AccessRole::Admin)
    }

    pub(in crate::core) fn is_read_only(&self, device: &DeviceId) -> bool {
        self.members
            .get(device)
            .is_some_and(|member| member.access_role == AccessRole::ReadOnly)
    }

    pub(in crate::core) fn can_write_at(&self, device: &DeviceId, seq: u64) -> bool {
        self.is_authorized(device, seq) && !self.is_read_only(device)
    }

    pub(in crate::core) fn admin_at_source(
        &self,
        source: &super::causal_source::CausalSource<'_>,
        ordinal: u32,
    ) -> bool {
        if !self.is_admin(&source.device) {
            return false;
        }
        let before_source = |device, seq, prior_ordinal| {
            if device == source.device {
                (seq, prior_ordinal) < (source.seq, ordinal)
            } else {
                source
                    .frontier
                    .iter()
                    .any(|tip| tip.device == device && tip.seq >= seq)
            }
        };
        self.authority_lineage_from(
            source.device,
            source.seq,
            |prior| before_source(prior.device, prior.seq, prior.ordinal),
            |cursor| {
                // Cached decryption keys can outlive their opening authority.
                let epoch = cursor.map_or(source.epoch, |event| event.epoch);
                self.epochs.get(&epoch).is_some_and(|opened| {
                    self.is_authorized(&opened.device, opened.seq)
                        && (Some(epoch) == self.genesis_epoch
                            || match cursor {
                                Some(event) => opened.precedes_authority_event(event),
                                None => before_source(opened.device, opened.seq, opened.ordinal),
                            })
                })
            },
        )
    }

    pub(in crate::core) fn activation_for(&self, device: &DeviceId) -> Option<&AuthorityEvent> {
        self.activations.get(device)
    }

    fn valid_epoch_parents(&self, parents: &[KeyEpoch]) -> bool {
        let unique: BTreeSet<_> = parents.iter().copied().collect();
        if unique.len() != parents.len()
            || parents.is_empty()
            || !parents
                .iter()
                .all(|parent| self.epochs.contains_key(parent))
        {
            return false;
        }
        if parents.len() == 1 {
            return true;
        }
        let mut visited = BTreeSet::new();
        let mut pending = parents.to_vec();
        while let Some(id) = pending.pop() {
            if !visited.insert(id) {
                continue;
            }
            if let IndexRecord::EpochKeys { parents, .. } = &self.epochs[&id].record {
                if parents.iter().any(|parent| unique.contains(parent)) {
                    return false;
                }
                pending.extend(parents.iter().copied());
            }
        }
        true
    }

    fn valid_epoch_history_length(bytes: &[u8], parents: usize) -> bool {
        crate::core::wire::decode_message::<crate::core::wire::generated::AeadCiphertext>(bytes)
            .is_ok_and(|frame| {
                parents
                    .checked_mul(74)
                    .and_then(|size| size.checked_add(16))
                    == Some(frame.ciphertext.len())
            })
    }

    fn valid_epoch_history(
        genesis_epoch: Option<KeyEpoch>,
        epoch: KeyEpoch,
        parents: &[KeyEpoch],
        historical: &[KeyEpoch],
        ciphertext: &[u8],
    ) -> bool {
        let count = parents.len() + historical.len();
        if count > MAX_EPOCH_CHAIN_KEYS || !historical.windows(2).all(|pair| pair[0] < pair[1]) {
            return false;
        }
        let parents: BTreeSet<_> = parents.iter().copied().collect();
        historical
            .iter()
            .all(|id| Some(*id) != genesis_epoch && *id != epoch && !parents.contains(id))
            && Self::valid_epoch_history_length(ciphertext, count)
    }

    /// Whether an authenticated `EpochKeys` opening or supplemental `EpochWrap`
    /// is accepted under this membership view.
    pub(in crate::core) fn accepts_epoch_keys(&self, event: &AuthorityEvent) -> bool {
        match &event.record {
            IndexRecord::EpochKeys { epoch, .. } => {
                self.epochs.get(epoch).is_some_and(|authority| {
                    authority.device == event.device
                        && authority.seq == event.seq
                        && authority.ordinal == event.ordinal
                })
            }
            IndexRecord::EpochWrap { epoch, wraps } => {
                self.management_at(event)
                    && self.epochs.get(epoch).is_some_and(|authority| {
                        (Some(*epoch) == self.genesis_epoch
                            || authority.precedes_authority_event(event))
                            && !wraps
                                .iter()
                                .any(|(device, _)| authority.excluded.contains(device))
                    })
            }
            _ => false,
        }
    }

    pub(in crate::core) fn management_at(&self, event: &AuthorityEvent) -> bool {
        self.is_admin(&event.device) && self.authority_lineage_at(event)
    }

    fn rotation_at(&self, event: &AuthorityEvent) -> bool {
        self.can_write_at(&event.device, event.seq) && self.authority_lineage_at(event)
    }

    fn epoch_authorized(&self, event: &AuthorityEvent, order: &[&AuthorityEvent]) -> bool {
        if self.management_at(event) {
            return true;
        }
        let IndexRecord::EpochKeys {
            parents,
            recovery_pk,
            recovery_verify_pk,
            recovery_rotation,
            ..
        } = &event.record
        else {
            return false;
        };
        let retains_recovery = parents.iter().any(|parent| {
            self.epochs.get(parent).is_some_and(|authority| {
                authority.recovery_pk == *recovery_pk
                    && authority.recovery_verify_pk == *recovery_verify_pk
            })
        });
        self.rotation_at(event)
            && retains_recovery
            && recovery_rotation.is_none()
            && !order.iter().any(|other| {
                other.device == event.device
                    && other.seq == event.seq
                    && matches!(other.record, IndexRecord::Revoke { .. })
            })
    }

    fn epoch_candidate(
        &self,
        anchor: &TrustAnchor,
        event: &AuthorityEvent,
        order: &[&AuthorityEvent],
    ) -> Option<EpochAuthority> {
        let IndexRecord::EpochKeys {
            epoch,
            parents,
            historical_key_epochs,
            recovery_pk,
            recovery_verify_pk,
            recovery_rotation,
            wraps,
            prev_key_under_new,
            ..
        } = &event.record
        else {
            return None;
        };
        // A segment may open at most one EpochKeys.
        let openings_in_segment = order
            .iter()
            .filter(|other| {
                other.device == event.device
                    && other.seq == event.seq
                    && matches!(other.record, IndexRecord::EpochKeys { .. })
            })
            .count();
        if openings_in_segment != 1
            || Some(*epoch) == self.genesis_epoch
            || !self.epoch_authorized(event, order)
            || !Self::valid_epoch_history(
                self.genesis_epoch,
                *epoch,
                parents,
                historical_key_epochs,
                prev_key_under_new,
            )
            || !self.valid_epoch_parents(parents)
        {
            return None;
        }
        let generation = parents
            .iter()
            .map(|parent| self.epochs[parent].generation)
            .max()
            .and_then(|value| value.checked_add(1))?;
        let base_excluded: BTreeSet<DeviceId> = parents
            .iter()
            .flat_map(|parent| self.epochs[parent].excluded.iter().copied())
            .collect();
        if wraps
            .iter()
            .any(|(device, _)| base_excluded.contains(device))
        {
            return None;
        }
        let retains_recovery = parents.iter().any(|parent| {
            let authority = &self.epochs[parent];
            authority.recovery_pk == *recovery_pk
                && authority.recovery_verify_pk == *recovery_verify_pk
        });
        let has_verified_rotation = match (recovery_pk, recovery_verify_pk, recovery_rotation) {
            (Some(pk), Some(verify), Some(sig)) => {
                self.management_at(event)
                    && crate::core::helpers::try_bytes_into::<64>(sig).is_ok_and(|sig| {
                        super::recovery_binding::verify_rotation_signature(
                            anchor, pk, verify, *epoch, &sig,
                        )
                    })
            }
            _ => false,
        };
        if !retains_recovery && !has_verified_rotation {
            return None;
        }
        Some(EpochAuthority {
            epoch: *epoch,
            generation,
            device: event.device,
            seq: event.seq,
            ordinal: event.ordinal,
            time_ms: event.time_ms,
            excluded: base_excluded,
            recovery_pk: *recovery_pk,
            recovery_verify_pk: *recovery_verify_pk,
            has_verified_rotation,
            record: event.record.clone(),
        })
    }

    fn authority_lineage_at(&self, event: &AuthorityEvent) -> bool {
        self.authority_lineage_from(
            event.device,
            event.seq,
            |prior| prior.precedes(event),
            |_| true,
        )
    }

    fn authority_lineage_from(
        &self,
        mut current: DeviceId,
        mut seq: u64,
        before_source: impl Fn(&AuthorityEvent) -> bool,
        source_epoch_valid: impl Fn(Option<&AuthorityEvent>) -> bool,
    ) -> bool {
        let mut cursor = None;
        let mut visited = BTreeSet::new();
        while visited.insert(current) {
            if !self.is_authorized(&current, seq) || !source_epoch_valid(cursor) {
                return false;
            }
            let precedes = |prior: &AuthorityEvent| match cursor {
                Some(cursor) => prior.precedes(cursor),
                None => before_source(prior),
            };
            let Some(member) = self.members.get(&current) else {
                return false;
            };
            if member.device != member.added_by {
                let Some(intro) = self.admissions.get(&current) else {
                    return false;
                };
                if !precedes(intro) {
                    return false;
                }
                current = member.added_by;
                seq = intro.seq;
                cursor = Some(intro);
                continue;
            }
            if member.recovery_proof.is_empty() {
                return self.admissions.get(&current).is_some_and(precedes);
            }
            if let Some(grant) = self.activations.get(&current) {
                if precedes(grant) {
                    return true;
                }
            }
            let Some(grant) = self.ratifications.get(&current) else {
                return false;
            };
            if !precedes(grant) {
                return false;
            }
            current = grant.device;
            seq = grant.seq;
            cursor = Some(grant);
        }
        false
    }
    pub(in crate::core) fn rebuild(
        anchor: &TrustAnchor,
        events: &[AuthorityEvent],
    ) -> Result<Self> {
        Self::rebuild_ignoring(anchor, events, &BTreeSet::new())
    }

    pub(super) fn rebuild_ignoring(
        anchor: &TrustAnchor,
        events: &[AuthorityEvent],
        ignored: &BTreeSet<(DeviceId, u64)>,
    ) -> Result<Self> {
        Self::rebuild_effects(anchor, events, ignored, true)
    }

    pub(super) fn rebuild_effects(
        anchor: &TrustAnchor,
        events: &[AuthorityEvent],
        ignored: &BTreeSet<(DeviceId, u64)>,
        include_dormancy: bool,
    ) -> Result<Self> {
        Self::validate_authority_events(events.iter())?;
        Self::rebuild_validated_effects(anchor, events, ignored, include_dormancy)
    }

    fn validate_authority_events<'a>(
        events: impl IntoIterator<Item = &'a AuthorityEvent>,
    ) -> Result<()> {
        for event in events {
            super::validate_record_body(&event.record_body, &event.record, event.device)?;
            event.authority.validate(event.device, event.seq, true)?;
        }
        Ok(())
    }

    fn rebuild_validated_effects(
        anchor: &TrustAnchor,
        events: &[AuthorityEvent],
        ignored: &BTreeSet<(DeviceId, u64)>,
        include_dormancy: bool,
    ) -> Result<Self> {
        Self::rebuild_effects_in_order(
            anchor,
            events.iter(),
            ignored,
            include_dormancy,
            None,
            None,
            None,
        )
    }

    fn rebuild_effects_in_order<'a>(
        anchor: &TrustAnchor,
        events: impl ExactSizeIterator<Item = &'a AuthorityEvent> + Clone,
        ignored: &BTreeSet<(DeviceId, u64)>,
        include_dormancy: bool,
        order: Option<&[&'a AuthorityEvent]>,
        frozen_claims: Option<&FrozenClaims<'_>>,
        prepared: Option<&PreparedAuthority<'_>>,
    ) -> Result<Self> {
        let order = match order {
            Some(order) => order.to_vec(),
            None => causal_order_from(events.clone())?,
        };
        let claims = if events
            .clone()
            .any(|event| matches!(event.record, IndexRecord::RecoveryClaim { .. }))
        {
            Self::prepare_claims(anchor, events.clone(), &order, ignored, frozen_claims)?
        } else {
            BTreeMap::new()
        };
        Self::rebuild_ordered_with_claims(
            anchor,
            events,
            claims,
            ignored,
            include_dormancy,
            order,
            prepared,
        )
    }

    pub(super) fn rebuild_validated_with_claims(
        anchor: &TrustAnchor,
        events: &[AuthorityEvent],
        claims: BTreeMap<SegmentRef, ClaimAuthority>,
        ignored: &BTreeSet<(DeviceId, u64)>,
        include_dormancy: bool,
    ) -> Result<Self> {
        let order = causal_order(events)?;
        Self::rebuild_ordered_with_claims(
            anchor,
            events.iter(),
            claims,
            ignored,
            include_dormancy,
            order,
            None,
        )
    }

    fn prepare_ordered_authority(
        anchor: &TrustAnchor,
        claims: BTreeMap<SegmentRef, ClaimAuthority>,
        ignored: &BTreeSet<(DeviceId, u64)>,
        order: &[&AuthorityEvent],
    ) -> Result<Self> {
        let genesis = order
            .iter()
            .find(|e| {
                e.device == anchor.genesis_device
                    && e.seq == 1
                    && e.ordinal == 0
                    && e.hash == anchor.genesis_hash
                    && matches!(e.record, IndexRecord::Genesis)
            })
            .ok_or_else(|| Error::Corrupted("Missing anchored vault genesis".into()))?;
        let genesis_epoch = genesis.epoch;
        // Genesis never configures recovery; a signed EpochKeys.recovery_rotation does.
        let mut view = Self {
            ignored_sources: ignored.clone(),
            genesis_epoch: Some(genesis_epoch),
            claims,
            ..Self::default()
        };
        let initial = EpochAuthority {
            epoch: genesis_epoch,
            generation: 0,
            device: anchor.genesis_device,
            seq: 1,
            ordinal: genesis.ordinal,
            time_ms: genesis.time_ms,
            excluded: BTreeSet::new(),
            recovery_pk: None,
            recovery_verify_pk: None,
            has_verified_rotation: false,
            record: genesis.record.clone(),
        };
        view.epochs.insert(genesis_epoch, initial);
        view.extend_ordered_authority(anchor, order, order);
        Ok(view)
    }

    fn selects_activation(
        claims: &BTreeMap<SegmentRef, ClaimAuthority>,
        claim: &SegmentRef,
        event: &AuthorityEvent,
    ) -> bool {
        claims
            .get(claim)
            .is_some_and(|state| !state.objected && state.activation.as_ref() == Some(event))
    }

    fn extend_ordered_authority(
        &mut self,
        anchor: &TrustAnchor,
        order: &[&AuthorityEvent],
        suffix: &[&AuthorityEvent],
    ) {
        // Establish candidates using causal introductions and epoch-specific recovery proofs.
        let mut recovery_introductions = None;
        for event in suffix {
            match &event.record {
                IndexRecord::Member(member) if member.added_by == event.device => {
                    let is_genesis = event.device == anchor.genesis_device
                        && event.seq == 1
                        && event.hash == anchor.genesis_hash
                        && member.device == event.device
                        && Some(member.enrollment_epoch) == self.genesis_epoch;
                    if !self.valid_admission_bundle(event, member) {
                        continue;
                    }
                    let recovery = member.device == event.device
                        && self.epochs.get(&member.enrollment_epoch).is_some_and(|e| {
                            recovery_proof(anchor.vault_id, member, &e.recovery_verify_pk)
                        });
                    let room = self.members.len() < author_limit()
                        || self.members.contains_key(&member.device);
                    if room
                        && (is_genesis
                            || self.management_at(event) && member.device != event.device
                            || recovery)
                    {
                        self.members
                            .entry(member.device)
                            .or_insert_with(|| member.clone());
                        self.admissions
                            .entry(member.device)
                            .or_insert_with(|| (*event).clone());
                    }
                }
                IndexRecord::RecoveryClaimActivation { claim } => {
                    if Self::selects_activation(&self.claims, claim, event)
                        && self.is_authorized(&event.device, event.seq)
                    {
                        self.activations
                            .entry(event.device)
                            .or_insert_with(|| (*event).clone());
                    }
                }
                IndexRecord::RecoveryRatification { introduction }
                    if introduction.device != event.device
                        && self.management_at(event)
                        && self.independent_of(event.device, introduction.device) =>
                {
                    let device = &introduction.device;
                    let member = self.members.get(device);
                    let introductions = recovery_introductions.get_or_insert_with(|| {
                        let mut by_reference = BTreeMap::new();
                        for &original in order {
                            if matches!(&original.record, IndexRecord::Member(member)
                                if member.device == original.device && member.added_by == original.device)
                            {
                                by_reference.entry(original.reference()).or_insert(original);
                            }
                        }
                        by_reference
                    });
                    if introductions
                        .get(introduction)
                        .is_some_and(|intro| intro.precedes(event))
                        && member.is_some_and(|m| {
                            self.epochs.get(&event.epoch).is_some_and(|e| {
                                recovery_proof(anchor.vault_id, m, &e.recovery_verify_pk)
                            })
                        })
                    {
                        self.ratifications
                            .entry(*device)
                            .or_insert_with(|| (*event).clone());
                    }
                }
                IndexRecord::EpochKeys { .. } => {
                    if let Some(epoch) = self.epoch_candidate(anchor, event, order) {
                        self.epochs.entry(epoch.epoch).or_insert(epoch);
                    }
                }
                _ => {}
            }
        }
    }

    fn resolve_revocations(
        &mut self,
        anchor: &TrustAnchor,
        introductions: &BTreeMap<(DeviceId, DeviceId), &AuthorityEvent>,
        candidate_epochs: &BTreeMap<KeyEpoch, EpochAuthority>,
        revocations: &[&AuthorityEvent],
    ) -> BTreeMap<(DeviceId, u64), BTreeSet<DeviceId>> {
        self.accepted_through.clear();
        self.revokers.clear();
        let mut winners: Vec<&AuthorityEvent> = Vec::new();
        let mut effective_by_segment: BTreeMap<(DeviceId, u64), BTreeSet<DeviceId>> =
            BTreeMap::new();
        let segment_epochs: BTreeMap<(DeviceId, u64), &EpochAuthority> = candidate_epochs
            .values()
            .filter(|e| matches!(e.record, IndexRecord::EpochKeys { .. }))
            .map(|e| ((e.device, e.seq), e))
            .collect();
        for &event in revocations {
            let IndexRecord::Revoke { device } = &event.record else {
                continue;
            };
            let observed_target = event.deps.iter().find(|dep| dep.device == *device).copied();
            let accepted_through_seq = observed_target.map_or(0, |p| p.seq);
            let has_compatible_epoch =
                segment_epochs
                    .get(&(event.device, event.seq))
                    .is_some_and(|e| match &e.record {
                        IndexRecord::EpochKeys { wraps, .. } => {
                            !wraps.iter().any(|(d, _)| d == device)
                        }
                        _ => false,
                    });
            if *device == event.device
                || !self.management_at(event)
                || !self.members.contains_key(device)
                || !cutoff_preserves_admission(
                    anchor,
                    introductions,
                    self,
                    event.device,
                    *device,
                    accepted_through_seq,
                )
                || !has_compatible_epoch
            {
                continue;
            }
            if winners
                .iter()
                .any(|winner| winner.device == *device && winner.seq > accepted_through_seq)
            {
                continue;
            }
            self.accepted_through
                .entry(*device)
                .and_modify(|seq| *seq = (*seq).min(accepted_through_seq))
                .or_insert(accepted_through_seq);
            self.revokers
                .entry(*device)
                .or_default()
                .insert(event.device);
            effective_by_segment
                .entry((event.device, event.seq))
                .or_default()
                .insert(*device);
            winners.push(event);
        }
        effective_by_segment
    }

    fn rebuild_ordered_with_claims<'a>(
        anchor: &TrustAnchor,
        events: impl ExactSizeIterator<Item = &'a AuthorityEvent> + Clone,
        claims: BTreeMap<SegmentRef, ClaimAuthority>,
        ignored: &BTreeSet<(DeviceId, u64)>,
        include_dormancy: bool,
        mut order: Vec<&AuthorityEvent>,
        prepared: Option<&PreparedAuthority<'_>>,
    ) -> Result<Self> {
        order.retain(|e| !ignored.contains(&(e.device, e.seq)));
        let mut view = match prepared
            .map(|prepared| prepared.extend_if_unchanged(anchor, &order, &claims, ignored))
            .transpose()?
            .flatten()
        {
            Some(view) => view,
            None => Self::prepare_ordered_authority(anchor, claims, ignored, &order)?,
        };
        // Resolve all membership-dependent authority together. A late cutoff may
        // remove an introduction and every revocation published by its descendants.
        let candidate_members = view.members.clone();
        let candidate_epochs = view.epochs.clone();
        let candidate_ratifications = view.ratifications.clone();
        let candidate_activations = view.activations.clone();
        let revocations = order
            .iter()
            .copied()
            .filter(|event| matches!(event.record, IndexRecord::Revoke { .. }))
            .collect::<Vec<_>>();
        let mut introductions = BTreeMap::new();
        if !revocations.is_empty() {
            for &event in &order {
                if let IndexRecord::Member(member) = &event.record {
                    // The cutoff rule uses the first original introduction in
                    // canonical order, including an ineffectual original.
                    introductions
                        .entry((member.device, member.added_by))
                        .or_insert(event);
                }
            }
        }
        let epoch_sources = EpochSources::new(anchor, &order);
        let candidate_introductions: Vec<_> = order
            .iter()
            .copied()
            .filter_map(|event| {
                let IndexRecord::Member(member) = &event.record else {
                    return None;
                };
                if member.added_by != event.device
                    || !candidate_members.contains_key(&member.device)
                {
                    return None;
                }
                // Neither the anchored genesis nor the candidate epoch keys change
                // while the cutoff and membership decisions converge.
                let self_enrollment = member.device == event.device;
                let genesis = self_enrollment
                    && event.device == anchor.genesis_device
                    && event.seq == 1
                    && event.hash == anchor.genesis_hash
                    && Some(member.enrollment_epoch) == view.genesis_epoch;
                if !view.valid_admission_bundle(event, member) {
                    return None;
                }
                let recovery = self_enrollment
                    && candidate_epochs
                        .get(&member.enrollment_epoch)
                        .is_some_and(|e| {
                            recovery_proof(anchor.vault_id, member, &e.recovery_verify_pk)
                        });
                Some((event, member.device, genesis || recovery))
            })
            .collect();
        let initial_cutoffs = view.accepted_through.clone();
        // One closure pass from the candidate view without `excluded`. It
        // returns `None` at a fixed point, or else every device that is a
        // member in some states of the loop it entered and not in others.
        let close = |view: &mut Self,
                     excluded: &BTreeSet<DeviceId>|
         -> Option<BTreeSet<DeviceId>> {
            // Every pass starts from the same candidate view, so the result
            // does not depend on where a reader noticed the loop.
            view.members = candidate_members
                .iter()
                .filter(|(device, _)| !excluded.contains(*device))
                .map(|(device, member)| (*device, member.clone()))
                .collect();
            view.accepted_through = initial_cutoffs.clone();
            let mut stale = excluded.clone();
            // The transition is deterministic, but admissions can leave and
            // return. Detect a repeated state with one snapshot at a time
            // (Brent's algorithm) and collect the members of that loop's states.
            let mut checkpoint = None;
            let (mut interval, mut steps) = (1usize, 0usize);
            // Devices that are a member in every state of the loop so far, and
            // in at least one.
            let (mut always, mut sometimes) = (BTreeSet::new(), BTreeSet::new());
            loop {
                let previous_members: BTreeSet<_> = view.members.keys().copied().collect();
                let previous_cutoffs = view.accepted_through.clone();
                if checkpoint
                    .as_ref()
                    .is_some_and(|(members, cutoffs, expired)| {
                        *members == previous_members
                            && *cutoffs == previous_cutoffs
                            && *expired == stale
                    })
                {
                    return Some(sometimes.difference(&always).copied().collect());
                }
                if checkpoint.is_none() || steps == interval {
                    checkpoint = Some((
                        previous_members.clone(),
                        previous_cutoffs.clone(),
                        stale.clone(),
                    ));
                    always = previous_members.clone();
                    sometimes = previous_members.clone();
                    interval = interval.saturating_mul(2);
                    steps = 0;
                } else {
                    always.retain(|device| previous_members.contains(device));
                    sometimes.extend(previous_members.iter().copied());
                }
                steps += 1;
                // Recompute grants as well as revocations. An invalid descendant's
                // transient cutoff must not permanently erase an independent grant.
                view.activations = candidate_activations
                    .iter()
                    .filter(|(device, grant)| {
                        view.members.contains_key(device) && view.is_authorized(device, grant.seq)
                    })
                    .map(|(device, grant)| (*device, grant.clone()))
                    .collect();
                view.ratifications = candidate_ratifications.clone();
                loop {
                    let invalid: Vec<_> = view
                        .ratifications
                        .iter()
                        .filter_map(|(target, grant)| {
                            (!candidate_members.contains_key(target)
                                || !view.management_at(grant)
                                || !view.independent_of(grant.device, *target))
                            .then_some(*target)
                        })
                        .collect();
                    if invalid.is_empty() {
                        break;
                    }
                    for target in invalid {
                        view.ratifications.remove(&target);
                    }
                }
                view.resolve_revocations(anchor, &introductions, &candidate_epochs, &revocations);
                // Rebuild introductions from genesis rather than leaving stale effects.
                let mut members = BTreeMap::new();
                for &(event, device, self_enrollment_approved) in &candidate_introductions {
                    if stale.contains(&device)
                        || view
                            .accepted_through
                            .get(&event.device)
                            .is_some_and(|s| event.seq > *s)
                    {
                        continue;
                    }
                    // Admissions count in this canonical order on every device, so
                    // partitions that each filled the vault keep the same first
                    // admissions after they merge and void the rest alike. An
                    // admission inside an admitted anchor's cut is never displaced:
                    // `rebuild_finalized` ignores any source group outside the cut
                    // whose effects would remove a member of the anchored view.
                    let room = members.len() < author_limit() || members.contains_key(&device);
                    if room
                        && (self_enrollment_approved
                            || device != event.device
                                && members.contains_key(&event.device)
                                && view.management_at(event))
                    {
                        if let Some(original) = candidate_members.get(&device) {
                            members.entry(device).or_insert_with(|| original.clone());
                        }
                    }
                }
                view.members = members;
                if previous_members != view.members.keys().copied().collect()
                    || previous_cutoffs != view.accepted_through
                {
                    continue;
                }
                // Check proofs against a closed set of canonical winners. A proof
                // provisionally excluded in a previous round must be reconsidered
                // if removing an ineligible publisher changes the cutoffs.
                let mut expired = excluded.clone();
                for rooted_only in [true, false] {
                    expired.extend(stale_recovery_admissions(
                        anchor,
                        &epoch_sources,
                        &view,
                        &candidate_epochs,
                        &candidate_members,
                        rooted_only,
                    ));
                }
                if expired == stale {
                    return None;
                }
                stale = expired;
                view.members.retain(|device, _| !stale.contains(device));
            }
        };
        if close(&mut view, &BTreeSet::new()).is_some() {
            // The closure over every candidate loops. Decide the admitted
            // devices one at a time in canonical authority order, so that each
            // is judged against the loops settled before it.
            let mut admitted = Vec::new();
            let mut listed = BTreeSet::new();
            for &(_, device, _) in &candidate_introductions {
                if device != anchor.genesis_device && listed.insert(device) {
                    admitted.push(device);
                }
            }
            let mut voided = BTreeSet::new();
            for added in 1..=admitted.len() {
                loop {
                    let excluded: BTreeSet<DeviceId> =
                        voided.iter().chain(&admitted[added..]).copied().collect();
                    let Some(lap) = close(&mut view, &excluded) else {
                        break;
                    };
                    // The latest added device that the loop admits and removes
                    // is void, or else the latest added device. Every round
                    // voids one, and the genesis device alone cannot loop.
                    let live = || {
                        admitted[..added]
                            .iter()
                            .rev()
                            .filter(|device| !voided.contains(*device))
                    };
                    let Some(latest) = live()
                        .find(|device| lap.contains(*device))
                        .or_else(|| live().next())
                    else {
                        return Err(Error::Corrupted("Core authority closure cycles".into()));
                    };
                    voided.insert(*latest);
                }
            }
            if admitted.is_empty() {
                return Err(Error::Corrupted("Core authority closure cycles".into()));
            }
        }
        let members = &view.members;
        let cutoffs = &view.accepted_through;
        view.ratifications.retain(|target, grant| {
            members.contains_key(target)
                && members.contains_key(&grant.device)
                && cutoffs
                    .get(&grant.device)
                    .is_none_or(|through| grant.seq <= *through)
        });
        let authorized: BTreeSet<_> = view.members.keys().copied().collect();
        view.epochs.retain(|_, e| {
            authorized.contains(&e.device)
                && view
                    .accepted_through
                    .get(&e.device)
                    .is_none_or(|s| e.seq <= *s)
        });
        let invalid_epochs: BTreeSet<_> = view
            .epochs
            .values()
            .filter(|epoch| {
                let source = epoch_sources.source(epoch);
                Some(epoch.epoch) != view.genesis_epoch
                    && !source.iter().any(|event| {
                        matches!(event.record, IndexRecord::EpochKeys { epoch: id, .. } if id == epoch.epoch)
                            && view.epoch_authorized(event, source)
                    })
            })
            .map(|epoch| epoch.epoch)
            .collect();
        view.epochs.retain(|id, _| !invalid_epochs.contains(id));
        // Invalid branches cannot become parents of valid branches.
        loop {
            let known: BTreeSet<_> = view.epochs.keys().copied().collect();
            let before = view.epochs.len();
            view.epochs.retain(|_, e| match &e.record {
                IndexRecord::EpochKeys { parents, .. } => parents.iter().all(|p| known.contains(p)),
                _ => true,
            });
            if before == view.epochs.len() {
                break;
            }
        }
        // Derive each epoch's exclusion set from its parents and effective
        // same-segment revocations, rejecting any epoch that wraps an excluded device.
        let effective_segment_revocations =
            view.resolve_revocations(anchor, &introductions, &view.epochs.clone(), &revocations);
        let mut epoch_order: Vec<KeyEpoch> = view.epochs.keys().copied().collect();
        epoch_order.sort_by_key(|id| view.epochs[id].generation);
        let mut valid_epochs = BTreeSet::new();
        for id in epoch_order {
            let Some(epoch) = view.epochs.get(&id).cloned() else {
                continue;
            };
            if Some(id) == view.genesis_epoch {
                valid_epochs.insert(id);
                continue;
            }
            let IndexRecord::EpochKeys { parents, wraps, .. } = &epoch.record else {
                continue;
            };
            if !parents.iter().all(|p| valid_epochs.contains(p)) {
                view.epochs.remove(&id);
                continue;
            }
            let mut excluded = BTreeSet::new();
            for parent in parents {
                excluded.extend(view.epochs[parent].excluded.iter().copied());
            }
            if let Some(revoked) = effective_segment_revocations.get(&(epoch.device, epoch.seq)) {
                excluded.extend(revoked.iter().copied());
            }
            if wraps.iter().any(|(device, _)| excluded.contains(device)) {
                view.epochs.remove(&id);
                continue;
            }
            if let Some(epoch_event) = epoch_sources.source(&epoch).iter().copied().find(|event| {
                matches!(event.record, IndexRecord::EpochKeys { epoch: eid, .. } if eid == id)
            }) && !view.management_at(epoch_event)
            {
                let wrapped: BTreeSet<_> = wraps.iter().map(|(device, _)| *device).collect();
                let missing_member = view.members.keys().any(|member| {
                    !excluded.contains(member)
                        && !view.accepted_through.contains_key(member)
                        && !wrapped.contains(member)
                        && (*member == anchor.genesis_device
                            || view
                                .admissions
                                .get(member)
                                .is_some_and(|adm| adm.precedes(epoch_event)))
                });
                if missing_member {
                    view.epochs.remove(&id);
                    continue;
                }
            }
            if let Some(entry) = view.epochs.get_mut(&id) {
                entry.excluded = excluded;
            }
            valid_epochs.insert(id);
        }
        let selected_rotation = epoch_sources
            .rotations
            .iter()
            .filter(|e| view.management_at(e))
            .filter_map(|e| match &e.record {
                IndexRecord::EpochKeys {
                    recovery_pk,
                    recovery_verify_pk,
                    epoch,
                    ..
                } => view
                    .epochs
                    .get(epoch)
                    .filter(|a| {
                        a.has_verified_rotation
                            && a.device == e.device
                            && a.seq == e.seq
                            && a.recovery_pk == *recovery_pk
                            && a.recovery_verify_pk == *recovery_verify_pk
                    })
                    .map(|a| (a.rank(), *recovery_pk, *recovery_verify_pk)),
                _ => None,
            })
            .max_by_key(|(rank, _, _)| *rank);
        if let Some((_, public, verify)) = selected_rotation {
            view.recovery_pk = public;
            view.recovery_verify_pk = verify
        }
        view.apply_vault_policy(order.iter().copied());
        view.apply_retention_policy(order.iter().copied());
        if include_dormancy {
            view.apply_dormancy(anchor, events, &order, ignored)?;
        }
        // Opening from original Member records must preserve accepted role/name
        // changes. Late revocations filter these effects using the same cutoffs,
        // and a change before the target's admission cannot apply retroactively.
        for event in order {
            view.apply_member_update(event);
        }
        Ok(view)
    }

    fn apply_vault_policy<'a>(&mut self, events: impl Iterator<Item = &'a AuthorityEvent>) {
        // Resolve only authorized causal maxima. Hash the original body so all
        // readers agree even when authenticated unknown fields are present.
        let policies: Vec<_> = events
            .filter(|event| {
                matches!(event.record, IndexRecord::VaultPolicy(_))
                    && !self.ignored_sources.contains(&(event.device, event.seq))
                    && self.management_at(event)
            })
            .collect();
        if let Some(winner) = policies
            .iter()
            .copied()
            .filter(|event| !policies.iter().any(|later| event.precedes(later)))
            .max_by_key(|event| {
                (
                    event.time_ms,
                    *blake3::hash(event.record_body.body()).as_bytes(),
                )
            })
        {
            let IndexRecord::VaultPolicy(policy) = &winner.record else {
                unreachable!()
            };
            self.vault_policy = policy.clone();
            self.vault_policy_unknown_fields =
                crate::core::wire::records::extract_policy_unknown_fields(
                    winner.record_body.body(),
                    5,
                );
        }
    }

    fn apply_retention_policy<'a>(&mut self, events: impl Iterator<Item = &'a AuthorityEvent>) {
        // Same causal-maxima winner rule as VaultPolicy.
        let policies: Vec<_> = events
            .filter(|event| {
                matches!(event.record, IndexRecord::RetentionPolicy(_))
                    && !self.ignored_sources.contains(&(event.device, event.seq))
                    && self.management_at(event)
            })
            .collect();
        if let Some(winner) = policies
            .iter()
            .copied()
            .filter(|event| !policies.iter().any(|later| event.precedes(later)))
            .max_by_key(|event| {
                (
                    event.time_ms,
                    *blake3::hash(event.record_body.body()).as_bytes(),
                )
            })
        {
            let IndexRecord::RetentionPolicy(policy) = &winner.record else {
                unreachable!()
            };
            self.retention_policy = policy.clone();
            self.retention_policy_unknown_fields =
                crate::core::wire::records::extract_policy_unknown_fields(
                    winner.record_body.body(),
                    6,
                );
        }
    }

    fn apply_member_update(&mut self, event: &AuthorityEvent) {
        let IndexRecord::MemberUpdate {
            name,
            role,
            max_format,
            readable_content_schemes,
        } = &event.record
        else {
            return;
        };
        let device = &event.device;
        if self.is_authorized(device, event.seq)
            && self
                .admissions
                .get(device)
                .is_some_and(|intro| intro.precedes(event))
        {
            self.update(
                device,
                name.as_deref(),
                *role,
                *max_format,
                readable_content_schemes.as_deref(),
            );
        }
    }

    /// Whether an identity has an accepted member record, including revoked history.
    pub fn is_member(&self, device: &DeviceId) -> bool {
        self.members.contains_key(device)
    }
    /// Whether the author has a membership position within its accepted cutoff.
    pub fn is_authorized(&self, device: &DeviceId, seq: u64) -> bool {
        self.is_member(device)
            && !self.ignored_sources.contains(&(*device, seq))
            && self
                .accepted_through
                .get(device)
                .is_none_or(|through| seq <= *through)
    }
    /// Cutoff of a revoked member.
    pub fn accepted_through(&self, device: &DeviceId) -> Option<u64> {
        self.accepted_through.get(device).copied()
    }
    pub(in crate::core) fn is_dormant(&self, device: &DeviceId) -> bool {
        self.dormant.contains_key(device)
    }
    /// Verify `AnchorCandidate.upgrade_to_format` against all `active(C)` members
    /// at the cut (admitted, not revoked, not dormant, including `ACCESS_ROLE_READ_ONLY`,
    /// `FORMAT.md §7.6 / §10`) and require an active recovery authority in the cut.
    pub(in crate::core) fn validate_upgrade_to_format(&self, upgrade_to_format: u32) -> Result<()> {
        if upgrade_to_format == 0 {
            return Ok(());
        }
        if upgrade_to_format == 1 {
            return Err(Error::Corrupted(
                "Invalid anchor candidate upgrade_to_format".into(),
            ));
        }
        if self.recovery_pk.is_none() || self.recovery_verify_pk.is_none() {
            return Err(Error::Corrupted(
                "Upgrade anchor candidate requires an active recovery authority in the cut".into(),
            ));
        }
        for member in self.members() {
            if self.is_authorized(&member.device, u64::MAX) && !self.is_dormant(&member.device) {
                if member.max_format < upgrade_to_format {
                    return Err(Error::Corrupted(
                        "Upgrade target format exceeds an active member's max_format".into(),
                    ));
                }
            }
        }
        Ok(())
    }
    /// Whether the declaration that keeps `device` dormant is the one an
    /// admitted anchor closed at `closed`: the named position, or the carrier
    /// of a self-declaration. A later declaration takes effect only when a cut
    /// ends at its own position.
    pub(in crate::core) fn dormant_at(&self, device: &DeviceId, closed: u64) -> bool {
        self.dormant
            .get(device)
            .is_some_and(|event| match &event.record {
                IndexRecord::MemberDormant(value) => {
                    value.last_position.seq == closed
                        || (event.device == *device && event.seq == closed)
                }
                _ => false,
            })
    }
    /// Every revoked identity.
    pub fn revoked_devices(&self) -> BTreeSet<DeviceId> {
        self.accepted_through.keys().copied().collect()
    }
    fn valid_admission_bundle(&self, admission: &AuthorityEvent, member: &MemberRecord) -> bool {
        crate::core::wire::keys::admission_bundle_key_count(&member.sealed_epoch_key_bundle)
            .is_some_and(|keys| keys <= self.causal_admission_epochs(admission).count())
    }

    fn opening_history(epoch: &EpochAuthority) -> &[KeyEpoch] {
        match &epoch.record {
            IndexRecord::EpochKeys {
                historical_key_epochs,
                ..
            } => historical_key_epochs,
            _ => &[],
        }
    }

    pub(in crate::core) fn key_epochs(&self) -> BTreeSet<KeyEpoch> {
        self.epochs
            .values()
            .flat_map(|epoch| {
                std::iter::once(epoch.epoch).chain(Self::opening_history(epoch).iter().copied())
            })
            .collect()
    }

    pub(in crate::core) fn causal_admission_epochs<'a>(
        &'a self,
        admission: &'a AuthorityEvent,
    ) -> impl Iterator<Item = KeyEpoch> + 'a {
        let genesis_epoch = self.genesis_epoch;
        let eligible = move |epoch: &EpochAuthority| {
            Some(epoch.epoch) == genesis_epoch || epoch.precedes_authority_event(admission)
        };
        let causal = self.epochs.values().filter(move |epoch| eligible(epoch));
        // Most openings carry no historical entries. Allocate only for IDs
        // outside the causally preceding effective openings, which are unique.
        let historical = causal
            .clone()
            .flat_map(Self::opening_history)
            .filter(|id| !self.epochs.get(*id).is_some_and(eligible))
            .copied()
            .collect::<BTreeSet<_>>();
        causal.map(|epoch| epoch.epoch).chain(historical)
    }

    pub(in crate::core) fn epoch_heads(&self) -> Vec<KeyEpoch> {
        let mut heads: BTreeSet<_> = self.epochs.keys().copied().collect();
        for authority in self.epochs.values() {
            if let IndexRecord::EpochKeys { parents, .. } = &authority.record {
                for parent in parents {
                    heads.remove(parent);
                }
            }
        }
        heads.into_iter().collect()
    }

    /// Current safe branch; concurrent branches remain available for old content.
    pub(in crate::core) fn current_epoch(&self) -> Option<KeyEpoch> {
        let excluded = self.revoked_devices();
        self.epochs
            .values()
            .filter(|e| {
                e.excluded == excluded
                    && e.recovery_pk == self.recovery_pk
                    && e.recovery_verify_pk == self.recovery_verify_pk
            })
            .max_by_key(|e| e.rank())
            .map(|e| e.epoch)
    }
    /// A member's original record.
    pub fn get(&self, device: &DeviceId) -> Option<&MemberRecord> {
        self.members.get(device)
    }
    /// Borrow the immutable admission body independently of current mutable attributes.
    pub fn admission_body(&self, device: &DeviceId) -> Option<&HashedBytes> {
        self.admissions.get(device).map(|event| &event.record_body)
    }
    /// Human-readable name.
    pub fn name(&self, device: &DeviceId) -> Option<&str> {
        self.get(device).map(|m| m.name.as_str())
    }
    /// Members, including revoked devices for history and UI.
    pub fn members(&self) -> impl Iterator<Item = &MemberRecord> {
        self.members.values()
    }
    /// Point/range access for resumable projection of the verified final view.
    pub(in crate::core) fn next_member(&self, after: Option<DeviceId>) -> Option<&MemberRecord> {
        use std::ops::Bound::{Excluded, Unbounded};
        let lower = after.map_or(Unbounded, Excluded);
        self.members
            .range((lower, Unbounded))
            .next()
            .map(|(_, member)| member)
    }
    pub(in crate::core) fn member_count(&self) -> usize {
        self.members.len()
    }
    pub(in crate::core) fn unrevoked_count(&self) -> usize {
        self.members.len() - self.revoked_devices().len()
    }

    /// Select a writer format from actual local support and every non-revoked member.
    pub fn write_format(&self) -> Result<u32> {
        self.write_format_at(
            crate::core::wire::LOCAL_MAX_FORMAT,
            crate::core::wire::ACTIVE_WRITE_FORMAT,
        )
    }

    fn write_format_at(&self, reader: u32, active: u32) -> Result<u32> {
        if active == 0 || reader < active {
            return Err(Error::UnsupportedFormat {
                format: active,
                supported: reader,
            });
        }
        for member in self
            .members
            .values()
            .filter(|member| !self.accepted_through.contains_key(&member.device))
        {
            if member.max_format == 0 {
                return Err(Error::Corrupted(
                    "Member format capability must be at least 1".into(),
                ));
            }
            if member.max_format < active && !self.is_dormant(&member.device) {
                return Err(Error::Locked(format!(
                    "Member {:?} has not announced format {}",
                    member.device, active
                )));
            }
        }
        Ok(active)
    }

    /// Apply an authorized member name, role, capability or readable-scheme update to the derived view.
    pub fn update(
        &mut self,
        device: &DeviceId,
        name: Option<&str>,
        role: Option<Role>,
        max_format: Option<u32>,
        readable_content_schemes: Option<&[u32]>,
    ) -> bool {
        if max_format == Some(0) {
            return false;
        }
        let Some(member) = self.members.get_mut(device) else {
            return false;
        };
        if let Some(name) = name {
            member.name = name.to_owned()
        }
        if let Some(role) = role {
            member.role = role
        }
        if let Some(max_format) = max_format {
            member.max_format = max_format;
        }
        if let Some(schemes) = readable_content_schemes {
            member.readable_content_schemes = Some(schemes.to_vec());
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::crypto::DeviceKey;
    use crate::core::wire::WireValue;

    // Projection fixtures exercise signed public facts without opening recipient secrets.
    pub(super) fn synthetic_admission_bundle() -> Vec<u8> {
        static BUNDLE: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
        BUNDLE
            .get_or_init(|| {
                let recipient = crate::core::crypto::hybrid_kem::recipient_public_key(&[1; 32]);
                crate::core::crypto::seal::seal(
                    &recipient,
                    &[0; 74],
                    crate::core::format::labels::MEMBER_ADMISSION_BUNDLE,
                    &[0; 80],
                )
                .expect("valid synthetic sealed admission frame")
            })
            .clone()
    }

    #[test]
    fn member_admission_requires_a_bundle_within_its_causal_epoch_count() -> Result<()> {
        let (anchor, mut events) = admission_chain(1, false)?;
        let accepted = MembershipView::rebuild(&anchor, &events)?;
        let event = events.last_mut().expect("fixture admission");
        let IndexRecord::Member(member) = &mut event.record else {
            unreachable!("fixture admission must carry a member");
        };
        let device = member.device;
        assert!(accepted.get(&device).is_some());
        member.sealed_epoch_key_bundle.clear();
        event.record_body = super::super::encode_record_body(&event.record, event.device)?;
        assert!(
            MembershipView::rebuild(&anchor, &events)?
                .get(&device)
                .is_none()
        );

        let event = events.last_mut().expect("fixture admission");
        let IndexRecord::Member(member) = &mut event.record else {
            unreachable!("fixture admission must carry a member");
        };
        member.sealed_epoch_key_bundle = crate::core::crypto::seal::seal(
            &member.kx_pk,
            &[0; 148],
            crate::core::format::labels::MEMBER_ADMISSION_BUNDLE,
            &[0; 80],
        )?;
        event.record_body = super::super::encode_record_body(&event.record, event.device)?;
        assert!(
            MembershipView::rebuild(&anchor, &events)?
                .get(&device)
                .is_none()
        );
        Ok(())
    }

    pub(super) fn genesis_epoch() -> KeyEpoch {
        KeyEpoch::for_key(&[0; 32])
    }

    /// Authority events of a genesis device that then admits `admissions`
    /// devices, one per segment. With `concurrent`, every admitted device then
    /// publishes one self update, all mutually concurrent: the costly shape
    /// for the authority order.
    pub(super) fn admission_chain(
        admissions: u64,
        concurrent: bool,
    ) -> Result<(TrustAnchor, Vec<AuthorityEvent>)> {
        let genesis_key = DeviceKey::from_seed(&[1; 32])?;
        let genesis = genesis_key.device_id();
        let initial_epoch = genesis_epoch();
        let hash = |seq: u64| {
            let mut hash = [0x5c; 32];
            hash[..8].copy_from_slice(&seq.to_be_bytes());
            hash
        };
        let member = |key: &DeviceKey| MemberRecord {
            device: key.device_id(),
            name: String::new(),
            kx_pk: key.kx_public(),
            role: Role::Full,
            owner_label: "default".into(),
            access_role: AccessRole::Admin,
            added_by: genesis,
            sealed_epoch_key_bundle: synthetic_admission_bundle(),
            recovery_proof: vec![],
            enrollment_epoch: initial_epoch,
            max_format: 1,
            readable_content_schemes: Some(vec![1, 2]),
        };
        let event = |seq: u64, ordinal: u32, record: IndexRecord| -> Result<AuthorityEvent> {
            Ok(AuthorityEvent {
                authority: super::super::SegmentAuthority {
                    sequence: seq,
                    previous: (seq > 1).then(|| super::super::AuthorityRef {
                        device: genesis,
                        authority_seq: seq - 1,
                        segment_seq: seq - 1,
                        hash: hash(seq - 1),
                    }),
                    dependencies: vec![],
                },
                record_body: super::super::encode_record_body(&record, genesis)?,
                record,
                device: genesis,
                seq,
                epoch: initial_epoch,
                time_ms: seq,
                hash: hash(seq),
                deps: vec![],
                ordinal,
            })
        };
        let mut events = vec![
            event(1, 0, IndexRecord::Genesis)?,
            event(1, 1, IndexRecord::Member(member(&genesis_key)))?,
        ];
        let mut admitted = Vec::new();
        for index in 0..admissions {
            let mut seed = [7; 32];
            seed[..8].copy_from_slice(&index.to_be_bytes());
            let key = DeviceKey::from_seed(&seed)?;
            events.push(event(index + 2, 0, IndexRecord::Member(member(&key)))?);
            admitted.push(key.device_id());
        }
        let last = admissions + 1;
        for device in admitted.iter().filter(|_| concurrent) {
            let record = IndexRecord::MemberUpdate {
                name: Some("renamed".into()),
                role: None,
                max_format: None,
                readable_content_schemes: None,
            };
            events.push(AuthorityEvent {
                authority: super::super::SegmentAuthority {
                    sequence: 1,
                    previous: None,
                    dependencies: vec![super::super::AuthorityRef {
                        device: genesis,
                        authority_seq: last,
                        segment_seq: last,
                        hash: hash(last),
                    }],
                },
                record_body: super::super::encode_record_body(&record, *device)?,
                record,
                device: *device,
                seq: 1,
                epoch: initial_epoch,
                time_ms: last + 1,
                hash: device.0,
                deps: vec![],
                ordinal: 0,
            });
        }
        let anchor = TrustAnchor {
            vault_id: VaultId([1; 16]),
            genesis_device: genesis,
            genesis_hash: hash(1),
        };
        Ok((anchor, events))
    }

    #[test]
    fn prepared_membership_extends_an_unchanged_authority_prefix() -> Result<()> {
        let (anchor, mut events) = admission_chain(8, true)?;
        let first_admission = &events[2];
        let dependency = super::super::AuthorityRef {
            device: first_admission.device,
            authority_seq: first_admission.authority.sequence,
            segment_seq: first_admission.seq,
            hash: first_admission.hash,
        };
        let first_profile = &mut events[10];
        first_profile.time_ms = 1;
        first_profile.authority.dependencies = vec![dependency];
        let mut policy = first_profile.clone();
        policy.ordinal += 1;
        policy.record = IndexRecord::VaultPolicy(super::super::VaultPolicy::default());
        policy.record_body = super::super::encode_record_body(&policy.record, policy.device)?;
        events.push(policy);
        let frozen = &events[..5];
        let ignored = BTreeSet::new();
        let frozen_order = causal_order(frozen)?;
        let frozen_view = MembershipView::prepare_ordered_authority(
            &anchor,
            BTreeMap::new(),
            &ignored,
            &frozen_order,
        )?;
        let prepared = PreparedAuthority {
            view: &frozen_view,
            cache: &std::cell::OnceCell::new(),
            order: frozen_order,
        };
        let order = causal_order(&events)?;
        assert!(!order.starts_with(&prepared.order));
        let changed_ignored = BTreeSet::from([(events[0].device, events[0].seq)]);
        assert!(
            prepared
                .extend_if_unchanged(&anchor, &order, &BTreeMap::new(), &changed_ignored)?
                .is_none()
        );
        assert!(
            prepared
                .extend_if_unchanged(&anchor, &order[1..], &BTreeMap::new(), &ignored)?
                .is_none()
        );
        assert!(prepared.cache.get().is_none());
        let suffix_view = prepared
            .extend_if_unchanged(&anchor, &order, &BTreeMap::new(), &ignored)?
            .unwrap();
        assert!(prepared.cache.get().is_some());
        assert_eq!(
            suffix_view,
            MembershipView::prepare_ordered_authority(&anchor, BTreeMap::new(), &ignored, &order,)?
        );
        Ok(())
    }

    #[test]
    fn prepared_membership_reuses_prefix_when_revocation_and_claim_activation_arrive() -> Result<()>
    {
        let (anchor, events) = admission_chain(8, false)?;
        let mut claim = events[2].clone();
        claim.ordinal += 1;
        claim.record = IndexRecord::RecoveryClaim;
        let reference = claim.reference();
        let mut activation = events.last().unwrap().clone();
        activation.ordinal += 1;
        activation.record = IndexRecord::RecoveryClaimActivation { claim: reference };
        let mut revoke = events[3].clone();
        revoke.ordinal += 1;
        revoke.record = IndexRecord::Revoke {
            device: DeviceKey::from_seed(&[42; 32])?.device_id(),
        };
        let frozen_order: Vec<_> = events.iter().chain([&claim]).collect();
        let mut order = frozen_order.clone();
        order.extend([&revoke, &activation]);
        let ignored = BTreeSet::new();
        let initial_claims = BTreeMap::from([(
            reference,
            ClaimAuthority {
                event: claim.clone(),
                notice_ms: 0,
                electorate: BTreeSet::new(),
                objected: false,
                objections: Vec::new(),
                activation: None,
            },
        )]);
        let view = MembershipView::prepare_ordered_authority(
            &anchor,
            initial_claims.clone(),
            &ignored,
            &frozen_order,
        )?;
        let prepared = PreparedAuthority {
            view: &view,
            cache: &std::cell::OnceCell::new(),
            order: frozen_order,
        };
        let mut claims = initial_claims;
        claims.get_mut(&reference).unwrap().activation = Some(activation.clone());
        let warm = prepared
            .extend_if_unchanged(&anchor, &order, &claims, &ignored)?
            .expect("the new activation does not change frozen preparation");
        let cold =
            MembershipView::prepare_ordered_authority(&anchor, claims.clone(), &ignored, &order)?;
        assert_eq!(warm, cold);
        assert_eq!(warm.activations.get(&activation.device), Some(&activation));

        // A late objection that invalidates an already prepared activation
        // must use cold preparation because later frozen authority may use it.
        let prepared = PreparedAuthority {
            view: &cold,
            cache: &std::cell::OnceCell::new(),
            order: order.clone(),
        };
        claims.get_mut(&reference).unwrap().objected = true;
        assert!(
            prepared
                .extend_if_unchanged(&anchor, &order, &claims, &ignored)?
                .is_none()
        );
        assert!(prepared.cache.get().is_none());
        Ok(())
    }

    #[test]
    fn an_admission_chain_rebuilds_every_member() -> Result<()> {
        for concurrent in [false, true] {
            let (anchor, events) = admission_chain(8, concurrent)?;
            let view = MembershipView::rebuild(&anchor, &events)?;
            assert_eq!(view.member_count(), 9);
            let renamed = view
                .members()
                .filter(|member| member.name == "renamed")
                .count();
            assert_eq!(renamed, if concurrent { 8 } else { 0 });
        }
        Ok(())
    }

    /// How many authority events one rebuild handles in a given time. Run in
    /// release with `--ignored --nocapture`; it prints one line per size.
    #[test]
    #[ignore = "throughput measurement for the limit table"]
    #[allow(clippy::print_stderr)]
    fn authority_rebuild_throughput_limit() -> Result<()> {
        for concurrent in [false, true] {
            let mut admissions = 64;
            loop {
                let (anchor, events) = admission_chain(admissions, concurrent)?;
                let started = std::time::Instant::now();
                let view = MembershipView::rebuild(&anchor, &events)?;
                let elapsed = started.elapsed();
                assert_eq!(
                    view.member_count() as u64,
                    (admissions + 1).min(super::super::MAX_VAULT_AUTHORS as u64)
                );
                eprintln!(
                    "authority rebuild (concurrent updates: {concurrent}): {} events in {:.3} s",
                    events.len(),
                    elapsed.as_secs_f64()
                );
                if elapsed.as_secs() >= 60 || admissions >= 16_384 {
                    break;
                }
                admissions *= 2;
            }
        }
        Ok(())
    }

    /// Measure the supported author ceiling even when the shorter sweep
    /// stops at its per-sample time threshold.
    #[test]
    #[ignore = "explicit release-mode measurement at the author ceiling"]
    #[allow(clippy::print_stderr)]
    fn authority_rebuild_at_author_ceiling() -> Result<()> {
        let authors = super::super::MAX_VAULT_AUTHORS;
        let (anchor, mut events) = admission_chain((authors - 1) as u64, true)?;
        assert_eq!(events.len(), 2 * authors);
        // Leave an already-admitted publisher outside the frozen profile cut.
        let last = events.len() - 1;
        events.swap(authors + 1, last);
        let started = std::time::Instant::now();
        let view = MembershipView::rebuild(&anchor, &events)?;
        let elapsed = started.elapsed();
        assert_eq!(view.member_count(), authors);
        assert_eq!(
            view.members()
                .filter(|member| member.name == "renamed")
                .count(),
            authors - 1
        );
        eprintln!(
            "authority rebuild with {authors} authors and {} events: {:.3} s",
            events.len(),
            elapsed.as_secs_f64()
        );
        let frozen = &events[..events.len() - 1];
        let cached_order = frozen_order::FrozenOrder::from_events(frozen)?.unwrap();
        let frozen_refs: Vec<_> = frozen.iter().collect();
        let suffix = events[frozen.len()..].iter().collect();
        let started = std::time::Instant::now();
        let merged = cached_order.merge(&frozen_refs, suffix)?.unwrap();
        let merged_elapsed = started.elapsed();
        let started = std::time::Instant::now();
        let canonical = causal_order(&events)?;
        let canonical_elapsed = started.elapsed();
        assert_eq!(merged, canonical);
        eprintln!(
            "authority causal order at {authors} authors: {:.3} ms full, {:.3} ms with cached frozen order",
            canonical_elapsed.as_secs_f64() * 1000.0,
            merged_elapsed.as_secs_f64() * 1000.0,
        );
        let mut tips = BTreeMap::new();
        for event in frozen {
            tips.insert(event.device, event.reference());
        }
        let boundaries = [tips.into_values().collect()];
        let mut cache = finality::FrozenMembershipCache::default();
        let started = std::time::Instant::now();
        MembershipView::rebuild_finalized_cached(&anchor, frozen, &boundaries, Some(&mut cache))?;
        eprintln!(
            "frozen membership cut with {authors} authors: {:.3} ms",
            started.elapsed().as_secs_f64() * 1000.0
        );
        let started = std::time::Instant::now();
        let incremental = MembershipView::rebuild_finalized_cached(
            &anchor,
            &events,
            &boundaries,
            Some(&mut cache),
        )?;
        let elapsed = started.elapsed();
        assert_eq!(incremental, view);
        eprintln!(
            "anchored profile update with {authors} authors: {:.3} ms",
            elapsed.as_secs_f64() * 1000.0
        );

        // Let the suffix publisher compete with the final frozen admission at
        // the ceiling. Its profile update travels in the same source group.
        let prior = &events[authors - 1];
        let dependency = super::super::AuthorityRef {
            device: prior.device,
            authority_seq: prior.authority.sequence,
            segment_seq: prior.seq,
            hash: prior.hash,
        };
        let IndexRecord::Member(mut competitor) = events[authors].record.clone() else {
            unreachable!()
        };
        let frozen_device = competitor.device;
        let key = DeviceKey::from_seed(&[91; 32])?;
        let profile = events.last_mut().unwrap();
        profile.time_ms = 1;
        profile.authority.dependencies = vec![dependency];
        let publisher = profile.device;
        competitor.device = key.device_id();
        competitor.kx_pk = key.kx_public();
        competitor.added_by = publisher;
        let mut admission = profile.clone();
        admission.ordinal = 1;
        admission.record = IndexRecord::Member(competitor);
        admission.record_body = super::super::encode_record_body(&admission.record, publisher)?;
        events.push(admission);

        let unanchored = MembershipView::rebuild(&anchor, &events)?;
        assert!(unanchored.is_member(&key.device_id()));
        assert!(!unanchored.is_member(&frozen_device));
        let started = std::time::Instant::now();
        let warm = MembershipView::rebuild_finalized_cached(
            &anchor,
            &events,
            &boundaries,
            Some(&mut cache),
        )?;
        let warm_elapsed = started.elapsed();
        let started = std::time::Instant::now();
        let cold = MembershipView::rebuild_finalized(&anchor, &events, &boundaries)?;
        let cold_elapsed = started.elapsed();
        assert_eq!(warm, cold);
        assert!(warm.is_member(&frozen_device));
        assert!(!warm.is_member(&key.device_id()));
        assert!(warm.ignored_sources.contains(&(publisher, 1)));
        assert!(warm.members[&publisher].name.is_empty());
        eprintln!(
            "anchored competing admission with {authors} authors: {:.3} ms cold, {:.3} ms warm",
            cold_elapsed.as_secs_f64() * 1000.0,
            warm_elapsed.as_secs_f64() * 1000.0,
        );
        Ok(())
    }

    #[test]
    fn finalized_replay_without_new_authority_reuses_the_frozen_view() -> Result<()> {
        let (anchor, events) = admission_chain(4, true)?;
        let mut tips = BTreeMap::<DeviceId, SegmentRef>::new();
        for event in &events {
            let position = SegmentRef {
                device: event.device,
                seq: event.seq,
                hash: event.hash,
            };
            let tip = tips.entry(event.device).or_insert(position);
            if position.seq > tip.seq {
                *tip = position;
            }
        }
        let frontier = tips.into_values().collect::<Vec<_>>();
        let older = vec![events[0].reference()];
        let mut cache = finality::FrozenMembershipCache::default();
        let older_boundary = std::slice::from_ref(&older);
        MembershipView::rebuild_finalized_cached(
            &anchor,
            &events[..events.len() - 1],
            older_boundary,
            Some(&mut cache),
        )?;
        assert_eq!(
            MembershipView::rebuild_finalized_cached(
                &anchor,
                &events,
                older_boundary,
                Some(&mut cache),
            )?,
            MembershipView::rebuild_finalized(&anchor, &events, older_boundary)?,
        );
        let boundaries = [older, frontier];
        let expected = MembershipView::rebuild(&anchor, &events)?;
        assert_eq!(
            MembershipView::rebuild_finalized(&anchor, &events, &boundaries)?,
            expected,
        );
        for _ in 0..2 {
            assert_eq!(
                MembershipView::rebuild_finalized_cached(
                    &anchor,
                    &events,
                    &boundaries,
                    Some(&mut cache),
                )?,
                expected,
            );
        }
        let mut ordinary_frontier = boundaries[1].clone();
        for tip in &mut ordinary_frontier {
            tip.seq += 1;
            tip.hash = [71; 32];
        }
        let [older, frontier] = boundaries;
        let advanced = [older, frontier, ordinary_frontier];
        assert_eq!(
            MembershipView::rebuild_finalized_cached(
                &anchor,
                &events,
                &advanced,
                Some(&mut cache),
            )?,
            MembershipView::rebuild_finalized(&anchor, &events, &advanced)?,
        );
        Ok(())
    }

    #[test]
    fn cached_signer_calculation_keeps_alternate_candidate_cuts_separate() -> Result<()> {
        let (anchor, events) = admission_chain(2, false)?;
        let previous_cut = vec![events[2].reference()];
        let next_cut = vec![events[3].reference()];
        let mut previous_signers = MembershipView::rebuild(&anchor, &events[..3])?
            .members()
            .map(|member| member.device)
            .collect::<Vec<_>>();
        previous_signers.sort();
        let mut next_signers = MembershipView::rebuild(&anchor, &events)?
            .members()
            .map(|member| member.device)
            .collect::<Vec<_>>();
        next_signers.sort();
        let mut cache = finality::FrozenMembershipCache::default();
        for (cut, expected) in [
            (&next_cut, &next_signers),
            (&previous_cut, &previous_signers),
            (&next_cut, &next_signers),
        ] {
            let (required, successor) = finality::required_signers_cached(
                &anchor,
                &previous_signers,
                &previous_cut,
                cut,
                &events,
                std::slice::from_ref(&previous_cut),
                &mut cache,
            )?;
            assert_eq!(&required, expected);
            assert_eq!(&successor, expected);
        }
        Ok(())
    }

    #[test]
    fn finalized_anchor_advance_adopts_only_the_covered_profile_suffix() -> Result<()> {
        let (anchor, events) = admission_chain(2, true)?;
        let earlier = vec![events[3].reference()];
        let later = vec![events[3].reference(), events[4].reference()];
        let mut cache = finality::FrozenMembershipCache::default();
        MembershipView::rebuild_finalized_cached(
            &anchor,
            &events[..4],
            std::slice::from_ref(&earlier),
            Some(&mut cache),
        )?;
        let boundaries = [earlier, later];
        for input in [&events[..], &events[..5], &events[..]] {
            assert_eq!(
                MembershipView::rebuild_finalized_cached(
                    &anchor,
                    input,
                    &boundaries,
                    Some(&mut cache),
                )?,
                MembershipView::rebuild_finalized(&anchor, input, &boundaries)?,
            );
        }
        Ok(())
    }

    #[test]
    fn finalized_profile_cache_matches_cold_replay_when_inputs_change() -> Result<()> {
        let (anchor, events) = admission_chain(2, true)?;
        let boundaries = [vec![events[2].reference()]];
        let mut cache = finality::FrozenMembershipCache::default();
        MembershipView::rebuild_finalized_cached(
            &anchor,
            &events[..3],
            &boundaries,
            Some(&mut cache),
        )?;

        // Import the first profile before its dependency on the next admission
        // arrives, then repeat the import and compare again after it arrives.
        let profile_only = [&events[..3], &events[4..5]].concat();
        for input in [&profile_only[..], &profile_only[..], &events[..]] {
            assert_eq!(
                MembershipView::rebuild_finalized_cached(
                    &anchor,
                    input,
                    &boundaries,
                    Some(&mut cache),
                )?,
                MembershipView::rebuild_finalized(&anchor, input, &boundaries)?,
            );
        }
        Ok(())
    }

    #[test]
    fn finalized_policy_suffix_preserves_causal_precedence() -> Result<()> {
        let (anchor, mut events) = admission_chain(3, false)?;
        for (event, (time_ms, notice_days)) in events[3..].iter_mut().zip([(10, 10u64), (5, 5u64)])
        {
            event.time_ms = time_ms;
            event.record = IndexRecord::VaultPolicy(super::super::VaultPolicy {
                recovery_notice_ms: notice_days * crate::core::DAY_MS,
                ..super::super::VaultPolicy::default()
            });
            event.record_body = super::super::encode_record_body(&event.record, event.device)?;
        }
        let boundaries = [vec![events[3].reference()]];
        let mut cache = finality::FrozenMembershipCache::default();
        let frozen = MembershipView::rebuild_finalized_cached(
            &anchor,
            &events[..4],
            &boundaries,
            Some(&mut cache),
        )?;
        assert_eq!(
            frozen.vault_policy.recovery_notice_ms,
            10 * crate::core::DAY_MS
        );
        let expected = MembershipView::rebuild_finalized(&anchor, &events, &boundaries)?;
        assert_eq!(
            expected.vault_policy.recovery_notice_ms,
            5 * crate::core::DAY_MS
        );
        for _ in 0..2 {
            assert_eq!(
                MembershipView::rebuild_finalized_cached(
                    &anchor,
                    &events,
                    &boundaries,
                    Some(&mut cache),
                )?,
                expected,
            );
        }
        Ok(())
    }

    #[test]
    fn finalized_policy_suffix_compares_concurrent_policy_originals() -> Result<()> {
        let (anchor, mut events) = admission_chain(2, true)?;
        for (event, (time_ms, notice_days)) in events[4..].iter_mut().zip([(5, 5u64), (10, 10u64)])
        {
            event.time_ms = time_ms;
            event.record = IndexRecord::VaultPolicy(super::super::VaultPolicy {
                recovery_notice_ms: notice_days * crate::core::DAY_MS,
                ..super::super::VaultPolicy::default()
            });
            event.record_body = super::super::encode_record_body(&event.record, event.device)?;
        }
        let boundaries = [vec![events[3].reference(), events[4].reference()]];
        let mut cache = finality::FrozenMembershipCache::default();
        let frozen = MembershipView::rebuild_finalized_cached(
            &anchor,
            &events[..5],
            &boundaries,
            Some(&mut cache),
        )?;
        assert_eq!(
            frozen.vault_policy.recovery_notice_ms,
            5 * crate::core::DAY_MS
        );
        let expected = MembershipView::rebuild_finalized(&anchor, &events, &boundaries)?;
        assert_eq!(
            expected.vault_policy.recovery_notice_ms,
            10 * crate::core::DAY_MS
        );
        assert_eq!(
            MembershipView::rebuild_finalized_cached(
                &anchor,
                &events,
                &boundaries,
                Some(&mut cache),
            )?,
            expected,
        );
        Ok(())
    }

    #[test]
    fn finalized_return_suffix_clears_observed_dormancy() -> Result<()> {
        use super::super::finality::MemberDormant;

        let (anchor, mut events) = admission_chain(2, false)?;
        let device = anchor.genesis_device;
        events[2].record = IndexRecord::MemberDormant(MemberDormant {
            device,
            last_position: events[0].reference(),
            last_position_epoch_ms: 0,
            observed_epoch_ms: 0,
            offline_member_max_ms: super::super::VaultPolicy::default().offline_member_max_ms,
        });
        events[3].record = IndexRecord::MemberActive;
        for event in &mut events[2..] {
            event.record_body = super::super::encode_record_body(&event.record, device)?;
        }
        let before_declaration = [vec![events[0].reference()]];
        let mut cache = finality::FrozenMembershipCache::default();
        MembershipView::rebuild_finalized_cached(
            &anchor,
            &events[..2],
            &before_declaration,
            Some(&mut cache),
        )?;
        let dormant = MembershipView::rebuild_finalized_cached(
            &anchor,
            &events[..3],
            &before_declaration,
            Some(&mut cache),
        )?;
        assert!(dormant.is_dormant(&device));
        assert_eq!(
            dormant,
            MembershipView::rebuild_finalized(&anchor, &events[..3], &before_declaration)?,
        );
        // Start at the same frozen boundary with both carriers arriving together.
        let mut mixed_cache = finality::FrozenMembershipCache::default();
        MembershipView::rebuild_finalized_cached(
            &anchor,
            &events[..2],
            &before_declaration,
            Some(&mut mixed_cache),
        )?;
        let start = std::time::Instant::now();
        let mixed = MembershipView::rebuild_finalized_cached(
            &anchor,
            &events,
            &before_declaration,
            Some(&mut mixed_cache),
        )?;
        eprintln!(
            "mixed dormancy and return: frozen_records=2 total_records={} elapsed={:?}",
            events.len(),
            start.elapsed(),
        );
        assert!(mixed.is_finality_active(&device));
        assert_eq!(
            mixed,
            MembershipView::rebuild_finalized(&anchor, &events, &before_declaration)?,
        );

        let boundaries = [vec![events[2].reference()]];
        let mut cache = finality::FrozenMembershipCache::default();
        let frozen = MembershipView::rebuild_finalized_cached(
            &anchor,
            &events[..3],
            &boundaries,
            Some(&mut cache),
        )?;
        assert!(frozen.is_dormant(&device));
        let expected = MembershipView::rebuild_finalized(&anchor, &events, &boundaries)?;
        assert!(expected.is_finality_active(&device));
        assert_eq!(
            MembershipView::rebuild_finalized_cached(
                &anchor,
                &events,
                &boundaries,
                Some(&mut cache),
            )?,
            expected,
        );
        Ok(())
    }

    #[test]
    fn finalized_paired_admission_suffix_matches_cold_replay() -> Result<()> {
        let (anchor, mut events) = admission_chain(2, true)?;
        let boundaries = [vec![events[2].reference()]];
        let mut cache = finality::FrozenMembershipCache::default();
        let frozen = MembershipView::rebuild_finalized_cached(
            &anchor,
            &events[..3],
            &boundaries,
            Some(&mut cache),
        )?;
        assert_eq!(frozen.member_count(), 2);
        let expected = MembershipView::rebuild_finalized(&anchor, &events, &boundaries)?;
        assert_eq!(expected.member_count(), 3);
        assert_eq!(
            MembershipView::rebuild_finalized_cached(
                &anchor,
                &events,
                &boundaries,
                Some(&mut cache),
            )?,
            expected,
        );

        let previous = &events[3];
        let boundaries = [vec![previous.reference()]];
        let mut cache = finality::FrozenMembershipCache::default();
        MembershipView::rebuild_finalized_cached(
            &anchor,
            &events[..4],
            &boundaries,
            Some(&mut cache),
        )?;
        let profile_author = events[4].device;
        let mut revoke = previous.clone();
        revoke.seq += 1;
        revoke.authority.sequence += 1;
        revoke.authority.previous = Some(super::super::AuthorityRef {
            device: previous.device,
            authority_seq: previous.authority.sequence,
            segment_seq: previous.seq,
            hash: previous.hash,
        });
        revoke.time_ms += 2;
        revoke.hash = [0xa6; 32];
        // A revocation without its epoch has no effect on the profiles.
        revoke.record = IndexRecord::Revoke {
            device: profile_author,
        };
        revoke.record_body = super::super::encode_record_body(&revoke.record, revoke.device)?;
        events.push(revoke.clone());
        let expected = MembershipView::rebuild_finalized(&anchor, &events, &boundaries)?;
        assert_eq!(expected.members[&profile_author].name, "renamed");
        assert_eq!(
            MembershipView::rebuild_finalized_cached(
                &anchor,
                &events,
                &boundaries,
                Some(&mut cache),
            )?,
            expected,
        );
        // An epoch on the same source requires full authority adjudication,
        // even though this particular epoch has no valid parent.
        let mut epoch = revoke;
        epoch.ordinal += 1;
        epoch.record = IndexRecord::EpochKeys {
            epoch: KeyEpoch::for_key(&[0xa6; 32]),
            parents: vec![],
            recovery_pk: None,
            recovery_verify_pk: None,
            recovery_rotation: None,
            wraps: vec![],
            recovery_wrap: vec![],
            historical_key_epochs: vec![],
            prev_key_under_new: vec![],
        };
        epoch.record_body = super::super::encode_record_body(&epoch.record, epoch.device)?;
        events.push(epoch);
        assert_eq!(
            MembershipView::rebuild_finalized_cached(
                &anchor,
                &events,
                &boundaries,
                Some(&mut cache),
            )?,
            MembershipView::rebuild_finalized(&anchor, &events, &boundaries)?,
        );
        Ok(())
    }

    #[test]
    fn finalized_paired_admission_preserves_frozen_profile_and_policy() -> Result<()> {
        let (anchor, mut events) = admission_chain(3, true)?;
        let tip = events[3].reference();
        for event in &mut events[5..7] {
            let dependency = &mut event.authority.dependencies[0];
            dependency.authority_seq = tip.seq;
            dependency.segment_seq = tip.seq;
            dependency.hash = tip.hash;
        }
        events[6].record = IndexRecord::VaultPolicy(super::super::VaultPolicy {
            recovery_notice_ms: 9 * crate::core::DAY_MS,
            ..super::super::VaultPolicy::default()
        });
        events[6].record_body =
            super::super::encode_record_body(&events[6].record, events[6].device)?;
        let boundaries = [vec![tip, events[5].reference(), events[6].reference()]];
        let frozen_input = [&events[..4], &events[5..7]].concat();
        let mut cache = finality::FrozenMembershipCache::default();
        let frozen = MembershipView::rebuild_finalized_cached(
            &anchor,
            &frozen_input,
            &boundaries,
            Some(&mut cache),
        )?;
        assert_eq!(frozen.member_count(), 3);
        assert_eq!(
            frozen.vault_policy.recovery_notice_ms,
            9 * crate::core::DAY_MS
        );
        let expected = MembershipView::rebuild_finalized(&anchor, &events, &boundaries)?;
        assert_eq!(expected.member_count(), 4);
        assert_eq!(
            MembershipView::rebuild_finalized_cached(
                &anchor,
                &events,
                &boundaries,
                Some(&mut cache),
            )?,
            expected,
        );
        Ok(())
    }

    #[test]
    fn historical_chain_list_is_sorted_disjoint_bounded_and_decryption_only() -> Result<()> {
        use crate::core::vault::devices::seal_previous_keys;
        use zeroize::Zeroizing;

        let (anchor, mut events) = admission_chain(2, true)?;
        events.truncate(4);
        let initial_epoch = genesis_epoch();
        let key = [14; 32];
        let epoch = KeyEpoch::for_key(&key);
        let historic_key = [15; 32];
        let historic = KeyEpoch::for_key(&historic_key);
        let ciphertext = seal_previous_keys(
            &key,
            &BTreeMap::from([
                (initial_epoch, Zeroizing::new([0; 32])),
                (historic, Zeroizing::new(historic_key)),
            ]),
            &anchor.vault_id,
            epoch,
        )?;
        let mut history = [historic, KeyEpoch::for_key(&[16; 32])];
        history.sort();
        for invalid in [
            vec![history[1], history[0]],
            vec![historic, historic],
            vec![initial_epoch],
            vec![epoch],
            vec![],
        ] {
            assert!(!MembershipView::valid_epoch_history(
                Some(initial_epoch),
                epoch,
                &[initial_epoch],
                &invalid,
                &ciphertext
            ));
        }
        assert!(!MembershipView::valid_epoch_history(
            Some(initial_epoch),
            epoch,
            &[historic],
            &[historic],
            &ciphertext
        ));
        let event = &mut events[3];
        event.record = IndexRecord::EpochKeys {
            epoch,
            parents: vec![initial_epoch],
            historical_key_epochs: vec![historic],
            recovery_pk: None,
            recovery_verify_pk: None,
            recovery_rotation: None,
            wraps: vec![],
            recovery_wrap: vec![],
            prev_key_under_new: ciphertext,
        };
        event.record_body = super::super::encode_record_body(&event.record, event.device)?;
        let membership = MembershipView::rebuild(&anchor, &events)?;
        assert_eq!(membership.current_epoch(), Some(epoch));
        assert_eq!(membership.epoch_heads(), vec![epoch]);
        assert!(!membership.epochs.contains_key(&historic));
        assert!(membership.key_epochs().contains(&historic));
        assert!(membership.accepts_epoch_keys(&events[3]));
        Ok(())
    }

    #[test]
    fn finalized_epoch_suffix_extends_another_authors_frozen_epoch() -> Result<()> {
        let (anchor, mut events) = admission_chain(2, true)?;
        events.truncate(5);
        assert_ne!(events[3].device, events[4].device);
        let initial_epoch = genesis_epoch();
        let mut parent = initial_epoch;
        for (event, generation) in events[3..].iter_mut().zip(1..=2) {
            let epoch = KeyEpoch::for_key(&[generation as u8; 32]);
            event.record = IndexRecord::EpochKeys {
                epoch,
                parents: vec![parent],
                recovery_pk: None,
                recovery_verify_pk: None,
                recovery_rotation: None,
                wraps: vec![],
                recovery_wrap: vec![],
                historical_key_epochs: vec![],
                prev_key_under_new: crate::core::vault::devices::seal_previous_keys(
                    &[generation as u8; 32],
                    &BTreeMap::from([(
                        parent,
                        zeroize::Zeroizing::new([if generation == 1 { 0 } else { 1 }; 32]),
                    )]),
                    &anchor.vault_id,
                    epoch,
                )?,
            };
            event.record_body = super::super::encode_record_body(&event.record, event.device)?;
            parent = epoch;
        }
        let boundaries = [vec![events[3].reference()]];
        let mut cache = finality::FrozenMembershipCache::default();
        let frozen = MembershipView::rebuild_finalized_cached(
            &anchor,
            &events[..4],
            &boundaries,
            Some(&mut cache),
        )?;
        assert_eq!(frozen.epochs.len(), 2);
        let expected = MembershipView::rebuild_finalized(&anchor, &events, &boundaries)?;
        assert_eq!(expected.epochs.len(), 3);
        let first = KeyEpoch::for_key(&[1; 32]);
        let second = KeyEpoch::for_key(&[2; 32]);
        assert!(expected.valid_epoch_parents(&[second]));
        assert!(!expected.valid_epoch_parents(&[initial_epoch, second]));
        assert!(!expected.valid_epoch_parents(&[first, first]));
        assert!(!expected.valid_epoch_parents(&[KeyEpoch::for_key(&[3; 32])]));
        assert!(!expected.valid_epoch_parents(&[]));
        assert_eq!(expected.epoch_heads(), vec![second]);
        let original = &events[4];
        assert!(expected.accepts_epoch_keys(original));
        let mut wrong_pos = original.clone();
        wrong_pos.seq += 1;
        assert!(!expected.accepts_epoch_keys(&wrong_pos));

        let mut fresh_cache = finality::FrozenMembershipCache::default();
        assert_eq!(
            MembershipView::rebuild_finalized_cached(
                &anchor,
                &events,
                &boundaries,
                Some(&mut fresh_cache),
            )?,
            expected,
        );
        assert_eq!(
            MembershipView::rebuild_finalized_cached(
                &anchor,
                &events,
                &boundaries,
                Some(&mut cache),
            )?,
            expected,
        );
        Ok(())
    }

    #[test]
    fn finalized_replay_revalidates_changed_originals_with_a_warm_cache() -> Result<()> {
        let (anchor, events) = admission_chain(2, false)?;
        let boundaries = [vec![events[2].reference()]];
        let mut cache = finality::FrozenMembershipCache::default();
        let expected = MembershipView::rebuild_finalized_cached(
            &anchor,
            &events,
            &boundaries,
            Some(&mut cache),
        )?;
        for index in [2, 3] {
            let mut invalid = events.clone();
            invalid[index].record_body = events[0].record_body.clone();
            assert!(
                MembershipView::rebuild_finalized_cached(
                    &anchor,
                    &invalid,
                    &boundaries,
                    Some(&mut cache),
                )
                .is_err()
            );
        }
        assert_eq!(
            MembershipView::rebuild_finalized_cached(
                &anchor,
                &events,
                &boundaries,
                Some(&mut cache),
            )?,
            expected,
        );
        Ok(())
    }

    #[test]
    fn finalized_admission_limit_ignores_every_effect_of_the_competing_source() -> Result<()> {
        std::thread::spawn(|| {
            set_author_limit_for_test(3);
            let (anchor, mut events) = admission_chain(2, true)?;
            let mut update = events.remove(4);
            let mut independent_update = events.remove(4);
            events.truncate(4);
            let (history, frozen) = events.split_at_mut(3);
            let prior = &history[2];
            let frozen = &mut frozen[0];
            frozen.time_ms = 4;
            let IndexRecord::Member(mut competing) = frozen.record.clone() else {
                unreachable!()
            };
            let frozen_device = competing.device;
            let key = DeviceKey::from_seed(&[91; 32])?;
            competing.device = key.device_id();
            competing.kx_pk = key.kx_public();
            competing.added_by = update.device;
            update.time_ms = 3;
            update.authority.dependencies[0].authority_seq = prior.authority.sequence;
            update.authority.dependencies[0].segment_seq = prior.seq;
            update.authority.dependencies[0].hash = prior.hash;
            let mut admission = update.clone();
            admission.ordinal = 1;
            admission.record = IndexRecord::Member(competing);
            admission.record_body =
                super::super::encode_record_body(&admission.record, update.device)?;
            let frontier = vec![SegmentRef {
                device: frozen.device,
                seq: frozen.seq,
                hash: frozen.hash,
            }];
            let publisher = update.device;
            independent_update.record = IndexRecord::MemberUpdate {
                name: Some("independent update".into()),
                role: None,
                max_format: None,
                readable_content_schemes: None,
            };
            independent_update.record_body = super::super::encode_record_body(
                &independent_update.record,
                independent_update.device,
            )?;
            events.extend([update, admission, independent_update]);

            let unanchored = MembershipView::rebuild(&anchor, &events)?;
            assert!(unanchored.is_member(&key.device_id()));
            assert!(!unanchored.is_member(&frozen_device));
            assert!(unanchored.members().any(|member| member.name == "renamed"));

            let boundaries = [frontier];
            let anchored = MembershipView::rebuild_finalized(&anchor, &events, &boundaries)?;
            assert!(anchored.is_member(&frozen_device));
            assert!(!anchored.is_member(&key.device_id()));
            assert!(anchored.ignored_sources.contains(&(publisher, 1)));
            assert!(anchored.members().all(|member| member.name != "renamed"));
            assert_eq!(anchored.members[&frozen_device].name, "independent update");
            let mut cache = finality::FrozenMembershipCache::default();
            let frozen = MembershipView::rebuild_finalized_cached(
                &anchor,
                &events[..4],
                &boundaries,
                Some(&mut cache),
            )?;
            assert!(frozen.is_member(&frozen_device));
            for competing_time in [3, 5] {
                let mut single_source = events[..6].to_vec();
                single_source[4].time_ms = competing_time;
                single_source[5].time_ms = competing_time;
                let expected =
                    MembershipView::rebuild_finalized(&anchor, &single_source, &boundaries)?;
                let actual = MembershipView::rebuild_finalized_cached(
                    &anchor,
                    &single_source,
                    &boundaries,
                    Some(&mut cache),
                )?;
                assert_eq!(actual, expected);
                let displaces_frozen_admission = competing_time == 3;
                assert_eq!(
                    actual.ignored_sources.contains(&(publisher, 1)),
                    displaces_frozen_admission
                );
                assert_eq!(
                    actual.members[&publisher].name.is_empty(),
                    displaces_frozen_admission
                );
            }
            for _ in 0..2 {
                assert_eq!(
                    MembershipView::rebuild_finalized_cached(
                        &anchor,
                        &events,
                        &boundaries,
                        Some(&mut cache),
                    )?,
                    anchored,
                );
            }
            let mut multiple = events.clone();
            let mut late_admission = multiple.last().unwrap().clone();
            let late_publisher = late_admission.device;
            let late_key = DeviceKey::from_seed(&[92; 32])?;
            let IndexRecord::Member(mut late_member) = multiple[5].record.clone() else {
                unreachable!()
            };
            late_member.device = late_key.device_id();
            late_member.kx_pk = late_key.kx_public();
            late_member.added_by = late_publisher;
            late_admission.ordinal = 1;
            late_admission.record = IndexRecord::Member(late_member);
            late_admission.record_body =
                super::super::encode_record_body(&late_admission.record, late_publisher)?;
            multiple.push(late_admission);
            let expected = MembershipView::rebuild_finalized(&anchor, &multiple, &boundaries)?;
            assert!(expected.ignored_sources.contains(&(publisher, 1)));
            assert!(!expected.ignored_sources.contains(&(late_publisher, 1)));
            assert!(!expected.is_member(&late_key.device_id()));
            assert_eq!(expected.members[&late_publisher].name, "independent update");
            let start = std::time::Instant::now();
            let actual = MembershipView::rebuild_finalized_cached(
                &anchor,
                &multiple,
                &boundaries,
                Some(&mut cache),
            )?;
            eprintln!(
                "competing admissions with multiple source groups: frozen_records=4 total_records={} elapsed={:?}",
                multiple.len(),
                start.elapsed(),
            );
            assert_eq!(actual, expected);
            let previous_sequence = events[4].authority.sequence;
            events[4].authority.sequence = 0;
            assert!(
                MembershipView::rebuild_finalized_cached(
                    &anchor,
                    &events,
                    &boundaries,
                    Some(&mut cache),
                )
                .is_err()
            );
            events[4].authority.sequence = previous_sequence;
            // The same frontier cannot authorize a changed set of original inputs.
            events[3].authority.sequence = 0;
            assert!(
                MembershipView::rebuild_finalized_cached(
                    &anchor,
                    &events,
                    &boundaries,
                    Some(&mut cache),
                )
                .is_err()
            );
            Ok(())
        })
        .join()
        .expect("membership test thread panicked")
    }

    #[test]
    fn frozen_membership_order_matches_full_sort_with_interleaved_dependencies() -> Result<()> {
        let (_, mut events) = admission_chain(12, true)?;
        let frozen_count = 14;
        let reference = |event: &AuthorityEvent| super::super::AuthorityRef {
            device: event.device,
            authority_seq: event.authority.sequence,
            segment_seq: event.seq,
            hash: event.hash,
        };
        let frozen_tip = reference(&events[16]);
        let suffix_tip = reference(&events[17]);
        events[15]
            .authority
            .dependencies
            .extend([frozen_tip, suffix_tip]);
        let followups = events[frozen_count..]
            .iter()
            .cloned()
            .map(|mut event| {
                event.seq += 1;
                event.authority.sequence += 1;
                event
            })
            .collect::<Vec<_>>();
        events.extend(followups);
        for (index, event) in events.iter_mut().enumerate() {
            event.time_ms = (index % 5) as u64;
        }
        let (frozen, mut suffix): (Vec<_>, Vec<_>) =
            events.into_iter().enumerate().partition(|(index, _)| {
                *index < frozen_count || (*index < frozen_count + 12 && index % 2 == 0)
            });
        let frozen: Vec<_> = frozen.into_iter().map(|(_, event)| event).rev().collect();
        suffix.reverse();
        let suffix: Vec<_> = suffix.into_iter().map(|(_, event)| event).collect();
        let cache = frozen_order::FrozenOrder::from_events(&frozen)?.unwrap();
        let all: Vec<_> = suffix.iter().chain(&frozen).cloned().collect();
        let frozen_refs: Vec<_> = frozen.iter().collect();
        let mut suffix_refs: Vec<_> = suffix.iter().collect();
        assert_eq!(
            cache.merge(&frozen_refs, suffix_refs.clone())?.unwrap(),
            causal_order(&all)?
        );
        suffix_refs.push(&suffix[0]);
        assert!(cache.merge(&frozen_refs, suffix_refs)?.is_none());
        Ok(())
    }

    #[test]
    fn finalized_replay_with_repeated_source_position_matches_cold() -> Result<()> {
        let (anchor, mut events) = admission_chain(12, true)?;
        let frozen_count = 14;
        let boundaries = [vec![events[frozen_count - 1].reference()]];
        let mut cache = finality::FrozenMembershipCache::default();
        MembershipView::rebuild_finalized_cached(
            &anchor,
            &events[..frozen_count],
            &boundaries,
            Some(&mut cache),
        )?;
        events.push(events[frozen_count].clone());
        let start = std::time::Instant::now();
        let warm = MembershipView::rebuild_finalized_cached(
            &anchor,
            &events,
            &boundaries,
            Some(&mut cache),
        )?;
        eprintln!(
            "replay after repeated source position: frozen_records={frozen_count} total_records={} elapsed={:?}",
            events.len(),
            start.elapsed(),
        );
        assert_eq!(
            warm,
            MembershipView::rebuild_finalized(&anchor, &events, &boundaries)?,
        );
        Ok(())
    }

    #[test]
    fn authority_queue_keeps_the_canonical_order_and_detects_cycles() -> Result<()> {
        let (_, mut events) = admission_chain(12, true)?;
        for (index, event) in events.iter_mut().enumerate() {
            event.time_ms = (index % 4) as u64;
        }
        events.reverse();
        assert_eq!(
            causal_order(&events)?,
            causal_order_with_repeated_positions(events.iter())?,
        );

        let mut repeated = events[0].clone();
        repeated.hash[0] ^= 1;
        events.push(repeated);
        assert_eq!(
            causal_order(&events)?,
            causal_order_with_repeated_positions(events.iter())?,
        );
        events.pop();

        let tip = super::super::AuthorityRef {
            device: events[0].device,
            authority_seq: events[0].authority.sequence,
            segment_seq: events[0].seq,
            hash: events[0].hash,
        };
        events.last_mut().unwrap().authority.dependencies.push(tip);
        assert!(matches!(
            causal_order(&events),
            Err(Error::Corrupted(message)) if message == "Authority dependencies cycle"
        ));
        Ok(())
    }

    #[test]
    fn member_active_clears_dormant_membership() -> Result<()> {
        use super::super::finality::MemberDormant;
        let key = DeviceKey::from_seed(&[31; 32])?;
        let device = key.device_id();
        let initial_epoch = genesis_epoch();
        let anchor = TrustAnchor {
            vault_id: VaultId([1; 16]),
            genesis_device: device,
            genesis_hash: [2; 32],
        };
        let mut view = MembershipView::default();
        view.genesis_epoch = Some(initial_epoch);
        view.members.insert(
            device,
            MemberRecord {
                device,
                name: String::new(),
                kx_pk: key.kx_public(),
                role: Role::Full,
                owner_label: "default".into(),
                access_role: super::super::AccessRole::ReadWrite,
                added_by: device,
                sealed_epoch_key_bundle: vec![],
                recovery_proof: vec![],
                enrollment_epoch: initial_epoch,
                max_format: 1,
                readable_content_schemes: Some(vec![1, 2]),
            },
        );
        let dormant = IndexRecord::MemberDormant(MemberDormant {
            device,
            last_position: SegmentRef {
                device,
                seq: 1,
                hash: [3; 32],
            },
            last_position_epoch_ms: 0,
            observed_epoch_ms: 0,
            offline_member_max_ms: 90 * crate::core::DAY_MS,
        });
        let mut event = AuthorityEvent {
            authority: Default::default(),
            record_body: super::super::encode_record_body(&dormant, device)?,
            record: dormant,
            device,
            seq: 2,
            epoch: initial_epoch,
            time_ms: 0,
            hash: [4; 32],
            deps: vec![],
            ordinal: 0,
        };
        view.apply_dormancy(&anchor, std::iter::empty(), &[&event], &BTreeSet::new())?;
        assert!(view.is_dormant(&device));
        let active = IndexRecord::MemberActive;
        let earlier = event.clone();
        event.seq = 3;
        event.record_body = super::super::encode_record_body(&active, device)?;
        event.record = active;
        view.apply_dormancy(
            &anchor,
            std::iter::empty(),
            &[&earlier, &event],
            &BTreeSet::new(),
        )?;
        assert!(!view.is_dormant(&device));

        let manager_key = DeviceKey::from_seed(&[47; 32])?;
        let manager = manager_key.device_id();
        let mut member = view.members.get(&device).ok_or(Error::Aborted)?.clone();
        member.device = manager;
        member.added_by = manager;
        member.kx_pk = manager_key.kx_public();
        member.access_role = AccessRole::Admin;
        view.members.insert(manager, member.clone());
        let admission = IndexRecord::Member(member);
        view.admissions.insert(
            manager,
            AuthorityEvent {
                record_body: super::super::encode_record_body(&admission, manager)?,
                record: admission,
                device: manager,
                seq: 1,
                ..earlier.clone()
            },
        );
        let mut concurrent = earlier.clone();
        concurrent.device = manager;
        concurrent.hash = [6; 32];
        concurrent.authority.sequence = 1;
        concurrent.record_body = super::super::encode_record_body(&concurrent.record, manager)?;

        for order in [
            [&earlier, &concurrent, &event],
            [&earlier, &event, &concurrent],
        ] {
            view.apply_dormancy(&anchor, std::iter::empty(), &order, &BTreeSet::new())?;
            assert!(view.is_dormant(&device));
            assert!(view.is_authorized(&device, u64::MAX));
        }
        event
            .authority
            .dependencies
            .push(crate::core::index::AuthorityRef {
                device: manager,
                authority_seq: 1,
                segment_seq: concurrent.seq,
                hash: concurrent.hash,
            });
        view.apply_dormancy(
            &anchor,
            std::iter::empty(),
            &[&earlier, &concurrent, &event],
            &BTreeSet::new(),
        )?;
        assert!(!view.is_dormant(&device));
        Ok(())
    }

    #[test]
    fn negotiated_format_uses_actual_support_and_excludes_every_revoked_member() -> Result<()> {
        let key = DeviceKey::from_seed(&[23; 32])?;
        let initial_epoch = genesis_epoch();
        let mut view = MembershipView::default();
        assert_eq!(view.write_format()?, 1);
        let member = MemberRecord {
            owner_label: "default".into(),
            access_role: crate::core::index::AccessRole::ReadWrite,
            device: key.device_id(),
            name: "synthetic capability".into(),
            kx_pk: key.kx_public(),
            role: Role::Full,
            added_by: key.device_id(),
            sealed_epoch_key_bundle: vec![],
            recovery_proof: vec![],
            enrollment_epoch: initial_epoch,
            max_format: 2,
            readable_content_schemes: Some(vec![1, 2]),
        };
        view.members.insert(member.device, member);
        assert_eq!(view.write_format()?, 1);
        assert_eq!(view.write_format_at(2, 1)?, 1);
        assert_eq!(view.write_format_at(2, 2)?, 2);
        assert!(view.write_format_at(1, 2).is_err());
        assert!(view.update(&key.device_id(), None, None, Some(1), None));
        assert_eq!(view.write_format_at(2, 1)?, 1);
        assert!(view.write_format_at(2, 2).is_err());
        assert!(view.update(&key.device_id(), None, None, Some(2), None));
        assert!(!view.update(&key.device_id(), None, None, Some(0), None));
        assert_eq!(
            crate::core::wire::required(view.get(&key.device_id()), "synthetic member")?.max_format,
            2
        );
        crate::core::wire::required(view.members.get_mut(&key.device_id()), "synthetic member")?
            .max_format = 0;
        assert!(view.write_format().is_err());
        view.accepted_through.insert(key.device_id(), u64::MAX);
        assert_eq!(view.write_format()?, 1);
        Ok(())
    }

    #[test]
    fn unknown_admission_body_survives_reopen_and_current_member_updates() -> Result<()> {
        let key = DeviceKey::from_seed(&[21; 32])?;
        let initial_epoch = genesis_epoch();
        let anchor = TrustAnchor {
            vault_id: VaultId([2; 16]),
            genesis_device: key.device_id(),
            genesis_hash: [3; 32],
        };
        let genesis = IndexRecord::Genesis;
        let member = MemberRecord {
            owner_label: "default".into(),
            access_role: crate::core::index::AccessRole::ReadWrite,
            device: key.device_id(),
            name: "synthetic original".into(),
            kx_pk: key.kx_public(),
            role: Role::Full,
            added_by: key.device_id(),
            sealed_epoch_key_bundle: synthetic_admission_bundle(),
            recovery_proof: vec![],
            enrollment_epoch: initial_epoch,
            max_format: 1,
            readable_content_schemes: Some(vec![1, 2]),
        };
        let mut raw_member = crate::core::wire::records::member_to_proto(&member)?.encode_to_vec();
        raw_member.extend_from_slice(&[0x98, 0x06, 7]);
        let mut raw_record = vec![0x8a, 0x01];
        prost::encoding::encode_varint(raw_member.len() as u64, &mut raw_record);
        raw_record.extend_from_slice(&raw_member);
        let member_body = HashedBytes::new(raw_record.clone());
        let member = super::super::decode_record_body(&member_body, key.device_id())?;
        let update = IndexRecord::MemberUpdate {
            name: Some("synthetic current".into()),
            role: Some(Role::Partial),
            max_format: Some(2),
            readable_content_schemes: None,
        };
        let events = vec![
            AuthorityEvent {
                record_body: super::super::encode_record_body(&genesis, key.device_id())?,
                authority: super::super::SegmentAuthority {
                    sequence: 1,
                    ..Default::default()
                },
                record: genesis,
                device: key.device_id(),
                seq: 1,
                epoch: initial_epoch,
                time_ms: 100,
                hash: anchor.genesis_hash,
                deps: vec![],
                ordinal: 0,
            },
            AuthorityEvent {
                record_body: member_body,
                authority: super::super::SegmentAuthority {
                    sequence: 1,
                    ..Default::default()
                },
                record: member,
                device: key.device_id(),
                seq: 1,
                epoch: initial_epoch,
                time_ms: 100,
                hash: anchor.genesis_hash,
                deps: vec![],
                ordinal: 1,
            },
            AuthorityEvent {
                record_body: super::super::encode_record_body(&update, key.device_id())?,
                authority: super::super::SegmentAuthority {
                    sequence: 2,
                    previous: Some(super::super::AuthorityRef {
                        device: key.device_id(),
                        authority_seq: 1,
                        segment_seq: 1,
                        hash: anchor.genesis_hash,
                    }),
                    dependencies: vec![],
                },
                record: update,
                device: key.device_id(),
                seq: 2,
                epoch: initial_epoch,
                time_ms: 200,
                hash: [5; 32],
                deps: vec![],
                ordinal: 0,
            },
        ];
        let stored = events
            .iter()
            .map(WireValue::encode_wire)
            .collect::<Result<Vec<_>>>()?;
        let reopened = stored
            .iter()
            .map(|bytes| AuthorityEvent::decode_wire(bytes))
            .collect::<Result<Vec<_>>>()?;
        let view = MembershipView::rebuild(&anchor, &reopened)?;
        let boundaries = [vec![reopened[0].reference()]];
        let mut cache = finality::FrozenMembershipCache::default();
        MembershipView::rebuild_finalized_cached(
            &anchor,
            &reopened[..2],
            &boundaries,
            Some(&mut cache),
        )?;
        assert_eq!(
            MembershipView::rebuild_finalized_cached(
                &anchor,
                &reopened,
                &boundaries,
                Some(&mut cache),
            )?,
            view,
        );
        let mut malformed = reopened.clone();
        malformed[2].authority.sequence = 1;
        assert!(
            MembershipView::rebuild_finalized_cached(
                &anchor,
                &malformed,
                &boundaries,
                Some(&mut cache),
            )
            .is_err()
        );
        let mut repeated = reopened.clone();
        let mut duplicate = repeated[2].clone();
        duplicate.record = IndexRecord::MemberUpdate {
            name: Some("same source position".into()),
            role: None,
            max_format: None,
            readable_content_schemes: None,
        };
        duplicate.record_body =
            super::super::encode_record_body(&duplicate.record, key.device_id())?;
        repeated.push(duplicate);
        assert_eq!(
            MembershipView::rebuild_finalized_cached(
                &anchor,
                &repeated,
                &boundaries,
                Some(&mut cache),
            )?,
            MembershipView::rebuild_finalized(&anchor, &repeated, &boundaries)?,
        );
        let current =
            crate::core::wire::required(view.get(&key.device_id()), "synthetic current member")?;
        assert_eq!(current.name, "synthetic current");
        assert_eq!(current.role, Role::Partial);
        assert_eq!(current.max_format, 2);
        assert_eq!(view.write_format()?, 1);
        let admission = crate::core::wire::required(
            view.admission_body(&key.device_id()),
            "synthetic admission",
        )?;
        assert_eq!(admission.body(), raw_record);
        let IndexRecord::Member(original) =
            super::super::decode_record_body(admission, key.device_id())?
        else {
            return Err(Error::Corrupted(
                "Expected synthetic member admission".into(),
            ));
        };
        assert_eq!(original.name, "synthetic original");
        assert_eq!(original.max_format, 1);
        super::super::validate_member_admission(admission, current)?;
        let mut changed = reopened[1].clone();
        if let IndexRecord::Member(member) = &mut changed.record {
            member.name = "synthetic forged cache".into();
        }
        assert!(changed.encode_wire().is_err());
        Ok(())
    }
    #[test]
    fn recovery_authorization_binds_owner_and_access_role_without_management_bypass() -> Result<()>
    {
        let device = DeviceKey::from_seed(&[31; 32])?;
        let recovery = crate::core::crypto::RecoveryKey::generate()?;
        let vault = VaultId([2; 16]);
        let initial_epoch = genesis_epoch();
        let mut member = MemberRecord {
            device: device.device_id(),
            name: "recovery declarations".into(),
            kx_pk: device.kx_public(),
            role: Role::Partial,
            owner_label: "owner/é".into(),
            access_role: super::super::AccessRole::Admin,
            added_by: device.device_id(),
            sealed_epoch_key_bundle: vec![],
            recovery_proof: vec![],
            enrollment_epoch: initial_epoch,
            max_format: 1,
            readable_content_schemes: Some(vec![1, 2]),
        };
        let body = enrollment_message(vault, &member)?;
        let mut message = Vec::with_capacity(
            crate::core::format::labels::RECOVERY_ENROLLMENT.len() + 1 + body.len(),
        );
        message.extend_from_slice(crate::core::format::labels::RECOVERY_ENROLLMENT.as_bytes());
        message.push(0);
        message.extend_from_slice(&body);
        let signature = crate::core::crypto::Signature::new(
            crate::core::crypto::SignatureAlgorithm::Ed25519,
            &recovery.sign(&message),
        )?;
        let signer = crate::core::crypto::PublicKey::new(
            crate::core::crypto::PublicKeyAlgorithm::Ed25519,
            &recovery.verification_key(),
        )?;
        member.recovery_proof = SignedBytes::from_parts_with_domain(
            crate::core::format::labels::RECOVERY_ENROLLMENT,
            body,
            signature,
            signer,
        )?
        .encode_protobuf();
        assert!(recovery_proof(
            vault,
            &member,
            &Some(recovery.verification_key())
        ));
        let mut altered = member.clone();
        altered.owner_label = "other owner".into();
        assert!(!recovery_proof(
            vault,
            &altered,
            &Some(recovery.verification_key())
        ));
        let mut altered = member.clone();
        altered.access_role = super::super::AccessRole::ReadWrite;
        assert!(!recovery_proof(
            vault,
            &altered,
            &Some(recovery.verification_key())
        ));
        let mut view = MembershipView::default();
        view.members.insert(member.device, member.clone());
        assert!(view.is_authorized(&member.device, u64::MAX));
        assert!(!view.can_manage_devices(&member.device));
        let original =
            super::super::encode_record_body(&IndexRecord::Member(member.clone()), member.device)?;
        let mut altered = member.clone();
        altered.owner_label = "other owner".into();
        assert!(super::super::validate_member_admission(&original, &altered).is_err());
        let mut altered = member;
        altered.access_role = super::super::AccessRole::ReadOnly;
        assert!(super::super::validate_member_admission(&original, &altered).is_err());
        Ok(())
    }
}
