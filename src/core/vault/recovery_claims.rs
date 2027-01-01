//! Local recovery notice decisions and the authenticated activation barrier.

use super::*;
use crate::core::index::SegmentRef;
use crate::core::storage::metadata_store::segment_key;
use prost::Message;
use serde::{Deserialize, Serialize};

/// This device's persistent decision about a recovery claim.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryDecision {
    /// The user has not decided; activation and descendants are held.
    #[default]
    Pending,
    /// Explicitly or automatically accepted on this device.
    Accepted,
    /// An explicit signed objection was published.
    Objected,
}

/// Authenticated claim status together with this device's local acknowledgement.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RecoveryClaimInfo {
    /// Exact claim segment; use this reference for accept or object.
    pub claim: SegmentRef,
    /// Claim publication time, Unix epoch milliseconds.
    pub time_epoch_ms: u64,
    /// Notice length fixed by the policy at the claim's causal position.
    pub notice_ms: u64,
    /// First observation on this device, Unix epoch milliseconds.
    pub first_seen_epoch_ms: u64,
    /// This device was an eligible existing member when the claim was made.
    pub can_object: bool,
    /// Local decision, independent of global claim validity.
    pub decision: RecoveryDecision,
    /// A valid objection permanently invalidated the claim.
    pub objected: bool,
    /// Claimant has been revoked, which invalidates its pending claim.
    pub revoked: bool,
    /// notice, activated, invalidated, or pending_decision.
    pub status: String,
    /// A valid, unrevoked activation currently grants management authority.
    pub activated: bool,
    /// The first activation held pending a local decision.
    pub paused_at: Option<SegmentRef>,
}

#[derive(Clone, Default)]
struct LocalClaim {
    first_seen_epoch_ms: u64,
    decision: RecoveryDecision,
    paused_at: Option<SegmentRef>,
}

impl WireValue for LocalClaim {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        Ok(crate::core::wire::metadata_generated::LocalRecoveryClaim {
            first_seen_epoch_ms: self.first_seen_epoch_ms,
            decision: match self.decision {
                RecoveryDecision::Pending => {
                    crate::core::wire::metadata_generated::LocalRecoveryClaimDecision::Undecided
                        as i32
                }
                RecoveryDecision::Accepted => {
                    crate::core::wire::metadata_generated::LocalRecoveryClaimDecision::Accepted
                        as i32
                }
                RecoveryDecision::Objected => {
                    crate::core::wire::metadata_generated::LocalRecoveryClaimDecision::Objected
                        as i32
                }
            },
            paused_at: self
                .paused_at
                .as_ref()
                .map(crate::core::wire::index::segment_ref_to_proto),
        }
        .encode_to_vec())
    }
    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        let value: crate::core::wire::metadata_generated::LocalRecoveryClaim =
            crate::core::wire::decode_message(bytes)?;
        Ok(Self {
            first_seen_epoch_ms: value.first_seen_epoch_ms,
            decision: match crate::core::wire::metadata_generated::LocalRecoveryClaimDecision::try_from(value.decision) {
                Ok(crate::core::wire::metadata_generated::LocalRecoveryClaimDecision::Undecided) => RecoveryDecision::Pending,
                Ok(crate::core::wire::metadata_generated::LocalRecoveryClaimDecision::Accepted) => RecoveryDecision::Accepted,
                Ok(crate::core::wire::metadata_generated::LocalRecoveryClaimDecision::Objected) => RecoveryDecision::Objected,
                _ => return Err(Error::Corrupted("Invalid recovery decision".into())),
            },
            paused_at: value
                .paused_at
                .as_ref()
                .map(crate::core::wire::index::segment_ref_from_proto)
                .transpose()?,
        })
    }
}

fn local_key(claim: &SegmentRef) -> Vec<u8> {
    let mut key = segment_key(&claim.device, claim.seq).to_vec();
    key.extend_from_slice(&claim.hash);
    key
}

impl VaultInner {
    /// Observe only a fully authenticated view. No clock-based decisions here.
    pub(super) fn observe_claims(&self, view: &MembershipView) -> Result<()> {
        if view.claims.is_empty() {
            return Ok(());
        }
        let tx = self.db.write()?;
        for (reference, claim) in &view.claims {
            let key = local_key(reference);
            if tx
                .get_sealed::<LocalClaim>(Table::RecoveryClaims, &key)?
                .is_none()
            {
                tx.put_sealed(
                    Table::RecoveryClaims,
                    &key,
                    &LocalClaim {
                        first_seen_epoch_ms: self.clock.now_ms(),
                        ..Default::default()
                    },
                )?;
                if claim.electorate.contains(&self.device_id) {
                    tracing::warn!(claim_device = %reference.device, claim_seq = reference.seq, notice_ms = claim.notice_ms, "Recovery management claim observed; explicit accept or object is available");
                }
            }
        }
        tx.commit()
    }

    /// Register the barrier without accepting its activation or causal successors.
    pub(super) fn recovery_barriers(&self, view: &MembershipView) -> Result<Vec<SegmentRef>> {
        if view.claims.is_empty() {
            return Ok(Vec::new());
        }
        self.observe_claims(view)?;
        let tx = self.db.write()?;
        let mut held = Vec::new();
        for (reference, claim) in &view.claims {
            let Some(activation) = &claim.activation else {
                continue;
            };
            if claim.objected
                || view.activation_for(&claim.event.device) != Some(activation)
                || !claim.electorate.contains(&self.device_id)
            {
                continue;
            }
            let key = local_key(reference);
            let mut local = tx
                .get_sealed::<LocalClaim>(Table::RecoveryClaims, &key)?
                .ok_or_else(|| Error::Corrupted("Recovery notice missing".into()))?;
            if local.decision == RecoveryDecision::Pending {
                held.push(activation.reference());
                if local.paused_at.is_none() {
                    local.paused_at = Some(activation.reference());
                    tx.put_sealed(Table::RecoveryClaims, &key, &local)?;
                    tracing::warn!(claim_device = %reference.device, claim_seq = reference.seq, "Recovery activation held pending local decision");
                }
            }
        }
        tx.commit()?;
        Ok(held)
    }

    /// Proof-only admission may contain a claim and activation together. Keep
    /// the complete safe causal prefix so an objection can depend on the claim.
    pub(super) fn gate_recovery_proof(
        &self,
        view: &MembershipView,
        proof: &[Vec<u8>],
        keys: &BTreeMap<KeyEpoch, Zeroizing<[u8; 32]>>,
    ) -> Result<()> {
        let barriers = self.recovery_barriers(view)?;
        if barriers.is_empty() {
            return Ok(());
        }
        let mut safe_prefix = Vec::new();
        for bytes in proof {
            let header = segment::authenticated_header(bytes)?;
            let Some(key) = keys.get(&header.epoch) else {
                continue;
            };
            let decoded = segment::decode_from_epoch_keys(
                bytes,
                &segment::index_key(key),
                Some(self.genesis_key_epoch),
                keys,
                &crate::core::index::manifest::UnresolvedPages,
            )?;
            if barriers.iter().any(|barrier| {
                decoded.device == barrier.device && decoded.seq >= barrier.seq
                    || decoded
                        .causality
                        .listed
                        .iter()
                        .any(|dep| dep.device == barrier.device && dep.seq >= barrier.seq)
            }) {
                continue;
            }
            safe_prefix.push(bytes.clone());
        }
        // The speculative full proof may contain unauthorized key candidates.
        // Authenticate the safe prefix and learn only keys authorized by that
        // prefix before retaining any of its bytes across reopen.
        let events = super::devices::verified_authority_at(
            &self.db.read()?,
            &self.trust_anchor,
            &safe_prefix,
            keys,
        )?;
        let prefix_view = self.rebuild_membership(&events, None)?;
        let mut permitted = copy_epoch_keys(&self.epoch_keys);
        loop {
            let before = permitted.len();
            super::authority_keys::learn_keys(self, &prefix_view, &events, &mut permitted)?;
            if permitted.len() == before {
                break;
            }
        }
        for bytes in &safe_prefix {
            let header = segment::authenticated_header(bytes)?;
            if !permitted.get(&header.epoch).is_some_and(|key| {
                keys.get(&header.epoch)
                    .is_some_and(|candidate| **candidate == **key)
            }) {
                return Err(Error::Corrupted(
                    "Recovery notice prefix uses an unauthorized epoch".into(),
                ));
            }
        }
        let tx = self.db.write()?;
        let mut prefix_changed = false;
        for bytes in &safe_prefix {
            let header = segment::authenticated_header(bytes)?;
            let position = segment_key(&header.device, header.seq);
            if tx
                .get_plain::<Vec<u8>>(Table::BootstrapSources, &position)?
                .is_none()
            {
                tx.put_plain(Table::BootstrapSources, &position, bytes)?;
                prefix_changed = true;
            }
            super::devices::record_proof_clock(&tx, bytes, &keys, None)?;
        }
        super::devices::archive_authority_proof(&tx, &safe_prefix, keys)?;
        for (epoch, key) in &permitted {
            if !self.epoch_keys.contains_key(epoch) {
                tx.put_epoch_key(*epoch, key)?;
                prefix_changed = true;
            }
        }
        if prefix_changed {
            tx.put_sealed(Table::Settings, b"recovery_prefix_replay", &1u32)?;
        }
        tx.commit()?;
        Err(Error::Locked(
            "Recovery activation awaits a local accept or object decision; list recovery claims"
                .into(),
        ))
    }

    pub(super) fn current_claims(&self) -> Result<Vec<RecoveryClaimInfo>> {
        self.observe_claims(&self.membership)?;
        let tx = self.db.read()?;
        self.membership.claims.iter().map(|(reference, claim)| {
            let local = tx.get_sealed::<LocalClaim>(Table::RecoveryClaims, &local_key(reference))?.ok_or_else(|| Error::Corrupted("Recovery notice missing".into()))?;
            let time_epoch_ms = claim.event.time_ms;
            Ok(RecoveryClaimInfo {
                claim: reference.clone(), time_epoch_ms, notice_ms: claim.notice_ms,
                first_seen_epoch_ms: local.first_seen_epoch_ms,
                can_object: claim.electorate.contains(&self.device_id), decision: local.decision,
                objected: claim.objected,
                revoked: !self.membership.is_authorized(&reference.device, u64::MAX),
                status: if claim.objected || !self.membership.is_authorized(&reference.device, u64::MAX) {
                    "invalidated"
                } else if local.decision == RecoveryDecision::Pending && local.paused_at.is_some() {
                    "pending_decision"
                } else if self.membership.activation_for(&reference.device).is_some() {
                    "activated"
                } else { "notice" }.into(),
                activated: !claim.objected && self.membership.can_manage_devices(&reference.device) && self.membership.activation_for(&reference.device).is_some_and(|activation| matches!(&activation.record, IndexRecord::RecoveryClaimActivation { claim, .. } if claim == reference)),
                paused_at: local.paused_at,
            })
        }).collect()
    }
}

impl Vault {
    /// Announce this provisional recovery member's request for management.
    pub fn recovery_claim(&self) -> Result<SegmentRef> {
        self.audited(crate::core::audit::AuditOperation::Device,||{
        let mut inner = self.lock_inner()?;
        if !inner.membership.is_authorized(&inner.device_id, u64::MAX)
            || inner.membership.can_manage_devices(&inner.device_id)
            || !inner
                .membership
                .get(&inner.device_id)
                .is_some_and(|member| {
                    member.added_by == inner.device_id && !member.recovery_proof.is_empty()
                })
            || inner
                .membership
                .claims
                .values()
                .any(|claim| claim.event.device == inner.device_id && !claim.objected)
        {
            return Err(Error::PermissionDenied(
                "An unratified recovery member without an active claim is required".into(),
            ));
        }
        let _intro = inner.authority_events()?.into_iter().find(|event| matches!(&event.record, IndexRecord::Member(member) if member.device == inner.device_id && member.added_by == inner.device_id)).ok_or_else(|| Error::Corrupted("Recovery introduction missing".into()))?;
        let device = inner.device_id;
        inner.commit(vec![IndexRecord::RecoveryClaim])?;
        let reference = inner
            .membership
            .claims
            .keys()
            .filter(|claim| claim.device == device)
            .max_by_key(|claim| claim.seq)
            .cloned()
            .ok_or_else(|| Error::Corrupted("Published recovery claim was not accepted".into()))?;
        inner.observe_claims(&inner.membership)?;
        Ok(reference)

        })
    }

    /// List authenticated notices and local decisions, including held proofs.
    pub fn recovery_claims(&self) -> Result<Vec<RecoveryClaimInfo>> {
        self.audited(crate::core::audit::AuditOperation::Device, || {
            let result: Result<Vec<RecoveryClaimInfo>> = (|| {
                let mut inner = self.lock_inner()?;
                inner.refresh_authority(false)?;
                inner.current_claims()
            })();
            if let Ok(value) = result.as_ref() {
                crate::core::audit::scope::results(value.len() as u64);
            }
            result
        })
    }

    /// Accept locally; no shared authorization record is published.
    pub fn accept_recovery_claim(&self, reference: &SegmentRef) -> Result<()> {
        self.audited(crate::core::audit::AuditOperation::Device, || {
            let mut inner = self.lock_inner()?;
            inner.refresh_authority(false)?;
            if !inner.membership.claims.contains_key(reference) {
                return Err(Error::InvalidConfig("Unknown recovery claim".into()));
            }
            let tx = inner.db.write()?;
            let key = local_key(reference);
            let mut local = tx
                .get_sealed::<LocalClaim>(Table::RecoveryClaims, &key)?
                .unwrap_or(LocalClaim {
                    first_seen_epoch_ms: inner.clock.now_ms(),
                    ..Default::default()
                });
            if local.decision == RecoveryDecision::Objected {
                return Err(Error::PermissionDenied(
                    "A signed objection cannot be undone".into(),
                ));
            }
            local.decision = RecoveryDecision::Accepted;
            local.paused_at = None;
            tx.put_sealed(Table::RecoveryClaims, &key, &local)?;
            tx.commit()
        })
    }

    /// Publish an explicit objection before adopting the activation.
    pub fn object_recovery_claim(&self, reference: &SegmentRef) -> Result<()> {
        self.audited(crate::core::audit::AuditOperation::Device, || {
            let mut inner = self.lock_inner()?;
            inner.refresh_authority(true)?;
            inner.observe_claims(&inner.membership)?;
            let claim = inner
                .membership
                .claims
                .get(reference)
                .ok_or_else(|| Error::InvalidConfig("Unknown recovery claim".into()))?;
            if !claim.electorate.contains(&inner.device_id) {
                return Err(Error::PermissionDenied(
                    "Only an eligible existing member may object".into(),
                ));
            }
            let key = local_key(reference);
            let mut local = inner
                .db
                .read()?
                .get_sealed::<LocalClaim>(Table::RecoveryClaims, &key)?
                .ok_or_else(|| Error::Corrupted("Recovery notice missing".into()))?;
            // Merely accepting locally may be undone until activation is actually in deps.
            let deps = apply::applied_deps(&inner.db.read()?, &inner.device_id)?;
            if claim.activation.as_ref().is_some_and(|activation| {
                deps.iter()
                    .any(|dep| dep.device == activation.device && dep.seq >= activation.seq)
            }) {
                return Err(Error::PermissionDenied(
                    "Activation is already in the local causal past".into(),
                ));
            }
            inner.commit(vec![IndexRecord::RecoveryObjection {
                claim: reference.clone(),
            }])?;
            local.decision = RecoveryDecision::Objected;
            local.paused_at = None;
            let tx = inner.db.write()?;
            tx.put_sealed(Table::RecoveryClaims, &key, &local)?;
            tx.commit()
        })
    }

    /// Activate this member's outstanding claim after its fixed notice deadline.
    pub fn activate_recovery_claim(&self) -> Result<bool> {
        self.audited(crate::core::audit::AuditOperation::Device, || {
            let mut inner = self.lock_inner()?;
            if !inner.membership.is_authorized(&inner.device_id, u64::MAX) {
                return Ok(false);
            }
            let Some(claim) = inner.membership.claims.values().find(|claim| {
                claim.event.device == inner.device_id
                    && !claim.objected
                    && claim.activation.is_none()
            }) else {
                return Ok(false);
            };
            let time_epoch_ms = claim.event.time_ms;
            let due = time_epoch_ms.checked_add(claim.notice_ms);
            if !due.is_some_and(|due| inner.clock.now_ms() >= due) {
                return Err(Error::PermissionDenied(
                    "Recovery notice has not elapsed".into(),
                ));
            }
            let reference = claim.event.reference();
            inner.commit(vec![IndexRecord::RecoveryClaimActivation {
                claim: reference,
            }])?;
            Ok(true)
        })
    }

    /// Configure unattended acceptance. False only warns and waits for a person.
    pub fn set_recovery_auto_accept(&self, enabled: bool) -> Result<()> {
        self.audited(crate::core::audit::AuditOperation::Device, || {
            let inner = self.lock_inner()?;
            let tx = inner.db.write()?;
            tx.put_sealed(
                Table::Settings,
                b"recovery_auto_accept",
                &u32::from(enabled),
            )?;
            tx.commit()
        })
    }

    /// Background maintenance only: accept after a full local observation period,
    /// activate this device's due claim, and never publish an objection.
    pub fn maintain_recovery_claims(&self) -> Result<bool> {
        // A daemon polls this every interval. With no claim there is nothing to
        // maintain, so an idle poll records no audit attempt; any error takes
        // the audited path below and is recorded there.
        let idle = (|| -> Result<bool> {
            let inner = self.lock_inner()?;
            Ok(inner.membership.claims.is_empty()
                && inner
                    .db
                    .read()?
                    .range_raw(Table::RecoveryClaims, &[], None, 1)?
                    .is_empty())
        })();
        if matches!(idle, Ok(true)) {
            return Ok(false);
        }
        self.audited(crate::core::audit::AuditOperation::Device,||{
        let claims = self.recovery_claims()?;
        let (now, enabled) = {
            let inner = self.lock_inner()?;
            (
                inner.clock.now_ms(),
                inner
                    .db
                    .read()?
                    .get_sealed::<u32>(Table::Settings, b"recovery_auto_accept")?
                    .unwrap_or(1)
                    != 0,
            )
        };
        let mut changed = false;
        for claim in claims {
            if enabled
                && !claim.revoked
                && claim.can_object
                && !claim.objected
                && claim.decision == RecoveryDecision::Pending
                && claim
                    .first_seen_epoch_ms
                    .checked_add(claim.notice_ms)
                    .is_some_and(|deadline| now >= deadline)
            {
                self.accept_recovery_claim(&claim.claim)?;
                tracing::info!(claim_device = %claim.claim.device, claim_seq = claim.claim.seq, "Recovery claim automatically accepted after the local notice period");
                changed = true;
            }
        }
        match self.activate_recovery_claim() {
            Ok(activated) => changed |= activated,
            Err(Error::PermissionDenied(_)) => {}
            Err(error) => return Err(error),
        }
        Ok(changed)

        })
    }
}

#[cfg(test)]
#[path = "recovery_claim_tests.rs"]
mod tests;
