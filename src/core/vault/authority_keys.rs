//! Stage member-specific epoch keys from complete authenticated authority proofs.

use super::devices::{
    open_member_epoch_key, usable_admission_keys, validate_epoch_key, verified_admission_keys,
    verified_authority_at, verified_epoch_chain, verify_anchored_genesis,
};
use super::*;
use crate::core::LogicalArtifactLimits;
use crate::core::index::membership::AuthorityEvent;
use crate::core::storage::metadata_store::segment_key;
use std::collections::BTreeSet;

/// One operation's complete original union and the state already authenticated
/// from it. This private, non-serializable value never crosses a Vault lock,
/// substitutes a projection for signed bytes, or authorizes a peer by itself.
struct VerifiedAuthorityState {
    keys_secret: BTreeMap<KeyEpoch, Zeroizing<[u8; 32]>>,
    proof: Vec<Vec<u8>>,
    events: Vec<AuthorityEvent>,
    membership: MembershipView,
}

/// Candidate discovery deliberately crosses gaps, but never grants authority.
/// Candidates remain local until the complete proof and final key closure pass.
fn discover_keys(
    inner: &VaultInner,
    proof: &[Vec<u8>],
    keys: &mut BTreeMap<KeyEpoch, Zeroizing<[u8; 32]>>,
) -> Result<()> {
    for bytes in proof {
        let header = segment::verify_signature(bytes)?;
        inner.check_format_block(&header.device, header.seq)?;
        let Some(key) = keys.get(&header.epoch) else {
            continue;
        };
        let entry = segment::decode_from_epoch_keys(
            bytes,
            &segment::index_key(key),
            Some(inner.genesis_key_epoch),
            keys,
            &crate::core::index::manifest::UnresolvedPages,
        )?;
        entry.validate_record_bodies()?;
        if entry.vault_id != inner.vault_id {
            return Err(Error::Corrupted(
                "Authority belongs to another vault".into(),
            ));
        }
        for record in &entry.records {
            match record {
                IndexRecord::Member(member) if member.device == inner.device_id => {
                    let learned = usable_admission_keys(inner.device()?, member, &inner.vault_id);
                    for (epoch, key) in learned {
                        stage_key(keys, epoch, key)?;
                    }
                }
                IndexRecord::EpochKeys { epoch, wraps, .. }
                | IndexRecord::EpochWrap { epoch, wraps } => {
                    if let Some((_, sealed)) =
                        wraps.iter().find(|(device, _)| *device == inner.device_id)
                        && let Some(key) =
                            open_member_epoch_key(inner.device()?, sealed, &inner.vault_id, *epoch)
                    {
                        stage_key(keys, *epoch, key)?;
                    }
                }
                _ => continue,
            }
            if let IndexRecord::EpochKeys {
                epoch,
                parents,
                historical_key_epochs,
                prev_key_under_new,
                ..
            } = record
            {
                if let Some(key) = keys.get(epoch).cloned() {
                    let old = verified_epoch_chain(
                        &key,
                        prev_key_under_new,
                        &inner.vault_id,
                        *epoch,
                        parents,
                        historical_key_epochs,
                    );
                    for (id, old_key) in old {
                        stage_key(keys, id, old_key)?;
                    }
                }
            }
        }
    }
    Ok(())
}

fn stage_key(
    keys: &mut BTreeMap<KeyEpoch, Zeroizing<[u8; 32]>>,
    epoch: KeyEpoch,
    key: Zeroizing<[u8; 32]>,
) -> Result<()> {
    validate_epoch_key(epoch, &key)?;
    if keys.get(&epoch).is_some_and(|known| **known != *key) {
        return Err(Error::Corrupted(
            "Historical key conflicts with a known epoch".into(),
        ));
    }
    keys.insert(epoch, key);
    Ok(())
}

pub(super) fn learn_keys(
    inner: &VaultInner,
    membership: &MembershipView,
    events: &[AuthorityEvent],
    keys: &mut BTreeMap<KeyEpoch, Zeroizing<[u8; 32]>>,
) -> Result<()> {
    if !membership.is_authorized(&inner.device_id, u64::MAX) {
        return Ok(());
    }
    let learned = verified_admission_keys(inner, membership, events)?;
    for (epoch, key) in learned {
        stage_key(keys, epoch, key)?;
    }
    for event in events {
        if !membership.accepts_epoch_keys(event) {
            continue;
        }
        match &event.record {
            IndexRecord::EpochKeys {
                epoch,
                wraps,
                parents,
                historical_key_epochs,
                prev_key_under_new,
                ..
            } => {
                let key = if let Some(key) = keys.get(epoch) {
                    Some(key.clone())
                } else if let Some((_, sealed)) =
                    wraps.iter().find(|(device, _)| *device == inner.device_id)
                {
                    open_member_epoch_key(inner.device()?, sealed, &inner.vault_id, *epoch)
                } else {
                    None
                };
                if let Some(key) = key {
                    validate_epoch_key(*epoch, &key)?;
                    let old = verified_epoch_chain(
                        &key,
                        prev_key_under_new,
                        &inner.vault_id,
                        *epoch,
                        parents,
                        historical_key_epochs,
                    );
                    for (id, old_key) in old {
                        stage_key(keys, id, old_key)?;
                    }
                    stage_key(keys, *epoch, key)?;
                }
            }
            IndexRecord::EpochWrap { epoch, wraps } => {
                if !keys.contains_key(epoch)
                    && let Some((_, sealed)) =
                        wraps.iter().find(|(device, _)| *device == inner.device_id)
                    && let Some(key) =
                        open_member_epoch_key(inner.device()?, sealed, &inner.vault_id, *epoch)
                {
                    stage_key(keys, *epoch, key)?;
                }
            }
            _ => continue,
        }
    }
    Ok(())
}

impl VaultInner {
    /// Incremental peers may offer a historical-key relay after a key gap.
    /// Retain bounded ciphertext candidates, never unauthenticated key state.
    pub(super) fn buffer_authority_keys(
        &mut self,
        bytes: &[u8],
        limits: LogicalArtifactLimits,
    ) -> Result<()> {
        let header = segment::verify_signature(bytes)?;
        self.check_format_block(&header.device, header.seq)?;
        let position = (header.device, header.seq);
        if self
            .pending_key_segments
            .get(&position)
            .is_some_and(|known| known != bytes)
        {
            return Err(Error::Corrupted("Pending authority chain fork".into()));
        }
        let size_bytes: usize = self.pending_key_segments.values().map(Vec::len).sum();
        let new_position = !self.pending_key_segments.contains_key(&position);
        let next_size = size_bytes.saturating_add(if new_position { bytes.len() } else { 0 });
        let next_count = self
            .pending_key_segments
            .len()
            .saturating_add(usize::from(new_position));
        if let Err(error) = limits
            .check_size(next_size)
            .and_then(|()| limits.check_entries(next_count))
        {
            tracing::debug!(%error, "Deferred key proof exceeds the local artifact budget");
            return Ok(());
        }
        if new_position {
            self.pending_key_segments.insert(position, bytes.to_vec());
        }
        let proof = self
            .pending_key_segments
            .values()
            .cloned()
            .collect::<Vec<_>>();
        let keys = match self.keys_from_authority(&proof, limits) {
            Ok(keys) => keys,
            Err(error @ Error::UnsupportedFormat { .. }) => return Err(error),
            Err(error) => {
                tracing::debug!(%error, "Buffered key proof has not established usable authority");
                return Ok(());
            }
        };
        let saved = self.save_authority_keys(keys)?;
        if saved > 0 {
            self.pending_key_segments.clear();
        }
        Ok(())
    }

    fn save_authority_keys(
        &mut self,
        keys: BTreeMap<KeyEpoch, Zeroizing<[u8; 32]>>,
    ) -> Result<usize> {
        let count = keys.len().saturating_sub(self.epoch_keys.len());
        if count == 0 {
            return Ok(0);
        }
        let retained = retain_epoch_keys(&keys)?;
        let tx = self.db.write()?;
        for (id, key) in &keys {
            tx.put_epoch_key(*id, key)?;
        }
        tx.commit()?;
        (self.epoch_keys, self.index_keys) = retained;
        Ok(count)
    }

    /// Verify against local authority without mutating memory or the database.
    /// New keys are opened only from accepted management events for this member.
    pub(super) fn keys_from_authority(
        &self,
        remote: &[Vec<u8>],
        limits: LogicalArtifactLimits,
    ) -> Result<BTreeMap<KeyEpoch, Zeroizing<[u8; 32]>>> {
        Ok(self.verified_authority_state(remote, limits)?.keys_secret)
    }

    fn verified_authority_state(
        &self,
        remote: &[Vec<u8>],
        limits: LogicalArtifactLimits,
    ) -> Result<VerifiedAuthorityState> {
        self.verified_authority_union(remote, limits, self.authority_segments()?)
    }

    fn verified_authority_union(
        &self,
        remote: &[Vec<u8>],
        limits: LogicalArtifactLimits,
        mut proof: Vec<Vec<u8>>,
    ) -> Result<VerifiedAuthorityState> {
        limits.check_proof(remote)?;
        limits.check_proof(&proof)?;
        limits.union_working_limits()?.check_entries(
            proof
                .len()
                .checked_add(remote.len())
                .ok_or_else(|| Error::Corrupted("Authority union entry overflow".into()))?,
        )?;
        proof
            .try_reserve_exact(remote.len())
            .map_err(|_| Error::Unsupported("Cannot reserve authority union".into()))?;
        limits
            .union_working_limits()?
            .append_proof(&mut proof, remote)?;
        proof = super::devices::filter_closed_authority(&self.db.read()?, &proof)?;
        for bytes in &proof {
            let header = segment::verify_signature(bytes)?;
            self.check_format_block(&header.device, header.seq)?;
        }
        verify_anchored_genesis(&self.trust_anchor, &proof, &self.epoch_keys)?;
        let mut keys = copy_epoch_keys(&self.epoch_keys);
        loop {
            let before = keys.len();
            discover_keys(self, &proof, &mut keys)?;
            if keys.len() == before {
                break;
            }
        }
        let events = verified_authority_at(&self.db.read()?, &self.trust_anchor, &proof, &keys)?;
        let membership = self.rebuild_membership(&events, None)?;
        if !membership.is_authorized(&self.device_id, u64::MAX) {
            return Err(Error::Corrupted("Member is revoked or unauthorized".into()));
        }
        self.gate_recovery_proof(&membership, &proof, &keys)?;
        // A later decrypted revocation may invalidate an earlier apparent
        // manager. Recompute the permitted key closure from the original keys
        // using final authority before returning any learned key to the caller.
        let mut permitted = copy_epoch_keys(&self.epoch_keys);
        loop {
            let before = permitted.len();
            learn_keys(self, &membership, &events, &mut permitted)?;
            if permitted.len() == before {
                break;
            }
        }
        let provisional = keys
            .iter()
            .filter_map(|(id, key)| {
                permitted
                    .get(id)
                    .is_none_or(|allowed| **allowed != **key)
                    .then_some(*id)
            })
            .collect::<BTreeSet<_>>();
        if !provisional.is_empty() {
            // Retain rejected permission carriers as historical evidence.
            // A new key opened provisionally from such a carrier carries no
            // authority and must not become a retained decryption key either.
            let allowed_epochs = membership.key_epochs();
            let rejected_openings: BTreeSet<_> = events
                .iter()
                .filter_map(|event| match &event.record {
                    IndexRecord::EpochKeys { epoch, .. }
                        if membership
                            .accepted_through(&event.device)
                            .is_some_and(|cutoff| event.seq > cutoff)
                            && !membership.epochs.contains_key(&event.epoch)
                            && allowed_epochs.contains(&event.epoch)
                            && permitted.contains_key(&event.epoch) =>
                    {
                        Some(*epoch)
                    }
                    _ => None,
                })
                .collect();
            if !provisional.is_subset(&rejected_openings) {
                return Err(Error::Corrupted(
                    "Final authority rejects learned epoch keys".into(),
                ));
            }
            // All originals used to verify this proof must remain readable
            // under the exact same keys after discarding provisional material.
            for bytes in &proof {
                let header = segment::peek_header(bytes)?;
                if permitted.get(&header.epoch) != keys.get(&header.epoch) {
                    return Err(Error::Corrupted(
                        "Final authority rejects the key of a proof carrier".into(),
                    ));
                }
            }
        }
        Ok(VerifiedAuthorityState {
            keys_secret: permitted,
            proof,
            events,
            membership,
        })
    }
}

impl Vault {
    /// Export complete encrypted admission chains checked against local
    /// aggregate budgets, without replaying their file effects.
    pub fn export_authority_proof(&self, limits: LogicalArtifactLimits) -> Result<Vec<Vec<u8>>> {
        if self.own_dormant()? {
            return Err(Error::Locked(
                "This device is dormant; member return is required".into(),
            ));
        }
        if !self.abandoned_source_writes()?.is_empty() {
            return Err(Error::Locked(
                "Local writes depend on an abandoned member source".into(),
            ));
        }
        self.audited(crate::core::audit::AuditOperation::SyncPublish, || {
            let result: Result<Vec<Vec<u8>>> = (|| {
                let mut inner = self.lock_inner()?;
                inner.flush_pending_records()?;
                let proof = inner.authority_segments()?;
                limits.check_proof(&proof)?;
                Ok(proof)
            })();
            if let Ok(value) = result.as_ref() {
                crate::core::audit::scope::results(value.len() as u64);
            }
            result
        })
    }

    /// Export the complete causal closure of permission originals for peer
    /// admission. Ordinary file suffixes travel through the normal sync path.
    pub fn export_peer_authority_proof(
        &self,
        limits: LogicalArtifactLimits,
    ) -> Result<Vec<Vec<u8>>> {
        if self.own_dormant()? {
            return Err(Error::Locked(
                "This device is dormant; member return is required".into(),
            ));
        }
        if !self.abandoned_source_writes()?.is_empty() {
            return Err(Error::Locked(
                "Local writes depend on an abandoned member source".into(),
            ));
        }
        self.audited(crate::core::audit::AuditOperation::SyncPublish, || {
            let result: Result<Vec<Vec<u8>>> = (|| {
                let mut inner = self.lock_inner()?;
                inner.flush_pending_records()?;
                let proof = inner.peer_authority_segments(limits)?;
                limits.check_proof(&proof)?;
                Ok(proof)
            })();
            if let Ok(value) = result.as_ref() {
                crate::core::audit::scope::results(value.len() as u64);
            }
            result
        })
    }

    /// Atomically admit a peer using complete original signed authority chains
    /// within local budgets. Rejection leaves keys and authority unchanged;
    /// admission does not apply remote file effects or advance the sync frontier.
    pub fn admit_authority_proof(
        &self,
        peer: DeviceId,
        proof: &[Vec<u8>],
        limits: LogicalArtifactLimits,
    ) -> Result<()> {
        if !self.abandoned_source_writes()?.is_empty() {
            return Err(Error::Locked(
                "Local writes depend on an abandoned member source".into(),
            ));
        }
        self.audited(crate::core::audit::AuditOperation::SyncImport, || {
            limits.check_proof(proof)?;
            let mut inner = self.lock_inner()?;
            // The existing verifier has already checked this exact original union,
            // final key closure and membership. Reuse its result while the same
            // mutex guard keeps the local bytes, keys and policy unchanged. Preserve
            // every union occurrence and its order; this performs no deduplication.
            let VerifiedAuthorityState {
                keys_secret: keys,
                proof: merged,
                events,
                mut membership,
            } = inner.verified_authority_union(
                proof,
                limits,
                inner.peer_authority_segments(limits)?,
            )?;
            {
                let tx = inner.db.read()?;
                for bytes in &merged {
                    let header = segment::verify_signature(bytes)?;
                    if super::sync::source_is_held(&inner, &tx, header.device, header.seq, None)? {
                        return Err(Error::Locked(
                            "Authority proof contains a source held by a vote lock".into(),
                        ));
                    }
                }
            }
            let local = inner.peer_authority_segments(limits)?;
            limits.check_proof(&local)?;
            let known: BTreeMap<_, _> = local
                .iter()
                .map(|bytes| {
                    let header = segment::verify_signature(bytes)?;
                    Ok(((header.device, header.seq), segment::segment_hash(bytes)))
                })
                .collect::<Result<_>>()?;
            if !membership.is_authorized(&peer, u64::MAX)
                || !membership.is_authorized(&inner.device_id, u64::MAX)
            {
                return Err(Error::InvalidConfig(
                    "Peer authority does not authorize both devices".into(),
                ));
            }
            let authority_changed = events != inner.authority_events()?;
            let new_proof = proof
                .iter()
                .filter(|bytes| {
                    segment::peek_header(bytes)
                        .is_ok_and(|header| !known.contains_key(&(header.device, header.seq)))
                })
                .collect::<Vec<_>>();
            if !authority_changed && new_proof.is_empty() && keys.len() == inner.epoch_keys.len() {
                return Ok(());
            }
            let mut config = inner
                .db
                .get_vault_config()?
                .ok_or_else(|| Error::Corrupted("Vault config missing".into()))?;
            let recovery_changed =
                crate::core::storage::unlock_sources::recovery_auto_enabled(&inner.db)?
                    && config.recovery_pk != membership.recovery_pk;
            if recovery_changed {
                config.recovery_pk = membership.recovery_pk;
                config.recovery_wrap = if let Some(public_key) = &config.recovery_pk {
                    crate::core::crypto::seal::seal(
                        public_key,
                        &encoded_local_secrets(&local_secrets(
                            inner.device()?.seed_bytes(),
                            &inner.local_key,
                        ))?,
                        crate::core::format::labels::LOCAL_SECRETS,
                        &[],
                    )?
                } else {
                    Vec::new()
                };
            }
            let retained = retain_epoch_keys(&keys)?;
            inner.flush_pending_records()?;
            let tx = inner.db.write()?;
            // The bootstrap table is verified on its own when reopening. Retain
            // the entire merged causal closure, including local predecessors of
            // a remote proof, rather than only its newly seen positions.
            for bytes in &merged {
                let header = segment::verify_signature(bytes)?;
                let position = segment_key(&header.device, header.seq);
                if tx
                    .get_plain::<Vec<u8>>(Table::BootstrapSources, &position)?
                    .is_none()
                {
                    tx.put_plain(Table::BootstrapSources, &position, bytes)?;
                }
                super::devices::record_proof_clock(&tx, bytes, &keys, None)?;
            }
            super::devices::archive_authority_proof(&tx, &merged, &keys)?;
            for (epoch, key) in &keys {
                if !inner.epoch_keys.contains_key(epoch) {
                    tx.put_epoch_key(*epoch, key)?;
                }
            }
            if recovery_changed {
                crate::core::storage::unlock_sources::stage_config(&tx, &config)?;
            }
            let peer_update;
            if authority_changed {
                super::devices::replay_derived(
                    &tx,
                    &mut membership,
                    inner.vault_id,
                    inner.device_id,
                    &retained.1,
                    keys.get(&inner.genesis_key_epoch)
                        .ok_or_else(|| Error::Corrupted("Replay master key is missing".into()))?,
                    false,
                )?;
                crate::core::storage::retirement_work::process_due(
                    &tx,
                    inner.device_id,
                    inner.clock.now_ms(),
                )?;
                let live_units = inner.stage_retired_versions(&tx)?;
                let discarded_local = inner.stage_all_shadowed_local(&tx)?;
                peer_update = Some(
                    inner
                        .content_access_live
                        .prepare_peer_membership(&membership)?,
                );
                inner
                    .cas
                    .allow_live_units_after_commit(&live_units, || tx.commit())?;
                inner.finish_shadowed_local(&discarded_local);
            } else {
                peer_update = None;
                tx.commit()?;
            }
            (inner.epoch_keys, inner.index_keys) = retained;
            if let Some(epoch) = membership.current_epoch() {
                inner.current_epoch = epoch;
                if let Some(hub) = inner
                    .audit_generation
                    .as_ref()
                    .and_then(std::sync::Weak::upgrade)
                {
                    if let Some(key) = inner.epoch_keys.get(&epoch) {
                        hub.update_epoch(epoch, key)?;
                    }
                }
            }
            if authority_changed {
                inner.membership = membership;
            }
            if let Some(update) = peer_update {
                update.commit(&inner.membership)?;
            }
            Ok(())
        })
    }

    /// Learn member-sealed epoch keys from complete verified authority chains
    /// within local budgets, returning the number of newly learned keys.
    /// File replay and frontier advancement remain ordinary import operations.
    pub fn import_authority_keys(
        &self,
        proof: &[Vec<u8>],
        limits: LogicalArtifactLimits,
    ) -> Result<usize> {
        let receive_only = self.own_dormant()? || !self.abandoned_source_writes()?.is_empty();
        self.audited(crate::core::audit::AuditOperation::SyncImport, || {
            limits.check_proof(proof)?;
            let mut inner = self.lock_inner()?;
            let keys = inner.keys_from_authority(proof, limits)?;
            if !receive_only {
                inner.flush_pending_records()?;
            }
            inner.save_authority_keys(keys)
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use crate::core::index::{BatchPart, FileId, ImportOutcome, SegmentRef, VersionBody};

    fn enroll(root: &std::path::Path, name: &str, manager: &Vault) -> Vault {
        let pending = super::super::devices::PendingDevice::new(name).unwrap();
        let bundle = manager.enroll_device(&pending.request().unwrap()).unwrap();
        pending
            .complete(
                root.join(name),
                "pw",
                &bundle,
                crate::core::LogicalArtifactLimits::default(),
            )
            .unwrap()
    }

    fn exchange(from: &Vault, to: &Vault) {
        let mut pending = from.export_segments_since(&[]).unwrap();
        for _ in 0..32 {
            pending.retain(|(_, bytes)| {
                matches!(
                    to.import_segment(bytes).unwrap(),
                    ImportOutcome::Deferred { .. }
                )
            });
            if pending.is_empty() {
                return;
            }
        }
        assert!(pending.is_empty(), "incomplete exchange");
    }

    #[test]
    fn pre_release_authority_baseline() {
        use std::io::Write;

        let root = tempfile::tempdir().unwrap();
        let owner = Vault::create(root.path().join("owner"), "pw").unwrap();
        let recipient = enroll(root.path(), "recipient", &owner);
        let mut rotations = Vec::new();
        let mut previous_epoch = owner.lock_inner().unwrap().genesis_key_epoch;
        for _ in 0..2 {
            let mut inner = owner.lock_inner().unwrap();
            let public = inner.membership.recovery_pk;
            let verify = inner.membership.recovery_verify_pk;
            let records = inner.new_epoch_records(public, verify, None, None).unwrap();
            let IndexRecord::EpochKeys {
                epoch,
                parents,
                prev_key_under_new,
                ..
            } = records.last().unwrap()
            else {
                panic!("rotation did not generate EpochKeys");
            };
            assert_eq!(parents, &[previous_epoch]);
            let frame: crate::core::wire::generated::AeadCiphertext =
                crate::core::wire::decode_message(prev_key_under_new).unwrap();
            assert_eq!(frame.ciphertext.len(), 90);
            let epoch = *epoch;
            inner.commit(records).unwrap();
            let (bytes, entry) = inner
                .authority_segments()
                .unwrap()
                .into_iter()
                .filter_map(|bytes| {
                    let header = segment::peek_header(&bytes).unwrap();
                    if header.epoch != previous_epoch {
                        return None;
                    }
                    let key = inner.index_keys[&header.epoch].snapshot();
                    let entry = segment::decode(&bytes, &key).unwrap();
                    entry.records.iter().any(|record| {
                        matches!(record, IndexRecord::EpochKeys { epoch: id, .. } if *id == epoch)
                    }).then_some((bytes, entry))
                })
                .next()
                .unwrap();
            assert_eq!(entry.epoch, previous_epoch);
            assert_ne!(entry.epoch, epoch);
            assert!(segment::decode(&bytes, &inner.index_keys[&epoch].snapshot()).is_err());
            rotations.push(bytes);
            previous_epoch = epoch;
        }

        let recipient_inner = recipient.lock_inner().unwrap();
        let mut known = recipient_inner
            .epoch_keys
            .iter()
            .map(|(epoch, key)| (*epoch, key.snapshot()))
            .collect();
        let mut reversed = rotations.clone();
        reversed.reverse();
        discover_keys(&recipient_inner, &reversed, &mut known).unwrap();
        assert_eq!(known.len(), 2);
        assert!(!known.contains_key(&previous_epoch));
        discover_keys(&recipient_inner, &reversed, &mut known).unwrap();
        assert!(known.contains_key(&previous_epoch));
        assert_eq!(known.len(), 3);
        let verified = recipient_inner
            .keys_from_authority(&reversed, LogicalArtifactLimits::default())
            .unwrap();
        assert_eq!(verified, known);
        drop(recipient_inner);

        let pending = super::super::devices::PendingDevice::new("late").unwrap();
        let request = pending.request().unwrap();
        owner.enroll_device(&request).unwrap();
        let inner = owner.lock_inner().unwrap();
        let (sizes, record_size) = inner
            .authority_segments()
            .unwrap()
            .into_iter()
            .find_map(|bytes| {
                let header = segment::peek_header(&bytes).unwrap();
                let key = inner.index_keys[&header.epoch].snapshot();
                let entry = segment::decode(&bytes, &key).unwrap();
                entry
                    .records
                    .iter()
                    .zip(&entry.record_bodies)
                    .find_map(|(record, original)| match record {
                        IndexRecord::Member(member) if member.device == request.device => {
                            assert_eq!(
                                crate::core::wire::keys::admission_bundle_key_count(
                                    &member.sealed_epoch_key_bundle
                                ),
                                Some(3),
                            );
                            Some((member.sealed_epoch_key_bundle.len(), original.body().len()))
                        }
                        _ => None,
                    })
            })
            .unwrap();
        assert_eq!(sizes, 1400);
        writeln!(
            std::io::stdout().lock(),
            "Late admission at three epochs: sealed bundle {sizes} B, record {record_size} B"
        )
        .unwrap();
    }

    type TableRows = Vec<(Vec<u8>, Vec<u8>)>;

    #[test]
    fn reported_admission_key_gap_can_override_a_complete_advertised_count() -> Result<()> {
        let root = tempfile::tempdir()?;
        let (owner, _) = Vault::create_with_recovery_key(root.path().join("owner"), "pw")?;
        owner.rotate_recovery_key()?;
        let missing = owner.current_epoch()?;
        owner.rotate_recovery_key()?;
        let carrier = owner.current_epoch()?;
        let pending = PendingDevice::new("recipient")?;
        let request = pending.request()?;
        let bundle = owner.enroll_device(&request)?;
        assert_eq!(owner.repair_member_epoch_keys()?, 0);
        assert_eq!(
            owner.repair_reported_member_epoch_keys(request.device, carrier, &[missing])?,
            1
        );
        let author = owner.device_id()?;
        let tip = owner
            .local_frontier()?
            .into_iter()
            .find(|tip| tip.device == author)
            .ok_or(Error::Aborted)?;
        let (name, bytes) = owner.segment(&author, tip.seq)?.ok_or(Error::Aborted)?;
        let source = owner
            .inspect_checkpoint_source_envelope(name, &bytes)?
            .ok_or(Error::Aborted)?;
        assert_eq!(source.epoch, carrier);
        let [IndexRecord::EpochWrap { epoch, wraps }] = source.records.as_slice() else {
            return Err(Error::Aborted);
        };
        assert_eq!(*epoch, carrier);
        assert_eq!(wraps.len(), 1);
        assert_eq!(wraps[0].0, request.device);
        let recipient = pending.complete(
            root.path().join("recipient"),
            "pw",
            &bundle,
            LogicalArtifactLimits::default(),
        )?;
        let key = recipient.lock_inner()?.epoch_keys[&carrier].snapshot();
        let owner_inner = owner.lock_inner()?;
        let IndexRecord::EpochKeys {
            parents,
            prev_key_under_new,
            ..
        } = &owner_inner.membership.epochs[&carrier].record
        else {
            return Err(Error::Aborted);
        };
        assert_eq!(parents, &[missing]);
        assert!(
            verified_epoch_chain(
                &key,
                prev_key_under_new,
                &owner_inner.vault_id,
                carrier,
                parents,
                &[],
            )
            .contains_key(&missing)
        );
        Ok(())
    }

    #[cfg(feature = "sync")]
    #[test]
    #[ignore = "writes and measures 2,001 real epoch rotations"]
    fn real_writer_rotation_and_admission_size_series() -> Result<()> {
        use std::io::Write;

        let root = tempfile::tempdir()?;
        let (owner, recovery) = Vault::create_with_recovery_key(root.path().join("owner"), "pw")?;
        let limits = LogicalArtifactLimits::default();
        let device = owner.device_id()?;
        owner.write_file("early.txt", b"before the first rotation\n")?;
        owner.flush_pending_records()?;
        let mut rotation_sizes = BTreeMap::<usize, (usize, usize, usize)>::new();
        let output_path = std::env::var_os("CIPHERFS_ROTATION_MEASUREMENTS_PATH");
        let mut output = output_path.map(std::fs::File::create).transpose()?;
        if let Some(output) = &mut output {
            writeln!(
                output,
                "rotation\tmember_count\trecord_bytes\tsegment_bytes"
            )?;
        }
        for rotation in 0..=2001 {
            if rotation > 0 {
                let previous = owner.current_epoch()?;
                {
                    let mut inner = owner.lock_inner()?;
                    let records = inner.new_epoch_records(
                        Some(recovery.public_key()),
                        Some(recovery.verification_key()),
                        None,
                        None,
                    )?;
                    inner.commit(records)?;
                }
                let tip = owner
                    .local_frontier()?
                    .into_iter()
                    .find(|tip| tip.device == device)
                    .ok_or(Error::Aborted)?;
                let (name, wire) = owner.segment(&device, tip.seq)?.ok_or(Error::Aborted)?;
                let source = owner
                    .inspect_checkpoint_source_envelope(name, &wire)?
                    .ok_or(Error::Aborted)?;
                assert_eq!(source.epoch, previous);
                let (members, record_bytes) = source
                    .records
                    .iter()
                    .zip(&source.record_bodies)
                    .find_map(|(record, body)| {
                        let IndexRecord::EpochKeys { wraps, parents, .. } = record else {
                            return None;
                        };
                        assert_eq!(parents.as_slice(), &[previous]);
                        Some((wraps.len(), body.body().len()))
                    })
                    .ok_or(Error::Aborted)?;
                let sizes =
                    rotation_sizes
                        .entry(members)
                        .or_insert((0, record_bytes, record_bytes));
                sizes.0 += 1;
                sizes.1 = sizes.1.min(record_bytes);
                sizes.2 = sizes.2.max(record_bytes);
                if let Some(output) = &mut output {
                    writeln!(
                        output,
                        "{rotation}\t{members}\t{record_bytes}\t{}",
                        wire.len()
                    )?;
                }
            }
            if matches!(rotation, 0 | 500 | 1000 | 1500 | 2001) {
                let (_, envelope) = owner.recovery_envelope(limits)?.ok_or(Error::Aborted)?;
                let pending = PendingDevice::new("late")?;
                let bundle = owner.enroll_device(&pending.request()?)?;
                let sealed_bytes = bundle.member.sealed_epoch_key_bundle.len();
                let original_bytes = bundle.member_record_body.body().len();
                assert_eq!(
                    crate::core::wire::keys::admission_bundle_key_count(
                        &bundle.member.sealed_epoch_key_bundle
                    ),
                    Some(rotation + 1),
                );
                if rotation == 2001 {
                    let joined =
                        pending.complete(root.path().join("last"), "pw", &bundle, limits)?;
                    assert_eq!(joined.lock_inner()?.epoch_keys.len(), rotation + 1);
                }
                writeln!(
                    std::io::stdout().lock(),
                    "epoch_count={} admission_bundle_bytes={sealed_bytes} admission_record_bytes={original_bytes} recovery_envelope_bytes={}",
                    rotation + 1,
                    envelope.len(),
                )?;
            }
        }
        for (members, (rotations, minimum, maximum)) in rotation_sizes {
            writeln!(
                std::io::stdout().lock(),
                "member_count={members} rotation_count={rotations} minimum_record_bytes={minimum} maximum_record_bytes={maximum}",
            )?;
        }
        if let Some(path) = std::env::var_os("CIPHERFS_ROTATION_STORE_FIXTURE_PATH") {
            use crate::core::storage::{StoreConfig, StoreLocation};
            use crate::sync::{DirectoryObjectStore, VaultSyncEngine};

            let path = std::path::PathBuf::from(path);
            std::fs::create_dir(&path)?;
            let directory = path.join("store");
            std::fs::create_dir(&directory)?;
            let store = DirectoryObjectStore::open(&directory, Default::default())
                .map_err(|error| Error::Other(error.to_string()))?;
            let engine = VaultSyncEngine::new(&owner, &store);
            let store_id = engine
                .store_id()
                .map_err(|error| Error::Other(error.to_string()))?;
            owner.add_store(StoreConfig::new(
                store_id,
                StoreLocation::Directory {
                    path: directory,
                    cloud_folder: false,
                },
            ))?;
            owner.write_file("late.txt", b"after the last rotation\n")?;
            owner.flush_pending_records()?;
            let final_tip = owner
                .local_frontier()?
                .into_iter()
                .find(|tip| tip.device == device)
                .ok_or(Error::Aborted)?;
            for _ in 0..128 {
                engine
                    .synchronize()
                    .map_err(|error| Error::Other(error.to_string()))?;
                if owner
                    .store_marks(&store_id)?
                    .get(&device)
                    .copied()
                    .unwrap_or(0)
                    >= final_tip.seq
                {
                    break;
                }
            }
            let init = owner.init_info()?;
            let cold = crate::sync::stores::join_with_recovery_key(
                root.path().join("cold"),
                "pw",
                "cold",
                &init,
                &recovery,
            )
            .map_err(|error| Error::Other(error.to_string()))?;
            assert_eq!(cold.read_file("early.txt")?, b"before the first rotation\n");
            assert_eq!(cold.read_file("late.txt")?, b"after the last rotation\n");
            std::fs::write(
                path.join("recovery-key.txt"),
                recovery.to_text().expose_secret(),
            )?;
            std::fs::write(
                path.join("init-info.json"),
                serde_json::to_vec(&serde_json::json!({
                    "format": "cipherfs-init-info",
                    "version": 1,
                    "trust_anchor": init.trust_anchor,
                    "stores": [],
                }))
                .map_err(|error| Error::Other(error.to_string()))?,
            )?;
        }
        Ok(())
    }

    #[cfg(feature = "sync")]
    #[test]
    #[ignore = "measures production enrollment, with a 250-author option for wire accounting"]
    fn real_writer_author_limit_series() -> Result<()> {
        use crate::core::storage::{StoreConfig, StoreLocation};
        use crate::sync::{DirectoryObjectStore, VaultSyncEngine};
        use prost::Message;
        use std::io::Write;
        use std::time::Instant;

        let target = std::env::var("CIPHERFS_AUTHOR_MEASUREMENT_COUNT")
            .ok()
            .and_then(|count| count.parse::<usize>().ok())
            .filter(|count| matches!(count, 25 | 50 | 100 | 250 | 1_000 | 4_000 | 16_384))
            .ok_or_else(|| Error::InvalidConfig("Choose an author measurement count".into()))?;
        let _ = tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::new(
                "warn,cipherfs_measurement=debug",
            ))
            .with_test_writer()
            .try_init();

        let path = std::env::var_os("CIPHERFS_AUTHOR_MEASUREMENT_PATH")
            .map(std::path::PathBuf::from)
            .ok_or_else(|| Error::InvalidConfig("Choose an author measurement path".into()))?;
        std::fs::create_dir(&path)?;
        let directory = path.join("store");
        std::fs::create_dir(&directory)?;
        let (owner, recovery) = Vault::create_with_recovery_key(path.join("owner"), "pw")?;
        let owner_id = owner.device_id()?;
        let store = DirectoryObjectStore::open(&directory, Default::default())
            .map_err(|error| Error::Other(error.to_string()))?;
        let engine = VaultSyncEngine::new(&owner, &store);
        let id = engine
            .store_id()
            .map_err(|error| Error::Other(error.to_string()))?;
        owner.add_store(StoreConfig::new(
            id,
            StoreLocation::Directory {
                path: directory,
                cloud_folder: false,
            },
        ))?;
        let limits = LogicalArtifactLimits::default();
        owner.write_file("sample.txt", b"author capacity measurement\n")?;
        owner.flush_pending_records()?;
        let mut measured_sources = BTreeMap::new();
        let start = Instant::now();
        for count in 2..=target {
            let failed = |stage, error| {
                Error::Other(format!(
                    "Author {count} of {target}, {stage}, elapsed {} ms: {error}",
                    start.elapsed().as_millis()
                ))
            };
            let author_path = tempfile::tempdir_in(&path)?;
            let name = format!("author-{count}");
            let pending = PendingDevice::new(&name)?;
            let request = pending.request()?;
            let mut encoding_enrollment = false;
            let enrollment_started = Instant::now();
            let result = owner.enroll_device_with_artifact(&request, limits, |bundle| {
                encoding_enrollment = true;
                bundle.encode_protobuf(limits)?;
                Ok(bundle)
            });
            let bundle = match result {
                Ok(bundle) => bundle,
                Err(error) => {
                    let stage = if encoding_enrollment {
                        "encode_enrollment_bundle"
                    } else {
                        "prepare_enrollment_proof"
                    };
                    let retained_proof_bytes: usize = owner
                        .lock_inner()?
                        .authority_segments()?
                        .iter()
                        .map(Vec::len)
                        .sum();
                    writeln!(
                        std::io::stdout().lock(),
                        "target_authors={target} admitted_authors={} stage={stage} elapsed_ms={} retained_proof_bytes={retained_proof_bytes} local_artifact_limit_bytes={} error={error}",
                        count - 1,
                        start.elapsed().as_millis(),
                        limits.max_wire_size_bytes()
                    )?;
                    return Err(error);
                }
            };
            let enrollment_ms = enrollment_started.elapsed().as_millis();
            let member = pending
                .complete(author_path.path().join("vault"), "pw", &bundle, limits)
                .map_err(|error| failed("complete pairing", error))?;
            let pairing_ms = enrollment_started.elapsed().as_millis();
            let device = member.device_id()?;
            let update_started = Instant::now();
            member
                .lock_inner()?
                .commit(vec![IndexRecord::MemberUpdate {
                    max_format: None,
                    name: Some(format!("{name} active")),
                    role: None,
                    readable_content_schemes: None,
                }])
                .map_err(|error| failed("publish member update", error))?;
            let tip = member
                .local_frontier()?
                .into_iter()
                .find(|tip| tip.device == device)
                .ok_or(Error::Aborted)?;
            for seq in 1..=tip.seq {
                let (_, wire) = member.segment(&device, seq)?.ok_or(Error::Aborted)?;
                let outcome = owner
                    .import_segment(&wire)
                    .map_err(|error| failed("import member update", error))?;
                if !matches!(outcome, crate::core::index::ImportOutcome::Imported) {
                    return Err(Error::Other(format!(
                        "Author {count} source {seq} was not imported: {outcome:?}"
                    )));
                }
            }
            let update_ms = update_started.elapsed().as_millis();
            let revoke_started = Instant::now();
            owner
                .revoke_device(device)
                .map_err(|error| failed("revoke author and open next epoch", error))?;
            let revoke_and_rotate_ms = revoke_started.elapsed().as_millis();
            if count % 25 == 0 || count == target {
                writeln!(
                    std::io::stdout().lock(),
                    "author_operation authors={count} enrollment_ms={enrollment_ms} pairing_ms={pairing_ms} member_update_ms={update_ms} revoke_and_rotate_ms={revoke_and_rotate_ms}",
                )?;
                let tip = owner
                    .local_frontier()?
                    .into_iter()
                    .find(|tip| tip.device == owner_id)
                    .ok_or(Error::Aborted)?;
                let (name, wire) = owner.segment(&owner_id, tip.seq)?.ok_or(Error::Aborted)?;
                let segment = owner
                    .inspect_checkpoint_source_envelope(name, &wire)?
                    .ok_or(Error::Aborted)?;
                let sample = {
                    let carrier = segment::AuthenticatedSegment::new(&wire)?;
                    let inner = owner.lock_inner()?;
                    let key = inner
                        .index_keys
                        .get(&carrier.header().epoch)
                        .ok_or(Error::ContentUnavailable)?;
                    segment::measure_authority_wire(&carrier, key)?
                };
                writeln!(
                    std::io::stdout().lock(),
                    "segment_lists authors={count} authority={} frontier_entries={} deps_entries={} authority_deps_entries={} frontier_wire_bytes={} deps_wire_bytes={} authority_deps_wire_bytes={}",
                    sample.authority,
                    sample.frontier_entries,
                    sample.deps_entries,
                    sample.authority_deps_entries,
                    sample.bytes[0],
                    sample.bytes[3],
                    sample.bytes[4]
                )?;
                let frontier = crate::core::wire::generated::SegmentContext {
                    author_list: segment
                        .causality
                        .listed
                        .iter()
                        .map(crate::core::wire::index::segment_ref_to_proto)
                        .collect(),
                    ..Default::default()
                };
                let mut proof = [0usize; 7];
                let inner = owner.lock_inner()?;
                for original in inner.authority_segments()? {
                    let hash = segment::segment_hash(&original);
                    let breakdown = match measured_sources.entry(hash) {
                        std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
                        std::collections::btree_map::Entry::Vacant(entry) => {
                            let carrier = segment::AuthenticatedSegment::new(&original)?;
                            let key = inner
                                .index_keys
                                .get(&carrier.header().epoch)
                                .ok_or(Error::ContentUnavailable)?;
                            entry.insert(segment::measure_authority_wire(&carrier, key)?)
                        }
                    };
                    for (total, measured) in proof.iter_mut().zip(breakdown.bytes) {
                        *total += measured;
                    }
                }
                let [
                    proof_frontier_bytes,
                    admission_envelope_bytes,
                    rotation_envelope_bytes,
                    deps_bytes,
                    authority_deps_bytes,
                    excluded_bytes,
                    other_remaining_bytes,
                ] = proof;
                let other_proof_bytes =
                    deps_bytes + authority_deps_bytes + excluded_bytes + other_remaining_bytes;
                let proof_bytes: usize = proof.iter().sum();
                writeln!(
                    std::io::stdout().lock(),
                    "target_authors={target} admitted_authors={count} elapsed_ms={} proof_bytes={proof_bytes} frontier_bytes={} proof_frontier_bytes={proof_frontier_bytes} admission_envelope_bytes={admission_envelope_bytes} rotation_envelope_bytes={rotation_envelope_bytes} other_proof_bytes={other_proof_bytes} deps_bytes={deps_bytes} authority_deps_bytes={authority_deps_bytes} excluded_bytes={excluded_bytes} other_remaining_bytes={other_remaining_bytes}",
                    start.elapsed().as_millis(),
                    frontier.encoded_len()
                )?;
            }
        }
        if target == 250 {
            owner.write_file("ordinary-at-250.txt", b"measure the normal data segment\n")?;
            owner.flush_pending_records()?;
            let originals = owner.export_segments_since(&[])?;
            let inner = owner.lock_inner()?;
            let mut cases = BTreeMap::new();
            let mut sampled_ordinary = false;
            for (_, wire) in originals {
                let carrier = segment::AuthenticatedSegment::new(&wire)?;
                let header = carrier.header();
                let key = inner
                    .index_keys
                    .get(&header.epoch)
                    .ok_or(Error::ContentUnavailable)?;
                let measured = segment::measure_authority_wire(&carrier, key)?;
                let class = (
                    measured.authority,
                    measured.missing != 0,
                    measured.extra != 0,
                    measured.differing_positions != 0,
                    measured.reordered,
                );
                let count = cases.entry(class).or_insert(0usize);
                if *count == 0 || (!measured.authority && measured.frontier_entries >= target) {
                    writeln!(
                        std::io::stdout().lock(),
                        "deps_audit_example authority={} owner={} seq={} frontier_entries={} deps_entries={} authority_deps_entries={} frontier_wire_bytes={} deps_wire_bytes={} authority_deps_wire_bytes={} missing={} extra={} differing_positions={} reordered={}",
                        measured.authority,
                        header.device == owner_id,
                        header.seq,
                        measured.frontier_entries,
                        measured.deps_entries,
                        measured.authority_deps_entries,
                        measured.bytes[0],
                        measured.bytes[3],
                        measured.bytes[4],
                        measured.missing,
                        measured.extra,
                        measured.differing_positions,
                        measured.reordered
                    )?;
                }
                sampled_ordinary |= !measured.authority && measured.frontier_entries >= target;
                *count += 1;
            }
            assert!(sampled_ordinary);
            for ((authority, missing, extra, differing_positions, reordered), count) in cases {
                writeln!(
                    std::io::stdout().lock(),
                    "deps_audit_summary authority={authority} missing={missing} extra={extra} differing_positions={differing_positions} reordered={reordered} count={count}"
                )?;
            }
        }
        use crate::core::vault::SystemClock;
        let epoch_ms = owner.clock_now_ms()?;
        let clock = std::sync::Arc::new(AuthorMeasurementClock(std::sync::atomic::AtomicU64::new(
            epoch_ms,
        )));
        owner.set_clock(clock.clone())?;
        let fixture = AuthorRecoveryFixture {
            path: &path,
            owner: &owner,
            store: &store,
            recovery: &recovery,
        };
        fixture.write_recovery_inputs()?;
        let started = Instant::now();
        let pending = PendingDevice::new("pairing measurement")?;
        let pairing = owner
            .enroll_device_with_artifact(&pending.request()?, limits, |bundle| {
                bundle.encode_protobuf(limits)?;
                Ok(bundle)
            })
            .and_then(|bundle| pending.complete(path.join("paired"), "pw", &bundle, limits));
        report_author_stage("pairing", started, &pairing)?;
        let paired = pairing
            .map_err(|error| Error::Other(format!("Pairing at {target} authors: {error}")))?;
        let paired_id = paired.device_id()?;
        paired.close()?;
        owner.revoke_device(paired_id)?;

        fixture.publish_current_tip(limits)?;
        fixture.recover(
            "recovery_join",
            limits,
            "sample.txt",
            b"author capacity measurement\n",
        )?;

        let recovery_joined = Vault::open(path.join("recovery_join"), "pw")?;
        recovery_joined.set_clock(clock.clone())?;
        // Advance the test clock past the standard interval. Revoked members
        // provide a membership trigger without changing the default policy.
        clock.0.store(
            epoch_ms + 25 * 60 * 60 * 1000,
            std::sync::atomic::Ordering::SeqCst,
        );
        let started = Instant::now();
        let anchor = (|| {
            let engine = VaultSyncEngine::new(&owner, &store).with_publication_barrier(true);
            for round in 1..=64 {
                tracing::debug!(target: "cipherfs_measurement", round, "owner anchor round");
                engine
                    .synchronize()
                    .map_err(|error| Error::Other(error.to_string()))?;
                if let Some(anchor) = owner.finality_anchors()?.last() {
                    fixture.publish_current_tip(limits)?;
                    return Ok(anchor.height);
                }
                // A recovery join may have published its admission. Keep it online
                // so every eligible signer can acknowledge the candidate.
                VaultSyncEngine::new(&recovery_joined, &store)
                    .with_publication_barrier(true)
                    .synchronize()
                    .map_err(|error| Error::Other(error.to_string()))?;
            }
            Err(Error::Other(
                "Default anchor did not publish within 64 synchronization rounds".into(),
            ))
        })();
        report_author_stage("anchor", started, &anchor)?;
        let height = anchor?;
        let cold_height = fixture.recover(
            "native_cold",
            limits,
            "sample.txt",
            b"author capacity measurement\n",
        )?;
        assert_eq!(cold_height, Some(height));
        owner.set_clock(std::sync::Arc::new(SystemClock))?;
        Ok(())
    }

    #[cfg(feature = "sync")]
    #[test]
    #[ignore = "uses a copied synthetic near-budget author measurement vault"]
    fn real_writer_above_default_authority_budget() -> Result<()> {
        use crate::core::storage::{StoreConfig, StoreLocation};
        use crate::sync::{DirectoryObjectStore, VaultSyncEngine};
        use std::io::Write;
        use std::time::Instant;

        let _ = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::WARN)
            .with_test_writer()
            .try_init();

        let path = std::env::var_os("CIPHERFS_AUTHOR_MEASUREMENT_PATH")
            .map(std::path::PathBuf::from)
            .ok_or_else(|| Error::InvalidConfig("Choose an author measurement path".into()))?;
        let owner = Vault::open(path.join("owner"), "pw")?;
        let default = LogicalArtifactLimits::default();
        let raised = LogicalArtifactLimits::new(64 * 1024 * 1024)?;
        for config in owner.init_info()?.stores {
            owner.remove_store(&config.id)?;
        }
        let store_path = path.join("store");
        std::fs::create_dir(&store_path)?;
        let store = DirectoryObjectStore::open(&store_path, Default::default())
            .map_err(|error| Error::Other(error.to_string()))?;
        let id = VaultSyncEngine::new(&owner, &store)
            .store_id()
            .map_err(|error| Error::Other(error.to_string()))?;
        owner.add_store(StoreConfig::new(
            id,
            StoreLocation::Directory {
                path: store_path,
                cloud_folder: false,
            },
        ))?;

        let peer = PendingDevice::new("surviving member")?;
        let bundle = owner.enroll_device_with_artifact(&peer.request()?, raised, |bundle| {
            bundle.encode_protobuf(raised)?;
            Ok(bundle)
        })?;
        let peer = peer.complete(path.join("peer"), "pw", &bundle, raised)?;
        crate::sync::register_store_content_source(&peer, std::sync::Arc::new(store.clone()))?;
        let target = PendingDevice::new("revocation target")?;
        let bundle = owner.enroll_device_with_artifact(&target.request()?, raised, |bundle| {
            bundle.encode_protobuf(raised)?;
            Ok(bundle)
        })?;
        let target = target.complete(path.join("target"), "pw", &bundle, raised)?;
        let target_id = target.device_id()?;
        target.close()?;
        let own = owner.device_id()?;
        let mut proof_bytes: usize = owner
            .lock_inner()?
            .authority_segments()?
            .iter()
            .map(Vec::len)
            .sum();
        for update in 0..128 {
            if proof_bytes > default.max_wire_size_bytes() {
                break;
            }
            owner.lock_inner()?.commit(vec![IndexRecord::MemberUpdate {
                max_format: None,
                name: Some(format!("manager update {update}")),
                role: None,
                readable_content_schemes: None,
            }])?;
            let tip = owner
                .local_frontier()?
                .into_iter()
                .find(|tip| tip.device == own)
                .ok_or(Error::Aborted)?;
            let (_, wire) = owner.segment(&own, tip.seq)?.ok_or(Error::Aborted)?;
            proof_bytes += wire.len();
        }
        assert!(proof_bytes > default.max_wire_size_bytes());
        writeln!(
            std::io::stdout().lock(),
            "proof_bytes={proof_bytes} default_limit_bytes={}",
            default.max_wire_size_bytes()
        )?;
        let prior_epoch = owner.current_epoch()?;
        assert_eq!(peer.current_epoch()?, prior_epoch);
        let started = Instant::now();
        let revocation = owner.revoke_device(target_id);
        report_author_stage("over_budget_revoke_and_rotate", started, &revocation)?;
        assert_ne!(revocation?, prior_epoch);
        assert!(!owner.is_member(&target_id)?);
        let started = Instant::now();
        let rotation = owner.rotate_recovery_key();
        report_author_stage("over_budget_recovery_key_rotation", started, &rotation)?;
        let recovery = rotation?;
        let epoch = owner.current_epoch()?;
        let fixture = AuthorRecoveryFixture {
            path: &path,
            owner: &owner,
            store: &store,
            recovery: &recovery,
        };
        owner.write_file(
            "after-rotation.txt",
            b"written after over-budget rotation\n",
        )?;
        owner.flush_pending_records()?;
        fixture.write_recovery_inputs()?;
        let started = Instant::now();
        let publication = fixture.publish_current_tip(default);
        report_author_stage("over_budget_default_publication", started, &publication)?;
        if publication.is_err() {
            fixture.publish_current_tip(raised)?;
        }
        let expected = b"written after over-budget rotation\n";
        let mut peer_result = Ok(());
        for (stage, limits) in [
            ("over_budget_peer_default", default),
            ("over_budget_peer_raised", raised),
        ] {
            let started = Instant::now();
            let result = (|| {
                let engine =
                    VaultSyncEngine::new(&peer, &store).with_logical_artifact_limits(limits);
                for _ in 0..32 {
                    engine
                        .synchronize()
                        .map_err(|error| Error::Other(error.to_string()))?;
                    if peer.current_epoch()? == epoch
                        && peer
                            .read_file("after-rotation.txt")
                            .is_ok_and(|bytes| bytes == expected)
                    {
                        return Ok(());
                    }
                }
                Err(Error::Other("Peer did not read the new epoch file".into()))
            })();
            report_author_stage(stage, started, &result)?;
            peer_result = result;
            if peer_result.is_ok() {
                break;
            }
        }
        let _ = fixture.recover(
            "over_budget_native_default",
            default,
            "after-rotation.txt",
            expected,
        );
        fixture.recover(
            "over_budget_native_raised",
            raised,
            "after-rotation.txt",
            expected,
        )?;
        peer_result
    }

    #[cfg(feature = "sync")]
    struct AuthorMeasurementClock(std::sync::atomic::AtomicU64);

    #[cfg(feature = "sync")]
    impl crate::core::vault::Clock for AuthorMeasurementClock {
        fn now_ms(&self) -> u64 {
            self.0.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    #[cfg(feature = "sync")]
    fn report_author_stage<T, E: std::fmt::Display>(
        stage: &str,
        started: std::time::Instant,
        result: &std::result::Result<T, E>,
    ) -> Result<()> {
        use std::io::Write;
        let elapsed = started.elapsed().as_millis();
        match result {
            Ok(_) => writeln!(
                std::io::stdout().lock(),
                "stage={stage} elapsed_ms={elapsed} result=ok"
            )?,
            Err(error) => writeln!(
                std::io::stdout().lock(),
                "stage={stage} elapsed_ms={elapsed} result=error error={error}"
            )?,
        }
        Ok(())
    }

    #[cfg(feature = "sync")]
    struct AuthorRecoveryFixture<'a> {
        path: &'a std::path::Path,
        owner: &'a Vault,
        store: &'a crate::sync::DirectoryObjectStore,
        recovery: &'a crate::core::RecoveryKey,
    }

    #[cfg(feature = "sync")]
    impl AuthorRecoveryFixture<'_> {
        fn publish_current_tip(&self, limits: LogicalArtifactLimits) -> Result<()> {
            let engine = crate::sync::VaultSyncEngine::new(self.owner, self.store)
                .with_logical_artifact_limits(limits)
                .with_publication_barrier(true);
            let id = engine
                .store_id()
                .map_err(|error| Error::Other(error.to_string()))?;
            let device = self.owner.device_id()?;
            let tip = self
                .owner
                .local_frontier()?
                .into_iter()
                .find(|tip| tip.device == device)
                .ok_or(Error::Aborted)?;
            for _ in 0..32 {
                engine
                    .synchronize()
                    .map_err(|error| Error::Other(error.to_string()))?;
                if self
                    .owner
                    .store_marks(&id)?
                    .get(&device)
                    .copied()
                    .unwrap_or(0)
                    >= tip.seq
                {
                    return Ok(());
                }
            }
            Err(Error::Other(
                "Store did not reach the written tip within 32 synchronization rounds".into(),
            ))
        }

        fn recover(
            &self,
            stage: &str,
            limits: LogicalArtifactLimits,
            file: &str,
            expected: &[u8],
        ) -> Result<Option<u64>> {
            let init = self.owner.init_info()?;
            let started = std::time::Instant::now();
            let result = crate::sync::stores::join_with_recovery_key_with_credential_context(
                self.path.join(stage),
                "pw",
                stage,
                &init,
                self.recovery,
                crate::sync::credentials::CredentialContext::environment_default(),
                limits,
            )
            .and_then(|vault| {
                if vault.read_file(file)? != expected {
                    return Err(Error::Other(format!("Recovered bytes differ for {file}")).into());
                }
                let height = vault.finality_anchors()?.last().map(|anchor| anchor.height);
                vault.close()?;
                Ok(height)
            });
            report_author_stage(stage, started, &result)?;
            result.map_err(|error| Error::Other(error.to_string()))
        }

        fn write_recovery_inputs(&self) -> Result<()> {
            let init = self.owner.init_info()?;
            std::fs::write(
                self.path.join("recovery-key.txt"),
                self.recovery.to_text().expose_secret(),
            )?;
            std::fs::write(
                self.path.join("init-info.json"),
                serde_json::to_vec(&serde_json::json!({
                    "format": "cipherfs-init-info",
                    "version": 1,
                    "trust_anchor": init.trust_anchor,
                    "stores": [],
                }))
                .map_err(|error| Error::Other(error.to_string()))?,
            )?;
            Ok(())
        }
    }

    #[derive(Debug, PartialEq, Eq)]
    struct State {
        keys: Vec<KeyEpoch>,
        rows: Vec<(Vec<u8>, Vec<u8>)>,
        database: Vec<(Table, TableRows)>,
        membership: String,
        current_epoch: KeyEpoch,
        proof: Vec<Vec<u8>>,
        frontier: Vec<SegmentRef>,
    }

    fn state(vault: &Vault) -> State {
        let inner = vault.lock_inner().unwrap();
        let keys = inner.epoch_keys.keys().copied().collect();
        let rows = inner
            .db
            .read()
            .unwrap()
            .range_raw(Table::EpochKeys, &[], None, usize::MAX)
            .unwrap();
        let proof = inner.authority_segments().unwrap();
        let database = Table::ALL
            .into_iter()
            .map(|table| {
                let rows = inner
                    .db
                    .read()
                    .unwrap()
                    .range_raw(table, &[], None, usize::MAX)
                    .unwrap();
                (table, rows)
            })
            .collect();
        let membership = format!("{:?}", inner.membership);
        let current_epoch = inner.current_epoch;
        drop(inner);
        State {
            keys,
            rows,
            database,
            membership,
            current_epoch,
            proof,
            frontier: vault.local_frontier().unwrap(),
        }
    }

    #[test]
    fn deferred_authority_proof_applies_local_byte_and_entry_budgets() -> Result<()> {
        let root = tempfile::tempdir()?;
        let owner = Vault::create(root.path().join("owner"), "pw")?;
        let peer = enroll(root.path(), "peer", &owner);
        let author = owner.device_id()?;
        let (_, genesis) = owner.segment(&author, 1)?.ok_or(Error::Aborted)?;
        let (_, admission) = owner.segment(&author, 2)?.ok_or(Error::Aborted)?;
        let mut inner = peer.lock_inner()?;

        let too_small = LogicalArtifactLimits::new((genesis.len() - 1) as u64)?;
        inner.buffer_authority_keys(&genesis, too_small)?;
        assert!(inner.pending_key_segments.is_empty());

        let room = LogicalArtifactLimits::new((genesis.len() + admission.len()) as u64)?;
        let one_entry = room.with_max_entries_count(1)?;
        inner.buffer_authority_keys(&genesis, one_entry)?;
        inner.buffer_authority_keys(&admission, one_entry)?;
        assert_eq!(inner.pending_key_segments.len(), 1);
        inner.buffer_authority_keys(&admission, room)?;
        assert_eq!(inner.pending_key_segments.len(), 2);
        Ok(())
    }

    #[test]
    fn repair_key_candidates_require_complete_final_authority_and_preserve_state_on_rejection() {
        let root = tempfile::tempdir().unwrap();
        let x = Vault::create(root.path().join("x"), "pw").unwrap();
        let y = enroll(root.path(), "y", &x);
        let w = enroll(root.path(), "w", &x);
        exchange(&x, &y);
        let epoch = x.revoke_device(w.device_id().unwrap()).unwrap();
        x.write_file("current", b"unknown-key predecessor").unwrap();
        let z = enroll(root.path(), "z", &y);
        let z_peer = enroll(root.path(), "z-peer", &y);
        exchange(&y, &x);
        let authority_before = x.lock_inner().unwrap().membership.epochs[&epoch]
            .record
            .clone();
        assert_eq!(x.repair_member_epoch_keys().unwrap(), 2);
        assert_eq!(x.repair_member_epoch_keys().unwrap(), 0);
        assert_eq!(x.current_epoch().unwrap(), epoch);
        assert_eq!(
            x.lock_inner().unwrap().membership.epochs[&epoch].record,
            authority_before
        );
        assert!(x.is_member(&z.device_id().unwrap()).unwrap());
        let proof = x.lock_inner().unwrap().authority_segments().unwrap();
        let signer = DeviceKey::from_seed(&x.device_secret_seed().unwrap()).unwrap();
        let genesis_epoch = x.lock_inner().unwrap().genesis_key_epoch;
        let old_key = x.lock_inner().unwrap().index_keys[&genesis_epoch].snapshot();
        let own = x.device_id().unwrap();
        let repair_index = proof
            .iter()
            .enumerate()
            .filter(|(_, bytes)| {
                let header = segment::peek_header(bytes).unwrap();
                header.device == own && header.epoch == genesis_epoch
            })
            .max_by_key(|(_, bytes)| segment::peek_header(bytes).unwrap().seq)
            .unwrap()
            .0;
        let mut repair = segment::decode(&proof[repair_index], &old_key).unwrap();
        let before = state(&z);
        let mut bad_signature = proof.clone();
        let last = bad_signature[repair_index].last_mut().unwrap();
        *last ^= 1;
        let gap = proof
            .iter()
            .position(|bytes| {
                let h = segment::peek_header(bytes).unwrap();
                h.device == own && h.seq == 4
            })
            .unwrap();
        let mut incomplete = proof.clone();
        incomplete.remove(gap);
        let mut bad_batch = proof.clone();
        repair.batch = Some(BatchPart { part: 1, of: 2 });
        bad_batch[repair_index] = segment::encode(&repair, &old_key, &signer).unwrap();
        let mut zero_batch = proof.clone();
        repair.batch = Some(BatchPart { part: 1, of: 0 });
        zero_batch[repair_index] = segment::encode_raw_record_bodies_for_test(
            &repair,
            &repair.record_bodies,
            &old_key,
            &signer,
        )
        .unwrap();
        let mut invalid_epoch = proof.clone();
        repair.batch = None;
        let mut bad_version = proof.clone();
        let version = VersionRecord::new(
            FileId::random(),
            vec![],
            "bad-version".into(),
            VersionBody::FileTombstone,
        )
        .unwrap();
        use crate::core::wire::{HashedBytes, generated as pb};
        use prost::Message;
        let mut version = version.to_protobuf().unwrap();
        version.clear();
        let mut mixed_bodies = repair.record_bodies.clone();
        mixed_bodies.push(HashedBytes::new(
            pb::IndexRecordBody {
                kind: Some(pb::index_record_body::Kind::Version(version)),
            }
            .encode_to_vec(),
        ));
        bad_version[repair_index] =
            segment::encode_raw_record_bodies_for_test(&repair, &mixed_bodies, &old_key, &signer)
                .unwrap();
        let invalid_bodies: Vec<_> = repair
            .record_bodies
            .iter()
            .map(|body| {
                let mut decoded = pb::IndexRecordBody::decode(body.body()).unwrap();
                match decoded.kind.as_mut() {
                    Some(pb::index_record_body::Kind::EpochKeys(keys)) => keys.key_epoch = None,
                    Some(pb::index_record_body::Kind::EpochWrap(wrap)) => wrap.key_epoch = None,
                    _ => {}
                }
                HashedBytes::new(decoded.encode_to_vec())
            })
            .collect();
        invalid_epoch[repair_index] =
            segment::encode_raw_record_bodies_for_test(&repair, &invalid_bodies, &old_key, &signer)
                .unwrap();
        let original = segment::decode(&proof[repair_index], &old_key).unwrap();
        // The author list never names its own author, so a forged previous
        // hash shows only against a predecessor the proof carries.
        let held = |seq: u64| {
            proof.iter().any(|bytes| {
                let h = segment::peek_header(bytes).unwrap();
                h.device == own && h.seq == seq
            })
        };
        let prev_index = proof
            .iter()
            .position(|bytes| {
                let h = segment::peek_header(bytes).unwrap();
                h.device == own && h.epoch == genesis_epoch && h.seq > 1 && held(h.seq - 1)
            })
            .expect("the proof carries two consecutive own segments");
        let mut wrong_prev = segment::decode(&proof[prev_index], &old_key).unwrap();
        wrong_prev.prev = Some([3; 32]);
        let mut bad_prev = proof.clone();
        bad_prev[prev_index] = segment::encode(&wrong_prev, &old_key, &signer).unwrap();
        // Retired field 4 is gone; a listed position whose hash differs
        // from the segment the proof carries is the dependency error now.
        let mut wrong_dep = original.clone();
        let carried = wrong_dep
            .causality
            .listed
            .iter_mut()
            .find(|point| {
                proof.iter().any(|bytes| {
                    let h = segment::peek_header(bytes).unwrap();
                    h.device == point.device && h.seq == point.seq
                })
            })
            .expect("the repair lists a position the proof carries");
        carried.hash = [4; 32];
        let carried = *carried;
        for tip in &mut wrong_dep.causality.authority.dependencies {
            if tip.device == carried.device && tip.segment_seq == carried.seq {
                tip.hash = carried.hash;
            }
        }
        let mut bad_deps = proof.clone();
        bad_deps[repair_index] = segment::encode(&wrong_dep, &old_key, &signer).unwrap();
        let mut fork = proof.clone();
        fork.push(bad_prev[prev_index].clone());
        for (name, rejected) in [
            ("bad_signature", bad_signature),
            ("incomplete", incomplete),
            ("bad_batch", bad_batch),
            ("zero_batch", zero_batch),
            ("invalid_epoch", invalid_epoch),
            ("bad_version", bad_version),
            ("bad_prev", bad_prev),
            ("bad_deps", bad_deps),
            ("fork", fork),
        ] {
            assert!(
                z.import_authority_keys(&rejected, crate::core::LogicalArtifactLimits::default())
                    .is_err(),
                "rejected case failed: {name}"
            );
            assert_eq!(state(&z), before);
            assert!(
                z.admit_authority_proof(
                    x.device_id().unwrap(),
                    &rejected,
                    crate::core::LogicalArtifactLimits::default()
                )
                .is_err()
            );
            assert_eq!(state(&z), before);
            assert!(!z.has_epoch_key(epoch).unwrap());
        }
        // A revoked signer can seal a candidate, but cannot authorize its retention.
        let revoked = w.lock_inner().unwrap();
        let candidate = random_key();
        let candidate_epoch = KeyEpoch::for_key(&candidate);
        let recipient = z.lock_inner().unwrap().device().unwrap().kx_public();
        let mut forged = Segment {
            causality: crate::core::index::SegmentCausality {
                base: crate::core::index::SourceBase::Anchor(revoked.trust_anchor.genesis_hash),
                ..Default::default()
            },
            format: crate::core::wire::LOCAL_MAX_FORMAT,
            record_commits: Vec::new(),
            record_bodies: vec![],
            vault_id: revoked.vault_id,
            device: revoked.device_id,
            seq: 1,
            prev: None,
            epoch: genesis_epoch,
            time_ms: now_ms(),
            batch: None,
            records: vec![IndexRecord::EpochKeys {
                epoch: candidate_epoch,
                parents: vec![genesis_epoch],
                recovery_pk: None,
                recovery_verify_pk: None,
                wraps: vec![(
                    z.device_id().unwrap(),
                    crate::core::crypto::seal::seal(
                        &recipient,
                        &*candidate,
                        crate::core::format::labels::EPOCH_MEMBER_WRAP,
                        &super::super::devices::member_wrap_aad(&revoked.vault_id, candidate_epoch),
                    )
                    .unwrap(),
                )],
                recovery_wrap: vec![],
                recovery_rotation: None,
                historical_key_epochs: vec![],
                prev_key_under_new: super::super::devices::seal_previous_keys(
                    &candidate,
                    &BTreeMap::<KeyEpoch, Zeroizing<[u8; 32]>>::new(),
                    &revoked.vault_id,
                    candidate_epoch,
                )
                .unwrap(),
            }],
        };
        forged.prepare_record_bodies().unwrap();
        let bytes = segment::encode(&forged, &old_key, revoked.device().unwrap()).unwrap();
        drop(revoked);
        let mut forged_proof = proof.clone();
        forged_proof.push(bytes);
        assert!(
            z.import_authority_keys(&forged_proof, crate::core::LogicalArtifactLimits::default())
                .is_err()
        );
        assert_eq!(state(&z), before);
        assert!(
            z.admit_authority_proof(
                x.device_id().unwrap(),
                &forged_proof,
                crate::core::LogicalArtifactLimits::default()
            )
            .is_err()
        );
        assert_eq!(state(&z), before);
        assert!(!z.has_epoch_key(candidate_epoch).unwrap());
        assert_eq!(
            z.import_authority_keys(&proof, crate::core::LogicalArtifactLimits::default())
                .unwrap(),
            1
        );
        assert_eq!(
            z.import_authority_keys(&proof, crate::core::LogicalArtifactLimits::default())
                .unwrap(),
            0
        );
        assert!(z.has_epoch_key(epoch).unwrap());
        assert_eq!(z.local_frontier().unwrap(), before.frontier);
        let revoked_before = state(&w);
        assert!(
            w.import_authority_keys(&proof, crate::core::LogicalArtifactLimits::default())
                .is_err()
        );
        assert_eq!(state(&w), revoked_before);
        assert!(!w.has_epoch_key(epoch).unwrap());
        assert!(!z_peer.has_epoch_key(epoch).unwrap());
        exchange(&x, &z_peer);
        assert!(z_peer.has_epoch_key(epoch).unwrap());
        assert!(z_peer.lock_inner().unwrap().pending_key_segments.is_empty());
        z_peer
            .add_content_source(x.cached_ciphertext_source().unwrap())
            .unwrap();
        assert_eq!(
            z_peer.read_file("current").unwrap(),
            b"unknown-key predecessor"
        );
        drop(z);
        assert!(
            Vault::open(root.path().join("z"), "pw")
                .unwrap()
                .has_epoch_key(epoch)
                .unwrap()
        );
    }

    #[test]
    fn peer_proof_export_omits_ordinary_suffix_but_keeps_later_authority_parents() {
        let root = tempfile::tempdir().unwrap();
        let a = Vault::create(root.path().join("a"), "pw").unwrap();
        let b = enroll(root.path(), "b", &a);
        let small = LogicalArtifactLimits::new(64 * 1024).unwrap();
        for index in 0..256 {
            a.write_file(
                &format!("bulk-{index:04}-{}", "x".repeat(128)),
                b"public fixture",
            )
            .unwrap();
        }
        let all = a.export_segments_since(&[]).unwrap();
        assert!(all.iter().map(|(_, bytes)| bytes.len()).sum::<usize>() > 64 * 1024);
        let proof = a.export_peer_authority_proof(small).unwrap();
        b.admit_authority_proof(a.device_id().unwrap(), &proof, small)
            .unwrap();
        assert!(b.list_entries_in_subtree("").unwrap().is_empty());

        // Under sparse authority, later permission carriers do not pull in ordinary file parents.
        // The proof stays strictly within the small budget.
        let c = enroll(root.path(), "c", &a);
        let proof = a.export_peer_authority_proof(small).unwrap();
        b.admit_authority_proof(c.device_id().unwrap(), &proof, small)
            .unwrap();
        assert!(b.is_member(&c.device_id().unwrap()).unwrap());
        assert!(b.list_entries_in_subtree("").unwrap().is_empty());
    }

    #[test]
    fn peer_proof_omits_foreign_ordinary_causal_parents() {
        let root = tempfile::tempdir().unwrap();
        let a = Vault::create(root.path().join("a"), "pw").unwrap();
        let b = enroll(root.path(), "b", &a);
        let z = enroll(root.path(), "z", &a);
        b.write_file("foreign-parent", b"ordinary causal predecessor")
            .unwrap();
        let foreign = b
            .export_segments_since(&[])
            .unwrap()
            .into_iter()
            .find_map(|(_, bytes)| {
                (segment::peek_header(&bytes).unwrap().device == b.device_id().unwrap())
                    .then_some(bytes)
            })
            .unwrap();
        exchange(&b, &a);
        let c = enroll(root.path(), "c", &a);
        let proof = a
            .export_peer_authority_proof(LogicalArtifactLimits::default())
            .unwrap();
        assert!(!proof.contains(&foreign));
        z.admit_authority_proof(
            c.device_id().unwrap(),
            &proof,
            LogicalArtifactLimits::default(),
        )
        .unwrap();
        assert!(z.is_member(&c.device_id().unwrap()).unwrap());
        assert!(!z.exists("foreign-parent").unwrap());
    }

    #[test]
    fn peer_proof_admission_does_not_copy_the_receivers_ordinary_suffix() {
        let root = tempfile::tempdir().unwrap();
        let a = Vault::create(root.path().join("a"), "pw").unwrap();
        let b = enroll(root.path(), "b", &a);
        let proof = b
            .export_authority_proof(LogicalArtifactLimits::default())
            .unwrap();
        for index in 0..256 {
            a.write_file(
                &format!("bulk-{index:04}-{}", "x".repeat(128)),
                b"public fixture",
            )
            .unwrap();
        }
        a.export_segments_since(&[]).unwrap();
        let frontier = a.local_frontier().unwrap();
        a.admit_authority_proof(
            b.device_id().unwrap(),
            &proof,
            LogicalArtifactLimits::new(64 * 1024).unwrap(),
        )
        .unwrap();
        assert_eq!(a.local_frontier().unwrap(), frontier);
        assert_eq!(a.list_entries_in_subtree("").unwrap().len(), 256);
    }

    #[test]
    fn peer_admission_is_atomic_and_proof_only_and_cannot_roll_back_revocations() {
        let root = tempfile::tempdir().unwrap();
        let a = Vault::create(root.path().join("a"), "pw").unwrap();
        let b = enroll(root.path(), "b", &a);
        let c = enroll(root.path(), "c", &a);
        exchange(&a, &b);
        let d = enroll(root.path(), "d", &b);
        b.write_file("remote-proof-file", b"must wait for ordinary import")
            .unwrap();
        let proof = b
            .export_authority_proof(crate::core::LogicalArtifactLimits::default())
            .unwrap();
        let before = state(&a);
        assert!(!a.is_member(&d.device_id().unwrap()).unwrap());
        a.admit_authority_proof(
            d.device_id().unwrap(),
            &proof,
            crate::core::LogicalArtifactLimits::default(),
        )
        .unwrap();
        assert!(a.is_member(&d.device_id().unwrap()).unwrap());
        assert_eq!(a.local_frontier().unwrap(), before.frontier);
        assert!(!a.exists("remote-proof-file").unwrap());
        let admitted = state(&a);
        let stranger = Vault::create(root.path().join("stranger"), "pw").unwrap();
        for (identity, rejected) in [
            (stranger.device_id().unwrap(), proof.clone()),
            (
                b.device_id().unwrap(),
                stranger
                    .export_authority_proof(crate::core::LogicalArtifactLimits::default())
                    .unwrap(),
            ),
            (
                b.device_id().unwrap(),
                vec![vec![0; segment::MAX_SEGMENT_BYTES], vec![0]],
            ),
        ] {
            assert!(
                a.admit_authority_proof(
                    identity,
                    &rejected,
                    crate::core::LogicalArtifactLimits::default()
                )
                .is_err()
            );
            assert_eq!(state(&a), admitted);
        }
        // This receiver has applied b's file, while c's cutoff has not seen it.
        exchange(&b, &a);
        assert!(a.exists("remote-proof-file").unwrap());
        c.revoke_device(b.device_id().unwrap()).unwrap();
        c.write_file("new-epoch-file", b"also waits for import")
            .unwrap();
        let frontier = a.local_frontier().unwrap();
        let epoch = c.current_epoch().unwrap();
        a.admit_authority_proof(
            c.device_id().unwrap(),
            &c.export_authority_proof(crate::core::LogicalArtifactLimits::default())
                .unwrap(),
            crate::core::LogicalArtifactLimits::default(),
        )
        .unwrap();
        assert!(a.has_epoch_key(epoch).unwrap());
        assert!(!a.is_member(&b.device_id().unwrap()).unwrap());
        assert!(!a.is_member(&d.device_id().unwrap()).unwrap());
        assert!(!a.exists("remote-proof-file").unwrap());
        assert!(!a.exists("new-epoch-file").unwrap());
        assert_eq!(a.local_frontier().unwrap(), frontier);
        let revoked = state(&a);
        assert!(
            a.admit_authority_proof(
                b.device_id().unwrap(),
                &proof,
                crate::core::LogicalArtifactLimits::default()
            )
            .is_err()
        );
        assert_eq!(state(&a), revoked);
        drop(a);
        let a = Vault::open(root.path().join("a"), "pw").unwrap();
        assert!(!a.is_member(&b.device_id().unwrap()).unwrap());
        assert!(!a.exists("remote-proof-file").unwrap());
        assert_eq!(a.local_frontier().unwrap(), frontier);
        let reopened = state(&a);
        assert!(
            a.admit_authority_proof(
                b.device_id().unwrap(),
                &proof,
                crate::core::LogicalArtifactLimits::default()
            )
            .is_err()
        );
        assert_eq!(state(&a), reopened);
    }

    #[test]
    fn peer_admission_does_not_ratify_a_recovery_device() {
        let root = tempfile::tempdir().unwrap();
        let (a, recovery) = Vault::create_with_recovery_key(root.path().join("a"), "pw").unwrap();
        let r = Vault::join_with_recovery_key(
            root.path().join("r"),
            "pw",
            "recovered",
            &a.init_info().unwrap(),
            &recovery,
            &a.recovery_join_objects(crate::core::LogicalArtifactLimits::default())
                .unwrap(),
            crate::core::LogicalArtifactLimits::default(),
        )
        .unwrap();
        let frontier = a.local_frontier().unwrap();
        a.admit_authority_proof(
            r.device_id().unwrap(),
            &r.export_authority_proof(crate::core::LogicalArtifactLimits::default())
                .unwrap(),
            crate::core::LogicalArtifactLimits::default(),
        )
        .unwrap();
        assert!(a.is_member(&r.device_id().unwrap()).unwrap());
        assert_eq!(a.local_frontier().unwrap(), frontier);
        assert_eq!(a.ratify_recovery_devices().unwrap(), 0);
        assert!(
            !a.lock_inner()
                .unwrap()
                .membership
                .can_manage_devices(&r.device_id().unwrap())
        );
        assert!(
            r.enroll_device(&PendingDevice::new("illegal").unwrap().request().unwrap())
                .is_err()
        );
        assert!(r.rotate_recovery_key().is_err());
    }

    #[test]
    fn peer_proof_reconnect_preserves_retirement_pins_local_directories_and_role() {
        use crate::core::index::retirement::DAY_MS;
        use std::sync::atomic::{AtomicU64, Ordering};
        struct TestClock(AtomicU64);
        impl Clock for TestClock {
            fn now_ms(&self) -> u64 {
                self.0.load(Ordering::SeqCst)
            }
        }
        fn acknowledge(vault: &Vault) {
            let device = vault.device_id().unwrap();
            let own = vault
                .flush_pending_records()
                .and_then(|_| vault.local_frontier())
                .unwrap()
                .into_iter()
                .find(|f| f.device == device)
                .unwrap();
            vault.mark_published(own.seq).unwrap();
        }
        let root = tempfile::tempdir().unwrap();
        let clock = Arc::new(TestClock(AtomicU64::new(DAY_MS)));
        let a = Vault::create_with_clock(root.path().join("a"), "pw", clock.clone()).unwrap();
        // This test controls publication explicitly around its state snapshots.
        a.lock_inner().unwrap().publisher_signal.stop();
        let b = enroll(root.path(), "b", &a);
        a.create_directory("local-empty").unwrap();
        a.write_file("f", b"retired pinned body").unwrap();
        let old = a.head("f").unwrap().version;
        let snapshot = a.open_file_handle("f").unwrap().read_snapshot().unwrap();
        acknowledge(&a);
        clock.0.store(2 * DAY_MS, Ordering::SeqCst);
        a.write_file("f", b"current body").unwrap();
        acknowledge(&a);
        a.purge_version(&old).unwrap();
        a.set_role(Role::Partial).unwrap();
        acknowledge(&a);
        clock.0.store(33 * DAY_MS, Ordering::SeqCst);
        a.rebuild_content_references().unwrap();
        assert!(a.read_version_to_writer(&old, Vec::new()).is_err());
        // Advancing the clock makes staged packs due. Drain the publisher's
        // work before taking the snapshot used for the reconnect assertion.
        {
            let mut inner = a.lock_inner().unwrap();
            inner.seal_due_staged_packs().unwrap();
            inner.restore_full_storage_pending().unwrap();
        }
        acknowledge(&a);
        assert_ne!(a.lock_inner().unwrap().staged_pack_delay_ms(), Some(0));
        assert_eq!(a.pending_record_count().unwrap(), 0);
        let before = state(&a);
        a.admit_authority_proof(
            b.device_id().unwrap(),
            &b.export_authority_proof(crate::core::LogicalArtifactLimits::default())
                .unwrap(),
            crate::core::LogicalArtifactLimits::default(),
        )
        .unwrap();
        assert_eq!(state(&a), before);
        // New authority must replay existing effects while preserving effective
        // retirement and active snapshots, without applying any remote files.
        let c = enroll(root.path(), "c", &b);
        a.admit_authority_proof(
            c.device_id().unwrap(),
            &c.export_authority_proof(crate::core::LogicalArtifactLimits::default())
                .unwrap(),
            crate::core::LogicalArtifactLimits::default(),
        )
        .unwrap();
        assert!(a.is_member(&c.device_id().unwrap()).unwrap());
        assert_eq!(a.role().unwrap(), Role::Partial);
        assert!(a.list_directory("local-empty").unwrap().is_empty());
        assert_eq!(a.read_file("f").unwrap(), b"current body");
        assert!(
            a.file_history("f")
                .unwrap()
                .iter()
                .all(|version| version.version != old)
        );
        assert!(a.read_version_to_writer(&old, Vec::new()).is_err());
        let mut body = Vec::new();
        snapshot.read_to_writer(&mut body).unwrap();
        assert_eq!(body, b"retired pinned body");
        let after = state(&a);
        a.admit_authority_proof(
            c.device_id().unwrap(),
            &c.export_authority_proof(crate::core::LogicalArtifactLimits::default())
                .unwrap(),
            crate::core::LogicalArtifactLimits::default(),
        )
        .unwrap();
        assert_eq!(state(&a), after);
    }

    #[test]
    fn incremental_candidates_are_bounded_and_never_advance_state_without_complete_proof() {
        let root = tempfile::tempdir().unwrap();
        let manager = Vault::create(root.path().join("manager"), "pw").unwrap();
        let recipient = enroll(root.path(), "recipient", &manager);
        exchange(&manager, &recipient);
        let signer = DeviceKey::from_seed(&manager.device_secret_seed().unwrap()).unwrap();
        let genesis_epoch = manager.lock_inner().unwrap().genesis_key_epoch;
        let key = manager.lock_inner().unwrap().index_keys[&genesis_epoch].snapshot();
        let before = state(&recipient);
        let mut first = None;
        let own = manager
            .local_frontier()
            .unwrap()
            .into_iter()
            .find(|p| p.device == signer.device_id())
            .unwrap();
        let known_permission_tips = crate::core::storage::source_clocks::authority_frontier(
            &manager.lock_inner().unwrap().db.read().unwrap(),
            own,
        )
        .unwrap();
        for seq in [100, 101] {
            let mut candidate = Segment {
                causality: crate::core::index::SegmentCausality {
                    base: crate::core::index::SourceBase::Anchor({
                        let guard = manager.lock_inner().unwrap();
                        guard.trust_anchor.genesis_hash
                    }),
                    ..Default::default()
                },
                format: crate::core::wire::LOCAL_MAX_FORMAT,
                record_commits: Vec::new(),
                record_bodies: vec![],
                vault_id: manager.vault_id().unwrap(),
                device: signer.device_id(),
                seq,
                prev: Some([3; 32]),
                epoch: genesis_epoch,
                time_ms: now_ms(),
                batch: None,
                records: vec![IndexRecord::MemberUpdate {
                    max_format: None,
                    name: Some("x".repeat(17 * 1024 * 1024)),
                    role: None,
                    readable_content_schemes: None,
                }],
            };
            candidate.causality.authority = crate::core::index::authority::from_parent_tips(
                &candidate,
                known_permission_tips.clone(),
            )
            .unwrap();
            candidate.prepare_record_bodies().unwrap();
            let bytes = segment::encode(&candidate, &key, &signer).unwrap();
            if seq == 100 {
                first = Some(candidate.clone());
            }
            assert!(matches!(
                recipient.import_segment(&bytes).unwrap(),
                ImportOutcome::Deferred { .. }
            ));
            assert_eq!(state(&recipient), before);
        }
        let inner = recipient.lock_inner().unwrap();
        assert_eq!(inner.pending_key_segments.len(), 1);
        assert!(
            inner
                .pending_key_segments
                .values()
                .map(Vec::len)
                .sum::<usize>()
                <= segment::MAX_SEGMENT_BYTES
        );
        drop(inner);
        let mut pending_fork = first.unwrap();
        pending_fork.records.clear();
        pending_fork.record_bodies.clear();
        pending_fork.causality.authority = crate::core::index::authority::from_parent_tips(
            &pending_fork,
            known_permission_tips.clone(),
        )
        .unwrap();
        pending_fork.epoch = KeyEpoch::for_key(&[7; 32]);
        let fork = segment::encode(&pending_fork, &segment::index_key(&[7; 32]), &signer).unwrap();
        assert!(matches!(
            recipient.import_segment(&fork).unwrap(),
            ImportOutcome::Rejected(_)
        ));
        assert_eq!(state(&recipient), before);
        let (_, accepted_source) = manager
            .export_segments_since(&[])
            .unwrap()
            .into_iter()
            .find(|(name, _)| matches!(name, ObjectName::Segment { seq, .. } if *seq > 1))
            .unwrap();
        let mut accepted_fork = segment::decode(&accepted_source, &key).unwrap();
        accepted_fork.epoch = KeyEpoch::for_key(&[8; 32]);
        let fork = segment::encode(&accepted_fork, &segment::index_key(&[8; 32]), &signer).unwrap();
        assert!(matches!(
            recipient.import_segment(&fork).unwrap(),
            ImportOutcome::Rejected(_)
        ));
        assert_eq!(state(&recipient), before);
        let mut forged = manager.export_segments_since(&[]).unwrap().pop().unwrap().1;
        *forged.last_mut().unwrap() ^= 1;
        assert!(recipient.import_segment(&forged).is_err());
        assert_eq!(state(&recipient), before);
        assert_eq!(
            recipient.lock_inner().unwrap().pending_key_segments.len(),
            1
        );
        let oversized = vec![vec![0; segment::MAX_SEGMENT_BYTES], vec![0]];
        assert!(matches!(
            recipient
                .import_authority_keys(&oversized, crate::core::LogicalArtifactLimits::default()),
            Err(Error::BudgetExceeded(_))
        ));
        assert_eq!(state(&recipient), before);
    }

    #[test]
    fn concurrent_metadata_epoch_history_is_repaired_before_or_after_current_delivery_without_rotation()
     {
        struct FixedClock(u64);
        impl Clock for FixedClock {
            fn now_ms(&self) -> u64 {
                self.0
            }
        }
        for already_delivered in [false, true] {
            let root = tempfile::tempdir().unwrap();
            let x =
                Vault::create_with_clock(root.path().join("x"), "pw", Arc::new(FixedClock(1000)))
                    .unwrap();
            let y = enroll(root.path(), "y", &x);
            let u = enroll(root.path(), "u", &x);
            let w = enroll(root.path(), "w", &x);
            exchange(&x, &y);
            exchange(&x, &u);
            x.lock_inner().unwrap().clock = Arc::new(FixedClock(2000));
            u.lock_inner().unwrap().clock = Arc::new(FixedClock(1500));
            let current = x.revoke_device(w.device_id().unwrap()).unwrap();
            let historical = u.revoke_device(w.device_id().unwrap()).unwrap();
            u.set_role(Role::Partial).unwrap();
            let z = enroll(root.path(), "z", &y);
            exchange(&y, &x);
            if already_delivered {
                assert_eq!(x.repair_member_epoch_keys().unwrap(), 1);
                assert_eq!(
                    z.import_authority_keys(
                        &x.lock_inner().unwrap().authority_segments().unwrap(),
                        crate::core::LogicalArtifactLimits::default()
                    )
                    .unwrap(),
                    1
                );
                assert!(z.has_epoch_key(current).unwrap());
                assert!(!z.has_epoch_key(historical).unwrap());
            }
            exchange(&u, &x);
            assert_eq!(x.current_epoch().unwrap(), current);
            assert!(x.has_epoch_key(historical).unwrap());
            assert_eq!(x.lock_inner().unwrap().membership.epochs.len(), 3);
            x.write_file("current", b"current content after metadata-only branch")
                .unwrap();
            assert_eq!(x.repair_member_epoch_keys().unwrap(), 1);
            assert_eq!(x.repair_member_epoch_keys().unwrap(), 0);
            let proof = x.lock_inner().unwrap().authority_segments().unwrap();
            assert_eq!(
                z.import_authority_keys(&proof, crate::core::LogicalArtifactLimits::default())
                    .unwrap(),
                if already_delivered { 1 } else { 2 }
            );
            exchange(&x, &z);
            assert_eq!(z.current_epoch().unwrap(), current);
            assert!(z.has_epoch_key(historical).unwrap());
            assert_eq!(
                z.lock_inner()
                    .unwrap()
                    .epoch_keys
                    .keys()
                    .collect::<Vec<_>>(),
                x.lock_inner()
                    .unwrap()
                    .epoch_keys
                    .keys()
                    .collect::<Vec<_>>()
            );
            z.add_content_source(x.cached_ciphertext_source().unwrap())
                .unwrap();
            assert_eq!(
                z.read_file("current").unwrap(),
                b"current content after metadata-only branch"
            );
            z.write_file("from-z", b"authorized current write").unwrap();
            assert_eq!(z.current_epoch().unwrap(), current);
            assert_eq!(x.current_epoch().unwrap(), current);
            let merged = {
                let mut inner = x.lock_inner().unwrap();
                assert_eq!(inner.membership.epochs.len(), 3);
                let public = inner.membership.recovery_pk;
                let verify = inner.membership.recovery_verify_pk;
                let records = inner.new_epoch_records(public, verify, None, None).unwrap();
                let IndexRecord::EpochKeys {
                    epoch,
                    parents,
                    prev_key_under_new,
                    ..
                } = records.last().unwrap()
                else {
                    panic!("missing merge record")
                };
                assert_eq!(
                    parents
                        .iter()
                        .copied()
                        .collect::<std::collections::BTreeSet<_>>(),
                    [current, historical].into_iter().collect(),
                );
                let frame: crate::core::wire::generated::AeadCiphertext =
                    crate::core::wire::decode_message(prev_key_under_new).unwrap();
                assert_eq!(frame.ciphertext.len(), 164);
                let merged = *epoch;
                inner.commit(records).unwrap();
                assert_eq!(inner.membership.epoch_heads(), vec![merged]);
                merged
            };
            exchange(&x, &z);
            assert_eq!(z.current_epoch().unwrap(), merged);
        }
    }

    #[test]
    fn genesis_recovery_admission_and_ratification_do_not_create_epoch_repairs() {
        let root = tempfile::tempdir().unwrap();
        let (manager, recovery) =
            Vault::create_with_recovery_key(root.path().join("manager"), "pw").unwrap();
        // The recovery setup opened this epoch; nothing below may open another.
        let setup = manager.current_epoch().unwrap();
        assert_ne!(setup, manager.lock_inner().unwrap().genesis_key_epoch);
        let recovered = Vault::join_with_recovery_key(
            root.path().join("recovered"),
            "pw",
            "recovered",
            &manager.init_info().unwrap(),
            &recovery,
            &manager
                .recovery_join_objects(crate::core::LogicalArtifactLimits::default())
                .unwrap(),
            crate::core::LogicalArtifactLimits::default(),
        )
        .unwrap();
        exchange(&recovered, &manager);
        assert_eq!(manager.current_epoch().unwrap(), setup);
        for ratified in [false, true] {
            if ratified {
                assert_eq!(manager.ratify_recovery_devices().unwrap(), 1);
            }
            let before = state(&manager);
            for _ in 0..3 {
                assert_eq!(manager.repair_member_epoch_keys().unwrap(), 0);
                assert_eq!(manager.current_epoch().unwrap(), setup);
                assert_eq!(state(&manager), before);
            }
        }
    }

    #[test]
    fn pending_recovery_cannot_publish_missing_member_key_repairs() {
        let root = tempfile::tempdir().unwrap();
        let (x, recovery) = Vault::create_with_recovery_key(root.path().join("x"), "pw").unwrap();
        let y = enroll(root.path(), "y", &x);
        let w = enroll(root.path(), "w", &x);
        exchange(&x, &y);
        let epoch = x.revoke_device(w.device_id().unwrap()).unwrap();
        let z = enroll(root.path(), "z", &y);
        exchange(&y, &x);
        let recovered = Vault::join_with_recovery_key(
            root.path().join("recovered"),
            "pw",
            "recovered",
            &x.init_info().unwrap(),
            &recovery,
            &x.recovery_join_objects(crate::core::LogicalArtifactLimits::default())
                .unwrap(),
            crate::core::LogicalArtifactLimits::default(),
        )
        .unwrap();
        assert!(recovered.has_epoch_key(epoch).unwrap());
        assert!(recovered.is_member(&z.device_id().unwrap()).unwrap());
        let before = state(&recovered);
        assert_eq!(recovered.repair_member_epoch_keys().unwrap(), 0);
        assert_eq!(state(&recovered), before);
        assert!(
            recovered
                .list_devices()
                .unwrap()
                .iter()
                .any(|member| member.is_self && member.recovery_pending)
        );
    }
}

#[cfg(test)]
#[path = "authority_reuse_tests.rs"]
mod reuse_tests;
