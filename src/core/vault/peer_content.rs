//! Current peer authorization and cached ciphertext, independent of file commits.
use super::*;
use crate::core::storage::CiphertextSource;
use std::collections::BTreeSet;
use std::sync::atomic::Ordering;

fn authorized_members(membership: &MembershipView) -> BTreeSet<DeviceId> {
    membership
        .members()
        .filter(|member| membership.is_authorized(&member.device, u64::MAX))
        .map(|member| member.device)
        .collect()
}

/// Local-only ciphertext capability for one authenticated peer. It retains no
/// database or owner lease, and checks current membership before and after I/O.
#[derive(Clone)]
pub struct PeerContentAccess {
    source: Arc<dyn CiphertextSource>,
    live: Arc<AccessState>,
    local: DeviceId,
    peer: DeviceId,
    audit: AuditFrontendObserver,
    clock: std::sync::Weak<dyn Clock>,
}

impl PeerContentAccess {
    fn authorized(&self) -> Result<bool> {
        self.live.check()?;
        if self
            .live
            .peer_membership_updates_count
            .load(Ordering::Acquire)
            != 0
        {
            return Err(Error::Locked("Peer authority is changing".into()));
        }
        let members = self
            .live
            .peer_members
            .read()
            .map_err(|_| Error::Locked("Peer authority unavailable".into()))?;
        let allowed = members.contains(&self.local) && members.contains(&self.peer);
        drop(members);
        if self
            .live
            .peer_membership_updates_count
            .load(Ordering::Acquire)
            != 0
        {
            return Err(Error::Locked("Peer authority is changing".into()));
        }
        self.live.check()?;
        Ok(allowed)
    }

    /// Check both device identities in the current committed authority view.
    pub fn is_authorized(&self) -> Result<bool> {
        self.live.check()?;
        let mut scope = self.audit.core_scope(
            crate::core::audit::AuditOperation::Device,
            self.local,
            &self.clock,
        )?;
        let result = self.authorized();
        scope.finish(&result)?;
        result
    }

    /// Read verified locally cached ciphertext without recursively fetching.
    pub fn fetch_ciphertext(&self, hash: &[u8]) -> Result<Option<Vec<u8>>> {
        self.served(|source| source.fetch_ciphertext(hash))
    }

    /// Read one held unit with the encryption its bytes open under, so the
    /// peer opens exactly that copy. Another copy of the same unit may use
    /// another scheme, key epoch or subtree.
    pub fn fetch_unit(
        &self,
        hash: &[u8; 32],
    ) -> Result<Option<(crate::core::index::UnitEncryption, Vec<u8>)>> {
        self.served(|source| match source.fetch_unit(hash)? {
            Some((Some(encryption), data)) => Ok(Some((encryption, data))),
            Some((None, _)) => Err(Error::Corrupted(
                "Held unit has no verified encryption".into(),
            )),
            None => Ok(None),
        })
    }

    fn served<T>(&self, read: impl FnOnce(&dyn CiphertextSource) -> Result<T>) -> Result<T> {
        self.live.check()?;
        let mut scope = self.audit.core_scope(
            crate::core::audit::AuditOperation::SyncPublish,
            self.local,
            &self.clock,
        )?;
        let result = (|| {
            if !self.authorized()? {
                return Err(Error::PermissionDenied("Peer is not authorized".into()));
            }
            let data = read(self.source.as_ref())?;
            if !self.authorized()? {
                return Err(Error::PermissionDenied("Peer is not authorized".into()));
            }
            Ok(data)
        })();
        scope.finish(&result)?;
        result
    }
}

impl Vault {
    /// Bind a local ciphertext server to this generation and one approved peer.
    pub fn peer_content_access(&self, peer: DeviceId) -> Result<PeerContentAccess> {
        self.audited(crate::core::audit::AuditOperation::Policy, || {
            let source = self.cached_ciphertext_source()?;
            let inner = self.lock_inner()?;
            if !inner.membership.is_authorized(&peer, u64::MAX)
                || !inner.membership.is_authorized(&inner.device_id, u64::MAX)
            {
                return Err(Error::PermissionDenied("Peer is not authorized".into()));
            }
            Ok(PeerContentAccess {
                source,
                live: inner.content_access_live.clone(),
                local: inner.device_id,
                peer,
                audit: self.audit_frontend_observer(),
                clock: Arc::downgrade(&inner.clock),
            })
        })
    }
}

/// A changed authorization set is fenced before its transaction commits.
/// Nested authority refreshes remain fenced until their outer publication ends.
pub(super) struct PeerMembershipUpdate {
    live: Arc<AccessState>,
    active: bool,
}

impl PeerMembershipUpdate {
    pub(super) fn commit(mut self, membership: &MembershipView) -> Result<()> {
        if self.active {
            *self
                .live
                .peer_members
                .write()
                .map_err(|_| Error::Locked("Peer authority unavailable".into()))? =
                authorized_members(membership);
            self.live
                .peer_membership_updates_count
                .fetch_sub(1, Ordering::Release);
            self.active = false;
        }
        Ok(())
    }
}

impl Drop for PeerMembershipUpdate {
    fn drop(&mut self) {
        if self.active {
            // An unsuccessful authority publication cannot leave stale access
            // usable, including an I/O error with uncertain commit durability.
            self.live.close();
            self.live
                .peer_membership_updates_count
                .fetch_sub(1, Ordering::Release);
        }
    }
}

impl AccessState {
    pub(super) fn live_with_membership(membership: &MembershipView) -> Self {
        Self {
            peer_members: std::sync::RwLock::new(authorized_members(membership)),
            ..Self::live()
        }
    }

    pub(super) fn prepare_peer_membership(
        self: &Arc<Self>,
        membership: &MembershipView,
    ) -> Result<PeerMembershipUpdate> {
        let wanted = authorized_members(membership);
        let active = *self
            .peer_members
            .read()
            .map_err(|_| Error::Locked("Peer authority unavailable".into()))?
            != wanted;
        if active {
            self.peer_membership_updates_count
                .fetch_add(1, Ordering::AcqRel);
        }
        Ok(PeerMembershipUpdate {
            live: self.clone(),
            active,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::{ImportOutcome, LogicalArtifactLimits};

    #[test]
    fn peer_content_tracks_current_revocation_and_rejects_unknown_devices() -> Result<()> {
        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path().join("vault"), "pw")?;
        vault.write_file("content", b"cached peer body")?;
        let hash = vault.content_units("content")?[0];
        let expected = vault.get_cached_ciphertext(&hash)?;
        let pending = PendingDevice::new("peer")?;
        let request = pending.request()?;
        let peer = request.device;
        assert!(matches!(
            vault.peer_content_access(peer),
            Err(Error::PermissionDenied(_))
        ));
        vault.enroll_device(&request)?;
        let access = vault.peer_content_access(peer)?;
        assert!(access.is_authorized()?);
        assert_eq!(access.fetch_ciphertext(&hash)?, expected);
        vault.revoke_device(peer)?;
        assert!(!access.is_authorized()?);
        assert!(matches!(
            access.fetch_ciphertext(&hash),
            Err(Error::PermissionDenied(_))
        ));
        vault.close()
    }

    #[test]
    fn a_revoked_peer_cannot_learn_which_units_are_held() -> Result<()> {
        // A unit is named by its plaintext and a revoked device keeps the
        // unit key: an answer telling a held unit from an absent one would
        // confirm a guessed plaintext (format C6).
        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path().join("vault"), "pw")?;
        vault.write_file("content", b"held unit a guess could name")?;
        let held = vault.content_units("content")?[0];
        let absent = [0x6e; 32];
        let pending = PendingDevice::new("peer")?;
        let request = pending.request()?;
        let peer = request.device;
        vault.enroll_device(&request)?;
        let access = vault.peer_content_access(peer)?;
        assert!(access.fetch_unit(&held)?.is_some());
        assert!(access.fetch_unit(&absent)?.is_none());
        vault.revoke_device(peer)?;
        for unit in [held, absent] {
            assert!(matches!(
                access.fetch_unit(&unit),
                Err(Error::PermissionDenied(_))
            ));
            assert!(matches!(
                access.fetch_ciphertext(&unit),
                Err(Error::PermissionDenied(_))
            ));
        }
        assert!(matches!(
            vault.peer_content_access(peer),
            Err(Error::PermissionDenied(_))
        ));
        vault.close()
    }

    #[test]
    fn peer_content_never_revives_across_unseal_or_keeps_an_owner_lease() -> Result<()> {
        let root = tempfile::tempdir()?;
        let path = root.path().join("vault");
        let vault = Vault::create(&path, "pw")?;
        vault.write_file("content", b"generation-bound body")?;
        let hash = vault.content_units("content")?[0];
        let expected = vault.get_cached_ciphertext(&hash)?;
        let peer = vault.device_id()?;
        let old = vault.peer_content_access(peer)?;
        assert!(vault.seal()?);
        assert!(matches!(old.fetch_ciphertext(&hash), Err(Error::Sealed)));
        assert!(vault.unseal_with_password("pw")?);
        assert!(matches!(old.fetch_ciphertext(&hash), Err(Error::Sealed)));
        let current = vault.peer_content_access(peer)?;
        assert_eq!(current.fetch_ciphertext(&hash)?, expected);
        vault.close()?;
        assert!(current.fetch_ciphertext(&hash).is_err());
        let reopened = Vault::open(&path, "pw")?;
        assert_eq!(reopened.get_cached_ciphertext(&hash)?, expected);
        reopened.close()
    }

    #[test]
    fn imported_authority_updates_existing_peer_content_capabilities() -> Result<()> {
        for proof_only in [false, true] {
            let root = tempfile::tempdir()?;
            let a = Vault::create(root.path().join("a"), "pw")?;
            let pending = PendingDevice::new("b")?;
            let bundle = a.enroll_device(&pending.request()?)?;
            let b = pending.complete(
                root.path().join("b"),
                "pw",
                &bundle,
                LogicalArtifactLimits::default(),
            )?;
            let c = PendingDevice::new("c")?;
            let peer = c.request()?.device;
            a.enroll_device(&c.request()?)?;
            let limits = LogicalArtifactLimits::default();
            b.admit_authority_proof(a.device_id()?, &a.export_authority_proof(limits)?, limits)?;
            for (_, bytes) in a.export_segments_since(&[])? {
                b.import_segment(&bytes)?;
            }
            b.write_file("body", b"held ciphertext")?;
            let hash = b.content_units("body")?[0];
            let access = b.peer_content_access(peer)?;
            assert!(access.is_authorized()?);
            assert!(access.fetch_ciphertext(&hash)?.is_some());
            b.flush_pending_records()?;
            let frontier = b.local_frontier()?;
            a.revoke_device(peer)?;
            if proof_only {
                b.admit_authority_proof(
                    a.device_id()?,
                    &a.export_authority_proof(limits)?,
                    limits,
                )?;
                assert_eq!(b.local_frontier()?, frontier);
            } else {
                b.import_authority_keys(&a.export_authority_proof(limits)?, limits)?;
                let positions: Vec<_> = frontier
                    .iter()
                    .map(|entry| (entry.device, entry.seq))
                    .collect();
                for (_, bytes) in a.export_segments_since(&positions)? {
                    assert_eq!(b.import_segment(&bytes)?, ImportOutcome::Imported);
                }
            }
            assert!(!b.is_member(&peer)?);
            assert!(!access.is_authorized()?);
            assert!(matches!(
                access.fetch_ciphertext(&hash),
                Err(Error::PermissionDenied(_))
            ));
            b.close()?;
            a.close()?;
        }
        Ok(())
    }

    #[test]
    fn peer_content_retains_durable_required_core_audit_admission() -> Result<()> {
        use crate::core::audit::{AuditEntryPoint, AuditMode};
        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path().join("vault"), "pw")?;
        vault.write_file("content", b"audited ciphertext")?;
        let hash = vault.content_units("content")?[0];
        let expected = vault.get_cached_ciphertext(&hash)?;
        let access = vault.peer_content_access(vault.device_id()?)?;
        let mut config = vault.audit_config()?;
        config
            .mode_overrides
            .insert(AuditEntryPoint::Core, AuditMode::Required);
        vault.set_audit_config(config)?;
        let before = vault.audit_status()?.last_durable_event_sequence;
        assert_eq!(access.fetch_ciphertext(&hash)?, expected);
        let after = vault.audit_status()?;
        assert!(after.last_durable_event_sequence >= before + 2);
        assert_eq!(after.pending_operations_count, 0);
        vault.close()
    }
}
