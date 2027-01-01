//! Asymmetric recovery wraps and store enrollment bound to vault genesis.

use super::devices::{recovery_bundle_aad, validate_epoch_key};
use super::*;
use crate::core::LogicalArtifactLimits;
use crate::core::index::membership::{TrustAnchor, enrollment_message};
use crate::core::index::{ObjectName, SegmentRef};
#[cfg(test)]
mod binding_tests;
#[cfg(feature = "sync")]
mod forks;
#[cfg(test)]
mod open_tests;
#[cfg(feature = "sync")]
pub(crate) use forks::RecoveryPath;
mod store_log;
pub(crate) use store_log::VerifiedRecoveryLog;
mod wire;

#[cfg(feature = "sync")]
pub(crate) struct VerifiedRecoveryArchive {
    pub(crate) rank: (u64, [u8; 32]),
    pub(crate) epoch_generation: u64,
    candidate: Vec<u8>,
    keys: BTreeMap<KeyEpoch, Zeroizing<[u8; 32]>>,
    signed: BTreeMap<(DeviceId, u64), Vec<u8>>,
    membership: crate::core::index::membership::MembershipView,
    base: RecoveryBase,
}

/// The base a recovery introduction signs against, with the complete cuts of
/// every anchor its proof originals name as their base.
#[derive(Default)]
pub(crate) struct RecoveryBase {
    anchor: Option<[u8; 32]>,
    cuts: BTreeMap<[u8; 32], crate::core::index::BaseCut>,
}

impl RecoveryBase {
    fn cut_of(
        &self,
        genesis: [u8; 32],
        base: crate::core::index::SourceBase,
    ) -> Result<crate::core::index::BaseCut> {
        match base {
            crate::core::index::SourceBase::Genesis => Ok(Default::default()),
            crate::core::index::SourceBase::Anchor(hash) if hash == genesis => {
                Ok(Default::default())
            }
            crate::core::index::SourceBase::Anchor(hash) => {
                self.cuts.get(&hash).cloned().ok_or_else(|| {
                    Error::Corrupted("Recovery proof base is not a verified anchor".into())
                })
            }
        }
    }
}

#[cfg(feature = "sync")]
impl VerifiedRecoveryArchive {
    pub(crate) fn epoch_opening(&self) -> Result<SegmentRef> {
        let epoch = self
            .membership
            .current_epoch()
            .ok_or(Error::ContentUnavailable)?;
        recovery_epoch_opening(&self.membership, epoch, |position| {
            self.signed
                .get(&position)
                .map(|bytes| segment::segment_hash(bytes))
        })
    }
}

fn recovery_epoch_opening(
    membership: &MembershipView,
    epoch: KeyEpoch,
    signed_hash: impl FnOnce((DeviceId, u64)) -> Option<[u8; 32]>,
) -> Result<SegmentRef> {
    let opening = membership
        .epochs
        .get(&epoch)
        .ok_or(Error::ContentUnavailable)?;
    let hash = signed_hash((opening.device, opening.seq)).ok_or(Error::ContentUnavailable)?;
    Ok(SegmentRef {
        device: opening.device,
        seq: opening.seq,
        hash,
    })
}

#[cfg(feature = "sync")]
pub(in crate::core::vault) fn open_recovery_epoch_keys(
    anchor: &TrustAnchor,
    recovery: &RecoveryKey,
    envelopes: &[(ObjectName, Vec<u8>)],
    limits: LogicalArtifactLimits,
) -> BTreeMap<KeyEpoch, Zeroizing<[u8; 32]>> {
    let mut keys = BTreeMap::new();
    for (name, bytes) in envelopes {
        let Ok(envelope) = RecoveryEnvelope::open_object(Some(*name), bytes, anchor, limits) else {
            continue;
        };
        if let Ok(opened) = envelope.open_epoch_keys(recovery) {
            keys.extend(opened);
        }
    }
    keys
}

#[cfg(feature = "sync")]
fn open_recovery_checkpoint(
    anchor: &TrustAnchor,
    keys: &BTreeMap<KeyEpoch, Zeroizing<[u8; 32]>>,
    checkpoint: ObjectName,
    wire: &[u8],
) -> Result<Option<crate::core::index::checkpoint_manifest::OpenedManifest>> {
    use crate::core::index::checkpoint_manifest::{open_manifest, verify_manifest_signature};
    let header = verify_manifest_signature(wire, Default::default())?;
    let Some(key) = keys.get(&header.key_epoch) else {
        return Ok(None);
    };
    let opened = open_manifest(wire, &segment::index_key(key), Default::default())?;
    if opened.name != checkpoint || opened.manifest.vault_id != anchor.vault_id {
        return Err(Error::Corrupted(
            "Recovery checkpoint identity differs".into(),
        ));
    }
    Ok(Some(opened))
}

struct RecoveryEnvelopeCache {
    authority_hash: [u8; 32],
    envelope: Vec<u8>,
}

pub(crate) struct RecoveryPublication {
    pub(crate) name: ObjectName,
    pub(crate) bytes: Vec<u8>,
    #[cfg_attr(not(feature = "sync"), allow(dead_code))]
    required_positions: BTreeMap<DeviceId, u64>,
}

fn recovery_source_positions(originals: &[Vec<u8>]) -> Result<BTreeMap<DeviceId, u64>> {
    let mut positions = BTreeMap::<_, u64>::new();
    for original in originals {
        let header = segment::verify_signature(original)?;
        let through = positions.entry(header.device).or_default();
        *through = (*through).max(header.seq);
    }
    Ok(positions)
}

impl crate::core::wire::WireValue for RecoveryEnvelopeCache {
    fn encode_wire(&self) -> Result<Vec<u8>> {
        use prost::Message;
        Ok(
            crate::core::wire::metadata_generated::RecoveryEnvelopeCache {
                authority_hash: Some(crate::core::wire::index::digest_to_proto(
                    &self.authority_hash,
                )),
                envelope: self.envelope.clone(),
            }
            .encode_to_vec(),
        )
    }

    fn decode_wire(bytes: &[u8]) -> Result<Self> {
        let value: crate::core::wire::metadata_generated::RecoveryEnvelopeCache =
            crate::core::wire::decode_message(bytes)?;
        Ok(Self {
            authority_hash: crate::core::wire::index::digest_from_proto(
                crate::core::wire::required(
                    value.authority_hash.as_ref(),
                    "recovery cache authority hash",
                )?,
            )?,
            envelope: value.envelope,
        })
    }
}

#[derive(Clone, PartialEq, Eq)]
struct RecoveryEnvelope {
    prefix: [u8; crate::core::format::signed_header::PREFIX_BYTES],
    anchor: TrustAnchor,
    publisher: DeviceId,
    epoch: KeyEpoch,
    generation: u64,
    recovery_pk: crate::core::crypto::hybrid_kem::RecipientKey,
    sealed_keys: Vec<u8>,
    raw: Vec<u8>,
}

#[derive(Clone, Copy)]
pub(super) struct RecoveryFacts {
    pub(super) publisher: DeviceId,
    pub(super) epoch: KeyEpoch,
    pub(super) generation: u64,
    pub(super) recovery_pk: crate::core::crypto::hybrid_kem::RecipientKey,
}

impl RecoveryFacts {
    pub(super) fn matches_membership(self, membership: &MembershipView, epoch: KeyEpoch) -> bool {
        self.epoch == epoch
            && Some(self.recovery_pk) == membership.recovery_pk
            && membership.is_authorized(&self.publisher, u64::MAX)
            && membership
                .epochs
                .get(&epoch)
                .is_some_and(|e| e.generation == self.generation)
    }

    pub(super) fn supersedes(
        self,
        target: Self,
        membership: &MembershipView,
        epoch: KeyEpoch,
    ) -> bool {
        self.matches_membership(membership, epoch)
            && membership.is_member(&target.publisher)
            && membership.epochs.get(&target.epoch).is_some_and(|e| {
                e.recovery_pk == Some(target.recovery_pk) && e.generation == target.generation
            })
            && (self.recovery_pk != target.recovery_pk || self.generation > target.generation)
    }
}

impl RecoveryEnvelope {
    fn open_epoch_keys(
        &self,
        recovery: &RecoveryKey,
    ) -> Result<BTreeMap<KeyEpoch, Zeroizing<[u8; 32]>>> {
        let context = [self.prefix.as_slice(), &recovery_bundle_aad(self.epoch)].concat();
        let plain = recovery.open_sealed(
            &self.sealed_keys,
            crate::core::format::labels::RECOVERY_BUNDLE,
            &context,
        )?;
        let keys = crate::core::wire::keys::decode_epoch_keys(&plain)?;
        for (id, key) in &keys {
            validate_epoch_key(*id, key)?;
        }
        Ok(keys)
    }

    fn open_object(
        name: Option<ObjectName>,
        bytes: &[u8],
        anchor: &TrustAnchor,
        limits: LogicalArtifactLimits,
    ) -> Result<Self> {
        if name.is_some_and(|name| {
            !matches!(name, ObjectName::Recovery { .. }) || !name.matches_payload(bytes)
        }) {
            return Err(Error::Corrupted(
                "Recovery envelope object identity differs".into(),
            ));
        }
        let envelope = Self::decode_object(bytes, limits)?;
        if envelope.anchor != *anchor {
            return Err(Error::Corrupted(
                "Recovery envelope genesis mismatch".into(),
            ));
        }
        Ok(envelope)
    }

    fn matches_membership(&self, membership: &MembershipView, epoch: KeyEpoch) -> bool {
        self.facts().matches_membership(membership, epoch)
    }

    fn facts(&self) -> RecoveryFacts {
        RecoveryFacts {
            publisher: self.publisher,
            epoch: self.epoch,
            generation: self.generation,
            recovery_pk: self.recovery_pk,
        }
    }

    fn verify(&self, anchor: &TrustAnchor, limits: LogicalArtifactLimits) -> Result<()> {
        if self.anchor != *anchor {
            return Err(Error::Corrupted(
                "Recovery envelope genesis mismatch".into(),
            ));
        }
        if Self::decode_object(&self.raw, limits)? != *self {
            return Err(Error::Corrupted(
                "Recovery envelope projection mismatch".into(),
            ));
        }
        Ok(())
    }
}

/// Local, sealed marker naming a committed recovery key not yet delivered.
const RECOVERY_DELIVERY_KEY: &[u8] = b"recovery-delivery-pending/v1";

/// Recovery state as one device knows it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecoveryKeyStatus {
    /// No recovery rotation is in effect.
    Unconfigured,
    /// This device committed the current recovery key but never delivered it.
    Undelivered,
    /// A recovery key is in effect and was delivered.
    Configured,
}

impl VaultInner {
    /// Open a new epoch for `recovery` with its self-signed rotation. Initial
    /// setup at creation, later setup and rotation all take this path.
    pub(super) fn commit_recovery_rotation(&mut self, recovery: &RecoveryKey) -> Result<()> {
        let records = self.new_epoch_records(None, None, None, Some(recovery))?;
        // Durable before the rotation, so an interruption after the commit is
        // recognized as an undelivered key rather than a backup.
        let tx = self.db.write()?;
        tx.put_sealed(
            Table::Settings,
            RECOVERY_DELIVERY_KEY,
            &recovery.verification_key().to_vec(),
        )?;
        tx.commit()?;
        self.commit(records)?;
        Ok(())
    }
}

pub(super) fn signed_enrollment_proof(
    vault: VaultId,
    member: &MemberRecord,
    recovery: &RecoveryKey,
) -> Result<Vec<u8>> {
    let body = enrollment_message(vault, member)?;
    let domain = crate::core::format::labels::RECOVERY_ENROLLMENT;
    let message = crate::core::wire::domain_signed_message(domain, &body);
    let signature = crate::core::crypto::Signature::new(
        crate::core::crypto::SignatureAlgorithm::Ed25519,
        &recovery.sign(&message),
    )?;
    let signer = crate::core::crypto::PublicKey::new(
        crate::core::crypto::PublicKeyAlgorithm::Ed25519,
        &recovery.verification_key(),
    )?;
    Ok(
        crate::core::wire::SignedBytes::from_parts_with_domain(domain, body, signature, signer)?
            .encode_protobuf(),
    )
}

impl Vault {
    #[cfg(feature = "sync")]
    pub(crate) fn matches_current_recovery_key(&self, recovery: &RecoveryKey) -> Result<bool> {
        let inner = self.lock_inner()?;
        Ok(inner.membership.recovery_pk == Some(recovery.public_key())
            && inner.membership.recovery_verify_pk == Some(recovery.verification_key()))
    }
    /// Reset only the password wrap using the independent local recovery wrap.
    /// Device identity, local storage key and the recovery wrap remain identical.
    pub fn reset_password_with_recovery_key(
        path: impl AsRef<std::path::Path>,
        recovery_key: &RecoveryKey,
        new_password: &str,
    ) -> Result<Self> {
        crate::core::crypto::memory::harden_process_memory()?;
        let path = path.as_ref().to_path_buf();
        let owner = crate::core::owner::OwnerLease::acquire(&path)?;
        let db = MetadataStore::open_in_vault_dir(&path)?;
        let previous = db
            .get_vault_config()?
            .ok_or_else(|| Error::Corrupted("Vault config missing".into()))?;
        let secrets = recovery_key.open_sealed(
            &previous.recovery_wrap,
            crate::core::format::labels::LOCAL_SECRETS,
            &[],
        )?;
        let secrets = crate::core::wire::local::decode_local_secrets(&secrets)?;
        let local_key = Zeroizing::new(crate::core::helpers::try_bytes_into(&secrets[32..])?);
        let vault = Self::open_with_local_key(path, db, local_key, owner)?;
        vault.reset_password_for_open_vault(recovery_key, new_password)?;
        Ok(vault)
    }

    /// Reset this open device's password after authenticating its recovery key.
    ///
    /// A local API token alone cannot authorize this operation. The supplied
    /// key must match current authenticated recovery authority and decrypt a
    /// local wrap containing this device's exact live identity and storage
    /// key. Database ownership, handles, epoch keys and synchronization remain
    /// live; only the password wrapping is replaced.
    pub fn reset_password_for_open_vault(
        &self,
        recovery_key: &RecoveryKey,
        new_password: &str,
    ) -> Result<()> {
        self.audited(crate::core::audit::AuditOperation::Device, || {
            let inner = self.lock_inner()?;
            let current = inner
                .db
                .get_vault_config()?
                .ok_or_else(|| Error::Corrupted("Vault config missing".into()))?;
            if Some(recovery_key.public_key()) != inner.membership.recovery_pk
                || Some(recovery_key.verification_key()) != inner.membership.recovery_verify_pk
                || current.recovery_pk != inner.membership.recovery_pk
            {
                return Err(Error::InvalidPassword);
            }
            let plaintext = recovery_key.open_sealed(
                &current.recovery_wrap,
                crate::core::format::labels::LOCAL_SECRETS,
                &[],
            )?;
            let secrets = crate::core::wire::local::decode_local_secrets(&plaintext)?;
            let expected = local_secrets(inner.device()?.seed_bytes(), &inner.local_key);
            let difference = secrets
                .iter()
                .zip(expected.iter())
                .fold(0u8, |difference, (actual, expected)| {
                    difference | (actual ^ expected)
                });
            if difference != 0 {
                return Err(Error::Corrupted("Local recovery identity mismatch".into()));
            }
            let (_, config) = password_config(new_password, &secrets, Some(&current))?;
            inner.db.put_vault_config(&config)
        })
    }

    /// Whether a recovery key is configured and was delivered from this device.
    /// An undelivered key never counts as a backup.
    pub fn has_recovery_key(&self) -> Result<bool> {
        Ok(self.recovery_key_status()? == RecoveryKeyStatus::Configured)
    }

    /// Recovery state as this device knows it. A rotation that this device
    /// committed but whose key it never handed out reads as `Undelivered`.
    pub fn recovery_key_status(&self) -> Result<RecoveryKeyStatus> {
        self.audited(crate::core::audit::AuditOperation::Device, || {
            let inner = self.lock_inner()?;
            let Some(current) = inner.membership.recovery_verify_pk else {
                return Ok(RecoveryKeyStatus::Unconfigured);
            };
            let pending = inner
                .db
                .read()?
                .get_sealed::<Vec<u8>>(Table::Settings, RECOVERY_DELIVERY_KEY)?;
            Ok(if pending.as_deref() == Some(current.as_slice()) {
                RecoveryKeyStatus::Undelivered
            } else {
                RecoveryKeyStatus::Configured
            })
        })
    }

    /// Set up recovery for a vault without one. A vault whose recovery key this
    /// device committed but never delivered is set up again with a new key by a
    /// device that still holds management authority.
    pub fn set_up_recovery_key(&self) -> Result<RecoveryKey> {
        self.audited(crate::core::audit::AuditOperation::Device, || {
            let status = self.recovery_key_status()?;
            let manager = {
                let inner = self.lock_inner()?;
                inner.membership.can_manage_devices(&inner.device_id)
            };
            match status {
                RecoveryKeyStatus::Configured => Err(Error::AlreadyExists(
                    "This vault already has a recovery key".into(),
                )),
                RecoveryKeyStatus::Undelivered if !manager => {
                    Err(Error::InvalidConfig(
                        "The recovery key set up on this device was never delivered and is not a backup; a device with management authority must rotate it".into(),
                    ))
                }
                RecoveryKeyStatus::Unconfigured | RecoveryKeyStatus::Undelivered => {
                    self.rotate_recovery_key()
                }
            }
        })
    }

    /// Rotate recovery authority and open a fresh random epoch. Show this
    /// secret once, then call [`Vault::confirm_recovery_key_delivered`].
    pub fn rotate_recovery_key(&self) -> Result<RecoveryKey> {
        self.audited(crate::core::audit::AuditOperation::Device, || {
            let recovery = RecoveryKey::generate()?;
            self.lock_inner()?.commit_recovery_rotation(&recovery)?;
            Ok(recovery)
        })
    }

    /// Record that the user has received `recovery`. Until then the vault
    /// reports the key as undelivered.
    pub fn confirm_recovery_key_delivered(&self, recovery: &RecoveryKey) -> Result<()> {
        self.audited(crate::core::audit::AuditOperation::Device, || {
            let inner = self.lock_inner()?;
            if inner.membership.recovery_verify_pk != Some(recovery.verification_key()) {
                return Err(Error::InvalidConfig(
                    "This recovery key is not the vault's current recovery key".into(),
                ));
            }
            let tx = inner.db.write()?;
            tx.remove_raw(Table::Settings, RECOVERY_DELIVERY_KEY)?;
            tx.commit()
        })
    }

    /// Replace this unlock generation's verified observations for one store.
    #[cfg(feature = "sync")]
    pub(crate) fn observe_recovery_reclamation_objects(
        &self,
        store: crate::core::StoreId,
        objects: impl IntoIterator<Item = (ObjectName, Vec<u8>)>,
    ) -> Result<()> {
        let anchor = self.lock_inner()?.trust_anchor;
        let limits = LogicalArtifactLimits::default();
        let observations = objects
            .into_iter()
            .filter_map(|(name, bytes)| {
                RecoveryEnvelope::open_object(Some(name), &bytes, &anchor, limits)
                    .ok()
                    .map(|envelope| (name, envelope.facts()))
            })
            .collect();
        let mut inner = self.lock_inner()?;
        if inner.trust_anchor != anchor {
            return Err(Error::Locked("Recovery observation vault changed".into()));
        }
        inner
            .recovery_reclamation_observations
            .insert(store, observations);
        Ok(())
    }

    /// Run a recovery-object deletion only while a verified current envelope survives.
    #[cfg(feature = "sync")]
    pub(crate) fn reclaim_with_recovery_survivor<T>(
        &self,
        expected_anchor: [u8; 32],
        target: (ObjectName, &[u8]),
        survivor: (ObjectName, &[u8]),
        delete: impl FnOnce() -> T,
    ) -> Result<Option<T>> {
        let inner = self.lock_inner()?;
        let tx = inner.db.read()?;
        if crate::core::storage::anchor_archive::head_header(&tx)?
            .is_none_or(|head| head.hash != expected_anchor)
        {
            return Err(Error::Locked(
                "Anchor changed before recovery envelope reclamation".into(),
            ));
        }
        let limits = LogicalArtifactLimits::default();
        let target =
            RecoveryEnvelope::open_object(Some(target.0), target.1, &inner.trust_anchor, limits)?;
        let Ok(survivor) = RecoveryEnvelope::open_object(
            Some(survivor.0),
            survivor.1,
            &inner.trust_anchor,
            limits,
        ) else {
            return Ok(None);
        };
        if !survivor
            .facts()
            .supersedes(target.facts(), &inner.membership, inner.current_epoch)
        {
            return Ok(None);
        }
        Ok(Some(delete()))
    }

    /// Build or reuse a signed recovery envelope within local budgets.
    /// It contains sealed epoch keys and the publisher’s signature; returns
    /// None when recovery is unconfigured or this device lacks publication authority.
    pub fn recovery_envelope(
        &self,
        limits: LogicalArtifactLimits,
    ) -> Result<Option<(ObjectName, Vec<u8>)>> {
        Ok(self
            .build_recovery_publication(limits, false)?
            .map(|publication| (publication.name, publication.bytes)))
    }

    /// Collect a recovery envelope and its separate signed authority originals
    /// for offline enrollment.
    pub fn recovery_join_objects(&self, limits: LogicalArtifactLimits) -> Result<Vec<Vec<u8>>> {
        let Some((_, envelope)) = self.recovery_envelope(limits)? else {
            return Err(Error::ContentUnavailable);
        };
        let mut originals = self.lock_inner()?.authority_segments()?;
        originals.push(envelope);
        Ok(originals)
    }

    #[cfg(feature = "sync")]
    pub(crate) fn recovery_publication(
        &self,
        limits: LogicalArtifactLimits,
    ) -> Result<Option<RecoveryPublication>> {
        self.build_recovery_publication(limits, true)
    }

    fn build_recovery_publication(
        &self,
        limits: LogicalArtifactLimits,
        include_required_positions: bool,
    ) -> Result<Option<RecoveryPublication>> {
        self.audited(crate::core::audit::AuditOperation::Device, || {
            let inner = self.lock_inner()?;
            let Some(public_key) = &inner.membership.recovery_pk else {
                return Ok(None);
            };
            if !inner.membership.is_authorized(&inner.device_id, u64::MAX) {
                return Ok(None);
            }
            let mut cache_hash = blake3::Hasher::new();
            cache_hash.update(&inner.current_epoch.0);
            cache_hash.update(&(inner.epoch_keys.len() as u64).to_be_bytes());
            for epoch in inner.epoch_keys.keys() {
                cache_hash.update(&epoch.0);
            }
            let authority_hash = *cache_hash.finalize().as_bytes();
            let required_positions = if include_required_positions {
                recovery_source_positions(&inner.authority_segments()?)?
            } else {
                BTreeMap::new()
            };
            if let Some(cache) = inner
                .db
                .read()?
                .get_sealed::<RecoveryEnvelopeCache>(Table::Settings, b"recovery-envelope-cache")?
                && cache.authority_hash == authority_hash
                && let Ok(envelope) = RecoveryEnvelope::open_object(
                    None,
                    &cache.envelope,
                    &inner.trust_anchor,
                    limits,
                )
                && envelope.publisher == inner.device_id
                && envelope.matches_membership(&inner.membership, inner.current_epoch)
            {
                let bytes = cache.envelope;
                return Ok(Some(RecoveryPublication {
                    name: ObjectName::Recovery {
                        hash: *blake3::hash(&bytes).as_bytes(),
                        len: bytes.len() as u64,
                    },
                    bytes,
                    required_positions,
                }));
            }
            let generation = inner
                .membership
                .epochs
                .get(&inner.current_epoch)
                .map_or(0, |e| e.generation);
            if generation == 0 {
                return Err(Error::Corrupted(
                    "Recovery envelope requires epoch generation >= 1".into(),
                ));
            }
            let prefix = crate::core::format::signed_header::write_recovery_prefix(
                crate::core::format::signed_header::FORMAT_V1,
                inner.vault_id,
                &inner.device_id,
                generation,
            );
            let context = [prefix.as_slice(), &recovery_bundle_aad(inner.current_epoch)].concat();
            let plaintext = crate::core::wire::keys::encode_epoch_keys(&inner.epoch_keys);
            let sealed_keys = crate::core::crypto::seal::seal(
                public_key,
                &plaintext,
                crate::core::format::labels::RECOVERY_BUNDLE,
                &context,
            )?;
            let envelope = RecoveryEnvelope::sign_object(
                inner.trust_anchor,
                inner.current_epoch,
                generation,
                *public_key,
                sealed_keys,
                inner.device()?,
                limits,
            )?;
            let bytes = envelope.encode_object(limits)?;
            // Cached database values stay within the single-value ceiling.
            if bytes.len() <= segment::MAX_SEGMENT_BYTES.saturating_sub(128) {
                let tx = inner.db.write()?;
                tx.put_sealed(
                    Table::Settings,
                    b"recovery-envelope-cache",
                    &RecoveryEnvelopeCache {
                        authority_hash,
                        envelope: bytes.clone(),
                    },
                )?;
                tx.commit()?;
            }
            Ok(Some(RecoveryPublication {
                name: ObjectName::Recovery {
                    hash: *blake3::hash(&bytes).as_bytes(),
                    len: bytes.len() as u64,
                },
                bytes,
                required_positions,
            }))
        })
    }

    /// Check the store's confirmed frontier against the publication snapshot.
    #[cfg(feature = "sync")]
    pub(crate) fn store_has_recovery_authority(
        &self,
        store: &crate::core::StoreId,
        publication: &RecoveryPublication,
    ) -> Result<bool> {
        let confirmed = self.store_marks(store)?;
        Ok(publication
            .required_positions
            .iter()
            .all(|(device, seq)| confirmed.get(device).copied().unwrap_or(0) >= *seq))
    }

    #[cfg(feature = "sync")]
    pub(crate) fn inspect_recovery_checkpoint(
        init: &InitInfo,
        recovery: &RecoveryKey,
        (envelope_name, envelope_bytes): (ObjectName, &[u8]),
        (checkpoint, checkpoint_bytes): (ObjectName, &[u8]),
        limits: LogicalArtifactLimits,
    ) -> Result<
        Option<(
            crate::core::index::checkpoint_manifest::Manifest,
            impl Fn(&[u8], &mut std::collections::BTreeSet<([u8; 32], DeviceId)>) -> Result<bool>
            + use<>,
        )>,
    > {
        let envelope = RecoveryEnvelope::open_object(
            Some(envelope_name),
            envelope_bytes,
            &init.trust_anchor,
            limits,
        )?;
        let keys = envelope.open_epoch_keys(recovery)?;
        let Some(opened) =
            open_recovery_checkpoint(&init.trust_anchor, &keys, checkpoint, checkpoint_bytes)?
        else {
            return Ok(None);
        };
        let predecessor = opened.manifest.base_anchor;
        let vault = opened.manifest.vault_id;
        let classify = move |bytes: &[u8], votes: &mut std::collections::BTreeSet<_>| {
            let authenticated = segment::AuthenticatedSegment::new(bytes)?;
            let header = authenticated.header();
            let Some(key) = keys.get(&header.epoch) else {
                return Ok(false);
            };
            let segment = authenticated.anchor_source(&segment::index_key(key))?;
            if segment.vault_id == vault {
                RecoveryPath::collect_anchor_votes(&segment, votes);
            }
            Ok(segment.vault_id == vault
                && segment.base == crate::core::index::SourceBase::Anchor(predecessor)
                && segment.anchor_records.iter().any(|record| match record {
                    IndexRecord::AnchorCandidate(candidate) => candidate.checkpoint == checkpoint,
                    IndexRecord::AnchorVoteV1(vote) => vote.previous_anchor == predecessor,
                    _ => false,
                }))
        };
        Ok(Some((opened.manifest, classify)))
    }

    #[cfg(feature = "sync")]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn verify_recovery_archive(
        init: &InitInfo,
        recovery: &RecoveryKey,
        (envelope_name, envelope_bytes): (ObjectName, &[u8]),
        (checkpoint, checkpoint_bytes): (ObjectName, &[u8]),
        carriers: &[Vec<u8>],
        limits: LogicalArtifactLimits,
        fetch: &mut impl FnMut(&ObjectName) -> Result<Option<Vec<u8>>>,
        observe: &mut impl FnMut([u8; 32], RecoveryPath),
        scan: &mut impl FnMut(&mut dyn FnMut(&[u8]) -> Result<()>) -> Result<()>,
    ) -> Result<Option<VerifiedRecoveryArchive>> {
        let anchor = &init.trust_anchor;
        let envelope =
            RecoveryEnvelope::open_object(Some(envelope_name), envelope_bytes, anchor, limits)?;
        let mut keys = envelope.open_epoch_keys(recovery)?;
        let opened = open_recovery_checkpoint(anchor, &keys, checkpoint, checkpoint_bytes)?
            .ok_or(Error::ContentUnavailable)?;
        limits.check_proof(carriers)?;
        let archive = super::checkpoint_publication::importer::verify_archived_suffix(
            anchor, &keys, &opened, carriers, None, fetch,
        )?
        .ok_or_else(|| Error::not_found("Recovery checkpoint proof is unavailable"))?;
        let manifest_epoch = opened.key_epoch;
        let manifest = opened.manifest;
        // A conflicting suffix may make an envelope unusable for enrollment.
        // It cannot erase a complete fork from the recovery decision.
        let descriptors = super::checkpoint_publication::importer::verify_recovery_archive_roots(
            anchor,
            &keys,
            manifest_epoch,
            &manifest,
            &archive,
            fetch,
        )?;
        observe(archive.proof.candidate.hash()?, archive.recovery_path()?);
        // Reject the abandoned suffix before it can introduce keys or
        // authority into the selected branch's enrollment proof.
        let mut log = store_log::StoreLogOriginals::collect(
            anchor,
            recovery,
            &mut keys,
            limits,
            &mut |visit| {
                scan(&mut |bytes| {
                    let header = segment::verify_signature(bytes)?;
                    if archive
                        .revoked_after(header.device)
                        .is_some_and(|seq| header.seq > seq)
                    {
                        return Ok(());
                    }
                    visit(bytes)
                })
            },
        )?;
        // A dormant author's abandoned suffix cannot supply authority for a
        // recovery introduction. Only a signed return at the first position
        // after the closure can reopen that author's log on this branch.
        for tip in &archive.proof.candidate.frontier {
            let Some(closed) = archive.dormant_tip(tip.device) else {
                continue;
            };
            let Some(first) = closed.seq.checked_add(1) else {
                continue;
            };
            if let Some(bytes) = log.proof.get(&(tip.device, first)) {
                let header = segment::verify_signature(bytes)?;
                let key = keys.get(&header.epoch).ok_or(Error::ContentUnavailable)?;
                let genesis_epoch = archive.genesis_epoch(anchor)?;
                let source = segment::decode_from_epoch_keys(
                    bytes,
                    &segment::index_key(key),
                    Some(genesis_epoch),
                    &keys,
                    &crate::core::index::manifest::UnresolvedPages,
                )?;
                if matches!(source.records.first(), Some(IndexRecord::MemberActive)) {
                    archive.chain.validate_source(&source)?;
                    continue;
                }
            }
            log.proof
                .retain(|&(device, seq), _| device != tip.device || seq < first);
        }
        for bytes in archive.authority_originals() {
            let header = segment::verify_signature(bytes)?;
            if log
                .proof
                .insert((header.device, header.seq), bytes.clone())
                .is_some_and(|original| original != *bytes)
            {
                return Err(Error::Corrupted(
                    "Recovery archive and log originals fork".into(),
                ));
            }
        }
        let signed = log.proof;
        let originals = signed.values().cloned().collect::<Vec<_>>();
        limits.check_proof(&originals)?;
        let cuts = std::cell::RefCell::new(BTreeMap::new());
        let events = super::devices::sparse_authority_with_known(
            anchor,
            &originals,
            &keys,
            None,
            |source| {
                let cut = archive.chain.source_cut(source)?;
                if let crate::core::index::SourceBase::Anchor(hash) = source.causality.base {
                    cuts.borrow_mut().insert(hash, cut.clone());
                }
                Ok(cut)
            },
            |position| archive.chain.covers(position),
            |carrier, reference| {
                if let Some((hash, time_ms)) = log
                    .positions
                    .get(&(reference.device, reference.seq))
                    .copied()
                    .or_else(|| archive.original_position(reference))
                    .or_else(|| descriptors.get(&(reference.device, reference.seq)).copied())
                {
                    return Ok(Some((hash, Some(time_ms))));
                }
                Ok(archive.known_dormancy_position(carrier, reference))
            },
        )?;
        let mut cuts = cuts.into_inner();
        let head = archive.proof.candidate.hash()?;
        cuts.insert(head, archive.proof.candidate.cut());
        let membership = archive.chain.rebuild_membership(&events, None)?;
        if membership.recovery_verify_pk != Some(recovery.verification_key()) {
            // The signed archive proved that this successfully opened recovery
            // key has been superseded.
            return Ok(None);
        }
        if membership.current_epoch() != Some(envelope.epoch)
            || !envelope.matches_membership(&membership, envelope.epoch)
        {
            return Err(Error::InvalidPassword);
        }
        let allowed_epochs = membership.key_epochs();
        keys.retain(|epoch, _| allowed_epochs.contains(epoch));
        Ok(Some(VerifiedRecoveryArchive {
            rank: (
                archive.proof.candidate.height,
                archive.proof.candidate.hash()?,
            ),
            epoch_generation: envelope.generation,
            candidate: archive.proof.candidate.canonical_bytes()?,
            keys,
            signed,
            membership,
            base: RecoveryBase {
                anchor: Some(head),
                cuts,
            },
        }))
    }

    #[cfg(feature = "sync")]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn join_with_verified_recovery_archive(
        path: &std::path::Path,
        password: &str,
        name: String,
        init: &InitInfo,
        recovery: &RecoveryKey,
        verified: VerifiedRecoveryArchive,
        (manifest, carriers): (&[u8], &[Vec<u8>]),
        limits: LogicalArtifactLimits,
        fetch: &mut impl FnMut(&ObjectName) -> Result<Option<Vec<u8>>>,
        clock: Option<Arc<dyn Clock>>,
    ) -> Result<Self> {
        let mut pending = PendingDevice::new(name)?;
        pending.store_recovery = true;
        Self::complete_recovery_introduction(
            path,
            password,
            pending,
            init,
            recovery,
            verified.keys,
            verified.signed,
            verified.membership,
            verified.base,
            limits,
            Some(super::devices::EnrollmentArchive {
                candidate: &verified.candidate,
                manifest,
                carriers,
                fetch,
            }),
            clock,
        )
    }

    /// Join from recovery envelopes and signed original log segments under local budgets.
    /// Candidate order or claimed generations never replace authority verification;
    /// the new device receives its own password and local storage key.
    pub fn join_with_recovery_key(
        path: impl AsRef<std::path::Path>,
        password: &str,
        name: impl Into<String>,
        init_info: &InitInfo,
        recovery: &RecoveryKey,
        objects: &[Vec<u8>],
        limits: LogicalArtifactLimits,
    ) -> Result<Self> {
        Self::join_with_recovery_key_inner_with_clock(
            path,
            password,
            name,
            init_info,
            recovery,
            objects.iter().map(|bytes| (None, bytes.as_slice())),
            limits,
            false,
            None,
        )
    }

    /// Join from recovery envelopes and signed original log segments using an explicit clock.
    #[allow(clippy::too_many_arguments)]
    pub fn join_with_recovery_key_with_clock(
        path: impl AsRef<std::path::Path>,
        password: &str,
        name: impl Into<String>,
        init_info: &InitInfo,
        recovery: &RecoveryKey,
        objects: &[Vec<u8>],
        limits: LogicalArtifactLimits,
        clock: Arc<dyn Clock>,
    ) -> Result<Self> {
        Self::join_with_recovery_key_inner_with_clock(
            path,
            password,
            name,
            init_info,
            recovery,
            objects.iter().map(|bytes| (None, bytes.as_slice())),
            limits,
            false,
            Some(clock),
        )
    }

    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn join_with_recovery_key_inner<'a>(
        path: impl AsRef<std::path::Path>,
        password: &str,
        name: impl Into<String>,
        init_info: &InitInfo,
        recovery: &RecoveryKey,
        objects: impl IntoIterator<Item = (Option<ObjectName>, &'a [u8])>,
        limits: LogicalArtifactLimits,
        store_recovery: bool,
    ) -> Result<Self> {
        Self::join_with_recovery_key_inner_with_clock(
            path,
            password,
            name,
            init_info,
            recovery,
            objects,
            limits,
            store_recovery,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn join_with_recovery_key_inner_with_clock<'a>(
        path: impl AsRef<std::path::Path>,
        password: &str,
        name: impl Into<String>,
        init_info: &InitInfo,
        recovery: &RecoveryKey,
        objects: impl IntoIterator<Item = (Option<ObjectName>, &'a [u8])>,
        limits: LogicalArtifactLimits,
        store_recovery: bool,
        clock: Option<Arc<dyn Clock>>,
    ) -> Result<Self> {
        let (originals, envelopes): (Vec<_>, Vec<_>) = objects
            .into_iter()
            .partition(|(name, bytes)| name.is_none() && bytes.starts_with(segment::SEGMENT_MAGIC));
        VerifiedRecoveryLog::read_candidates(
            init_info,
            recovery,
            envelopes,
            limits,
            |visit| {
                for (_, bytes) in &originals {
                    visit(bytes)?;
                }
                Ok(())
            },
            |_, _| Ok(true),
        )?
        .complete_with_clock(
            path.as_ref(),
            password,
            name.into(),
            init_info,
            recovery,
            limits,
            store_recovery,
            clock,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn complete_recovery_introduction(
        path: &std::path::Path,
        password: &str,
        pending: PendingDevice,
        init_info: &InitInfo,
        recovery: &RecoveryKey,
        keys: BTreeMap<KeyEpoch, Zeroizing<[u8; 32]>>,
        signed: BTreeMap<(DeviceId, u64), Vec<u8>>,
        mut membership: crate::core::index::membership::MembershipView,
        base: RecoveryBase,
        limits: LogicalArtifactLimits,
        archive: Option<super::devices::EnrollmentArchive<'_>>,
        clock: Option<Arc<dyn Clock>>,
    ) -> Result<Self> {
        let epoch = membership
            .current_epoch()
            .ok_or(Error::ContentUnavailable)?;
        let request = pending.request()?;
        super::devices::refuse_beyond_author_limit(&membership)?;
        let mut member = MemberRecord {
            owner_label: "default".into(),
            access_role: crate::core::index::AccessRole::Admin,
            device: request.device,
            name: request.name,
            kx_pk: request.kx_pk,
            role: request.role,
            max_format: request.max_format,
            readable_content_schemes: None,
            added_by: request.device,
            enrollment_epoch: epoch,
            recovery_proof: vec![],
            sealed_epoch_key_bundle: super::devices::seal_admission_keys(
                &request.kx_pk,
                &keys,
                &init_info.trust_anchor.vault_id,
                epoch,
                request.device,
            )?,
        };
        member.recovery_proof =
            signed_enrollment_proof(init_info.trust_anchor.vault_id, &member, recovery)?;
        let record = IndexRecord::Member(member.clone());
        let member_record_body = crate::core::index::encode_record_body(&record, member.device)?;
        let eligible_epochs = membership.key_epochs();
        let mut observed = BTreeMap::new();
        let mut proof = BTreeMap::new();
        for ((device, seq), bytes) in signed {
            let epoch = segment::peek_header(&bytes)?.epoch;
            let authorized = membership.is_authorized(&device, seq);
            // Discard unusable evidence from the local bootstrap proof. The
            // store retains the original and no extra epoch key is exported.
            if !authorized && !eligible_epochs.contains(&epoch) {
                continue;
            }
            if authorized {
                observed.insert(
                    device,
                    crate::core::index::SegmentRef {
                        device,
                        seq,
                        hash: segment::segment_hash(&bytes),
                    },
                );
            }
            proof.insert((device, seq), bytes);
        }
        let mut introduction = Segment {
            causality: Default::default(),
            format: membership.write_format()?,
            vault_id: init_info.trust_anchor.vault_id,
            device: member.device,
            seq: 1,
            prev: None,
            epoch,
            time_ms: clock.as_ref().map_or_else(now_ms, |clock| clock.now_ms()),
            batch: None,
            records: vec![record],
            record_commits: Vec::new(),
            record_bodies: vec![member_record_body.clone()],
        };
        let original_parent = |reference: crate::core::index::SegmentRef| -> Result<Segment> {
            let bytes = proof
                .get(&(reference.device, reference.seq))
                .ok_or_else(|| {
                    Error::Corrupted("Recovery introduction parent is missing".into())
                })?;
            if segment::segment_hash(bytes) != reference.hash {
                return Err(Error::Corrupted(
                    "Recovery introduction parent identity differs".into(),
                ));
            }
            let header = segment::verify_signature(bytes)?;
            let key = keys.get(&header.epoch).ok_or_else(|| {
                Error::Corrupted("Recovery introduction parent epoch is missing".into())
            })?;
            segment::decode_from_epoch_keys(
                bytes,
                &segment::index_key(key),
                membership.genesis_epoch,
                &keys,
                &crate::core::index::manifest::UnresolvedPages,
            )
        };
        // With an archive the introduction signs against the latest verified
        // anchor, otherwise against genesis; its lists name only what moved past.
        let genesis = init_info.trust_anchor.genesis_hash;
        let anchor = base.anchor.unwrap_or(genesis);
        let cut = base.cut_of(genesis, crate::core::index::SourceBase::Anchor(anchor))?;
        introduction.causality.base = crate::core::index::SourceBase::Anchor(anchor);
        let complete = |reference: crate::core::index::SegmentRef| {
            let original = original_parent(reference)?;
            let parent_cut = base.cut_of(genesis, original.causality.base)?;
            let past = crate::core::index::causality::segment_past(&original, &parent_cut)?;
            let authority = original
                .causality
                .authority
                .restore(original.device, &parent_cut.authority_tips)?;
            Ok::<_, Error>((original, past, authority))
        };
        let foreign = observed.into_values().collect::<Vec<_>>();
        let parents = crate::core::index::causality::parents_of(member.device, 1, None, &foreign)?;
        let past = crate::core::index::causality::complete_past(
            member.device,
            1,
            &parents,
            |reference| Ok(complete(reference)?.1),
        )?;
        let past = crate::core::index::causality::merge_max(&cut.frontier, &past)?;
        introduction.causality.listed =
            crate::core::index::causality::list_past(&past, &cut.frontier, Some(member.device))?;
        let mut tips = cut.authority_tips.clone();
        for parent in &parents {
            let (original, _, authority) = complete(*parent)?;
            tips.extend(authority.after(
                *parent,
                crate::core::index::authority::carries_authority(&original),
            )?);
        }
        introduction.causality.authority =
            crate::core::index::authority::from_parent_tips(&introduction, tips)?
                .listed(member.device, &cut.authority_tips)?;
        let index_key = segment::index_key(keys.get(&epoch).ok_or(Error::InvalidPassword)?);
        let bytes = segment::encode(&introduction, &index_key, &pending.device)?;
        proof.insert((member.device, 1), bytes.clone());
        let archive_head = archive
            .as_ref()
            .map(|archive| {
                crate::core::index::finality::SignedCandidate::from_canonical_bytes(
                    archive.candidate,
                )?
                .hash()
            })
            .transpose()?;
        let bundle = EnrollmentBundle {
            init_info: init_info.clone(),
            member,
            member_record_body,
            authority_segments: proof.into_values().collect(),
            open_candidates: Vec::new(),
            anchor_head: archive_head,
            clock,
        };
        let vault = match archive {
            Some(archive) => {
                pending.complete_from_archive(path, password, &bundle, limits, archive)?
            }
            None => pending.complete(path, password, &bundle, limits)?,
        };
        let outcome = vault.import_segment(&bytes)?;
        if !matches!(outcome, crate::core::ImportOutcome::Imported) {
            return Err(Error::Corrupted(format!(
                "Recovery enrollment was rejected: {outcome:?}"
            )));
        }
        // Ensure this self-enrollment was accepted under current recovery authority.
        membership = vault.lock_inner()?.membership.clone();
        if !membership.is_authorized(&vault.device_id()?, u64::MAX) {
            return Err(Error::InvalidPassword);
        }
        // This device writes without having signed: it fences the open
        // candidates it finds in the log before it publishes.
        vault.begin_open_candidate_handoff()?;
        Ok(vault)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[cfg(feature = "sync")]
    #[test]
    fn recovery_publication_waits_for_authority_in_the_same_store() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let (owner, _) = Vault::create_with_recovery_key(directory.path().join("owner"), "pw")?;
        let limits = LogicalArtifactLimits::default();
        let store = crate::core::StoreId([1; 16]);
        let other_store = crate::core::StoreId([2; 16]);
        let device = owner.device_id()?;
        let publication = owner.recovery_publication(limits)?.ok_or(Error::Aborted)?;
        // Genesis alone names no recovery key; the setup segment is the authority.
        owner.set_store_marks(&store, &BTreeMap::from([(device, 1)]))?;
        assert!(!owner.store_has_recovery_authority(&store, &publication)?);
        owner.set_store_marks(&other_store, &BTreeMap::from([(device, 2)]))?;
        assert!(!owner.store_has_recovery_authority(&store, &publication)?);
        assert!(owner.store_has_recovery_authority(&other_store, &publication)?);
        owner.set_store_marks(&store, &BTreeMap::from([(device, 2)]))?;
        assert!(owner.store_has_recovery_authority(&store, &publication)?);

        owner.rotate_recovery_key()?;
        owner.flush_pending_records()?;
        let publication = owner.recovery_publication(limits)?.ok_or(Error::Aborted)?;
        assert!(!owner.store_has_recovery_authority(&store, &publication)?);
        let confirmed = owner
            .local_frontier()?
            .into_iter()
            .map(|tip| (tip.device, tip.seq))
            .collect();
        owner.set_store_marks(&store, &confirmed)?;
        assert!(owner.store_has_recovery_authority(&store, &publication)?);
        Ok(())
    }

    #[test]
    fn unreadable_cached_recovery_envelope_is_regenerated_and_reused() -> Result<()> {
        let root = tempfile::tempdir()?;
        let (owner, recovery) = Vault::create_with_recovery_key(root.path().join("owner"), "pw")?;
        let limits = LogicalArtifactLimits::default();
        let (old_name, _) = owner.recovery_envelope(limits)?.ok_or(Error::Aborted)?;
        {
            let inner = owner.lock_inner()?;
            let tx = inner.db.write()?;
            let mut cached = tx
                .get_sealed::<RecoveryEnvelopeCache>(Table::Settings, b"recovery-envelope-cache")?
                .ok_or(Error::Aborted)?;
            cached.envelope = vec![0xff];
            tx.put_sealed(Table::Settings, b"recovery-envelope-cache", &cached)?;
            tx.commit()?;
        }
        let refreshed = owner.recovery_envelope(limits)?.ok_or(Error::Aborted)?;
        assert_ne!(refreshed.0, old_name);
        let opened = RecoveryEnvelope::open_object(
            Some(refreshed.0),
            &refreshed.1,
            &owner.init_info()?.trust_anchor,
            limits,
        )?;
        assert_eq!(opened.recovery_pk, recovery.public_key());
        assert_eq!(owner.recovery_envelope(limits)?, Some(refreshed));
        Ok(())
    }

    #[test]
    fn recovery_envelope_cache_does_not_relabel_an_old_epoch() -> Result<()> {
        let root = tempfile::tempdir()?;
        let (owner, _) = Vault::create_with_recovery_key(root.path().join("owner"), "pw")?;
        let limits = LogicalArtifactLimits::default();
        let (old_name, old_wire) = owner.recovery_envelope(limits)?.ok_or(Error::Aborted)?;
        let current_key = owner.rotate_recovery_key()?;
        let (current_name, _) = owner.recovery_envelope(limits)?.ok_or(Error::Aborted)?;
        assert_ne!(old_name, current_name);
        {
            let inner = owner.lock_inner()?;
            let tx = inner.db.write()?;
            let mut cached = tx
                .get_sealed::<RecoveryEnvelopeCache>(Table::Settings, b"recovery-envelope-cache")?
                .ok_or(Error::Aborted)?;
            // Retain the current cache discriminator with the older signed envelope.
            cached.envelope = old_wire;
            tx.put_sealed(Table::Settings, b"recovery-envelope-cache", &cached)?;
            tx.commit()?;
        }
        let (name, wire) = owner.recovery_envelope(limits)?.ok_or(Error::Aborted)?;
        let envelope = RecoveryEnvelope::decode_object(&wire, limits)?;
        assert!(matches!(name, ObjectName::Recovery { .. }));
        assert_eq!(envelope.epoch, owner.current_epoch()?);
        assert_eq!(envelope.recovery_pk, current_key.public_key());
        let joined = Vault::join_with_recovery_key_inner(
            root.path().join("join"),
            "pw",
            "join",
            &owner.init_info()?,
            &current_key,
            [(Some(name), wire.as_slice())].into_iter().chain(
                owner
                    .lock_inner()?
                    .authority_segments()?
                    .iter()
                    .map(|bytes| (None, bytes.as_slice())),
            ),
            limits,
            true,
        )?;
        assert_eq!(joined.vault_id()?, owner.vault_id()?);
        Ok(())
    }

    #[cfg(feature = "sync")]
    #[test]
    fn recovery_supersession_depends_on_the_membership_at_the_cut() -> Result<()> {
        let root = tempfile::tempdir()?;
        let (owner, _) = Vault::create_with_recovery_key(root.path().join("owner"), "pw")?;
        let limits = LogicalArtifactLimits::default();
        let (before, previous_epoch, anchor) = {
            let inner = owner.lock_inner()?;
            (
                inner.membership.clone(),
                inner.current_epoch,
                inner.trust_anchor,
            )
        };
        let (target_name, target_wire) = owner.recovery_envelope(limits)?.ok_or(Error::Aborted)?;
        let target =
            RecoveryEnvelope::open_object(Some(target_name), &target_wire, &anchor, limits)?;
        assert!(
            !target
                .facts()
                .supersedes(target.facts(), &before, previous_epoch)
        );

        owner.rotate_recovery_key()?;
        let (survivor_name, survivor_wire) =
            owner.recovery_envelope(limits)?.ok_or(Error::Aborted)?;
        let survivor =
            RecoveryEnvelope::open_object(Some(survivor_name), &survivor_wire, &anchor, limits)?;
        assert!(
            !survivor
                .facts()
                .supersedes(target.facts(), &before, previous_epoch)
        );
        let inner = owner.lock_inner()?;
        assert!(survivor.facts().supersedes(
            target.facts(),
            &inner.membership,
            inner.current_epoch
        ));
        assert!(!target.facts().supersedes(
            survivor.facts(),
            &inner.membership,
            inner.current_epoch
        ));
        Ok(())
    }

    #[cfg(feature = "sync")]
    #[test]
    fn recovery_candidate_reader_parity_fixture() -> Result<()> {
        use crate::sync::{DirectoryObjectStore, ObjectStore, VaultSyncEngine};

        let root = tempfile::tempdir()?;
        let fixture = std::env::var_os("CIPHERFS_RECOVERY_CANDIDATE_FIXTURE_PATH")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| root.path().join("fixture"));
        std::fs::create_dir(&fixture)?;
        let store_path = fixture.join("store");
        std::fs::create_dir(&store_path)?;
        let store = std::sync::Arc::new(
            DirectoryObjectStore::open(&store_path, Default::default())
                .map_err(|error| Error::Other(error.to_string()))?,
        );
        let (owner, key) = Vault::create_with_recovery_key(root.path().join("owner"), "pw")?;
        let plaintext = b"recovery candidate fixture\n";
        owner.write_file("body.txt", plaintext)?;
        for _ in 0..3 {
            owner.flush_pending_records()?;
            crate::sync::engine::configure_test_store(&owner, store.as_ref(), false)?;
            VaultSyncEngine::new(&owner, store.as_ref())
                .synchronize()
                .map_err(|error| Error::Other(error.to_string()))?;
        }
        let limits = LogicalArtifactLimits::default();
        let (valid_name, valid_wire) = owner.recovery_envelope(limits)?.ok_or(Error::Aborted)?;
        let (foreign, _) = Vault::create_with_recovery_key(root.path().join("foreign"), "pw")?;
        let (foreign_name, foreign_wire) =
            foreign.recovery_envelope(limits)?.ok_or(Error::Aborted)?;
        let ObjectName::Recovery { len, .. } = valid_name else {
            return Err(Error::Aborted);
        };
        let wrong_hash = ObjectName::Recovery {
            hash: [0xa7; 32],
            len,
        };
        let candidate_name = |wire: &[u8]| ObjectName::Recovery {
            hash: *blake3::hash(wire).as_bytes(),
            len: wire.len() as u64,
        };
        let malformed = vec![0xff];
        let mut bad_signature = valid_wire.clone();
        *bad_signature.last_mut().ok_or(Error::Aborted)? ^= 1;
        let retired_field = {
            let inner = owner.lock_inner()?;
            let sig_start =
                valid_wire.len() - crate::core::format::signed_header::SIGNATURE_BYTES_ED25519;
            let mut raw = valid_wire[..sig_start].to_vec();
            raw.extend_from_slice(&[0x42, 0x00]);
            let signature = inner.device()?.sign(&raw);
            raw.extend_from_slice(&signature);
            raw
        };
        assert!(RecoveryEnvelope::decode_object(&retired_field, limits).is_err());
        let candidates = [
            (candidate_name(&malformed), malformed),
            (candidate_name(&bad_signature), bad_signature),
            (foreign_name, foreign_wire),
            (wrong_hash, valid_wire.clone()),
            (candidate_name(&retired_field), retired_field),
            (valid_name, valid_wire),
        ];
        let info = owner.init_info()?;
        let originals = owner.export_segments_since(&[])?;
        // Keep the fixture's inventory exactly equal to the candidate list,
        // even when publication emitted an earlier, valid envelope.
        std::fs::remove_dir_all(store_path.join("r"))?;
        for (name, wire) in &candidates {
            if *name == wrong_hash {
                let relative = store
                    .layout()
                    .map_err(|error| Error::Other(error.to_string()))?
                    .path_of(&name.to_string())
                    .ok_or(Error::Aborted)?;
                let target = store_path.join(relative);
                if let Some(parent) = target.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                std::fs::write(target, wire)?;
            } else {
                store
                    .put(name, &mut wire.as_slice())
                    .map_err(|error| Error::Other(error.to_string()))?;
            }
        }
        for (label, indices) in [
            ("invalid-first", [0, 1, 2, 3, 4, 5]),
            ("valid-first", [5, 4, 3, 2, 1, 0]),
        ] {
            let joined = Vault::join_with_recovery_key_inner(
                root.path().join(label),
                "pw",
                label,
                &info,
                &key,
                indices
                    .into_iter()
                    .map(|index| {
                        let (name, wire) = &candidates[index];
                        (Some(*name), wire.as_slice())
                    })
                    .chain(originals.iter().map(|(_, wire)| (None, wire.as_slice()))),
                limits,
                true,
            )?;
            for (_, wire) in &originals {
                joined.import_segment(wire)?;
            }
            crate::sync::register_store_content_source(&joined, store.clone())
                .map_err(|error| Error::Other(error.to_string()))?;
            assert_eq!(joined.read_file("body.txt")?, plaintext);
        }
        let invalid_path = root.path().join("invalid-only");
        assert!(matches!(
            Vault::join_with_recovery_key_inner(
                &invalid_path,
                "pw",
                "invalid",
                &info,
                &key,
                candidates[..5]
                    .iter()
                    .map(|(name, wire)| (Some(*name), wire.as_slice()))
                    .chain(originals.iter().map(|(_, wire)| (None, wire.as_slice()))),
                limits,
                true,
            ),
            Err(Error::InvalidPassword)
        ));
        assert!(!invalid_path.exists());
        std::fs::write(fixture.join("body.txt"), plaintext)?;
        std::fs::write(
            fixture.join("recovery-key.txt"),
            key.to_text().expose_secret(),
        )?;
        let init_info = serde_json::to_vec(&serde_json::json!({
            "format": "cipherfs-init-info",
            "version": 1,
            "trust_anchor": info.trust_anchor,
            "stores": info.stores,
        }))
        .map_err(|error| Error::Other(error.to_string()))?;
        std::fs::write(fixture.join("init-info.json"), init_info)?;
        let names = candidates
            .iter()
            .map(|(name, _)| name.to_string())
            .collect::<Vec<_>>();
        std::fs::write(fixture.join("candidates.txt"), names.join("\n"))?;
        Ok(())
    }

    #[test]
    fn recovery_join_rejects_an_envelope_listed_under_a_different_epoch() -> Result<()> {
        let root = tempfile::tempdir()?;
        let (owner, key) = Vault::create_with_recovery_key(root.path().join("owner"), "pw")?;
        let info = owner.init_info()?;
        let limits = LogicalArtifactLimits::default();
        let (name, bytes) = owner.recovery_envelope(limits)?.ok_or(Error::Aborted)?;
        let ObjectName::Recovery { len, .. } = name else {
            return Err(Error::Aborted);
        };
        let wrong = ObjectName::Recovery {
            hash: [0xA7; 32],
            len,
        };
        let target = root.path().join("join");
        let originals = owner.lock_inner()?.authority_segments()?;
        assert!(
            Vault::join_with_recovery_key_inner(
                &target,
                "pw",
                "join",
                &info,
                &key,
                [(Some(wrong), bytes.as_slice())]
                    .into_iter()
                    .chain(originals.iter().map(|bytes| (None, bytes.as_slice()))),
                limits,
                true,
            )
            .is_err()
        );
        assert!(!target.exists());
        let joined = Vault::join_with_recovery_key_inner(
            &target,
            "pw",
            "join",
            &info,
            &key,
            [(Some(name), bytes.as_slice())]
                .into_iter()
                .chain(originals.iter().map(|bytes| (None, bytes.as_slice()))),
            limits,
            true,
        )?;
        assert_eq!(joined.vault_id()?, owner.vault_id()?);
        Ok(())
    }

    #[test]
    fn recovery_key_resets_password_and_keeps_the_device_identity() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("first");
        let (mut vault, key) = Vault::create_with_recovery_key(&path, "forgotten").unwrap();
        vault.write_file("note", b"kept").unwrap();
        let device = vault.device_id().unwrap();
        let old_wrap = vault
            .lock_inner()
            .unwrap()
            .db
            .get_vault_config()
            .unwrap()
            .unwrap()
            .recovery_wrap;
        vault.change_password("forgotten", "interim").unwrap();
        assert_eq!(
            vault
                .lock_inner()
                .unwrap()
                .db
                .get_vault_config()
                .unwrap()
                .unwrap()
                .recovery_wrap,
            old_wrap
        );
        drop(vault);
        assert!(matches!(
            Vault::reset_password_with_recovery_key(&path, &RecoveryKey::generate().unwrap(), "x"),
            Err(Error::InvalidPassword)
        ));
        let vault = Vault::reset_password_with_recovery_key(&path, &key, "new").unwrap();
        assert_eq!(vault.device_id().unwrap(), device);
        assert_eq!(vault.read_file("note").unwrap(), b"kept");
    }
    #[test]
    fn a_device_without_a_key_sets_up_exactly_one() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("first");
        let vault = Vault::create(&path, "pw").unwrap();
        assert!(!vault.has_recovery_key().unwrap());
        let key = vault.set_up_recovery_key().unwrap();
        assert!(!vault.has_recovery_key().unwrap());
        vault.confirm_recovery_key_delivered(&key).unwrap();
        assert!(vault.has_recovery_key().unwrap());
        assert!(matches!(
            vault.set_up_recovery_key(),
            Err(Error::AlreadyExists(_))
        ));
        drop(vault);
        Vault::reset_password_with_recovery_key(&path, &key, "p").unwrap();
    }
}
