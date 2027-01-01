//! Enrollment, key branches and authorization-safe replay.

use super::*;
use crate::core::LogicalArtifactLimits;
use crate::core::index::SegmentRef;
use crate::core::index::membership::{
    AuthorityEvent, MAX_EPOCH_CHAIN_KEYS, TrustAnchor, is_membership_input,
};
use crate::core::storage::metadata_store::{SegmentMeta, segment_key};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap};

pub(in crate::core::vault) mod bootstrap;
mod replay_inputs;
pub(in crate::core) mod wire;

/// Original checkpoint evidence used to authenticate enrollment after an anchor.
pub struct EnrollmentArchive<'a> {
    /// Exact canonical candidate bytes.
    pub candidate: &'a [u8],
    /// Exact signed checkpoint manifest named by the candidate.
    pub manifest: &'a [u8],
    /// Original signed suffix segments carrying the candidate and required votes.
    pub carriers: &'a [Vec<u8>],
    /// Fetch immutable checkpoint data by its exact name.
    pub fetch: &'a mut dyn FnMut(&ObjectName) -> Result<Option<Vec<u8>>>,
}

/// What a signed suffix original carries for one enrollment anchor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnrollmentArchiveCarrier {
    /// The exact candidate, possibly alongside a vote.
    Candidate,
    /// A vote for the exact candidate.
    Vote,
}

/// Public initialization information, saved outside untrusted object stores.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InitInfo {
    /// Vault identity and authenticated genesis signer/hash.
    pub trust_anchor: TrustAnchor,
    /// Store configurations; credentials remain external value sources.
    pub stores: Vec<crate::core::storage::StoreConfig>,
}

/// New device's public enrollment request, signed by its own identity.
#[derive(Clone, Serialize, Deserialize)]
pub struct EnrollmentRequest {
    /// Device identity.
    pub device: DeviceId,
    /// X-Wing recipient key.
    #[serde(with = "crate::core::crypto::text::recipient")]
    pub kx_pk: crate::core::crypto::hybrid_kem::RecipientKey,
    /// Human-readable device name.
    pub name: String,
    /// Content role.
    pub role: Role,
    /// Explicit owner display label; absence requests inheritance from the inviter.
    pub owner_label: Option<String>,
    /// Declared permission role authenticated by the request.
    pub access_role: crate::core::index::AccessRole,
    /// Authenticated maximum format advertised by the joining device.
    pub max_format: u32,
    /// Proof that the requester controls the device signing seed.
    #[serde(with = "crate::core::crypto::text::signature")]
    pub signature: Vec<u8>,
    /// Original signed protobuf body, retained independently of its public projection.
    #[serde(deserialize_with = "deserialize_enrollment_signed_bytes")]
    pub(super) authenticated: crate::core::wire::SignedBytes,
}

fn deserialize_enrollment_signed_bytes<'de, D>(
    deserializer: D,
) -> std::result::Result<crate::core::wire::SignedBytes, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    struct RawSignedBytes {
        body: Vec<u8>,
        signature: crate::core::crypto::Signature,
        signer: crate::core::crypto::PublicKey,
    }
    let raw = RawSignedBytes::deserialize(deserializer)?;
    crate::core::wire::SignedBytes::from_parts_with_domain(
        crate::core::format::labels::DEVICE_ENROLLMENT,
        raw.body,
        raw.signature,
        raw.signer,
    )
    .map_err(serde::de::Error::custom)
}

impl std::fmt::Debug for EnrollmentRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EnrollmentRequest")
            .field("device", &self.device)
            .field(
                "kx_pk",
                &crate::core::crypto::text::DebugValue("x-wing-", &self.kx_pk),
            )
            .field("name", &self.name)
            .field("role", &self.role)
            .field("owner_label", &self.owner_label)
            .field("access_role", &self.access_role)
            .field("max_format", &self.max_format)
            .field(
                "signature",
                &crate::core::crypto::text::DebugValue("ed25519-", &self.signature),
            )
            .field("authenticated", &self.authenticated)
            .finish()
    }
}

impl EnrollmentRequest {
    fn verify(&self) -> Result<()> {
        if self.name.is_empty() || self.name.len() > 256 {
            return Err(Error::InvalidConfig(
                "Device name must contain 1–256 bytes".into(),
            ));
        }
        self.validate_authenticated()
    }
}

/// Authenticated enrollment result with sealed keys and original proof objects.
#[derive(Clone, Serialize, Deserialize)]
pub struct EnrollmentBundle {
    /// Init trust anchor and configured stores.
    pub init_info: InitInfo,
    /// Member record published by an existing device (or recovery proof).
    pub member: MemberRecord,
    /// Original admission record, including authenticated unknown fields.
    pub(super) member_record_body: crate::core::wire::HashedBytes,
    /// Signed original authority segments, checked against the genesis anchor.
    pub authority_segments: Vec<Vec<u8>>,
    /// Canonical bytes of each anchor candidate the sponsor has locked whose
    /// previous anchor is its head, in ascending order of candidate identity.
    #[serde(default)]
    pub open_candidates: Vec<Vec<u8>>,
    /// Exact sponsor head the new device must admit before writing.
    #[serde(default)]
    pub anchor_head: Option<[u8; 32]>,
    #[serde(skip)]
    pub(in crate::core) clock: Option<Arc<dyn Clock>>,
}

// An unpublished verifier needs original authority and configuration, without
// asserting that its temporary local identity has a signed member admission.
struct BootstrapInput<'a> {
    init_info: &'a InitInfo,
    authority_segments: &'a [Vec<u8>],
    anchor_head: Option<[u8; 32]>,
    clock: Option<&'a Arc<dyn Clock>>,
}

impl<'a> From<&'a EnrollmentBundle> for BootstrapInput<'a> {
    fn from(bundle: &'a EnrollmentBundle) -> Self {
        Self {
            init_info: &bundle.init_info,
            authority_segments: &bundle.authority_segments,
            anchor_head: bundle.anchor_head,
            clock: bundle.clock.as_ref(),
        }
    }
}

fn validate_owner_inheritance(
    requested: Option<&str>,
    member: &MemberRecord,
    membership: &MembershipView,
) -> Result<()> {
    let expected = match requested {
        Some(label) => label,
        None if member.device == member.added_by => "default",
        None => {
            &membership
                .get(&member.added_by)
                .ok_or_else(|| Error::Corrupted("Enrollment inviter missing".into()))?
                .owner_label
        }
    };
    if member.owner_label != expected {
        return Err(Error::Corrupted(
            "Enrollment owner label differs from signed request or inviter".into(),
        ));
    }
    Ok(())
}

/// Fresh identity retained by the joining device until enrollment completes.
pub struct PendingDevice {
    pub(super) device: DeviceKey,
    name: String,
    role: Role,
    description: crate::core::format::DescriptionOptions,
    pub(super) store_recovery: bool,
    owner_label: Option<String>,
    access_role: Option<crate::core::index::AccessRole>,
}

impl std::fmt::Debug for PendingDevice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingDevice")
            .field("device", &self.device.device_id())
            .finish_non_exhaustive()
    }
}

impl PendingDevice {
    /// Generate a new local identity before showing a pairing ticket.
    pub fn new(name: impl Into<String>) -> Result<Self> {
        Ok(Self {
            device: DeviceKey::generate()?,
            name: name.into(),
            role: Role::Full,
            description: crate::core::format::DescriptionOptions::default(),
            store_recovery: false,
            owner_label: None,
            access_role: None,
        })
    }
    /// Select the content role before signing the enrollment request.
    pub fn with_role(mut self, role: Role) -> Self {
        self.role = role;
        self
    }
    /// Select an exact owner display label before signing the request.
    pub fn with_owner_label(mut self, label: impl Into<String>) -> Self {
        self.owner_label = Some(label.into());
        self
    }
    /// Select a declared permission role independently of the storage role.
    pub fn with_access_role(mut self, role: crate::core::index::AccessRole) -> Self {
        self.access_role = Some(role);
        self
    }
    /// Choose whether the new vault directory receives the self-describing files.
    pub fn with_description(
        mut self,
        description: crate::core::format::DescriptionOptions,
    ) -> Self {
        self.description = description;
        self
    }
    /// The seed is used only for the joining device's live Iroh endpoint.
    pub fn device_secret_seed(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(*self.device.seed_bytes())
    }
    /// Signed public request; no local secrets leave the new device.
    pub fn request(&self) -> Result<EnrollmentRequest> {
        EnrollmentRequest::signed_with_declarations(
            &self.device,
            self.name.clone(),
            self.role,
            self.owner_label.clone(),
            self.requested_access_role(),
        )
    }

    fn requested_access_role(&self) -> crate::core::index::AccessRole {
        self.access_role.unwrap_or(match self.owner_label {
            Some(_) => crate::core::index::AccessRole::ReadWrite,
            None => crate::core::index::AccessRole::Admin,
        })
    }

    /// Authenticate enrollment with local authority budgets and persist
    /// the joining device with its own password and local storage key.
    /// Original signed admission, recipient and anchored policy checks remain required.
    pub fn complete(
        self,
        path: impl AsRef<std::path::Path>,
        password: &str,
        bundle: &EnrollmentBundle,
        limits: LogicalArtifactLimits,
    ) -> Result<Vault> {
        self.complete_enrollment(path.as_ref(), password, bundle, limits, None)
    }

    /// Authenticate anchored enrollment using the store's checkpoint archive.
    pub fn complete_from_archive(
        self,
        path: impl AsRef<std::path::Path>,
        password: &str,
        bundle: &EnrollmentBundle,
        limits: LogicalArtifactLimits,
        archive: EnrollmentArchive<'_>,
    ) -> Result<Vault> {
        self.complete_enrollment(path.as_ref(), password, bundle, limits, Some(archive))
    }

    /// Discover the sponsor's exact candidate in signed store suffix records,
    /// then verify and stage its checkpoint using objects fetched by exact name.
    pub fn complete_from_archive_suffix(
        self,
        path: impl AsRef<std::path::Path>,
        password: &str,
        bundle: &EnrollmentBundle,
        limits: LogicalArtifactLimits,
        carriers: &[Vec<u8>],
        fetch: &mut dyn FnMut(&ObjectName) -> Result<Option<Vec<u8>>>,
    ) -> Result<Vault> {
        limits.check_proof(carriers)?;
        let (keys, genesis_epoch) = self.open_enrollment_keys(bundle, limits)?;
        let head = bundle.anchor_head.ok_or_else(|| {
            Error::InvalidConfig("An enrollment archive requires an enrolled anchor head".into())
        })?;
        let mut candidate = None;
        for bytes in carriers {
            let header = segment::verify_signature(bytes)?;
            let Some(key) = keys.get(&header.epoch) else {
                continue;
            };
            let source = segment::decode_from_epoch_keys(
                bytes,
                &segment::index_key(key),
                Some(genesis_epoch),
                &keys,
                &crate::core::index::manifest::UnresolvedPages,
            )?;
            if source.vault_id != bundle.init_info.trust_anchor.vault_id {
                continue;
            }
            for record in source.records {
                if let IndexRecord::AnchorCandidate(found) = record
                    && found.hash()? == head
                {
                    candidate = Some(found);
                }
            }
        }
        let candidate = candidate
            .ok_or_else(|| Error::not_found("Enrollment anchor candidate is unavailable"))?;
        let manifest = fetch(&candidate.checkpoint)?
            .ok_or_else(|| Error::not_found("Enrollment checkpoint manifest is unavailable"))?;
        self.complete_from_archive(
            path,
            password,
            bundle,
            limits,
            EnrollmentArchive {
                candidate: &candidate.canonical_bytes()?,
                manifest: &manifest,
                carriers,
                fetch,
            },
        )
    }

    /// Inspect the signed manifest cut for store lookup before enrolling.
    /// A result is a discovery hint. Enrollment independently verifies the chain.
    pub fn inspect_enrollment_checkpoint(
        &self,
        bundle: &EnrollmentBundle,
        limits: LogicalArtifactLimits,
        name: ObjectName,
        bytes: &[u8],
    ) -> Result<Option<crate::core::index::checkpoint_manifest::Manifest>> {
        let (keys, _) = self.open_enrollment_keys(bundle, limits)?;
        let manifest =
            Self::open_enrollment_manifest(name, bytes, &keys)?.map(|claim| claim.manifest);
        Ok(manifest.filter(|manifest| manifest.vault_id == bundle.init_info.trust_anchor.vault_id))
    }

    /// Create a filter for signed suffix carriers of one enrollment anchor.
    /// The filter is for discovery. It supplies no admission authority.
    pub fn enrollment_archive_carrier_filter(
        &self,
        bundle: &EnrollmentBundle,
        limits: LogicalArtifactLimits,
        checkpoint: ObjectName,
        predecessor: [u8; 32],
    ) -> Result<impl Fn(&[u8]) -> Result<Option<EnrollmentArchiveCarrier>> + use<>> {
        let head = bundle.anchor_head.ok_or_else(|| {
            Error::InvalidConfig("An enrollment archive requires an enrolled anchor head".into())
        })?;
        let vault = bundle.init_info.trust_anchor.vault_id;
        let (keys, genesis_epoch) = self.open_enrollment_keys(bundle, limits)?;
        Ok(move |bytes: &[u8]| {
            let header = segment::verify_signature(bytes)?;
            let Some(key) = keys.get(&header.epoch) else {
                return Ok(None);
            };
            let source = segment::decode_from_epoch_keys(
                bytes,
                &segment::index_key(key),
                Some(genesis_epoch),
                &keys,
                &crate::core::index::manifest::UnresolvedPages,
            )?;
            if source.vault_id != vault
                || source.causality.base != crate::core::index::SourceBase::Anchor(predecessor)
            {
                return Ok(None);
            }
            let mut vote_carrier = None;
            for record in source.records {
                match record {
                    IndexRecord::AnchorCandidate(candidate)
                        if candidate.checkpoint == checkpoint && candidate.hash()? == head =>
                    {
                        return Ok(Some(EnrollmentArchiveCarrier::Candidate));
                    }
                    IndexRecord::AnchorVoteV1(vote)
                        if vote.previous_anchor == predecessor && vote.candidate_hash == head =>
                    {
                        vote_carrier = Some(EnrollmentArchiveCarrier::Vote);
                    }
                    _ => {}
                }
            }
            Ok(vote_carrier)
        })
    }

    fn open_enrollment_manifest(
        name: ObjectName,
        wire: &[u8],
        keys: &BTreeMap<KeyEpoch, Zeroizing<[u8; 32]>>,
    ) -> Result<Option<crate::core::index::checkpoint_manifest::OpenedManifest>> {
        use crate::core::index::checkpoint_manifest;
        let header = checkpoint_manifest::verify_manifest_signature(wire, Default::default())?;
        let Some(key) = keys.get(&header.key_epoch) else {
            return Ok(None);
        };
        let opened =
            checkpoint_manifest::open_manifest(wire, &segment::index_key(key), Default::default())?;
        if opened.name != name {
            return Err(Error::Corrupted(
                "Enrollment checkpoint identity differs".into(),
            ));
        }
        Ok(Some(opened))
    }

    fn open_enrollment_keys(
        &self,
        bundle: &EnrollmentBundle,
        limits: LogicalArtifactLimits,
    ) -> Result<(BTreeMap<KeyEpoch, Zeroizing<[u8; 32]>>, KeyEpoch)> {
        limits.check_proof(&bundle.authority_segments)?;
        bundle.validate_original()?;
        if bundle.member.device != self.device.device_id()
            || bundle.member.kx_pk != self.device.kx_public()
            || bundle.member.access_role != self.requested_access_role()
            || self
                .owner_label
                .as_ref()
                .is_some_and(|label| *label != bundle.member.owner_label)
        {
            return Err(Error::Corrupted("Enrollment recipient mismatch".into()));
        }
        // Authenticate the format before opening candidate material.
        // Verify the anchored genesis key binding before replaying authority.
        preflight_authority_headers(&bundle.authority_segments)?;
        let keys = open_admission_keys(
            &self.device,
            &bundle.member.sealed_epoch_key_bundle,
            &bundle.init_info.trust_anchor.vault_id,
            bundle.member.enrollment_epoch,
        )?;
        let genesis_epoch = verify_anchored_genesis(
            &bundle.init_info.trust_anchor,
            &bundle.authority_segments,
            &keys,
        )?;
        crate::core::index::validate_member_admission(&bundle.member_record_body, &bundle.member)?;
        Ok((keys, genesis_epoch))
    }

    fn complete_enrollment(
        self,
        path: &std::path::Path,
        password: &str,
        bundle: &EnrollmentBundle,
        limits: LogicalArtifactLimits,
        mut archive: Option<EnrollmentArchive<'_>>,
    ) -> Result<Vault> {
        let (keys, genesis_epoch) = self.open_enrollment_keys(bundle, limits)?;
        let anchor = &bundle.init_info.trust_anchor;
        let mut chain = None;
        let (authority, membership, staged_proof) = if let Some(archive) = archive.as_mut() {
            let enrollment_head = bundle.anchor_head.ok_or_else(|| {
                Error::InvalidConfig(
                    "An enrollment archive requires an enrolled anchor head".into(),
                )
            })?;
            limits.check_proof(archive.carriers)?;
            let candidate = crate::core::index::finality::SignedCandidate::from_canonical_bytes(
                archive.candidate,
            )?;
            if candidate.hash()? != enrollment_head {
                return Err(Error::PermissionDenied(
                    "Archived candidate does not match the enrollment head".into(),
                ));
            }
            let opened =
                Self::open_enrollment_manifest(candidate.checkpoint, archive.manifest, &keys)?
                    .ok_or_else(|| {
                        Error::not_found("Enrollment checkpoint epoch is unavailable")
                    })?;
            if opened.manifest.vault_id != anchor.vault_id {
                return Err(Error::Corrupted(
                    "Enrollment checkpoint vault differs".into(),
                ));
            }
            let verified = super::checkpoint_publication::importer::verify_archive_pages(
                anchor,
                &keys,
                &opened,
                |name| (archive.fetch)(&name),
                |_, _| Ok(None),
                Some((&candidate, archive.carriers, Some(enrollment_head))),
            )?
            .ok_or_else(|| Error::not_found("Enrollment archived anchor is unavailable"))?;
            let VerifiedAuthorityMembership { events, membership } =
                bootstrap::verified_archived_authority(
                    anchor,
                    &bundle.authority_segments,
                    &keys,
                    &verified,
                    limits,
                )?;
            let proof = verified.proof.canonical_bytes()?;
            chain = Some(verified.chain);
            (events, membership, Some(proof))
        } else {
            let authority =
                verified_authority_with_limits(anchor, &bundle.authority_segments, &keys, limits)?;
            let membership = MembershipView::rebuild(anchor, &authority)?;
            (authority, membership, None)
        };
        validate_owner_inheritance(self.owner_label.as_deref(), &bundle.member, &membership)?;
        if membership.admission_body(&bundle.member.device) != Some(&bundle.member_record_body) {
            return Err(Error::Corrupted(
                "Enrollment admission does not match its signed proof".into(),
            ));
        }
        if !membership.is_authorized(&self.device.device_id(), u64::MAX) {
            return Err(Error::Corrupted(
                "Enrollment is not currently authorized".into(),
            ));
        }
        let vault = self.create_verified(
            path,
            password,
            bundle.into(),
            genesis_epoch,
            keys,
            VerifiedAuthorityMembership {
                events: authority,
                membership,
            },
            staged_proof.is_none(),
            chain.as_ref(),
            |vault| {
                if let (Some(archive), Some(proof)) = (archive.as_mut(), staged_proof.as_ref()) {
                    vault.stage_checkpoint_archived_anchor(
                        proof,
                        archive.manifest,
                        archive.carriers,
                        &mut |name| (archive.fetch)(name),
                    )?;
                    let inner = vault.lock_inner()?;
                    let tx = inner.db.write()?;
                    for bytes in &bundle.authority_segments {
                        let source = segment::verify_signature(bytes)?;
                        tx.put_sealed(
                            Table::Settings,
                            &archived_enrollment_original_key(source.device, source.seq),
                            &segment::segment_hash(bytes).to_vec(),
                        )?;
                    }
                    tx.commit()?;
                }
                Ok(())
            },
        )?;
        vault.install_handed_candidates(&bundle.open_candidates)?;
        if staged_proof.is_some() {
            vault.lock_inner()?.owner_lease()?.publish()?;
            vault.attach_publisher()
        } else {
            Ok(vault)
        }
    }

    fn create_verified(
        self,
        path: &std::path::Path,
        password: &str,
        input: BootstrapInput<'_>,
        genesis_key_epoch: KeyEpoch,
        keys: BTreeMap<KeyEpoch, Zeroizing<[u8; 32]>>,
        verified: VerifiedAuthorityMembership,
        publish: bool,
        chain: Option<&crate::core::storage::anchor_archive::ArchivedChain>,
        prepare: impl FnOnce(&Vault) -> Result<()>,
    ) -> Result<Vault> {
        let VerifiedAuthorityMembership {
            events: authority,
            membership,
        } = verified;
        let path = path.to_path_buf();
        if path.as_os_str().is_empty() || MetadataStore::vault_metadata_exists(&path) {
            return Err(Error::AlreadyExists(
                "Vault already exists or path is empty".into(),
            ));
        }
        std::fs::create_dir_all(&path)?;
        if self.description.write_description {
            crate::core::format::write_description(&path)?;
        }
        let owner = crate::core::owner::OwnerLease::acquire(&path)?;
        let mut db = MetadataStore::create_in_vault_dir(&path)?;
        let cas = Arc::new(ContentAddressedStorage::create_shared(&path, &db)?);
        let local_key = random_key();
        let secrets = local_secrets(self.device.seed_bytes(), &local_key);
        let (_, mut config) = password_config(password, &secrets, None)?;
        config.recovery_pk = membership.recovery_pk;
        if let Some(public_key) = &config.recovery_pk {
            config.recovery_wrap = crate::core::crypto::seal::seal(
                public_key,
                &encoded_local_secrets(&secrets)?,
                crate::core::format::labels::LOCAL_SECRETS,
                &[],
            )?
        }
        db.put_vault_config(&config)?;
        db.unlock(&local_key, false)?;
        if let Some(master) = keys.get(&genesis_key_epoch) {
            db.initialize_object_identity(master)?;
        }
        let tx = db.write()?;
        tx.put_identity(&Identity {
            vault_id: input.init_info.trust_anchor.vault_id,
            trust_anchor: input.init_info.trust_anchor,
            genesis_key_epoch,
            device_seed: *self.device.seed_bytes(),
            device_name: self.name.clone(),
        })?;
        crate::core::storage::source_index::initialize_empty_candidate_marker(&tx)?;
        super::remote_packs::initialize_full_pending_index(&tx)?;
        if self.store_recovery {
            crate::core::storage::anchor_locks::begin_store_recovery_handoff(&tx)?;
        }
        if let Some(head) = input.anchor_head {
            tx.put_sealed(
                Table::Settings,
                super::ENROLLMENT_ANCHOR_HEAD_KEY,
                &head.to_vec(),
            )?;
        }
        for (epoch, key) in &keys {
            tx.put_epoch_key(*epoch, key)?
        }
        for bytes in input.authority_segments {
            let header = segment::verify_signature(bytes)?;
            tx.put_plain(
                Table::BootstrapSources,
                &segment_key(&header.device, header.seq),
                bytes,
            )?;
            record_proof_clock(&tx, bytes, &keys, chain)?;
        }
        archive_authority_proof(&tx, input.authority_segments, &keys)?;
        for member in membership.members() {
            tx.put_member(member, admission_body(&membership, &member.device)?)?
        }

        tx.commit()?;
        db.set_local_stores(&input.init_info.stores)?;
        let mut inner = Vault::build_inner(
            db,
            cas,
            self.device,
            self.name,
            input.init_info.trust_anchor.vault_id,
            local_key,
            Arc::new(Mutex::new(owner)),
        )?;
        if let Some(clock) = input.clock {
            inner.clock = clock.clone();
        }
        let vault = Vault {
            path,
            audit: inner.audit_manager.clone(),
            inner: Arc::new(Mutex::new(inner)),
            writes: Arc::default(),
            publisher_owner: None,
        };
        prepare(&vault)?;
        {
            let mut inner = vault.lock_inner()?;
            inner.install_verified_authority(
                VerifiedAuthorityMembership {
                    events: authority,
                    membership,
                },
                false,
            )?;
            // An enrolled vault keeps no preparation without a store either.
            inner.settle_staging_without_store()?;
            if publish {
                inner.owner_lease()?.publish()?;
            }
        }
        if publish {
            vault.attach_publisher()
        } else {
            Ok(vault)
        }
    }
}

pub(super) fn epoch_id(key: &[u8; 32]) -> KeyEpoch {
    KeyEpoch::for_key(key)
}

fn epoch_context(vault: &VaultId, epoch: KeyEpoch) -> Vec<u8> {
    [
        vault.0.as_slice(),
        &crate::core::crypto::HashAlgorithm::Blake3
            .id()
            .to_be_bytes(),
        epoch.0.as_slice(),
    ]
    .concat()
}

pub(in crate::core) fn member_wrap_aad(vault: &VaultId, epoch: KeyEpoch) -> Vec<u8> {
    epoch_context(vault, epoch)
}

fn admission_bundle_aad(vault: &VaultId, epoch: KeyEpoch, device: DeviceId) -> [u8; 84] {
    let mut aad = [0; 84];
    aad[..16].copy_from_slice(&vault.0);
    aad[16..20].copy_from_slice(
        &crate::core::crypto::HashAlgorithm::Blake3
            .id()
            .to_be_bytes(),
    );
    aad[20..52].copy_from_slice(&epoch.0);
    aad[52..].copy_from_slice(&device.0);
    aad
}

pub(super) fn seal_admission_keys<K: std::ops::Deref<Target = [u8; 32]>>(
    recipient: &crate::core::crypto::hybrid_kem::RecipientKey,
    keys: &BTreeMap<KeyEpoch, K>,
    vault: &VaultId,
    epoch: KeyEpoch,
    device: DeviceId,
) -> Result<Vec<u8>> {
    let plain = crate::core::wire::keys::encode_epoch_keys(keys);
    crate::core::crypto::seal::seal(
        recipient,
        &plain,
        crate::core::format::labels::MEMBER_ADMISSION_BUNDLE,
        &admission_bundle_aad(vault, epoch, device),
    )
}

pub(super) fn open_admission_keys(
    device: &DeviceKey,
    sealed: &[u8],
    vault: &VaultId,
    epoch: KeyEpoch,
) -> Result<BTreeMap<KeyEpoch, Zeroizing<[u8; 32]>>> {
    let plain = device.open_sealed(
        sealed,
        crate::core::format::labels::MEMBER_ADMISSION_BUNDLE,
        &admission_bundle_aad(vault, epoch, device.device_id()),
    )?;
    crate::core::wire::keys::decode_admission_epoch_keys(&plain)
}

pub(super) fn usable_admission_keys(
    device: &DeviceKey,
    member: &MemberRecord,
    vault: &VaultId,
) -> BTreeMap<KeyEpoch, Zeroizing<[u8; 32]>> {
    if member.sealed_epoch_key_bundle.is_empty() {
        return BTreeMap::new();
    }
    match open_admission_keys(
        device,
        &member.sealed_epoch_key_bundle,
        vault,
        member.enrollment_epoch,
    ) {
        Ok(keys) => keys,
        Err(error) => {
            tracing::warn!(%error, "Ignoring unusable admission epoch-key bundle");
            BTreeMap::new()
        }
    }
}

pub(super) fn verified_admission_keys(
    inner: &VaultInner,
    membership: &MembershipView,
    events: &[AuthorityEvent],
) -> Result<BTreeMap<KeyEpoch, Zeroizing<[u8; 32]>>> {
    let device = inner.device_id;
    let Some(body) = membership.admission_body(&device) else {
        return Ok(BTreeMap::new());
    };
    let Some((admission, member)) = events.iter().find_map(|event| match &event.record {
        IndexRecord::Member(member) if member.device == device && &event.record_body == body => {
            Some((event, member))
        }
        _ => None,
    }) else {
        return Ok(BTreeMap::new());
    };
    if member.sealed_epoch_key_bundle.is_empty() {
        return Ok(BTreeMap::new());
    }
    let causal = membership
        .causal_admission_epochs(admission)
        .collect::<BTreeSet<_>>();
    let mut keys = usable_admission_keys(inner.device()?, member, &inner.vault_id);
    keys.retain(|epoch, _| {
        let allowed = causal.contains(epoch);
        if !allowed {
            tracing::warn!(
                ?epoch,
                "Ignoring epoch key outside the signed admission context"
            );
        }
        allowed
    });
    let missing = causal
        .iter()
        .filter(|epoch| !keys.contains_key(*epoch) && !inner.epoch_keys.contains_key(*epoch));
    let missing_count = missing.clone().count();
    if missing_count != 0 {
        let missing_epochs = missing.take(16).copied().collect::<Vec<_>>();
        tracing::warn!(
            missing_count,
            ?missing_epochs,
            "Admission bundle is missing usable historical epoch keys"
        );
    }
    Ok(keys)
}

pub(in crate::core) fn recovery_wrap_aad(vault: &VaultId, epoch: KeyEpoch) -> Vec<u8> {
    epoch_context(vault, epoch)
}

pub(in crate::core) fn recovery_bundle_aad(epoch: KeyEpoch) -> Vec<u8> {
    let mut aad = Vec::with_capacity(4 + 32);
    aad.extend_from_slice(&1u32.to_be_bytes());
    aad.extend_from_slice(&epoch.0);
    aad
}

pub(super) fn open_member_epoch_key(
    device: &DeviceKey,
    sealed: &[u8],
    vault: &VaultId,
    epoch: KeyEpoch,
) -> Option<Zeroizing<[u8; 32]>> {
    let open = || {
        let plaintext = device.open_sealed(
            sealed,
            crate::core::format::labels::EPOCH_MEMBER_WRAP,
            &member_wrap_aad(vault, epoch),
        )?;
        let key = Zeroizing::new(crate::core::helpers::try_bytes_into(&plaintext)?);
        validate_epoch_key(epoch, &key)?;
        Ok::<_, Error>(key)
    };
    match open() {
        Ok(key) => Some(key),
        Err(error) => {
            tracing::warn!(?epoch, %error, "Ignoring unusable epoch member wrap");
            None
        }
    }
}

fn epoch_chain_aad(vault: &VaultId, epoch: KeyEpoch) -> Vec<u8> {
    epoch_context(vault, epoch)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod epoch_domain_tests {
    use super::*;

    #[test]
    fn admission_bundle_binds_the_vault_epoch_and_device() -> Result<()> {
        let recipient = DeviceKey::from_seed(&[1; 32])?;
        let other = DeviceKey::from_seed(&[2; 32])?;
        let vault = VaultId([3; 16]);
        let key = [4; 32];
        let epoch = KeyEpoch::for_key(&key);
        let keys = BTreeMap::from([(epoch, Zeroizing::new(key))]);
        let seal =
            |device| seal_admission_keys(&recipient.kx_public(), &keys, &vault, epoch, device);
        let bundle = seal(recipient.device_id())?;
        assert_eq!(
            crate::core::wire::keys::admission_bundle_key_count(&bundle),
            Some(1)
        );
        assert_eq!(
            open_admission_keys(&recipient, &bundle, &vault, epoch)?,
            keys
        );
        assert!(open_admission_keys(&other, &bundle, &vault, epoch).is_err());
        assert!(open_admission_keys(&recipient, &bundle, &VaultId([5; 16]), epoch).is_err());
        assert!(
            open_admission_keys(&recipient, &bundle, &vault, KeyEpoch::for_key(&[6; 32])).is_err()
        );
        let wrong_binding = seal(other.device_id())?;
        assert!(open_admission_keys(&recipient, &wrong_binding, &vault, epoch).is_err());
        Ok(())
    }

    #[test]
    fn parent_bundle_cannot_supply_extra_missing_or_unbound_keys() -> Result<()> {
        let key = [3; 32];
        let vault = VaultId([4; 16]);
        let epoch = KeyEpoch::for_key(&key);
        let master = [5; 32];
        let master_epoch = KeyEpoch::for_key(&master);
        let other = [6; 32];
        let other_epoch = KeyEpoch::for_key(&other);
        let verify = |keys, parents: &[KeyEpoch]| -> Result<_> {
            let bytes = seal_previous_keys(&key, &keys, &vault, epoch)?;
            Ok(verified_epoch_chain(
                &key,
                &bytes,
                &vault,
                epoch,
                parents,
                &[],
            ))
        };
        let mut keys = BTreeMap::from([(master_epoch, Zeroizing::new(master))]);
        assert_eq!(verify(keys.clone(), &[master_epoch])?, keys);
        assert!(verify(keys.clone(), &[master_epoch, other_epoch])?.is_empty());
        keys.insert(other_epoch, Zeroizing::new(other));
        assert!(verify(keys.clone(), &[master_epoch])?.is_empty());
        keys.insert(master_epoch, Zeroizing::new([7; 32]));
        assert!(verify(keys, &[master_epoch, other_epoch])?.is_empty());
        Ok(())
    }

    #[test]
    fn historical_key_bundle_is_atomic_and_returns_to_parent_only_size() -> Result<()> {
        let vault = VaultId([9; 16]);
        let key = [10; 32];
        let epoch = KeyEpoch::for_key(&key);
        let historic = [11; 32];
        let historical_id = KeyEpoch::for_key(&historic);
        let master = [12; 32];
        let master_epoch = KeyEpoch::for_key(&master);
        let mut keys = BTreeMap::from([(master_epoch, Zeroizing::new(master))]);
        let seal = |keys: &BTreeMap<KeyEpoch, Zeroizing<[u8; 32]>>| {
            seal_previous_keys(&key, keys, &vault, epoch)
        };
        let size = |wire: &[u8]| -> Result<usize> {
            let frame: crate::core::wire::generated::AeadCiphertext =
                crate::core::wire::decode_message(wire)?;
            Ok(frame.ciphertext.len())
        };
        assert_eq!(size(&seal(&keys)?)?, 90);
        keys.insert(historical_id, Zeroizing::new(historic));
        let wire = seal(&keys)?;
        assert_eq!(size(&wire)?, 164);
        let verify = |wire: &[u8]| {
            verified_epoch_chain(&key, wire, &vault, epoch, &[master_epoch], &[historical_id])
        };
        assert_eq!(verify(&wire), keys);
        keys.insert(historical_id, Zeroizing::new([13; 32]));
        assert!(verify(&seal(&keys)?).is_empty());
        keys.remove(&historical_id);
        assert_eq!(size(&seal(&keys)?)?, 90);
        Ok(())
    }

    #[test]
    fn epoch_history_rejects_raw_key_and_wrong_context() -> Result<()> {
        let key = [3; 32];
        let vault = VaultId([4; 16]);
        let epoch = KeyEpoch::for_key(&key);
        let prev = [5; 32];
        let prev_epoch = KeyEpoch::for_key(&prev);
        let history = BTreeMap::from([(prev_epoch, Zeroizing::new(prev))]);
        let bytes = seal_previous_keys(&key, &history, &vault, epoch)?;
        assert_eq!(open_previous_keys(&key, &bytes, &vault, epoch)?.len(), 1);
        assert!(open_previous_keys(&key, &bytes, &VaultId([6; 16]), epoch).is_err());
        assert!(open_previous_keys(&key, &bytes, &vault, prev_epoch).is_err());
        let frame = crate::core::wire::decode_message(&bytes)?;
        assert!(
            crate::core::wire::keys::open_aead(
                &key,
                &frame,
                crate::core::format::labels::EPOCH_CHAIN,
                &epoch_chain_aad(&vault, epoch),
                crate::core::crypto::AlgorithmScope::SealedBoxAead,
            )
            .is_err()
        );
        let recipient = DeviceKey::from_seed(&[7; 32])?;
        let member_wrap = crate::core::crypto::seal::seal(
            &recipient.kx_public(),
            &key,
            crate::core::format::labels::EPOCH_MEMBER_WRAP,
            &member_wrap_aad(&vault, epoch),
        )?;
        assert_eq!(
            recipient
                .open_sealed(
                    &member_wrap,
                    crate::core::format::labels::EPOCH_MEMBER_WRAP,
                    &member_wrap_aad(&vault, epoch)
                )?
                .as_slice(),
            key.as_slice()
        );
        assert!(
            recipient
                .open_sealed(
                    &member_wrap,
                    crate::core::format::labels::EPOCH_RECOVERY_WRAP,
                    &recovery_wrap_aad(&vault, epoch)
                )
                .is_err()
        );
        Ok(())
    }
}

fn admission_body<'a>(
    membership: &'a MembershipView,
    device: &DeviceId,
) -> Result<&'a crate::core::wire::HashedBytes> {
    membership
        .admission_body(device)
        .ok_or_else(|| Error::Corrupted("Original member admission missing".into()))
}

pub(super) fn validate_epoch_key(epoch: KeyEpoch, key: &[u8; 32]) -> Result<()> {
    if KeyEpoch::for_key(key) != epoch {
        return Err(Error::Corrupted("Epoch key identity mismatch".into()));
    }
    Ok(())
}

pub(super) fn verified_authority_with_limits<K: std::ops::Deref<Target = [u8; 32]>>(
    anchor: &TrustAnchor,
    bytes: &[Vec<u8>],
    keys: &BTreeMap<KeyEpoch, K>,
    limits: LogicalArtifactLimits,
) -> Result<Vec<AuthorityEvent>> {
    limits.check_proof(bytes)?;
    verified_authority(anchor, bytes, keys)
}

fn bootstrap_participation(source: &Segment) -> Result<()> {
    if source
        .records
        .iter()
        .any(|r| matches!(r, IndexRecord::MemberActive))
    {
        return Err(Error::Corrupted(
            "MemberActive needs an independently admitted anchor".into(),
        ));
    }
    Ok(())
}

/// Ignore authenticated sources beyond a position closed by an admitted anchor.
fn has_published_enrollment_archive(tx: &impl TxRead) -> Result<bool> {
    match crate::core::storage::anchor_archive::head(tx)? {
        Some(head) => super::checkpoint_publication::importer::published_archive_matches(
            tx,
            head.proof.candidate.checkpoint,
        ),
        None => Ok(false),
    }
}

fn archived_enrollment_original_key(device: DeviceId, seq: u64) -> Vec<u8> {
    [
        b"archived-enrollment-original/v1/".as_slice(),
        &segment_key(&device, seq),
    ]
    .concat()
}

fn matches_closed_authority_source(
    tx: &impl TxRead,
    device: DeviceId,
    seq: u64,
    bytes: &[u8],
    archived_enrollment: bool,
) -> Result<bool> {
    match tx.segment_meta(&device, seq)? {
        Some(meta) => Ok(meta.hash == segment::segment_hash(bytes)),
        None if archived_enrollment => {
            let key = segment_key(&device, seq);
            let expected = tx.get_sealed_bounded::<Vec<u8>>(
                Table::Settings,
                &archived_enrollment_original_key(device, seq),
                256,
            )?;
            Ok(
                expected.as_deref() == Some(segment::segment_hash(bytes).as_slice())
                    && tx
                        .get_plain::<Vec<u8>>(Table::BootstrapSources, &key)?
                        .is_some_and(|original| original.as_slice() == bytes),
            )
        }
        None => Ok(false),
    }
}

pub(super) fn filter_closed_authority(
    tx: &impl TxRead,
    sources: &[Vec<u8>],
) -> Result<Vec<Vec<u8>>> {
    let carriers = authenticate_authority_carriers(sources, None)?;
    Ok(authority_inside_closed_positions(tx, carriers)?
        .into_iter()
        .map(|carrier| carrier.bytes().to_vec())
        .collect())
}

fn authority_inside_closed_positions<'a>(
    tx: &impl TxRead,
    sources: Vec<segment::AuthenticatedRawSegment<'a>>,
) -> Result<Vec<segment::AuthenticatedRawSegment<'a>>> {
    let mut accepted = Vec::new();
    let archived_enrollment = has_published_enrollment_archive(tx)?;
    for carrier in sources {
        let header = carrier.header();
        if let Some(closed) =
            crate::core::storage::anchor_archive::closed_position(tx, header.device)?
        {
            if header.seq > closed.seq {
                let first_key = segment_key(&header.device, closed.seq + 1);
                let Some(first_bytes) = tx
                    .get_plain::<Vec<u8>>(Table::Segments, &first_key)?
                    .or(tx.get_plain::<Vec<u8>>(Table::AuthoritySegments, &first_key)?)
                else {
                    continue;
                };
                let first_header = segment::verify_signature(&first_bytes)?;
                let keys: BTreeMap<_, _> = tx.epoch_keys()?.into_iter().collect();
                let genesis_epoch = tx.identity()?.genesis_key_epoch;
                let secret = keys
                    .get(&first_header.epoch)
                    .ok_or_else(|| Error::Corrupted("Return epoch is unavailable".into()))?;
                let first = segment::decode_from_epoch_keys(
                    &first_bytes,
                    &segment::index_key(secret),
                    Some(genesis_epoch),
                    &keys,
                    &crate::core::index::manifest::UnresolvedPages,
                )?;
                if !matches!(first.records.first(), Some(IndexRecord::MemberActive)) {
                    continue;
                }
                crate::core::storage::finality::validate_active_records(tx, &first)?;
                if !matches_closed_authority_source(
                    tx,
                    header.device,
                    header.seq,
                    carrier.bytes(),
                    archived_enrollment,
                )? {
                    continue;
                }
            }
        }
        accepted.push(carrier);
    }
    Ok(accepted)
}

pub(super) fn verified_sparse_authority_at<K: std::ops::Deref<Target = [u8; 32]>>(
    tx: &impl TxRead,
    anchor: &TrustAnchor,
    bytes: &[Vec<u8>],
    keys: &BTreeMap<KeyEpoch, K>,
) -> Result<Vec<AuthorityEvent>> {
    verified_sparse_authority_with_headers(tx, anchor, bytes, keys, None)
}

fn known_local_dormancy_position<K: std::ops::Deref<Target = [u8; 32]>>(
    tx: &impl TxRead,
    anchor: &TrustAnchor,
    keys: &BTreeMap<KeyEpoch, K>,
    carrier: (DeviceId, u64),
    reference: SegmentRef,
    archive: Option<&super::checkpoint_publication::importer::VerifiedArchivedHead>,
) -> Result<Option<([u8; 32], Option<u64>)>> {
    if let Some(meta) = tx.segment_meta(&reference.device, reference.seq)? {
        return Ok(Some((meta.hash, Some(meta.time_ms))));
    }
    if let Some((hash, time_ms)) = archive.and_then(|a| a.original_position(reference)) {
        return Ok(Some((hash, Some(time_ms))));
    }
    let position = segment_key(&reference.device, reference.seq);
    if let Some(bytes) = tx.get_plain::<Vec<u8>>(Table::BootstrapSources, &position)? {
        let header = segment::verify_signature(&bytes)?;
        let genesis_epoch = tx.identity()?.genesis_key_epoch;
        let key = keys
            .get(&header.epoch)
            .ok_or_else(|| Error::Corrupted("Dormancy source epoch is unavailable".into()))?;
        let original = segment::decode_from_epoch_keys(
            &bytes,
            &segment::index_key(key),
            Some(genesis_epoch),
            keys,
            &crate::core::index::manifest::Layered(
                &crate::core::storage::manifest_pages::TxPages(tx),
                &crate::core::index::manifest::UnresolvedPages,
            ),
        )?;
        let hash = segment::segment_hash(&bytes);
        if original.device != reference.device
            || original.seq != reference.seq
            || original.vault_id != anchor.vault_id
        {
            return Err(Error::Corrupted("Dormancy source position differs".into()));
        }
        if matches!(original.causality.base, crate::core::index::SourceBase::Anchor(base) if base != anchor.genesis_hash)
        {
            if let Some(archive) = archive {
                archive.chain.validate_source(&original)?;
            } else {
                crate::core::storage::finality::validate_active_records(tx, &original)?;
            }
        } else {
            original
                .causality
                .base
                .verify_bootstrap(&original, hash, anchor)?;
        }
        return Ok(Some((hash, Some(original.time_ms))));
    }
    if let Some(found) = archive.and_then(|a| a.known_dormancy_position(carrier, reference)) {
        return Ok(Some(found));
    }
    if let Some(head) = crate::core::storage::anchor_archive::head(tx)? {
        let frontier = &head.proof.candidate.frontier;
        let carrier_inside = frontier
            .iter()
            .any(|tip| tip.device == carrier.0 && carrier.1 <= tip.seq);
        if !carrier_inside
            && frontier.iter().any(|tip| {
                tip.device == reference.device && (reference.seq < tip.seq || *tip == reference)
            })
        {
            return Ok(Some((reference.hash, None)));
        }
    }
    Ok(None)
}

fn verified_sparse_authority_with_headers<K: std::ops::Deref<Target = [u8; 32]>>(
    tx: &impl TxRead,
    anchor: &TrustAnchor,
    bytes: &[Vec<u8>],
    keys: &BTreeMap<KeyEpoch, K>,
    mut headers: Option<&mut segment::AuthenticatedSegmentHeaders>,
) -> Result<Vec<AuthorityEvent>> {
    let carriers = authenticate_authority_carriers(bytes, headers.as_deref_mut())?;
    let allowed = authority_inside_closed_positions(tx, carriers)?;
    rebuild_sparse_authority_from_carriers(
        anchor,
        allowed,
        keys,
        headers,
        |source| {
            crate::core::storage::finality::validate_active_records(tx, source)?;
            crate::core::storage::source_clocks::base_cut(
                tx,
                source.causality.base,
                SegmentRef {
                    device: source.device,
                    seq: source.seq,
                    hash: [0; 32],
                },
            )
        },
        |position| crate::core::storage::anchor_archive::covers_anchored_positions(tx, &[position]),
        |carrier, reference| {
            known_local_dormancy_position(tx, anchor, keys, carrier, reference, None)
        },
    )
}

/// Validate permission-only carriers independently of ordinary file-log gaps.
/// This does not install ordinary source clocks or admit a checkpoint generation.
pub(super) fn sparse_authority_with<K: std::ops::Deref<Target = [u8; 32]>>(
    anchor: &TrustAnchor,
    bytes: &[impl AsRef<[u8]>],
    keys: &BTreeMap<KeyEpoch, K>,
    context: impl Fn(&Segment) -> Result<crate::core::index::BaseCut>,
    inside_cut: impl Fn(SegmentRef) -> Result<bool>,
    known_position: impl Fn(SegmentRef) -> Result<Option<([u8; 32], u64)>>,
) -> Result<Vec<AuthorityEvent>> {
    sparse_authority_with_known(
        anchor,
        bytes,
        keys,
        None,
        context,
        inside_cut,
        |_, reference| Ok(known_position(reference)?.map(|(hash, time_ms)| (hash, Some(time_ms)))),
    )
}

pub(super) fn sparse_authority_with_known<K: std::ops::Deref<Target = [u8; 32]>>(
    anchor: &TrustAnchor,
    bytes: &[impl AsRef<[u8]>],
    keys: &BTreeMap<KeyEpoch, K>,
    mut headers: Option<&mut segment::AuthenticatedSegmentHeaders>,
    context: impl Fn(&Segment) -> Result<crate::core::index::BaseCut>,
    inside_cut: impl Fn(SegmentRef) -> Result<bool>,
    known_position: impl Fn((DeviceId, u64), SegmentRef) -> Result<Option<([u8; 32], Option<u64>)>>,
) -> Result<Vec<AuthorityEvent>> {
    rebuild_sparse_authority_from_carriers(
        anchor,
        authenticate_authority_carriers(bytes, headers.as_deref_mut())?,
        keys,
        headers,
        context,
        inside_cut,
        known_position,
    )
}

fn authenticate_authority_carriers<'a>(
    bytes: &'a [impl AsRef<[u8]>],
    headers: Option<&mut segment::AuthenticatedSegmentHeaders>,
) -> Result<Vec<segment::AuthenticatedRawSegment<'a>>> {
    match headers {
        Some(headers) => headers.authenticate(bytes),
        None => bytes
            .iter()
            .map(|bytes| segment::AuthenticatedRawSegment::new(bytes.as_ref()))
            .collect(),
    }
}

fn rebuild_sparse_authority_from_carriers<K: std::ops::Deref<Target = [u8; 32]>>(
    anchor: &TrustAnchor,
    carriers: Vec<segment::AuthenticatedRawSegment<'_>>,
    keys: &BTreeMap<KeyEpoch, K>,
    mut headers: Option<&mut segment::AuthenticatedSegmentHeaders>,
    context: impl Fn(&Segment) -> Result<crate::core::index::BaseCut>,
    inside_cut: impl Fn(SegmentRef) -> Result<bool>,
    known_position: impl Fn((DeviceId, u64), SegmentRef) -> Result<Option<([u8; 32], Option<u64>)>>,
) -> Result<Vec<AuthorityEvent>> {
    let carriers = carriers
        .into_iter()
        .map(segment::AuthenticatedRawSegment::supported)
        .collect::<Result<Vec<_>>>()?;
    let genesis_epoch = verify_authenticated_anchored_genesis(anchor, &carriers, keys)?;
    let mut sources = BTreeMap::new();
    let mut permissions = BTreeMap::new();
    let mut completes = BTreeMap::new();
    for carrier in carriers {
        let header = carrier.header();
        let key = keys
            .get(&header.epoch)
            .ok_or_else(|| Error::Corrupted("Sparse authority epoch is unavailable".into()))?;
        let hash = segment::segment_hash(carrier.bytes());
        let source = match headers.as_deref_mut() {
            Some(cache) => {
                cache.decode_authority(&carrier, hash, key, Some(genesis_epoch), keys)?
            }
            None => std::sync::Arc::new(carrier.decode_from_epoch_keys(
                &segment::index_key(key),
                Some(genesis_epoch),
                keys,
                &crate::core::index::manifest::UnresolvedPages,
            )?),
        };
        source.causality.base.validate_source(&source)?;
        match source.causality.base {
            crate::core::index::SourceBase::Anchor(base) if base != anchor.genesis_hash => {}
            _ => source
                .causality
                .base
                .verify_bootstrap(&source, hash, anchor)?,
        }
        source.validate_record_bodies()?;
        validate_version_identities(genesis_epoch, keys, &source.records)?;
        let cut = context(&source)?;
        let past = crate::core::index::causality::segment_past(&source, &cut)?;
        let authority = source
            .causality
            .authority
            .restore(source.device, &cut.authority_tips)?;
        crate::core::index::authority::validate_complete(&source, &authority, &past)?;
        crate::core::index::finality::validate_dormancy_records(&source, &past)?;
        if source.vault_id != anchor.vault_id {
            return Err(Error::Corrupted(
                "Sparse authority contains a foreign or ordinary carrier".into(),
            ));
        }
        for version in crate::core::storage::metadata_store::version_records(&source.records) {
            version.validate()?;
        }
        let key = (source.device, source.seq);
        if sources.get(&key).is_some_and(|(old, _)| *old != hash) {
            return Err(Error::Corrupted(
                "Sparse authority counter or ordinary position forks".into(),
            ));
        }
        if crate::core::index::authority::carries_authority(&source) {
            let counter = (source.device, source.causality.authority.sequence);
            if permissions
                .insert(counter, key)
                .is_some_and(|old| old != key)
            {
                return Err(Error::Corrupted(
                    "Sparse permission counter maps to different ordinary sources".into(),
                ));
            }
        }
        completes.insert(key, (past, authority));
        sources.insert(key, (hash, source));
    }
    let mut dormant_observations = std::collections::BTreeSet::new();
    for (&carrier, (_, source)) in &sources {
        for record in &source.records {
            if let IndexRecord::MemberDormant(value) = record {
                let original = sources
                    .get(&(value.device, value.last_position.seq))
                    .map(|(hash, segment)| (*hash, Some(segment.time_ms)));
                let actual = match original {
                    Some(value) => Some(value),
                    None => known_position(carrier, value.last_position)?,
                };
                let ok = match actual {
                    Some((hash, Some(time_ms))) => {
                        hash == value.last_position.hash && time_ms == value.last_position_epoch_ms
                    }
                    Some((hash, None)) => hash == value.last_position.hash,
                    None => false,
                };
                if !ok {
                    return Err(Error::Corrupted(
                        "Dormancy original position or time is unavailable or differs".into(),
                    ));
                }
                dormant_observations.insert((value.device, value.last_position.seq));
            }
        }
    }
    let genesis = permissions
        .get(&(anchor.genesis_device, 1))
        .and_then(|key| sources.get(key));
    match genesis {
        Some((hash, source)) if *hash == anchor.genesis_hash && source.seq == 1 => {}
        _ => {
            return Err(Error::Corrupted(
                "Sparse authority anchored genesis is missing".into(),
            ));
        }
    }
    for (_, source) in sources.values() {
        if (source.seq == 1) != source.prev.is_none() {
            return Err(Error::Corrupted(
                "Only a first segment lacks a previous hash".into(),
            ));
        }
        // The list never names its own author: a held predecessor is the
        // only check on the signed previous hash.
        let own_past = &completes[&(source.device, source.seq)].0;
        let predecessor = (source.device, source.seq.wrapping_sub(1));
        if let Some((hash, _)) = sources.get(&predecessor) {
            if source.prev != Some(*hash) {
                return Err(Error::Corrupted(
                    "Previous hash differs from the held predecessor".into(),
                ));
            }
        }
        for point in &source.causality.listed {
            if let Some((hash, _)) = sources.get(&(point.device, point.seq)) {
                if *hash != point.hash && !inside_cut(*point)? {
                    return Err(Error::Corrupted(
                        "Listed position conflicts with known source hash".into(),
                    ));
                }
            }
        }
        // A complete past covers the complete past of every held parent and
        // of the author's nearest earlier held segment: an author's past only
        // grows along its own chain.
        let earlier = completes
            .range((source.device, 0)..(source.device, source.seq))
            .next_back()
            .map(|(key, _)| *key);
        for parent in source
            .causality
            .listed
            .iter()
            .map(|point| (point.device, point.seq))
            .chain(earlier)
        {
            if let Some((parent_past, _)) = completes.get(&parent) {
                let position = SegmentRef {
                    device: parent.0,
                    seq: parent.1,
                    hash: sources[&parent].0,
                };
                if !matches!(
                    crate::core::index::causality::covers_all(own_past, parent_past),
                    Ok(true)
                ) && !inside_cut(position)?
                {
                    return Err(Error::Corrupted(
                        "Complete past does not cover a held parent's past".into(),
                    ));
                }
            }
        }
        if !crate::core::index::authority::carries_authority(source) {
            continue;
        }
        let (past, context) = &completes[&(source.device, source.seq)];
        let mut tips = Vec::new();
        for parent in context.previous.iter().chain(&context.dependencies) {
            let key = permissions
                .get(&(parent.device, parent.authority_seq))
                .copied()
                .ok_or_else(|| {
                    Error::Corrupted(format!(
                        "Sparse authority parent {}:{} is missing for source {}:{}",
                        parent.device, parent.segment_seq, source.device, source.seq,
                    ))
                })?;
            let (hash, original) = &sources[&key];
            let (original_past, original_authority) = &completes[&key];
            if *hash != parent.hash || original.seq != parent.segment_seq {
                return Err(Error::Corrupted(
                    "Sparse authority parent identity differs".into(),
                ));
            }
            if !matches!(
                crate::core::index::causality::covers_all(past, original_past),
                Ok(true)
            ) && !inside_cut(parent.segment())?
            {
                return Err(Error::Corrupted(
                    "Sparse authority past does not cover a permission parent's past".into(),
                ));
            }
            tips.extend(original_authority.after(parent.segment(), true)?);
        }
        if crate::core::index::authority::from_parent_tips(source, tips)? != *context {
            return Err(Error::Corrupted(
                "Sparse authority context is not its complete permission-parent union".into(),
            ));
        }
        if let Some(batch) = source.batch {
            if batch.part == 0
                || batch.part > batch.of
                || u64::from(batch.of) > sources.len() as u64
            {
                return Err(Error::Corrupted(
                    "Sparse authority atomic batch is incomplete".into(),
                ));
            }
            let first = source.seq - u64::from(batch.part) + 1;
            for part in 1..=batch.of {
                let position = first.checked_add(u64::from(part) - 1).ok_or_else(|| {
                    Error::Corrupted("Sparse authority batch position overflow".into())
                })?;
                let complete =
                    sources
                        .get(&(source.device, position))
                        .is_some_and(|(_, member)| {
                            crate::core::index::authority::carries_authority(member)
                                && member
                                    .batch
                                    .is_some_and(|p| p.part == part && p.of == batch.of)
                                && (part == 1
                                    || member.prev
                                        == sources
                                            .get(&(source.device, position - 1))
                                            .map(|(hash, _)| *hash))
                        });
                if !complete {
                    return Err(Error::Corrupted(
                        "Sparse authority atomic batch is incomplete".into(),
                    ));
                }
            }
        }
    }
    let mut result = Vec::new();
    for (key, (hash, source)) in sources {
        let (past, authority) = &completes[&key];
        result.extend(AuthorityEvent::from_source(&source, hash, past, authority)?);
    }
    if !result.iter().any(|event| {
        event.device == anchor.genesis_device
            && event.seq == 1
            && event.hash == anchor.genesis_hash
            && event.epoch == genesis_epoch
            && matches!(event.record, IndexRecord::Genesis)
    }) {
        return Err(Error::Corrupted(
            "Sparse authority genesis record differs from anchored genesis".into(),
        ));
    }
    Ok(result)
}

pub(super) fn verified_authority<K: std::ops::Deref<Target = [u8; 32]>>(
    anchor: &TrustAnchor,
    bytes: &[Vec<u8>],
    keys: &BTreeMap<KeyEpoch, K>,
) -> Result<Vec<AuthorityEvent>> {
    sparse_authority_with(
        anchor,
        bytes,
        keys,
        |source| {
            if matches!(source.causality.base, crate::core::index::SourceBase::Anchor(base) if base != anchor.genesis_hash)
            {
                return Err(Error::Corrupted(
                    "Source base is not an admitted anchor".into(),
                ));
            }
            bootstrap_participation(source)?;
            Ok(Default::default())
        },
        |_| Ok(false),
        |_| Ok(None),
    )
}

pub(super) fn verified_authority_at<K: std::ops::Deref<Target = [u8; 32]>>(
    tx: &impl TxRead,
    anchor: &TrustAnchor,
    bytes: &[Vec<u8>],
    keys: &BTreeMap<KeyEpoch, K>,
) -> Result<Vec<AuthorityEvent>> {
    verified_sparse_authority_at(tx, anchor, bytes, keys)
}

/// Persist a source clock only inside a transaction importing an independently
/// verified complete authority proof. It grants no file or membership effects.
pub(super) fn record_proof_clock<K: std::ops::Deref<Target = [u8; 32]>>(
    tx: &crate::core::storage::metadata_store::WriteTx<'_>,
    bytes: &[u8],
    keys: &BTreeMap<KeyEpoch, K>,
    chain: Option<&crate::core::storage::anchor_archive::ArchivedChain>,
) -> Result<()> {
    let header = segment::verify_signature(bytes)?;
    let genesis_epoch = tx.identity()?.genesis_key_epoch;
    let key = keys
        .get(&header.epoch)
        .ok_or_else(|| Error::Corrupted("Authority clock epoch is unavailable".into()))?;
    let original = segment::decode_from_epoch_keys(
        bytes,
        &segment::index_key(key),
        Some(genesis_epoch),
        keys,
        &crate::core::index::manifest::UnresolvedPages,
    )?;
    validate_version_identities(genesis_epoch, keys, &original.records)?;
    // Before a staged archive is installed only its verified chain knows the
    // base cuts of the proof's sources.
    let cut = chain.map(|chain| chain.source_cut(&original)).transpose()?;
    crate::core::storage::source_clocks::record_proof(
        tx,
        &original,
        segment::segment_hash(bytes),
        cut.as_ref(),
    )
}

/// The caller already verified complete original chains and atomic groups.
pub(super) fn archive_authority_proof<K: std::ops::Deref<Target = [u8; 32]>>(
    tx: &crate::core::storage::metadata_store::WriteTx<'_>,
    bytes: &[Vec<u8>],
    keys: &BTreeMap<KeyEpoch, K>,
) -> Result<()> {
    let genesis_epoch = tx.identity()?.genesis_key_epoch;
    let decode = |bytes: &[u8]| -> Result<Segment> {
        let header = segment::verify_signature(bytes)?;
        let key = keys
            .get(&header.epoch)
            .ok_or_else(|| Error::Corrupted("Permission archive epoch is unavailable".into()))?;
        let original = segment::decode_from_epoch_keys(
            bytes,
            &segment::index_key(key),
            Some(genesis_epoch),
            keys,
            &crate::core::index::manifest::UnresolvedPages,
        )?;
        validate_version_identities(genesis_epoch, keys, &original.records)?;
        Ok(original)
    };
    for bytes in bytes {
        let source = decode(bytes)?;
        if crate::core::index::authority::carries_authority(&source) {
            crate::core::storage::authority_archive::record(tx, bytes, &source)?;
        }
    }
    Ok(())
}

/// Check all signed headers before any candidate body or sealed key is opened.
pub(super) fn preflight_authority_headers(bytes: &[Vec<u8>]) -> Result<()> {
    for bytes in bytes {
        segment::verify_signature(bytes)?;
    }
    Ok(())
}

/// Verify the exact externally anchored genesis and return its key epoch.
pub(super) fn verify_anchored_genesis<K: std::ops::Deref<Target = [u8; 32]>>(
    anchor: &TrustAnchor,
    proof: &[Vec<u8>],
    keys: &BTreeMap<KeyEpoch, K>,
) -> Result<KeyEpoch> {
    let carriers = proof
        .iter()
        .map(|bytes| segment::AuthenticatedSegment::new(bytes))
        .collect::<Result<Vec<_>>>()?;
    verify_authenticated_anchored_genesis(anchor, &carriers, keys)
}

fn verify_authenticated_anchored_genesis<K: std::ops::Deref<Target = [u8; 32]>>(
    anchor: &TrustAnchor,
    proof: &[segment::AuthenticatedSegment<'_>],
    keys: &BTreeMap<KeyEpoch, K>,
) -> Result<KeyEpoch> {
    let anchored = proof
        .iter()
        .find(|carrier| {
            let header = carrier.header();
            header.device == anchor.genesis_device
                && header.seq == 1
                && segment::segment_hash(carrier.bytes()) == anchor.genesis_hash
        })
        .ok_or_else(|| Error::Corrupted("Anchored genesis proof is missing".into()))?;
    let genesis_epoch = anchored.header().epoch;
    let genesis_key = keys
        .get(&genesis_epoch)
        .ok_or_else(|| Error::Corrupted("Missing genesis epoch key".into()))?;
    validate_epoch_key(genesis_epoch, genesis_key)?;
    let genesis = anchored.decode_from_epoch_keys(
        &segment::index_key(genesis_key),
        Some(genesis_epoch),
        keys,
        &crate::core::index::manifest::NoPages,
    )?;
    if genesis.vault_id != anchor.vault_id || genesis.epoch != genesis_epoch {
        return Err(Error::Corrupted("Anchored genesis context mismatch".into()));
    }
    let genesis_count = genesis
        .records
        .iter()
        .filter(|record| matches!(record, IndexRecord::Genesis))
        .count();
    if genesis_count != 1 {
        return Err(Error::Corrupted(
            "Invalid anchored genesis commitment".into(),
        ));
    }
    genesis.validate_record_bodies()?;
    validate_version_identities(genesis_epoch, keys, &genesis.records)?;
    Ok(genesis_epoch)
}

/// Remove abandoned signed sources while leaving the rebuilt namespace intact.
pub(super) fn truncate_abandoned_source_rows<K: std::ops::Deref<Target = [u8; 32]>>(
    tx: &WriteTx<'_>,
    device: &DeviceId,
    through: u64,
    index_keys: &BTreeMap<KeyEpoch, K>,
) -> Result<u64> {
    crate::core::storage::entry_store::detach_abandoned_sources(tx, *device, through)?;
    // A page an abandoned segment carried may be carried by nothing else.
    crate::core::storage::manifest_pages::mark_compacted_except(
        tx,
        &std::collections::HashSet::new(),
    )?;
    let end = crate::core::helpers::prefix_end(&device.0);
    let mut total_bytes = 0u64;
    let mut retained_count = 0u64;
    for (key, value) in tx.range_raw(Table::SegmentMeta, &device.0, Some(&end), usize::MAX)? {
        let (_, seq) = crate::core::storage::metadata_store::decode_segment_key(&key)?;
        let meta = SegmentMeta::decode_wire(&value)?;
        if seq <= through {
            retained_count += u64::from(meta.len != 0);
            total_bytes = total_bytes
                .checked_add(meta.len)
                .ok_or_else(|| Error::Corrupted("Retained source length overflow".into()))?;
            continue;
        }
        if let Some(bytes) = tx.get_plain::<Vec<u8>>(Table::AuthoritySegments, &key)? {
            let header = segment::verify_signature(&bytes)?;
            let secret = index_keys
                .get(&header.epoch)
                .ok_or_else(|| Error::Corrupted("Discarded authority key is unavailable".into()))?;
            let source = segment::decode_index_segment(
                &bytes,
                secret,
                tx.crypto().object_identity_key(),
                &crate::core::storage::manifest_pages::TxPages(tx),
            )?;
            if crate::core::index::authority::carries_authority(&source) {
                tx.remove_raw(
                    Table::AuthorityMap,
                    &segment_key(device, source.causality.authority.sequence),
                )?;
            }
        }
        for table in [
            Table::Segments,
            Table::SegmentMeta,
            Table::SegmentHashes,
            Table::BootstrapSources,
            Table::AuthoritySegments,
        ] {
            tx.remove_raw(table, &key)?;
        }
        tx.remove_raw(
            Table::Settings,
            &crate::core::storage::source_clocks::key(*device, seq),
        )?;
    }
    let proof_key = [b"proof-source-tip/v1/".as_slice(), device.0.as_slice()].concat();
    if crate::core::storage::source_clocks::proof_frontiers(tx)?
        .iter()
        .any(|tip| tip.device == *device && tip.seq > through)
    {
        tx.remove_raw(Table::Settings, &proof_key)?;
    }
    for (key, value) in tx.range_raw(Table::StoreMarks, &[], None, usize::MAX)? {
        if key.len() != 49 {
            return Err(Error::Corrupted("Invalid store cursor key".into()));
        }
        if key[17..] == device.0 && u64::decode_wire(&value)? > through {
            tx.put_plain(Table::StoreMarks, &key, &through)?;
        }
    }
    Ok(if retained_count == through {
        total_bytes
    } else {
        0
    })
}

pub(super) fn replay_anchored_roots(
    tx: &impl TxRead,
    versions: &[StoredVersion],
    file: Option<FileId>,
    eligible: impl Fn(&StoredVersion) -> Result<bool>,
) -> Result<crate::core::index::identity_projection::AnchoredHistory> {
    use crate::core::{index::identity_projection::AnchoredHistory, storage::anchor_archive};
    let Some(head) = anchor_archive::head(tx)? else {
        return Ok(AnchoredHistory::default());
    };
    let candidate = &head.proof.candidate;
    let identity = candidate.hash()?;
    let inside_cut = |version: &StoredVersion| -> Result<bool> {
        let source_hash = tx.segment_hash(&version.device, version.seq)?;
        Ok(candidate.frontier.iter().any(|tip| {
            tip.device == version.device
                && source_hash.is_some_and(|hash| {
                    version.seq < tip.seq || (version.seq == tip.seq && hash == tip.hash)
                })
        }))
    };
    let mut anchored_heads: BTreeMap<FileId, Vec<VersionId>> = BTreeMap::new();
    if let Some(file) = file {
        let heads = anchor_archive::head_versions_at(tx, identity, file)?;
        if !heads.is_empty() {
            anchored_heads.insert(file, heads);
        }
    } else {
        anchor_archive::visit_head_versions(tx, identity, |file, version| {
            anchored_heads.entry(file).or_default().push(version);
            Ok(())
        })?;
    }
    let mut sources = BTreeMap::new();
    for version in versions {
        if eligible(version)? {
            sources.entry(version.record.id).or_insert(version);
        }
    }
    let mut history = AnchoredHistory::default();
    let mut anchored_files = std::collections::BTreeSet::new();
    for (file, head_ids) in anchored_heads {
        let Some(first_head) = head_ids.iter().find_map(|id| sources.get(id)) else {
            continue;
        };
        if first_head.record.file != file {
            continue;
        }
        let mut pending = head_ids;
        let mut visited = std::collections::BTreeSet::new();
        let mut entries = std::collections::BTreeSet::new();
        let mut omitted = BTreeMap::new();
        let mut complete = true;
        let mut directory = None;
        while let Some(id) = pending.pop() {
            if !visited.insert(id) {
                continue;
            }
            let Some(input) = sources.get(&id) else {
                complete = false;
                break;
            };
            if input.record.file != file
                || input.record.identity != first_head.record.identity
                || !inside_cut(input)?
            {
                complete = false;
                break;
            }
            let kind = input.record.entry_kind() == crate::core::index::EntryKind::Directory;
            if directory.replace(kind).is_some_and(|prior| prior != kind) {
                complete = false;
                break;
            }
            let mut retained_parent = false;
            let mut compacted_parents = std::collections::BTreeMap::new();
            for parent in &input.record.parents {
                if let Some(compacted) =
                    anchor_archive::compacted_version_entry(tx, identity, *parent)?
                {
                    if compacted.class.namespace_kind() != input.record.identity.namespace_kind
                        || compacted.class.entry_kind() != input.record.entry_kind()
                        || (input.record.identity.namespace_kind
                            == crate::core::index::NamespaceKind::Object
                            && compacted.file != file)
                    {
                        complete = false;
                        break;
                    }
                    compacted_parents.insert(*parent, compacted);
                } else if let Some(parent_input) = sources.get(parent) {
                    if parent_input.record.file == file {
                        retained_parent = true;
                        pending.push(*parent);
                    } else if input.record.identity.namespace_kind
                        == crate::core::index::NamespaceKind::Path
                        && parent_input.record.identity.namespace_kind
                            == crate::core::index::NamespaceKind::Path
                        && parent_input.record.entry_kind() == input.record.entry_kind()
                    {
                        // Valid live cross-file path-conflict merge parent;
                        // its own file's DAG is walked separately.
                    } else {
                        complete = false;
                        break;
                    }
                } else {
                    complete = false;
                    break;
                }
            }
            if !retained_parent {
                entries.insert(id);
            }
            if !compacted_parents.is_empty() {
                omitted.insert(id, compacted_parents);
            }
        }
        if complete && !entries.is_empty() {
            anchored_files.insert(file);
            history.roots.insert(file, entries);
            history.omitted_parents.extend(omitted);
        }
    }
    for (&id, input) in &sources {
        if history.omitted_parents.contains_key(&id)
            || anchor_archive::compacted_version(tx, identity, id)?
        {
            continue;
        }
        let mut compacted_parents = std::collections::BTreeMap::new();
        for parent in &input.record.parents {
            if let Some(compacted) = anchor_archive::compacted_version_entry(tx, identity, *parent)?
            {
                compacted_parents.insert(*parent, compacted);
            }
        }
        if !compacted_parents.is_empty() {
            history.omitted_parents.insert(id, compacted_parents);
        }
    }
    Ok(history)
}

pub(super) fn replay_derived<K: std::ops::Deref<Target = [u8; 32]>>(
    tx: &WriteTx<'_>,
    membership: &mut MembershipView,
    vault_id: VaultId,
    own: DeviceId,
    index_keys: &BTreeMap<KeyEpoch, K>,
    master: &[u8; 32],
    returning_own: bool,
) -> Result<()> {
    let identity_key = crate::core::index::ObjectIdentityKey::from_master(master)?;
    let policy_admission = crate::core::storage::policy_order::begin_admission(tx)?;
    let mut cutoffs = BTreeMap::new();
    for (device, frontier) in tx.all_frontiers()? {
        let Some(closed) = crate::core::storage::anchor_archive::closed_position(tx, device)?
        else {
            continue;
        };
        if frontier.applied_seq <= closed.seq {
            continue;
        }
        let next = segment_key(&device, closed.seq + 1);
        let bytes = tx
            .get_plain::<Vec<u8>>(Table::Segments, &next)?
            .or(tx.get_plain::<Vec<u8>>(Table::BootstrapSources, &next)?)
            .or(tx.get_plain::<Vec<u8>>(Table::AuthoritySegments, &next)?)
            .ok_or_else(|| Error::Corrupted("Source above closure is missing".into()))?;
        let header = segment::verify_signature(&bytes)?;
        let key = index_keys
            .get(&header.epoch)
            .ok_or_else(|| Error::Corrupted("Source above closure has no index key".into()))?;
        let source = segment::decode_with_pages(
            &bytes,
            key,
            &identity_key,
            &crate::core::storage::manifest_pages::TxPages(tx),
        )?;
        if matches!(source.records.first(), Some(IndexRecord::MemberActive)) {
            crate::core::storage::finality::validate_active_records(tx, &source)?;
            continue;
        }
        cutoffs.insert(device, (closed.seq, Some(closed.hash)));
    }
    let anchored_cutoffs = cutoffs.clone();
    if !anchored_cutoffs.is_empty() {
        for (device, frontier) in tx.all_frontiers()? {
            if device == own || anchored_cutoffs.contains_key(&device) {
                continue;
            }
            if frontier.applied_seq == 0
                || !crate::core::storage::source_clocks::at(tx, device, frontier.applied_seq)?
                    .iter()
                    .any(|position| {
                        anchored_cutoffs
                            .get(&position.device)
                            .is_some_and(|closed| position.seq > closed.0)
                    })
            {
                continue;
            }
            let (mut low, mut high) = (1, frontier.applied_seq);
            while low < high {
                let middle = low + (high - low) / 2;
                if crate::core::storage::source_clocks::at(tx, device, middle)?
                    .iter()
                    .any(|position| {
                        anchored_cutoffs
                            .get(&position.device)
                            .is_some_and(|closed| position.seq > closed.0)
                    })
                {
                    high = middle;
                } else {
                    low = middle + 1;
                }
            }
            let first = tx
                .segment_meta(&device, low)?
                .ok_or_else(|| Error::Corrupted("Dependent source metadata is missing".into()))?;
            let prior = match first.batch {
                Some(batch) => low.checked_sub(u64::from(batch.part)).ok_or_else(|| {
                    Error::Corrupted("Dependent batch begins before its chain".into())
                })?,
                None => low - 1,
            };
            let hash = if prior == 0 {
                None
            } else {
                Some(tx.segment_hash(&device, prior)?.ok_or_else(|| {
                    Error::Corrupted("Dependent source predecessor is missing".into())
                })?)
            };
            cutoffs.insert(device, (prior, hash));
        }
    }
    let mut blocked_own = cutoffs.contains_key(&own) && !returning_own;
    // A local suffix already selected for return can name a displaced anchor.
    // Its dependency clock is unnecessary once the local chain is blocked.
    if !blocked_own && !cutoffs.is_empty() {
        if let Some(frontier) = tx.frontier(&own)? {
            let kept = if returning_own {
                cutoffs.get(&own).map_or(frontier.applied_seq, |cut| cut.0)
            } else {
                frontier.applied_seq
            };
            if kept != 0
                && crate::core::storage::source_clocks::at(tx, own, kept)?
                    .iter()
                    .any(|position| {
                        cutoffs
                            .get(&position.device)
                            .is_some_and(|closed| position.seq > closed.0)
                    })
            {
                blocked_own = true;
            }
        }
    }
    // Abandoned suffixes need the complete graph to truncate their inputs.
    let stream = cutoffs.is_empty() && (cfg!(test) || tx.row_count(Table::Entries)? >= 4096);
    let mut sources = replay_inputs::Sources::new(stream)?;
    crate::core::storage::entry_store::visit_versions(tx, true, |_, version| {
        sources.add(tx, version, true, "Original replay source conflicts")
    })?;
    for version in crate::core::storage::unpublished::originals(tx, own)? {
        sources.add(tx, version, false, "Original replay source conflicts")?;
    }
    let archive = crate::core::storage::anchor_archive::head(tx)?
        .map(|head| {
            let candidate = head.proof.candidate;
            Ok::<_, Error>((candidate.hash()?, candidate.frontier))
        })
        .transpose()?;
    // Original signed carriers supply every still-present contribution, not just
    // the one carrier currently stored in a VersionId projection. Checkpoint
    // retained inputs remain available when their old packet is not local.
    crate::core::storage::checkpoint_merge::visit_retained(tx, |original| {
        if let IndexRecord::Version(record) = original.record(
            tx.crypto().version_file(),
            &crate::core::storage::manifest_pages::TxPages(tx),
        )? {
            if let Some((anchor, frontier)) = &archive
                && frontier.iter().any(|tip| {
                    tip.device == original.source.device
                        && (tip.seq > original.source.seq
                            || (tip.seq == original.source.seq && tip.hash == original.source.hash))
                })
                && crate::core::storage::entry_store::location(tx, &record.id)?.is_none()
                && crate::core::storage::anchor_archive::compacted_version(tx, *anchor, record.id)?
            {
                // The original still feeds checkpoints, but its projection has
                // already been reclaimed under this anchor.
                return Ok(());
            }
            let version = StoredVersion {
                record,
                epoch: original.epoch,
                device: original.source.device,
                seq: original.source.seq,
                ordinal: original.ordinal,
                time_ms: original.time_ms,
                original_record_body: original.record_body,
            };
            sources.add(
                tx,
                version,
                false,
                "Active original replay source conflicts",
            )?;
        }
        Ok(())
    })?;
    tx.visit_raw(Table::Segments, &[], None, |position, encoded| {
        let bytes = encoded.to_vec();
        let header = segment::verify_signature(&bytes)?;
        if segment_key(&header.device, header.seq) != position {
            return Err(Error::Corrupted(
                "Signed replay source key disagrees".into(),
            ));
        }
        if !tx
            .frontier(&header.device)?
            .is_some_and(|f| header.seq <= f.applied_seq)
        {
            return Ok(());
        }
        let Some(key) = index_keys.get(&header.epoch) else {
            return Ok(());
        };
        let decoded = segment::decode_with_pages(
            &bytes,
            key,
            &identity_key,
            &crate::core::storage::manifest_pages::TxPages(tx),
        )?;
        let Some(meta) = tx.segment_meta(&decoded.device, decoded.seq)? else {
            return Ok(());
        };
        if decoded.vault_id != vault_id
            || meta.hash != segment::segment_hash(&bytes)
            || meta.format != decoded.format
            || meta.epoch != decoded.epoch
            || meta.prev != decoded.prev
            || meta.time_ms != decoded.time_ms
            || meta.deps != decoded.causality.listed
            || meta.batch != decoded.batch
        {
            return Err(Error::Corrupted(
                "Signed replay source metadata disagrees".into(),
            ));
        }
        for (ordinal, record) in decoded.records.iter().enumerate() {
            if let IndexRecord::Version(record) = record {
                if let Some((anchor, frontier)) = &archive
                    && frontier.iter().any(|tip| {
                        tip.device == decoded.device
                            && (tip.seq > decoded.seq
                                || (tip.seq == decoded.seq && tip.hash == meta.hash))
                    })
                    && crate::core::storage::entry_store::location(tx, &record.id)?.is_none()
                    && crate::core::storage::anchor_archive::compacted_version(
                        tx, *anchor, record.id,
                    )?
                {
                    continue;
                }
                let version = StoredVersion {
                    record: record.clone(),
                    device: decoded.device,
                    seq: decoded.seq,
                    ordinal: ordinal as u32,
                    time_ms: decoded.record_commit(ordinal)?.commit_time_ms,
                    epoch: decoded.epoch,
                    original_record_body: decoded.record_body(ordinal)?.clone(),
                };
                sources.add(
                    tx,
                    version,
                    false,
                    "Signed replay input conflicts with retained source",
                )?;
            }
        }
        Ok(())
    })?;
    let (mut versions, mut preferred_sources, mut spool) =
        sources.finish(tx, membership, &identity_key)?;
    crate::core::storage::source_index::validate_counts(tx)?;
    let mut events = tx
        .index_events()?
        .into_iter()
        .map(|(_, e)| e)
        .collect::<Vec<_>>();
    if !cutoffs.is_empty() && !blocked_own {
        crate::core::storage::reference_store::clear_shared(tx)?;
        let mut discarded_versions: std::collections::BTreeSet<_> = versions
            .iter()
            .filter(|version| {
                cutoffs
                    .get(&version.device)
                    .is_some_and(|closed| version.seq > closed.0)
            })
            .map(|version| version.record.id)
            .collect();
        for version in versions.iter().filter(|version| {
            cutoffs
                .get(&version.device)
                .is_none_or(|closed| version.seq <= closed.0)
        }) {
            discarded_versions.remove(&version.record.id);
        }
        if returning_own {
            for version in versions
                .iter()
                .filter(|version| discarded_versions.contains(&version.record.id))
            {
                let key = [super::policy::RETURN_ANCESTRY_PREFIX, &version.record.id.0].concat();
                let parents: Vec<_> = version.record.parents.iter().flat_map(|id| id.0).collect();
                tx.put_sealed(Table::Settings, &key, &parents)?;
            }
        }
        let mut edges = BTreeMap::new();
        for version in versions
            .iter()
            .filter(|version| discarded_versions.contains(&version.record.id))
        {
            for (ordinal, parent) in version.record.parents.iter().enumerate() {
                let key = [parent.0.as_slice(), version.record.id.0.as_slice()].concat();
                if edges
                    .insert(key, ordinal as u64)
                    .is_some_and(|old| old != ordinal as u64)
                {
                    return Err(Error::Corrupted("Retained parent ordinal differs".into()));
                }
            }
        }
        for (key, ordinal) in edges {
            if tx.get_sealed::<u64>(Table::VersionChildren, &key)? != Some(ordinal) {
                return Err(Error::Corrupted("Retained child edge is missing".into()));
            }
            tx.remove_raw(Table::VersionChildren, &key)?;
        }
        preferred_sources.retain(|version| {
            cutoffs
                .get(&version.device)
                .is_none_or(|closed| version.seq <= closed.0)
        });
        versions.retain(|version| {
            cutoffs
                .get(&version.device)
                .is_none_or(|closed| version.seq <= closed.0)
        });
        let discarded: Vec<_> = events
            .iter()
            .filter(|event| {
                cutoffs
                    .get(&event.device)
                    .is_some_and(|closed| event.seq > closed.0)
            })
            .cloned()
            .collect();
        events.retain(|event| {
            cutoffs
                .get(&event.device)
                .is_none_or(|closed| event.seq <= closed.0)
        });
        for event in discarded {
            let hint = match &event.record {
                IndexRecord::AnchorCandidate(candidate) => Some(
                    [
                        b"anchor-candidate-event/v1/".as_slice(),
                        &candidate.hash()?,
                        &event.device.0,
                    ]
                    .concat(),
                ),
                IndexRecord::AnchorVoteV1(vote) => Some(
                    [
                        b"anchor-vote-event/v1/".as_slice(),
                        &vote.candidate_hash,
                        &event.device.0,
                    ]
                    .concat(),
                ),
                _ => None,
            };
            if let Some(hint) = hint {
                if tx.get_sealed::<Vec<u8>>(Table::Settings, &hint)?.as_deref()
                    == Some(event.key().as_slice())
                {
                    tx.remove_raw(Table::Settings, &hint)?;
                }
            }
            let table = if is_membership_input(&event.record) {
                Table::AuthorityInputs
            } else {
                Table::IndexEvents
            };
            tx.remove_raw(table, &event.key())?;
        }
        tx.put_sealed(
            Table::Settings,
            crate::core::storage::source_index::AUTHORITY_COUNT_KEY,
            &tx.row_count(Table::AuthorityInputs)?,
        )?;
        crate::core::storage::anchor_events::invalidate_candidate_sources(tx)?;
        for (device, closed) in &cutoffs {
            let end = crate::core::helpers::prefix_end(&device.0);
            if tx.table_exists(Table::CheckpointMergedOriginals)? {
                for (key, _) in tx.range_raw(
                    Table::CheckpointMergedOriginals,
                    &device.0,
                    Some(&end),
                    usize::MAX,
                )? {
                    if key.len() != 44 {
                        return Err(Error::Corrupted(
                            "Merged original key length differs".into(),
                        ));
                    }
                    let seq =
                        u64::from_be_bytes(crate::core::helpers::try_bytes_into(&key[32..40])?);
                    if seq > closed.0 {
                        crate::core::storage::unpublished::detach_pool_reference(tx, &key)?;
                        crate::core::storage::entry_store::detach_history_pool_reference(tx, &key)?;
                        crate::core::storage::checkpoint_contributions::detach_pool_body(tx, &key)?;
                        tx.remove_raw(Table::CheckpointMergedOriginals, &key)?;
                    }
                }
            }
            let total_bytes = truncate_abandoned_source_rows(tx, device, closed.0, index_keys)?;
            if let Some(hash) = closed.1 {
                tx.put_frontier(
                    device,
                    &crate::core::storage::metadata_store::FrontierEntry {
                        seq: closed.0,
                        hash,
                        applied_seq: closed.0,
                        total_bytes,
                    },
                )?;
            } else {
                tx.remove_raw(Table::SeenFrontier, &device.0)?;
            }
            for (key, _) in tx.range_raw(Table::AuthorIndex, &device.0, Some(&end), usize::MAX)? {
                tx.remove_raw(Table::AuthorIndex, &key)?;
            }
            let count_key = [
                crate::core::storage::source_index::AUTHOR_COUNT_PREFIX,
                device.0.as_slice(),
            ]
            .concat();
            tx.remove_raw(Table::Settings, &count_key)?;
            for version in versions.iter().filter(|version| version.device == *device) {
                crate::core::storage::source_index::put_record(
                    tx,
                    device,
                    version.seq,
                    version.ordinal,
                    &IndexRecord::Version(version.record.clone()),
                )?;
            }
            for event in events.iter().filter(|event| event.device == *device) {
                crate::core::storage::source_index::put_record(
                    tx,
                    device,
                    event.seq,
                    event.ordinal,
                    &event.record,
                )?;
                if matches!(
                    event.record,
                    IndexRecord::AnchorCandidate(_) | IndexRecord::AnchorVoteV1(_)
                ) {
                    crate::core::storage::anchor_events::index(tx, event)?;
                }
            }
        }
    }
    for version in &versions {
        version.validate_original()?;
        identity_key.verify(&version.record.identity, version.record.file)?;
    }
    for event in &events {
        event.validate_original()?;
    }
    let eligible = |version: &StoredVersion| -> Result<bool> {
        Ok(membership.can_write_at(&version.device, version.seq)
            && tx
                .frontier(&version.device)?
                .is_some_and(|f| version.seq <= f.applied_seq))
    };
    let anchored_roots = replay_anchored_roots(tx, &versions, None, eligible)?;
    let identity_selection = crate::core::index::identity_projection::select_with_anchored_roots(
        &versions,
        &anchored_roots,
        eligible,
    )?;
    if cutoffs.is_empty() || blocked_own {
        crate::core::storage::reference_store::clear_shared(tx)?;
    }
    crate::core::storage::unpublished::reset(tx, own)?;
    crate::core::storage::retirement_work::reset_proposal_inputs(tx)?;
    crate::core::storage::policy_order::reset(tx)?;
    crate::core::storage::policy_candidates::reset(tx)?;
    crate::core::storage::pack_usage::reset(tx)?;
    crate::core::storage::checkpoint_merge::restore_current_bodies(tx)?;
    for table in [
        Table::Entries,
        Table::Namespace,
        Table::Dirs,
        Table::Versions,
        Table::VersionIndex,
        Table::DirectoryPaths,
        Table::Trash,
        Table::Members,
        Table::SyncPositions,
        Table::SegVersions,
        Table::Retirements,
        Table::RetireDue,
        Table::RetireTargets,
        Table::RetireWork,
        Table::RetireEvaluation,
        Table::RetirementCancels,
        Table::RetirementRejected,
        Table::RetiredVersions,
        Table::RetentionPolicies,
        Table::RetentionPolicyOrder,
        Table::ContentMarks,
    ] {
        tx.clear(table)?
    }
    crate::core::storage::pack_slots::deactivate_all(tx)?;
    crate::core::index::pack_publication::replay(tx, &events, membership)?;
    if let Some(spool) = &mut spool {
        spool.retain(tx)?;
    }
    for version in &versions {
        tx.retain_version_input(version)?;
    }
    for member in membership.members() {
        tx.put_member(member, admission_body(membership, &member.device)?)?
    }
    let mut pending: BTreeMap<_, SegmentMeta> = tx
        .range_raw(Table::SegmentMeta, &[], None, usize::MAX)?
        .into_iter()
        .map(|(key, bytes)| {
            Ok((
                crate::core::storage::metadata_store::decode_segment_key(&key)?,
                SegmentMeta::decode_wire(&bytes)?,
            ))
        })
        .collect::<Result<_>>()?;
    let bootstrap: BTreeMap<_, _> = tx
        .range_raw(Table::BootstrapSources, &[], None, usize::MAX)?
        .into_iter()
        .map(|(key, bytes)| Ok((key, segment::segment_hash(&bytes))))
        .collect::<Result<_>>()?;
    // A listed position implied by the past of a held parent need not be
    // held itself: a sparse proof carries the parent, not every position.
    for ((device, seq), meta) in pending.iter_mut() {
        let mut parents: Vec<SegmentRef> = meta.deps.clone();
        if let Some(prev) = meta.prev {
            parents.push(SegmentRef {
                device: *device,
                seq: seq - 1,
                hash: prev,
            });
        }
        let mut implied = Vec::new();
        for parent in &parents {
            if let Ok(past) = crate::core::storage::source_clocks::read(tx, *parent) {
                implied.extend(past.into_iter().filter(|point| point != parent));
            }
        }
        implied.sort_unstable_by_key(|point| (point.device, std::cmp::Reverse(point.seq)));
        implied.dedup_by_key(|point| point.device);
        let mut required = Vec::new();
        for dep in &meta.deps {
            if !matches!(
                crate::core::index::causality::covers(&implied, *dep),
                Ok(true)
            ) {
                required.push(*dep);
            }
        }
        meta.deps = required;
    }
    let mut compacted: BTreeMap<DeviceId, u64> = BTreeMap::new();
    if let Some(head) = crate::core::storage::anchor_archive::head(tx)? {
        let prev = head.proof.candidate.previous_anchor;
        if prev != tx.identity()?.trust_anchor.genesis_hash
            && let Ok(base) = crate::core::storage::anchor_archive::frontier_for_anchor(tx, prev)
        {
            compacted.extend(base.into_iter().map(|tip| (tip.device, tip.seq)));
        }
    }
    let mut deferred_identity_versions = BTreeMap::new();
    let mut through: BTreeMap<DeviceId, u64> = BTreeMap::new();
    let mut version_map: HashMap<_, Vec<_>> = HashMap::new();
    for v in versions {
        version_map.entry((v.device, v.seq)).or_default().push(v)
    }
    let mut event_map: HashMap<_, Vec<_>> = HashMap::new();
    for e in events {
        event_map.entry((e.device, e.seq)).or_default().push(e)
    }
    while !pending.is_empty() {
        let covered = |d: DeviceId, s: u64| {
            s <= through.get(&d).copied().unwrap_or(0)
                || (s <= compacted.get(&d).copied().unwrap_or(0)
                    && pending.range((d, 0)..=(d, s)).next().is_none())
        };
        let ready = pending
            .iter()
            .filter(|((d, s), m)| {
                covered(*d, s.saturating_sub(1))
                    && m.deps.iter().all(|dep| {
                        covered(dep.device, dep.seq)
                            || bootstrap.get(segment_key(&dep.device, dep.seq).as_slice())
                                == Some(&dep.hash)
                    })
            })
            .min_by_key(|((d, s), m)| (m.time_ms, *d, *s))
            .map(|(key, _)| *key);
        let Some((device, seq)) = ready else {
            return Err(Error::Corrupted("Replay inputs are incomplete".into()));
        };
        let meta = pending
            .remove(&(device, seq))
            .ok_or_else(|| Error::Corrupted("Replay metadata missing".into()))?;
        through.insert(device, seq);
        if !membership.is_authorized(&device, seq) {
            continue;
        }
        let complete = tx
            .frontier(&device)?
            .is_some_and(|entry| seq <= entry.applied_seq);
        if !complete {
            continue;
        }
        if blocked_own && device != own && cutoffs.get(&device).is_some_and(|closed| seq > closed.0)
        {
            for version in version_map.remove(&(device, seq)).unwrap_or_default() {
                if identity_selection.selected.contains(&version.record.id) {
                    tx.put_version(&version)?;
                }
            }
            for event in event_map.remove(&(device, seq)).unwrap_or_default() {
                crate::core::storage::policy_order::expect_original(tx, &event)?;
                if matches!(event.record, IndexRecord::RetentionPolicy(_)) {
                    crate::core::storage::policy_order::reject_original(tx, &device, seq);
                }
            }
            continue;
        }
        let mut ids = Vec::new();
        let inputs = if let Some(spool) = &mut spool {
            spool.segment(tx, device, seq)?
        } else {
            version_map.remove(&(device, seq)).unwrap_or_default()
        };
        for version in inputs {
            if spool.is_none() && !identity_selection.selected.contains(&version.record.id) {
                continue;
            }
            ids.push(version.record.id);
            let mut ready = true;
            for parent in anchored_roots.parents(&version.record) {
                ready &= tx.version(parent)?.is_some();
            }
            if ready {
                if let Some((anchor, _)) = &archive
                    && crate::core::storage::anchor_archive::compacted_version(
                        tx,
                        *anchor,
                        version.record.id,
                    )?
                {
                    tx.put_compacted_version(&version)?;
                } else {
                    apply::apply_version(tx, version)?;
                }
            } else {
                deferred_identity_versions
                    .entry(version.record.id)
                    .or_insert_with(Vec::new)
                    .push(version);
            }
        }
        if !ids.is_empty() {
            tx.put_plain(Table::SegVersions, &segment_key(&device, seq), &ids)?
        }
        let mut events = event_map.remove(&(device, seq)).unwrap_or_default();
        events.sort_by_key(|e| e.ordinal);
        let source_ref = SegmentRef {
            device,
            seq,
            hash: meta.hash,
        };
        for event in events {
            crate::core::storage::policy_order::expect_original(tx, &event)?;
            if event.record.requires_write() && !membership.can_write_at(&device, seq) {
                if matches!(event.record, IndexRecord::RetentionPolicy(_)) {
                    crate::core::storage::policy_order::reject_original(tx, &device, seq);
                }
                continue;
            }
            if matches!(event.record, IndexRecord::RetentionPolicy(_)) {
                let source = crate::core::index::causal_source::CausalSource::read(tx, source_ref)?;
                if !membership.admin_at_source(&source, event.ordinal) {
                    crate::core::storage::policy_order::reject_original(tx, &device, seq);
                    continue;
                }
            }
            match &event.record {
                IndexRecord::MemberUpdate {
                    name,
                    role,
                    max_format,
                    readable_content_schemes,
                } => {
                    membership.update(
                        &event.device,
                        name.as_deref(),
                        *role,
                        *max_format,
                        readable_content_schemes.as_deref(),
                    );
                    if let Some(m) = membership.get(&event.device) {
                        tx.put_member(m, admission_body(membership, &event.device)?)?
                    }
                }
                IndexRecord::SyncPosition(position) => {
                    tx.put_sync_position(&device, seq, position)?
                }
                IndexRecord::PackLocator(locator) => tx.put_pack_locator(locator)?,
                IndexRecord::RetentionPolicy(_)
                | IndexRecord::Retire { .. }
                | IndexRecord::CancelRetire { .. } => {
                    let source =
                        crate::core::index::causal_source::CausalSource::read(tx, source_ref)?;
                    crate::core::index::retirement::apply_at_time(
                        tx,
                        &source,
                        &event.record,
                        &event.record_body,
                        event.time_ms,
                    )?
                }
                _ => {}
            }
        }
    }
    for id in &identity_selection.order {
        if let Some(versions) = deferred_identity_versions.remove(id) {
            // Every qualified witness contributes comparison facts, including
            // duplicates that waited for the same missing parent.
            for version in versions {
                for parent in anchored_roots.parents(&version.record) {
                    if tx.version(parent)?.is_none() {
                        return Err(Error::Corrupted(
                            "Selected identity parent is missing".into(),
                        ));
                    }
                }
                if let Some((anchor, _)) = &archive
                    && crate::core::storage::anchor_archive::compacted_version(
                        tx,
                        *anchor,
                        version.record.id,
                    )?
                {
                    tx.put_compacted_version(&version)?;
                } else {
                    apply::apply_version(tx, version)?;
                }
            }
        }
    }
    if !deferred_identity_versions.is_empty() {
        return Err(Error::Corrupted("Identity replay did not finish".into()));
    }
    // Keep the previously retained snapshot/source envelope as provenance.
    // Additional signed carriers restore their actual effects and own ownership,
    // but do not silently replace an already verified snapshot's replay envelope.
    let restore = |version: &StoredVersion| -> Result<()> {
        if membership.can_write_at(&version.device, version.seq)
            && tx.version(&version.record.id)?.is_some()
        {
            if let Some((anchor, _)) = &archive
                && crate::core::storage::anchor_archive::compacted_version(
                    tx,
                    *anchor,
                    version.record.id,
                )?
            {
                tx.put_compacted_version(version)?;
            } else {
                tx.put_version(version)?;
                apply::refresh_file_projection(tx, version.record.file)?;
            }
        }
        tx.retain_version_input(version)
    };
    if let Some(spool) = spool {
        spool.restore(tx, restore)?;
    } else {
        for version in &preferred_sources {
            restore(version)?;
        }
    }
    crate::core::storage::unpublished::activate_all(tx, own)?;
    policy_admission.complete()?;
    Ok(())
}

// Ephemeral results of authenticating the same proof and rebuilding its
// membership. This private value never crosses an API or database boundary.
pub(super) struct VerifiedAuthorityMembership {
    pub(super) events: Vec<AuthorityEvent>,
    pub(super) membership: MembershipView,
}

/// An ephemeral commitment constructed only after authority and membership verification.
/// A persisted projection or certificate cannot supply this expected value.
pub(in crate::core) struct VerifiedPolicyAuthority([u8; 32]);

impl VerifiedPolicyAuthority {
    pub(in crate::core) fn commitment(&self) -> &[u8; 32] {
        &self.0
    }
}

impl VerifiedAuthorityMembership {
    pub(super) fn policy_authority(
        &self,
        finality_head: Option<[u8; 32]>,
    ) -> Result<VerifiedPolicyAuthority> {
        let mut sources = BTreeMap::new();
        // MemberUpdate only changes presentation, storage role and capability;
        // it does not change policy admission and does not trigger authority replay.
        for event in self
            .events
            .iter()
            .filter(|event| crate::core::index::membership::is_authority(&event.record))
        {
            let position = (event.device, event.seq, event.ordinal);
            if sources.insert(position, event.hash).is_some() {
                return Err(Error::Corrupted(
                    "Duplicate verified authority source".into(),
                ));
            }
        }
        let mut hash =
            blake3::Hasher::new_derive_key(crate::core::format::labels::LOCAL_POLICY_AUTHORITY);
        hash.update(&crate::core::helpers::length_u32be(sources.len()));
        for ((device, seq, ordinal), source_hash) in sources {
            hash.update(&device.0);
            hash.update(&seq.to_be_bytes());
            hash.update(&ordinal.to_be_bytes());
            hash.update(&source_hash);
        }
        // Identical permission originals can have different effective suffixes
        // after finality admission. Their cached policy certificates must bind
        // that independently verified boundary as well as the original set.
        if let Some(head) = finality_head {
            hash.update(&[1]);
            hash.update(&head);
        }
        Ok(VerifiedPolicyAuthority(*hash.finalize().as_bytes()))
    }
}

impl VaultInner {
    pub(super) fn authority_events(&self) -> Result<Vec<AuthorityEvent>> {
        let archive = super::checkpoint_publication::importer::load_enrollment_archived_head(self)?;
        self.authority_events_with_archive(archive.as_deref())
    }

    fn authority_events_with_archive(
        &self,
        archive: Option<&super::checkpoint_publication::importer::VerifiedArchivedHead>,
    ) -> Result<Vec<AuthorityEvent>> {
        let tx = self.db.read()?;
        let mut retained_inputs = crate::core::storage::source_index::authority_inputs(&tx)?
            .into_iter()
            .collect::<BTreeMap<_, _>>();
        let mut originals = Vec::new();
        tx.visit_raw(Table::AuthoritySegments, &[], None, |_, encoded| {
            originals.push(encoded.to_vec());
            Ok(())
        })?;
        let mut headers = self.authority_headers.borrow_mut();
        let events = if let Some(archive) = archive {
            sparse_authority_with_known(
                &self.trust_anchor,
                &originals,
                &self.epoch_keys,
                Some(&mut headers),
                |source| archive.chain.source_cut(source),
                |position| archive.chain.covers(position),
                |carrier, reference| {
                    known_local_dormancy_position(
                        &tx,
                        &self.trust_anchor,
                        &self.epoch_keys,
                        carrier,
                        reference,
                        Some(archive),
                    )
                },
            )?
        } else {
            verified_sparse_authority_with_headers(
                &tx,
                &self.trust_anchor,
                &originals,
                &self.epoch_keys,
                Some(&mut headers),
            )?
        };
        let by_position: BTreeMap<_, _> = events
            .iter()
            .map(|event| {
                (
                    [
                        segment_key(&event.device, event.seq).as_slice(),
                        &event.ordinal.to_be_bytes(),
                    ]
                    .concat(),
                    event,
                )
            })
            .collect();
        let mut applied_positions = BTreeMap::new();
        let mut is_applied = |device, seq| -> Result<bool> {
            let applied = match applied_positions.entry(device) {
                std::collections::btree_map::Entry::Occupied(entry) => *entry.get(),
                std::collections::btree_map::Entry::Vacant(entry) => {
                    *entry.insert(tx.frontier(&device)?.map(|frontier| frontier.applied_seq))
                }
            };
            Ok(applied.is_some_and(|through| seq <= through))
        };
        let mut closed_positions = BTreeMap::new();
        let mut is_abandoned = |device, seq| -> Result<bool> {
            let closed = match closed_positions.entry(device) {
                std::collections::btree_map::Entry::Occupied(entry) => *entry.get(),
                std::collections::btree_map::Entry::Vacant(entry) => *entry.insert(
                    crate::core::storage::anchor_archive::closed_position(&tx, device)?
                        .map(|position| position.seq),
                ),
            };
            if closed.is_none_or(|through| seq <= through) {
                return Ok(false);
            }
            let source =
                tx.get_plain::<Vec<u8>>(Table::AuthoritySegments, &segment_key(&device, seq))?;
            match source {
                Some(source) => Ok(filter_closed_authority(&tx, &[source])?.is_empty()),
                None => Ok(tx.segment_meta(&device, seq)?.is_none()),
            }
        };
        for (key, input) in &retained_inputs {
            if is_abandoned(input.device, input.seq)? {
                continue;
            }
            if is_applied(input.device, input.seq)?
                && by_position.get(key).is_none_or(|original| {
                    original.record_body != input.record_body || original.time_ms != input.time_ms
                })
            {
                return Err(Error::Corrupted(
                    "Applied permission input has no matching permanent original".into(),
                ));
            }
        }
        let mut mappings = BTreeMap::new();
        for event in &events {
            let reference = crate::core::index::AuthorityRef {
                device: event.device,
                authority_seq: event.authority.sequence,
                segment_seq: event.seq,
                hash: event.hash,
            };
            mappings.insert((reference.device, reference.authority_seq), reference);
            if is_applied(event.device, event.seq)? {
                let key = [
                    segment_key(&event.device, event.seq).as_slice(),
                    &event.ordinal.to_be_bytes(),
                ]
                .concat();
                let retained = retained_inputs.remove(&key).ok_or_else(|| {
                    Error::Corrupted(
                        "Permanent permission source has lost its applied input".into(),
                    )
                })?;
                if retained.record_body != event.record_body
                    || retained.time_ms != event.time_ms
                    || retained.device != event.device
                    || retained.seq != event.seq
                    || retained.ordinal != event.ordinal
                {
                    return Err(Error::Corrupted(
                        "Applied permission input differs from its permanent original".into(),
                    ));
                }
            }
        }
        crate::core::storage::authority_archive::visit_mappings(&tx, |reference| {
            if is_abandoned(reference.device, reference.segment_seq)? {
                return Ok(());
            }
            if mappings.remove(&(reference.device, reference.authority_seq)) != Some(reference) {
                return Err(Error::Corrupted(
                    "Permission counter mapping has no matching original".into(),
                ));
            }
            Ok(())
        })?;
        if !mappings.is_empty() {
            return Err(Error::Corrupted(
                "Permanent permission counter mapping is incomplete".into(),
            ));
        }
        Ok(events)
    }

    /// Complete ordinary causal closure of every permanent permission group.
    /// Unrelated file-log suffixes remain available through ordinary sync.
    pub(super) fn peer_authority_segments(
        &self,
        limits: LogicalArtifactLimits,
    ) -> Result<Vec<Vec<u8>>> {
        let tx = self.db.read()?;
        let mut originals: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
        let mut required = Vec::new();
        let mut total_size_bytes = 0usize;
        tx.visit_raw(Table::AuthoritySegments, &[], None, |position, encoded| {
            let bytes = encoded.to_vec();
            let header = segment::verify_signature(&bytes)?;
            if crate::core::storage::anchor_archive::closed_position(&tx, header.device)?
                .is_some_and(|closed| header.seq > closed.seq)
                && tx
                    .segment_meta(&header.device, header.seq)?
                    .is_none_or(|meta| meta.hash != segment::segment_hash(&bytes))
            {
                return Ok(());
            }
            if segment_key(&header.device, header.seq).as_slice() != position {
                return Err(Error::Corrupted(
                    "Permission original position differs".into(),
                ));
            }
            self.check_format_block(&header.device, header.seq)?;
            total_size_bytes = total_size_bytes
                .checked_add(bytes.len())
                .ok_or_else(|| Error::Corrupted("Peer authority proof length overflow".into()))?;
            limits.check_size(total_size_bytes)?;
            limits.check_entries(originals.len() + 1)?;
            let key = self
                .index_keys
                .get(&header.epoch)
                .ok_or_else(|| Error::Corrupted("Dormancy carrier epoch is unavailable".into()))?;
            let source = self.decode_index_segment(&bytes, key)?;
            for record in &source.records {
                if let IndexRecord::MemberDormant(value) = record {
                    required.push(value.last_position);
                }
            }
            originals.insert(position.to_vec(), bytes);
            Ok(())
        })?;
        for reference in required {
            let position = segment_key(&reference.device, reference.seq);
            if originals.contains_key(position.as_slice()) {
                continue;
            }
            self.check_format_block(&reference.device, reference.seq)?;
            let mut bytes = tx
                .get_plain::<Vec<u8>>(Table::Segments, &position)?
                .or(tx.get_plain::<Vec<u8>>(Table::BootstrapSources, &position)?)
                .or(tx.get_plain::<Vec<u8>>(Table::AuthoritySegments, &position)?)
                .or(tx.get_sealed::<Vec<u8>>(
                    Table::Settings,
                    &[
                        crate::core::storage::checkpoint_attestations::ORIGINAL,
                        position.as_slice(),
                    ]
                    .concat(),
                )?);
            if bytes.is_none() {
                bytes = self.archived_original_at(&tx, reference.device, reference.seq)?;
            }
            let bytes = bytes.ok_or_else(|| {
                Error::Corrupted("Dormancy source original is unavailable".into())
            })?;
            if segment::segment_hash(&bytes) != reference.hash {
                return Err(Error::Corrupted("Dormancy source original differs".into()));
            }
            total_size_bytes = total_size_bytes
                .checked_add(bytes.len())
                .ok_or_else(|| Error::Corrupted("Peer authority proof length overflow".into()))?;
            limits.check_size(total_size_bytes)?;
            limits.check_entries(originals.len() + 1)?;
            originals.insert(position.to_vec(), bytes);
        }
        let segments: Vec<Vec<u8>> = originals.into_values().collect();
        verified_sparse_authority_at(&tx, &self.trust_anchor, &segments, &self.epoch_keys)?;
        Ok(segments)
    }

    pub(super) fn authority_segments(&self) -> Result<Vec<Vec<u8>>> {
        self.authority_segments_for_archive(None)
    }

    pub(super) fn authority_segments_for_archive(
        &self,
        archive: Option<&super::checkpoint_publication::importer::VerifiedArchivedHead>,
    ) -> Result<Vec<Vec<u8>>> {
        let tx = self.db.read()?;
        let archived_enrollment = has_published_enrollment_archive(&tx)?;
        let mut originals = BTreeMap::new();
        tx.visit_raw(Table::AuthoritySegments, &[], None, |key, encoded| {
            let bytes = encoded.to_vec();
            let header = segment::authenticated_raw_header(&bytes)?;
            if crate::core::storage::anchor_archive::closed_position(&tx, header.device)?
                .is_some_and(|closed| header.seq > closed.seq)
                && !archive.is_some_and(|archive| {
                    let hash = segment::segment_hash(&bytes);
                    archive
                        .original_position(SegmentRef {
                            device: header.device,
                            seq: header.seq,
                            hash,
                        })
                        .is_some_and(|(expected, _)| expected == hash)
                })
                && !matches_closed_authority_source(
                    &tx,
                    header.device,
                    header.seq,
                    &bytes,
                    archived_enrollment,
                )?
            {
                return Ok(());
            }
            if originals.get(key).is_some_and(|old| old != &bytes) {
                return Err(Error::Corrupted(
                    "Complete source proof has conflicting originals".into(),
                ));
            }
            originals.insert(key.to_vec(), bytes);
            Ok(())
        })?;
        let carriers: Vec<_> = originals.values().cloned().collect();
        for bytes in carriers {
            let header = segment::verify_signature(&bytes)?;
            let key = self
                .index_keys
                .get(&header.epoch)
                .ok_or_else(|| Error::Corrupted("Dormancy carrier epoch is unavailable".into()))?;
            let source = self.decode_index_segment(&bytes, key)?;
            for record in &source.records {
                let IndexRecord::MemberDormant(value) = record else {
                    continue;
                };
                let position = segment_key(&value.device, value.last_position.seq);
                if originals.contains_key(position.as_slice()) {
                    continue;
                }
                let mut original = tx
                    .get_plain::<Vec<u8>>(Table::Segments, &position)?
                    .or(tx.get_plain::<Vec<u8>>(Table::BootstrapSources, &position)?)
                    .or(tx.get_plain::<Vec<u8>>(Table::AuthoritySegments, &position)?)
                    .or(tx.get_sealed::<Vec<u8>>(
                        Table::Settings,
                        &[
                            crate::core::storage::checkpoint_attestations::ORIGINAL,
                            position.as_slice(),
                        ]
                        .concat(),
                    )?);
                if original.is_none() {
                    original =
                        self.archived_original_at(&tx, value.device, value.last_position.seq)?;
                }
                let original = original.ok_or_else(|| {
                    Error::Corrupted("Dormancy source original is unavailable".into())
                })?;
                if segment::segment_hash(&original) != value.last_position.hash {
                    return Err(Error::Corrupted("Dormancy source original differs".into()));
                }
                originals.insert(position.to_vec(), original);
            }
        }
        Ok(originals.into_values().collect())
    }

    pub(super) fn refresh_authority(&mut self, rebuild: bool) -> Result<()> {
        self.refresh_authority_with_enrollment(rebuild, None)
    }

    pub(super) fn rebuild_membership(
        &self,
        events: &[AuthorityEvent],
        cut: Option<&[SegmentRef]>,
    ) -> Result<MembershipView> {
        let boundaries = crate::core::storage::anchor_archive::boundaries(&self.db.read()?, cut)?;
        MembershipView::rebuild_finalized_cached(
            &self.trust_anchor,
            events,
            &boundaries,
            Some(&mut self.frozen_membership_cache.borrow_mut()),
        )
    }

    pub(super) fn install_format_finality(
        &mut self,
        row: &crate::core::storage::anchor_archive::ArchiveRow,
        required: &[DeviceId],
        events: Vec<AuthorityEvent>,
        membership: MembershipView,
        fences: &super::checkpoint_publication::finality_plans::Fences,
        observer_replacement: bool,
        compaction: crate::core::storage::anchor_archive::VerifiedCompaction,
    ) -> Result<()> {
        self.install_verified_authority_inner_with_anchor(
            VerifiedAuthorityMembership { events, membership },
            true,
            false,
            Some((row, required, fences, observer_replacement, compaction)),
        )
    }

    pub(super) fn refresh_authority_with_enrollment(
        &mut self,
        rebuild: bool,
        enrollment: Option<(MembershipView, DeviceId)>,
    ) -> Result<()> {
        if rebuild {
            self.flush_pending_records()?;
        }
        // A held proof may have atomically retained an authorized causal prefix
        // and its keys without adopting the blocked activation into memory.
        for (epoch, key) in self.db.read()?.epoch_keys()? {
            if !self.epoch_keys.contains_key(&epoch) {
                validate_epoch_key(epoch, &key)?;
                self.install_epoch_key(epoch, &key)?;
            }
        }
        if self.trust_anchor.genesis_hash == [0; 32] {
            return Ok(());
        }
        let prefix_pending = self
            .db
            .read()?
            .get_sealed::<u32>(Table::Settings, b"recovery_prefix_replay")?
            .unwrap_or(0)
            != 0;
        let archive = super::checkpoint_publication::importer::load_enrollment_archived_head(self)?;
        let events = self.authority_events_with_archive(archive.as_deref())?;
        let membership = match archive {
            Some(archive) => archive.chain.rebuild_membership_cached(
                &events,
                None,
                Some(&mut self.frozen_membership_cache.borrow_mut()),
            )?,
            None => self.rebuild_membership(&events, None)?,
        };
        let preserve = !prefix_pending
            && enrollment
                .is_some_and(|(prior, device)| membership.extends_with_member(&prior, device));
        self.install_verified_authority_inner(
            VerifiedAuthorityMembership { events, membership },
            rebuild || prefix_pending,
            preserve,
        )?;
        if prefix_pending {
            let tx = self.db.write()?;
            tx.put_sealed(Table::Settings, b"recovery_prefix_replay", &0u32)?;
            tx.commit()?;
        }
        Ok(())
    }

    fn install_verified_authority(
        &mut self,
        verified: VerifiedAuthorityMembership,
        rebuild: bool,
    ) -> Result<()> {
        self.install_verified_authority_inner(verified, rebuild, false)
    }

    fn install_verified_authority_inner(
        &mut self,
        verified: VerifiedAuthorityMembership,
        rebuild: bool,
        preserve: bool,
    ) -> Result<()> {
        self.install_verified_authority_inner_with_anchor(verified, rebuild, preserve, None)
    }

    fn install_verified_authority_inner_with_anchor(
        &mut self,
        mut verified: VerifiedAuthorityMembership,
        rebuild: bool,
        preserve: bool,
        pending_anchor: Option<(
            &crate::core::storage::anchor_archive::ArchiveRow,
            &[DeviceId],
            &super::checkpoint_publication::finality_plans::Fences,
            bool,
            crate::core::storage::anchor_archive::VerifiedCompaction,
        )>,
    ) -> Result<()> {
        let pending_row = pending_anchor.as_ref().map(|entry| entry.0);
        if pending_row.is_none() {
            verified.membership = self.rebuild_membership(&verified.events, None)?;
        }
        let finality_head = if let Some(row) = pending_row {
            Some(row.proof.candidate.hash()?)
        } else {
            let tx = self.db.read()?;
            crate::core::storage::anchor_archive::head(&tx)?
                .map(|row| row.proof.candidate.hash())
                .transpose()?
        };
        let authority = verified.policy_authority(finality_head)?;
        // An installed source set changes only together with a replay of its
        // policy projection. Initial open installs the verified context in
        // memory without adopting or repairing any persisted certificate.
        let authority_changed = self.db.policy_authority_changed(&authority)?;
        let rebuild = !preserve && (rebuild || authority_changed);
        let VerifiedAuthorityMembership {
            events,
            mut membership,
        } = verified;
        if rebuild {
            super::checkpoint_publication::verify_active_sources(self, &membership)?;
        }
        let mut learned = verified_admission_keys(self, &membership, &events)?;
        for event in &events {
            if !membership.accepts_epoch_keys(event) {
                continue;
            }
            let (epoch, wraps, chain_fields) = match &event.record {
                IndexRecord::EpochKeys {
                    epoch,
                    wraps,
                    parents,
                    historical_key_epochs,
                    prev_key_under_new,
                    ..
                } => (
                    *epoch,
                    wraps,
                    Some((
                        parents.as_slice(),
                        historical_key_epochs.as_slice(),
                        prev_key_under_new.as_slice(),
                    )),
                ),
                IndexRecord::EpochWrap { epoch, wraps } => {
                    let opening =
                        membership.epochs.get(epoch).and_then(|authority| {
                            match &authority.record {
                                IndexRecord::EpochKeys {
                                    parents,
                                    historical_key_epochs,
                                    prev_key_under_new,
                                    ..
                                } => Some((
                                    parents.as_slice(),
                                    historical_key_epochs.as_slice(),
                                    prev_key_under_new.as_slice(),
                                )),
                                _ => None,
                            }
                        });
                    (*epoch, wraps, opening)
                }
                _ => continue,
            };
            let key = if let Some(key) = self.epoch_keys.get(&epoch) {
                Some(key.snapshot())
            } else if let Some((_, sealed)) =
                wraps.iter().find(|(device, _)| *device == self.device_id)
            {
                open_member_epoch_key(self.device()?, sealed, &self.vault_id, epoch)
            } else {
                None
            };
            if let Some(key) = key {
                validate_epoch_key(epoch, &key)?;
                if let Some((parents, historical_key_epochs, prev_key_under_new)) = chain_fields {
                    let old = verified_epoch_chain(
                        &key,
                        prev_key_under_new,
                        &self.vault_id,
                        epoch,
                        parents,
                        historical_key_epochs,
                    );
                    for (id, old_key) in old {
                        validate_epoch_key(id, &old_key)?;
                        learned.insert(id, old_key);
                    }
                }
                learned.insert(epoch, key);
            }
        }
        for (id, key) in learned {
            if self
                .epoch_keys
                .get(&id)
                .is_some_and(|known| **known != *key)
            {
                return Err(Error::Corrupted(
                    "Historical key conflicts with a known epoch".into(),
                ));
            }
            self.install_epoch_key(id, &key)?;
        }
        let (changed_keys, changed_members) = {
            let tx = self.db.read()?;
            let mut keys = Vec::new();
            for (id, key) in &self.epoch_keys {
                let stored = tx.get_sealed::<crate::core::wire::database::EpochKeyRow>(
                    Table::EpochKeys,
                    &id.0,
                )?;
                if stored.is_none_or(|stored| stored.epoch != *id || *stored.key_secret != **key) {
                    keys.push(*id);
                }
            }
            let mut members = Vec::new();
            if !rebuild {
                for member in membership.members() {
                    let admission = admission_body(&membership, &member.device)?;
                    let stored = tx
                        .get_sealed::<crate::core::storage::metadata_store::MemberState>(
                            Table::Members,
                            &member.device.0,
                        )?;
                    if stored.is_none_or(|stored| {
                        stored.member != *member || stored.admission_body != *admission
                    }) {
                        members.push(member.device);
                    }
                }
            }
            (keys, members)
        };
        let peer_update;
        if rebuild || authority_changed || !changed_keys.is_empty() || !changed_members.is_empty() {
            let tx = if preserve {
                self.db.write_with_extended_policy_authority(&authority)?
            } else {
                self.db.write_with_policy_authority(&authority)?
            };
            let mut discarded_local = Vec::new();
            let mut deferred_retirements = std::collections::BTreeSet::new();
            let mut blocked_own = false;
            if let Some((row, required, fences, observer_replacement, mut compaction)) =
                pending_anchor
            {
                let admitted_epoch_ms =
                    crate::core::storage::retirement_work::observed_time(&tx, self.clock.now_ms())?;
                let candidate = &row.proof.candidate;
                if super::enrollment_anchor_pending(&tx)? == Some(candidate.hash()?) {
                    tx.remove_raw(Table::Settings, super::ENROLLMENT_ANCHOR_HEAD_KEY)?;
                }
                let selections =
                    crate::core::index::retirement_finalization::finalizations_from_verified_selections(
                        &tx,
                        &candidate.frontier,
                        candidate.finalized_epoch_ms,
                        admitted_epoch_ms,
                    candidate.previous_anchor,
                        std::mem::take(&mut compaction.selections),
                    )?;
                let mut boundaries = crate::core::storage::anchor_archive::boundaries(&tx, None)?;
                boundaries.truncate(candidate.height.saturating_sub(1) as usize);
                let declarations =
                    crate::core::index::membership::finality::effective_dormancy_at_cut(
                        &self.trust_anchor,
                        &candidate.frontier,
                        &events,
                        &boundaries,
                        Some(&mut self.frozen_membership_cache.borrow_mut()),
                    )?;
                // The current source may name the anchor that this transaction
                // replaces. Authenticate its dependencies against the current
                // chain before removing that source's base.
                let own_frontier = tx.frontier(&self.device_id)?;
                let own_past = match &own_frontier {
                    Some(frontier) if frontier.applied_seq != 0 && !declarations.is_empty() => {
                        crate::core::storage::source_clocks::at(
                            &tx,
                            self.device_id,
                            frontier.applied_seq,
                        )?
                    }
                    _ => Vec::new(),
                };
                if let Some(current) = crate::core::storage::anchor_archive::head(&tx)? {
                    if current.proof.candidate.height >= candidate.height {
                        let marker = if tx.table_exists(Table::ReturnJournal)? {
                            tx.get_sealed::<crate::core::wire::metadata_generated::LocalReturnJournalEntry>(Table::ReturnJournal, &[])?
                        } else {
                            None
                        };
                        let identity = candidate.hash()?;
                        if !observer_replacement
                            && marker.is_none_or(|row| {
                                row.phase != 1 || row.original_record.as_slice() != identity
                            })
                        {
                            return Err(Error::Locked(
                                "Anchor replacement requires a durable return journal".into(),
                            ));
                        }
                        let mut prior = Vec::new();
                        for height in 1..candidate.height {
                            prior.push(
                                crate::core::storage::anchor_archive::at_height(&tx, height)?
                                    .ok_or_else(|| {
                                        Error::Corrupted("Earlier anchor is missing".into())
                                    })?,
                            );
                        }
                        for height in candidate.height..=current.proof.candidate.height {
                            if let Some(replaced) =
                                crate::core::storage::anchor_archive::at_height(&tx, height)?
                            {
                                crate::core::storage::reclamation_plans::remove_anchor(
                                    &tx,
                                    &replaced.proof.candidate.hash()?,
                                )?;
                                crate::core::storage::anchor_locks::unrelease_admitted(
                                    &tx,
                                    replaced.proof.candidate.hash()?,
                                )?;
                            }
                            tx.remove_raw(Table::Anchors, &height.to_be_bytes())?;
                        }
                        if let Some(last) = prior.last() {
                            tx.put_sealed(
                                Table::AnchorHead,
                                b"head",
                                &crate::core::storage::anchor_archive::Head {
                                    height: last.proof.candidate.height,
                                    hash: last.proof.candidate.hash()?,
                                },
                            )?;
                        } else {
                            tx.remove_raw(Table::AnchorHead, b"head")?;
                        }
                        let prefix = crate::core::storage::anchor_archive::CLOSED_POSITION_PREFIX;
                        let end = crate::core::helpers::prefix_end(prefix);
                        for (key, _) in
                            tx.range_raw(Table::Settings, prefix, Some(&end), usize::MAX)?
                        {
                            tx.remove_raw(Table::Settings, &key)?;
                        }
                        let mut retained_boundaries = Vec::new();
                        for row in &prior {
                            let prior_declarations = crate::core::index::membership::finality::effective_dormancy_at_cut(
                                &self.trust_anchor,
                                &row.proof.candidate.frontier,
                                &events,
                                &retained_boundaries,
                                Some(&mut self.frozen_membership_cache.borrow_mut()),
                            )?;
                            for event in prior_declarations {
                                let IndexRecord::MemberDormant(value) = event.record else {
                                    unreachable!()
                                };
                                let position = row
                                    .proof
                                    .candidate
                                    .frontier
                                    .iter()
                                    .find(|tip| tip.device == value.device)
                                    .ok_or_else(|| {
                                        Error::Corrupted(
                                            "Earlier dormant position is missing".into(),
                                        )
                                    })?;
                                crate::core::storage::anchor_archive::close_position(
                                    &tx, *position,
                                )?;
                            }
                            retained_boundaries.push(row.proof.candidate.frontier.clone());
                        }
                    }
                }
                crate::core::storage::anchor_archive::insert_verified(
                    &tx,
                    row,
                    required,
                    admitted_epoch_ms,
                )?;
                compaction.install(&tx, candidate.hash()?)?;
                // Replay reads the installed projection from this same transaction.
                drop(compaction);
                for event in declarations {
                    let IndexRecord::MemberDormant(value) = event.record else {
                        unreachable!()
                    };
                    let position = candidate
                        .frontier
                        .iter()
                        .find(|position| position.device == value.device)
                        .ok_or_else(|| {
                            Error::Corrupted("Dormant member is absent from the anchor cut".into())
                        })?;
                    crate::core::storage::anchor_archive::close_position(&tx, *position)?;
                    if own_frontier.as_ref().is_some_and(|frontier| {
                        position.device == self.device_id && frontier.applied_seq > position.seq
                    }) || own_past
                        .iter()
                        .any(|past| past.device == position.device && past.seq > position.seq)
                    {
                        blocked_own = true;
                    }
                }
                for selection in &selections {
                    deferred_retirements.extend(selection.targets.iter().copied());
                    crate::core::storage::anchor_retirements::insert_verified(
                        &tx,
                        candidate.hash()?,
                        selection,
                    )?;
                }
                crate::core::storage::reclamation_plans::admit(
                    &tx,
                    candidate.hash()?,
                    &candidate.plans,
                )?;
                // Every device fences the packs of the accepted plans of an
                // anchor it admits. Nothing waits for a missing page: the released
                // bitmap installed above names every pack those plans released.
                crate::core::storage::anchor_locks::put_fences(
                    &tx,
                    candidate.hash()?,
                    &fences.packs,
                )?;
                crate::core::storage::anchor_locks::end_pending(&tx, candidate.previous_anchor)?;
            }
            if !blocked_own {
                if let Some(own_frontier) = tx.frontier(&self.device_id)? {
                    for (device, frontier) in tx.all_frontiers()? {
                        let Some(closed) =
                            crate::core::storage::anchor_archive::closed_position(&tx, device)?
                        else {
                            continue;
                        };
                        if frontier.applied_seq <= closed.seq {
                            continue;
                        }
                        let position = segment_key(&device, closed.seq + 1);
                        let bytes = tx
                            .get_plain::<Vec<u8>>(Table::Segments, &position)?
                            .or(tx.get_plain::<Vec<u8>>(Table::BootstrapSources, &position)?)
                            .or(tx.get_plain::<Vec<u8>>(Table::AuthoritySegments, &position)?)
                            .ok_or_else(|| {
                                Error::Corrupted("Source above closure is unavailable".into())
                            })?;
                        let header = segment::verify_signature(&bytes)?;
                        let key = self.index_keys.get(&header.epoch).ok_or_else(|| {
                            Error::Corrupted("Source above closure has no index key".into())
                        })?;
                        let source = self.decode_index_segment(&bytes, key)?;
                        if matches!(source.records.first(), Some(IndexRecord::MemberActive)) {
                            crate::core::storage::finality::validate_active_records(&tx, &source)?;
                            continue;
                        }
                        if device == self.device_id {
                            blocked_own = true;
                            break;
                        }
                        if own_frontier.applied_seq != 0
                            && crate::core::storage::source_clocks::at(
                                &tx,
                                self.device_id,
                                own_frontier.applied_seq,
                            )?
                            .iter()
                            .any(|past| past.device == device && past.seq > closed.seq)
                        {
                            blocked_own = true;
                        }
                    }
                }
            }
            for id in changed_keys {
                tx.put_epoch_key(id, &self.epoch_keys[&id])?;
            }
            if rebuild {
                replay_derived(
                    &tx,
                    &mut membership,
                    self.vault_id,
                    self.device_id,
                    &self.index_keys,
                    self.epoch_keys
                        .get(&self.genesis_key_epoch)
                        .ok_or_else(|| Error::Corrupted("Replay genesis key is missing".into()))?,
                    false,
                )?;
                // Keep every held body while local sources depend on the abandoned suffix.
                if !blocked_own && deferred_retirements.is_empty() {
                    crate::core::storage::retirement_work::process_due(
                        &tx,
                        self.device_id,
                        self.clock.now_ms(),
                    )?;
                }
                if !blocked_own {
                    self.stage_retired_versions_with_protected(&tx, &deferred_retirements, None)?;
                    discarded_local = self.stage_all_shadowed_local(&tx)?;
                }
            } else if !rebuild {
                for device in changed_members {
                    let member = membership
                        .get(&device)
                        .ok_or_else(|| Error::Corrupted("Verified member disappeared".into()))?;
                    tx.put_member(member, admission_body(&membership, &device)?)?;
                }
            }
            peer_update = self
                .content_access_live
                .prepare_peer_membership(&membership)?;
            if let Some(row) = pending_row {
                let now_epoch_ms =
                    crate::core::storage::retirement_work::observed_time(&tx, self.clock.now_ms())?;
                if deferred_retirements.is_empty() {
                    crate::core::storage::anchor_archive::finish_admission(
                        &tx,
                        row.proof.candidate.hash()?,
                        now_epoch_ms,
                    )?;
                } else {
                    crate::core::storage::anchor_archive::finish_admission_deferred(
                        &tx,
                        row.proof.candidate.hash()?,
                        now_epoch_ms,
                    )?;
                    // The replay already held these bodies; only their derived
                    // deadline rows need updating after the admission time moves.
                    let finalized = crate::core::index::finality::retention::all_retired(&tx)?;
                    for target in &deferred_retirements {
                        let deadlines = finalized.get(target).ok_or_else(|| {
                            Error::Corrupted("Finalized retirement disappeared".into())
                        })?;
                        tx.put_sealed(Table::RetiredVersions, &target.0, deadlines)?;
                    }
                    // Replay may have consumed the proposal's original local-drop job
                    // before admission moved its deadline. Schedule each admitted batch
                    // at its authenticated post-admission deadline.
                    for selection in crate::core::storage::anchor_retirements::batches_from(
                        &tx,
                        row.proof.candidate.hash()?,
                    )? {
                        if selection
                            .targets
                            .iter()
                            .any(|target| deferred_retirements.contains(target))
                        {
                            let key = [
                                selection
                                    .deadlines
                                    .local_drop_epoch_ms
                                    .to_be_bytes()
                                    .as_slice(),
                                selection.proposal.0.as_slice(),
                                &[1],
                            ]
                            .concat();
                            if tx.get_raw(Table::RetireWork, &key)?.is_none() {
                                tx.put_sealed(Table::RetireWork, &key, &0u64)?;
                            }
                        }
                    }
                }
            }
            tx.commit()?;
            self.finish_shadowed_local(&discarded_local);
        } else {
            peer_update = self
                .content_access_live
                .prepare_peer_membership(&membership)?;
            self.db.adopt_policy_authority(&authority)?;
        }
        if pending_row.is_some() && !self.pending_key_segments.is_empty() {
            let tx = self.db.read()?;
            let mut closed = BTreeMap::new();
            for (author, _) in self.pending_key_segments.keys() {
                if !closed.contains_key(author) {
                    let position =
                        crate::core::storage::anchor_archive::closed_position(&tx, *author)?;
                    closed.insert(*author, position.map(|point| point.seq));
                }
            }
            self.pending_key_segments.retain(|(author, seq), _| {
                closed
                    .get(author)
                    .copied()
                    .flatten()
                    .is_none_or(|through| *seq <= through)
            });
        }
        self.membership = membership;
        if let Some(epoch) = self.membership.current_epoch() {
            self.current_epoch = epoch;
            if let Some(hub) = self
                .audit_generation
                .as_ref()
                .and_then(std::sync::Weak::upgrade)
            {
                if let Some(key) = self.epoch_keys.get(&epoch) {
                    hub.update_epoch(epoch, key)?;
                }
            }
        }
        let mut config = self
            .db
            .get_vault_config()?
            .ok_or_else(|| Error::Corrupted("Vault config missing".into()))?;
        if crate::core::storage::unlock_sources::recovery_auto_enabled(&self.db)?
            && config.recovery_pk != self.membership.recovery_pk
        {
            config.recovery_pk = self.membership.recovery_pk;
            config.recovery_wrap = if let Some(public_key) = &config.recovery_pk {
                crate::core::crypto::seal::seal(
                    public_key,
                    &encoded_local_secrets(&local_secrets(
                        self.device()?.seed_bytes(),
                        &self.local_key,
                    ))?,
                    crate::core::format::labels::LOCAL_SECRETS,
                    &[],
                )?
            } else {
                Vec::new()
            };
            self.db.put_vault_config(&config)?;
        }
        peer_update.commit(&self.membership)?;
        if pending_row.is_some() {
            // The admission may have marked pages that this device's own
            // versions after the cut name without carrying them; a version
            // committed before this device saw the anchor relied on them.
            // They go out before any other own record. A failure stops
            // this device's writes; the mark survives a crash, so the next
            // write sends them first.
            self.send_due_pages()?;
        }
        Ok(())
    }

    pub(super) fn reconcile_epoch(&mut self) -> Result<()> {
        if self.membership.can_rotate_epoch(&self.device_id)
            && (self.membership.current_epoch().is_none()
                || !self
                    .unreachable_history(
                        &self.membership.epoch_heads(),
                        None,
                        Some(self.device_id),
                    )?
                    .is_empty())
        {
            let records = self.new_epoch_records(
                self.membership.recovery_pk,
                self.membership.recovery_verify_pk,
                None,
                None,
            )?;
            self.commit(records)?;
        }
        Ok(())
    }

    fn unreachable_history(
        &self,
        parents: &[KeyEpoch],
        revoke: Option<(DeviceId, u64)>,
        only_author: Option<DeviceId>,
    ) -> Result<Vec<KeyEpoch>> {
        let mut reachable = BTreeSet::from([self.genesis_key_epoch]);
        let mut pending = parents.to_vec();
        let mut supplements = None;
        while let Some(id) = pending.pop() {
            if !reachable.insert(id) {
                continue;
            }
            let Some(IndexRecord::EpochKeys {
                parents,
                historical_key_epochs,
                prev_key_under_new,
                ..
            }) = self
                .membership
                .epochs
                .get(&id)
                .map(|opening| &opening.record)
            else {
                continue;
            };
            if let Some(key) = self.epoch_keys.get(&id) {
                let verify = |ciphertext: &[u8]| {
                    verified_epoch_chain(
                        key,
                        ciphertext,
                        &self.vault_id,
                        id,
                        parents,
                        historical_key_epochs,
                    )
                };
                let mut keys = verify(prev_key_under_new);
                if keys.is_empty() {
                    if supplements.is_none() {
                        supplements = Some(self.authority_events()?);
                    }
                    for event in supplements.iter().flatten() {
                        if let IndexRecord::EpochKeys {
                            epoch,
                            prev_key_under_new,
                            ..
                        } = &event.record
                            && *epoch == id
                            && self.membership.accepts_epoch_keys(event)
                        {
                            keys = verify(prev_key_under_new);
                            if !keys.is_empty() {
                                break;
                            }
                        }
                    }
                }
                // Traverse only authenticated openings. An invalid opening cannot
                // extend reachability through its own chain.
                pending.extend(keys.into_keys());
            }
        }
        if self.epoch_keys.keys().all(|id| reachable.contains(id)) {
            return Ok(Vec::new());
        }
        let db = self.db.read()?;
        let mut history = BTreeSet::new();
        db.visit_raw(Table::SegmentMeta, &[], None, |position, _| {
            let (author, seq) = crate::core::storage::metadata_store::decode_segment_key(position)?;
            if only_author.is_none_or(|device| device == author)
                && self.membership.is_authorized(&author, seq)
                && !revoke.is_some_and(|(device, cutoff)| author == device && seq > cutoff)
                && let Some(segment) = db.segment_meta(&author, seq)?
                && !reachable.contains(&segment.epoch)
                && self.epoch_keys.contains_key(&segment.epoch)
            {
                history.insert(segment.epoch);
            }
            Ok(())
        })?;
        if !history.is_empty() && only_author.is_none() {
            // The repairing opening and the survivor originals still sign their
            // exact causal past. A revoked carrier may be needed to verify that
            // past even though replay will continue to reject its effects.
            let mut originals = apply::applied_deps(&db, &self.device_id)?;
            if let Some(own) = db.frontier(&self.device_id)?
                && own.seq != 0
            {
                originals.push(SegmentRef {
                    device: self.device_id,
                    seq: own.seq,
                    hash: own.hash,
                });
            }
            let mut seen = BTreeSet::new();
            while let Some(reference) = originals.pop() {
                if !seen.insert(reference) {
                    continue;
                }
                let Some(segment) = db.segment_meta(&reference.device, reference.seq)? else {
                    let position = segment_key(&reference.device, reference.seq);
                    if let Some(original) =
                        db.get_plain::<Vec<u8>>(Table::BootstrapSources, &position)?
                    {
                        let epoch = segment::peek_header(&original)?.epoch;
                        if !reachable.contains(&epoch) && self.epoch_keys.contains_key(&epoch) {
                            history.insert(epoch);
                        }
                        originals
                            .extend(crate::core::storage::source_clocks::read(&db, reference)?);
                    }
                    continue;
                };
                if segment.hash != reference.hash {
                    return Err(Error::Corrupted(
                        "Historical source hash differs from its dependency".into(),
                    ));
                }
                if !reachable.contains(&segment.epoch)
                    && self.epoch_keys.contains_key(&segment.epoch)
                {
                    history.insert(segment.epoch);
                }
                originals.extend(segment.deps);
                if let Some(hash) = segment.prev
                    && reference.seq > 1
                {
                    originals.push(SegmentRef {
                        seq: reference.seq - 1,
                        hash,
                        ..reference
                    });
                }
            }
        }
        Ok(history.into_iter().collect())
    }

    fn seal_epoch_chain(
        &self,
        key: &[u8; 32],
        parents: &[KeyEpoch],
        historical: &[KeyEpoch],
        epoch: KeyEpoch,
    ) -> Result<Vec<u8>> {
        if parents.len() + historical.len() > MAX_EPOCH_CHAIN_KEYS {
            return Err(Error::Unsupported("Epoch chain exceeds 16384 keys".into()));
        }
        let keys = parents
            .iter()
            .chain(historical)
            .map(|id| {
                self.epoch_keys
                    .get(id)
                    .map(|key| (*id, key.snapshot()))
                    .ok_or_else(|| Error::Corrupted(format!("Missing chain key for epoch {id:?}")))
            })
            .collect::<Result<BTreeMap<_, _>>>()?;
        seal_previous_keys(key, &keys, &self.vault_id, epoch)
    }

    /// Records opening a new epoch. With `rotation`, the epoch carries the new
    /// recovery key, and a self-signed `RecoveryRotation` follows it in the same
    /// segment; initial setup and later rotations use this same path.
    pub(super) fn new_epoch_records(
        &mut self,
        recovery_pk: Option<crate::core::crypto::hybrid_kem::RecipientKey>,
        recovery_verify_pk: Option<[u8; 32]>,
        revoke: Option<(DeviceId, u64)>,
        rotation: Option<&RecoveryKey>,
    ) -> Result<Vec<IndexRecord>> {
        let (recovery_pk, recovery_verify_pk) = match rotation {
            Some(recovery) => (
                Some(recovery.public_key()),
                Some(recovery.verification_key()),
            ),
            None => (recovery_pk, recovery_verify_pk),
        };
        let allowed = if revoke.is_some() || rotation.is_some() {
            self.membership.can_manage_devices(&self.device_id)
        } else {
            self.membership.can_rotate_epoch(&self.device_id)
        };
        if !allowed {
            return Err(Error::InvalidConfig("Recovery enrollment is provisional; obtain independent ratification or activate a recovery notice before managing devices".into()));
        }
        let key = random_key();
        let epoch = KeyEpoch::for_key(&key);
        let parents = self.membership.epoch_heads();
        let mut excluded = self.membership.revoked_devices();
        if let Some((device, _)) = revoke {
            excluded.insert(device);
        }
        let aad = member_wrap_aad(&self.vault_id, epoch);
        let wraps = self
            .membership
            .members()
            .filter(|m| !excluded.contains(&m.device))
            .map(|m| {
                Ok((
                    m.device,
                    crate::core::crypto::seal::seal(
                        &m.kx_pk,
                        &*key,
                        crate::core::format::labels::EPOCH_MEMBER_WRAP,
                        &aad,
                    )?,
                ))
            })
            .collect::<Result<_>>()?;
        let recovery_wrap = if let Some(public_key) = &recovery_pk {
            crate::core::crypto::seal::seal(
                public_key,
                &*key,
                crate::core::format::labels::EPOCH_RECOVERY_WRAP,
                &recovery_wrap_aad(&self.vault_id, epoch),
            )?
        } else {
            Vec::new()
        };
        let historical_key_epochs = self.unreachable_history(&parents, revoke, None)?;
        let prev_key_under_new =
            self.seal_epoch_chain(&key, &parents, &historical_key_epochs, epoch)?;
        let recovery_rotation = rotation
            .map(|recovery| {
                crate::core::index::recovery_binding::sign_rotation(
                    &self.trust_anchor,
                    recovery,
                    epoch,
                )
                .map(|sig| sig.to_vec())
            })
            .transpose()?;
        self.install_epoch_key(epoch, &key)?;
        let mut records = Vec::new();
        if let Some((device, accepted_through_seq)) = revoke {
            let observed_ref = apply::applied_deps(&self.db.read()?, &self.device_id)?
                .into_iter()
                .find(|reference| reference.device == device);
            if observed_ref.map_or(0, |reference| reference.seq) != accepted_through_seq {
                return Err(Error::Corrupted(
                    "Revocation source changed before publication".into(),
                ));
            }
            records.push(IndexRecord::Revoke { device });
        }
        records.push(IndexRecord::EpochKeys {
            epoch,
            parents,
            recovery_pk,
            recovery_verify_pk,
            wraps,
            recovery_wrap,
            historical_key_epochs,
            prev_key_under_new,
            recovery_rotation,
        });
        Ok(records)
    }
}

pub(in crate::core) fn seal_previous_keys<K: std::ops::Deref<Target = [u8; 32]>>(
    key: &[u8; 32],
    keys: &BTreeMap<KeyEpoch, K>,
    vault: &VaultId,
    epoch: KeyEpoch,
) -> Result<Vec<u8>> {
    use prost::Message;
    let plain = crate::core::wire::keys::encode_epoch_keys(keys);
    let chain_key = Zeroizing::new(blake3::derive_key(
        crate::core::format::labels::EPOCH_CHAIN_KEY,
        key,
    ));
    Ok(crate::core::wire::keys::seal_aead(
        &chain_key,
        &plain,
        crate::core::format::labels::EPOCH_CHAIN,
        &epoch_chain_aad(vault, epoch),
        crate::core::crypto::AlgorithmScope::SealedBoxAead,
    )?
    .encode_to_vec())
}

pub(super) fn open_previous_keys(
    key: &[u8; 32],
    bytes: &[u8],
    vault: &VaultId,
    epoch: KeyEpoch,
) -> Result<BTreeMap<KeyEpoch, Zeroizing<[u8; 32]>>> {
    let frame = crate::core::wire::decode_message(bytes)?;
    let chain_key = Zeroizing::new(blake3::derive_key(
        crate::core::format::labels::EPOCH_CHAIN_KEY,
        key,
    ));
    let plain = crate::core::wire::keys::open_aead(
        &chain_key,
        &frame,
        crate::core::format::labels::EPOCH_CHAIN,
        &epoch_chain_aad(vault, epoch),
        crate::core::crypto::AlgorithmScope::SealedBoxAead,
    )?;
    let keys = crate::core::wire::keys::decode_epoch_keys(&plain)?;
    if *crate::core::wire::keys::encode_epoch_keys(&keys) != *plain {
        return Err(Error::Corrupted("Noncanonical epoch chain bundle".into()));
    }
    Ok(keys)
}

/// Verify and return the entire chain bundle, or report it and use none of it.
pub(in crate::core) fn verified_epoch_chain(
    key: &[u8; 32],
    bytes: &[u8],
    vault: &VaultId,
    epoch: KeyEpoch,
    parents: &[KeyEpoch],
    historical: &[KeyEpoch],
) -> BTreeMap<KeyEpoch, Zeroizing<[u8; 32]>> {
    let validate = || {
        let keys = open_previous_keys(key, bytes, vault, epoch)?;
        if keys.len() != parents.len() + historical.len()
            || !parents
                .iter()
                .chain(historical)
                .all(|id| keys.contains_key(id))
        {
            return Err(Error::Corrupted(
                "Epoch keys differ from the declared chain".into(),
            ));
        }
        Ok(keys)
    };
    match validate() {
        Ok(keys) => keys,
        Err(error) => {
            tracing::warn!(?epoch, %error, "Ignoring unusable epoch chain bundle");
            BTreeMap::new()
        }
    }
}

impl Vault {
    /// Reissue current and historical member-sealed keys for concurrent admissions.
    /// Provisional recovery devices have no authority to publish these repairs.
    pub fn repair_member_epoch_keys(&self) -> Result<usize> {
        self.repair_member_epoch_keys_inner(None)
    }

    /// Supplement reported key gaps for one member using a carrier epoch the member can open.
    pub fn repair_reported_member_epoch_keys(
        &self,
        device: DeviceId,
        carrier: KeyEpoch,
        missing: &[KeyEpoch],
    ) -> Result<usize> {
        if missing.is_empty() || missing.contains(&carrier) {
            return Err(Error::InvalidConfig(
                "Provide missing epochs and a distinct usable carrier".into(),
            ));
        }
        self.repair_member_epoch_keys_inner(Some((device, carrier, missing)))
    }

    fn repair_member_epoch_keys_inner(
        &self,
        reported: Option<(DeviceId, KeyEpoch, &[KeyEpoch])>,
    ) -> Result<usize> {
        self.audited(crate::core::audit::AuditOperation::Device, || {
            let mut inner = self.lock_inner()?;
            if !inner.membership.can_manage_devices(&inner.device_id) {
                if reported.is_some() {
                    return Err(Error::PermissionDenied(
                        "Management authority required".into(),
                    ));
                }
                return Ok(0);
            }
            if let Some((device, carrier, missing)) = reported {
                if !inner.membership.is_authorized(&device, u64::MAX) {
                    return Err(Error::PermissionDenied(
                        "Repair recipient is not an active member".into(),
                    ));
                }
                if !inner.index_keys.contains_key(&carrier)
                    || inner
                        .membership
                        .epochs
                        .get(&carrier)
                        .is_none_or(|epoch| epoch.excluded.contains(&device))
                    || missing.iter().any(|epoch| {
                        inner
                            .membership
                            .epochs
                            .get(epoch)
                            .is_none_or(|authority| authority.excluded.contains(&device))
                    })
                {
                    return Err(Error::InvalidConfig(
                        "Repair names an unavailable or ineligible epoch".into(),
                    ));
                }
            }
            let mut delivered = BTreeMap::<DeviceId, std::collections::BTreeSet<KeyEpoch>>::new();
            let events = inner.authority_events()?;
            let mut envelopes = Vec::new();
            for event in &events {
                if let IndexRecord::Member(member) = &event.record
                    && inner.membership.admission_body(&member.device) == Some(&event.record_body)
                {
                    let keys = delivered.entry(member.device).or_default();
                    keys.insert(member.enrollment_epoch);
                    let causal = inner.membership.causal_admission_epochs(event);
                    if crate::core::wire::keys::admission_bundle_key_count(
                        &member.sealed_epoch_key_bundle,
                    ) == Some(inner.membership.causal_admission_epochs(event).count())
                    {
                        keys.extend(causal);
                    }
                }
                if inner.membership.accepts_epoch_keys(event) {
                    match &event.record {
                        IndexRecord::EpochKeys {
                            epoch: id,
                            wraps,
                            parents,
                            historical_key_epochs,
                            prev_key_under_new,
                            ..
                        } => {
                            if let Some(event_key) = inner.epoch_keys.get(id) {
                                let mut available = verified_epoch_chain(
                                    event_key,
                                    prev_key_under_new,
                                    &inner.vault_id,
                                    *id,
                                    parents,
                                    historical_key_epochs,
                                )
                                .keys()
                                .copied()
                                .collect::<std::collections::BTreeSet<_>>();
                                available.insert(*id);
                                envelopes.push((
                                    event.epoch,
                                    *id,
                                    wraps
                                        .iter()
                                        .map(|(device, _)| *device)
                                        .collect::<std::collections::BTreeSet<_>>(),
                                    available,
                                ));
                            }
                        }
                        IndexRecord::EpochWrap { epoch: id, wraps } => {
                            if let Some(event_key) = inner.epoch_keys.get(id) {
                                let mut available = std::collections::BTreeSet::from([*id]);
                                if let Some(IndexRecord::EpochKeys {
                                    parents,
                                    historical_key_epochs,
                                    prev_key_under_new,
                                    ..
                                }) = inner
                                    .membership
                                    .epochs
                                    .get(id)
                                    .map(|authority| &authority.record)
                                {
                                    available.extend(
                                        verified_epoch_chain(
                                            event_key,
                                            prev_key_under_new,
                                            &inner.vault_id,
                                            *id,
                                            parents,
                                            historical_key_epochs,
                                        )
                                        .keys()
                                        .copied(),
                                    );
                                }
                                envelopes.push((
                                    event.epoch,
                                    *id,
                                    wraps
                                        .iter()
                                        .map(|(device, _)| *device)
                                        .collect::<std::collections::BTreeSet<_>>(),
                                    available,
                                ));
                            }
                        }
                        _ => {}
                    }
                }
            }
            loop {
                // A wrap hidden under an unavailable segment epoch is not delivery.
                // Close each member's accessible envelopes independently.
                let mut progress = false;
                for (header_epoch, key_epoch, recipients, available) in &envelopes {
                    for (device, keys) in &mut delivered {
                        if keys.contains(header_epoch)
                            && (keys.contains(key_epoch) || recipients.contains(device))
                        {
                            let before = keys.len();
                            keys.extend(available);
                            progress |= keys.len() != before;
                        }
                    }
                }
                if !progress {
                    break;
                }
            }
            let mut epochs: Vec<_> = inner.membership.epochs.values().collect();
            epochs.sort_unstable_by_key(|authority| std::cmp::Reverse(authority.rank()));
            let mut repairs = BTreeMap::<(KeyEpoch, KeyEpoch), Vec<(DeviceId, Vec<u8>)>>::new();
            let mut recipients = std::collections::BTreeSet::new();
            for member in inner.membership.members() {
                if !inner.membership.is_authorized(&member.device, u64::MAX)
                    || reported.is_some_and(|(device, _, _)| member.device != device)
                {
                    continue;
                }
                let keys = delivered.entry(member.device).or_default();
                if let Some((_, carrier, missing)) = reported {
                    keys.retain(|epoch| !missing.contains(epoch));
                    keys.insert(carrier);
                }
                // Use a carrier that the recipient can already open, even across
                // predecessors encrypted with a key it still needs.
                let Some(carrier) = reported.map(|(_, carrier, _)| carrier).or_else(|| {
                    keys.get(&member.enrollment_epoch)
                        .or_else(|| keys.iter().find(|id| inner.index_keys.contains_key(id)))
                        .copied()
                        .filter(|id| inner.index_keys.contains_key(id))
                }) else {
                    continue;
                };
                for authority in &epochs {
                    let IndexRecord::EpochKeys {
                        epoch,
                        parents,
                        historical_key_epochs,
                        ..
                    } = &authority.record
                    else {
                        continue;
                    };
                    if reported.is_some_and(|(_, _, missing)| {
                        !missing.contains(epoch)
                            && parents
                                .iter()
                                .chain(historical_key_epochs)
                                .all(|parent| !missing.contains(parent))
                    }) || authority.excluded.contains(&member.device)
                        || keys.contains(epoch)
                            && parents
                                .iter()
                                .chain(historical_key_epochs)
                                .all(|parent| keys.contains(parent))
                    {
                        continue;
                    }
                    let Some(key) = inner.epoch_keys.get(epoch) else {
                        continue;
                    };
                    if !parents
                        .iter()
                        .chain(historical_key_epochs)
                        .all(|parent| inner.epoch_keys.contains_key(parent))
                    {
                        continue;
                    }
                    repairs.entry((carrier, *epoch)).or_default().push((
                        member.device,
                        crate::core::crypto::seal::seal(
                            &member.kx_pk,
                            &**key,
                            crate::core::format::labels::EPOCH_MEMBER_WRAP,
                            &member_wrap_aad(&inner.vault_id, *epoch),
                        )?,
                    ));
                    recipients.insert(member.device);
                    keys.insert(*epoch);
                    keys.extend(parents);
                    keys.extend(historical_key_epochs);
                }
            }
            for ((carrier, epoch), wraps) in repairs {
                inner.commit_at_epoch(
                    vec![IndexRecord::EpochWrap { epoch, wraps }],
                    None,
                    carrier,
                )?;
            }
            Ok(recipients.len())
        })
    }

    /// Public init information, including the mandatory genesis trust anchor.
    pub fn init_info(&self) -> Result<InitInfo> {
        self.audited(crate::core::audit::AuditOperation::Device, || {
            let inner = self.lock_inner()?;
            Ok(InitInfo {
                trust_anchor: inner.trust_anchor,
                stores: inner.db.local_stores()?,
            })
        })
    }
    /// Current key epoch, including on a revoked device that cannot open its key.
    pub fn current_epoch(&self) -> Result<KeyEpoch> {
        self.audited(crate::core::audit::AuditOperation::Device, || {
            Ok(self.lock_inner()?.current_epoch)
        })
    }
    /// Approve current recovery admissions after a complete ordinary sync pull.
    /// A provisional device cannot approve itself or grant another identity authority.
    pub fn ratify_recovery_devices(&self) -> Result<usize> {
        self.audited(crate::core::audit::AuditOperation::Device, || {
            self.ratify_recovery_devices_with_notice(false)
        })
    }

    /// Ordinary sync never bypasses a claim's explicit local decision.
    pub fn ratify_recovery_devices_after_sync(&self) -> Result<usize> {
        self.audited(crate::core::audit::AuditOperation::Device, || {
            self.ratify_recovery_devices_with_notice(true)
        })
    }

    fn ratify_recovery_devices_with_notice(&self, unattended: bool) -> Result<usize> {
        let mut inner = self.lock_inner()?;
        let admissions = inner
            .membership
            .recovery_admissions_for_ratification(inner.vault_id, inner.device_id);
        let tx = inner.db.read()?;
        let mut records = vec![];
        for (device, introduction) in admissions {
            if unattended
                && inner
                    .membership
                    .claims
                    .values()
                    .any(|claim| claim.event.device == device)
            {
                // Only explicit ratification may independently override a notice;
                // automatic acceptance resumes activation instead of issuing a grant.
                continue;
            }
            // Bootstrap proof alone does not establish applied causal positions.
            if tx
                .frontier(&device)?
                .is_some_and(|f| f.applied_seq >= introduction.seq)
            {
                records.push(IndexRecord::RecoveryRatification { introduction });
            }
        }
        drop(tx);
        let count = records.len();
        if !records.is_empty() {
            inner.commit(records)?;
        }
        Ok(count)
    }
    /// Authorize an enrollment after the existing-device pairing UI confirms SAS.
    pub fn enroll_device(&self, request: &EnrollmentRequest) -> Result<EnrollmentBundle> {
        let limits = LogicalArtifactLimits::default();
        self.enroll_device_with_artifact(request, limits, |bundle| {
            bundle.encode_protobuf(limits)?;
            Ok(bundle)
        })
    }

    /// Build the final enrollment artifact before publishing the member.
    ///
    /// The encoder runs inside the publication transaction and must only prepare
    /// an artifact. Returning an error rolls back the new admission.
    pub(crate) fn enroll_device_with_artifact<T>(
        &self,
        request: &EnrollmentRequest,
        limits: LogicalArtifactLimits,
        encode: impl FnOnce(EnrollmentBundle) -> Result<T>,
    ) -> Result<T> {
        self.audited(crate::core::audit::AuditOperation::Device, || {
            request.verify()?;
            let mut inner = self.lock_inner()?;
            inner.flush_pending_records()?;
            if !inner.membership.can_manage_devices(&inner.device_id) {
                return Err(Error::InvalidConfig(
                "Device management requires independent ratification or recovery notice activation"
                    .into(),
            ));
            }
            if inner.membership.is_member(&request.device) {
                return Err(Error::AlreadyExists("Device already enrolled".into()));
            }
            refuse_beyond_author_limit(&inner.membership)?;
            let owner_label = match &request.owner_label {
                Some(label) => label.clone(),
                None => inner
                    .membership
                    .get(&inner.device_id)
                    .ok_or_else(|| Error::Corrupted("Enrollment inviter missing".into()))?
                    .owner_label
                    .clone(),
            };
            let allowed_epochs = inner.membership.key_epochs();
            let admission_keys: BTreeMap<_, _> = inner
                .epoch_keys
                .iter()
                .filter(|(id, _)| allowed_epochs.contains(*id))
                .map(|(id, key)| (*id, key.snapshot()))
                .collect();
            let member = MemberRecord {
                owner_label,
                access_role: request.access_role,
                device: request.device,
                name: request.name.clone(),
                kx_pk: request.kx_pk,
                role: request.role,
                max_format: request.max_format,
                added_by: inner.device_id,
                sealed_epoch_key_bundle: seal_admission_keys(
                    &request.kx_pk,
                    &admission_keys,
                    &inner.vault_id,
                    inner.current_epoch,
                    request.device,
                )?,
                recovery_proof: vec![],
                enrollment_epoch: inner.current_epoch,
                readable_content_schemes: None,
            };
            let mut authority_segments = inner.authority_segments()?;
            limits.check_entries(authority_segments.len().saturating_add(1))?;
            let mut admission_position = authority_segments.len();
            for (index, bytes) in authority_segments.iter().enumerate() {
                if segment::peek_header(bytes)?.device > inner.device_id {
                    admission_position = index;
                    break;
                }
            }
            // The new writer is handed what this device promised before the
            // admission is published.
            let open_candidates = super::checkpoint_publication::finality::open_candidates(&inner)?;
            let anchor_head = crate::core::storage::anchor_archive::head(&inner.db.read()?)?
                .map(|row| row.proof.candidate.hash())
                .transpose()?;
            // A volume group names directories on this device only and has no shared
            // wire encoding, so a joining device is never offered it.
            let shared_stores = inner
                .db
                .local_stores()?
                .into_iter()
                .filter(|store| {
                    !matches!(
                        store.location,
                        crate::core::storage::StoreLocation::Volumes { .. }
                    )
                })
                .collect();
            let device = inner.device_id;
            let epoch = inner.current_epoch;
            let member_record_body = crate::core::index::encode_record_body(
                &IndexRecord::Member(member.clone()),
                device,
            )?;
            let bundle = EnrollmentBundle {
                init_info: InitInfo {
                    trust_anchor: inner.trust_anchor,
                    stores: shared_stores,
                },
                member: member.clone(),
                member_record_body,
                authority_segments: Vec::new(),
                open_candidates,
                anchor_head,
                clock: Some(inner.clock.clone()),
            };
            let mut prepare = Some((bundle, encode));
            let mut artifact = None;
            let mut validate_bundle = |tx: &WriteTx<'_>| {
                let frontier = tx
                    .frontier(&device)?
                    .ok_or_else(|| Error::Corrupted("Enrollment frontier missing".into()))?;
                let bytes = tx
                    .get_plain::<Vec<u8>>(
                        Table::AuthoritySegments,
                        &segment_key(&device, frontier.seq),
                    )?
                    .ok_or_else(|| Error::Corrupted("Enrollment original missing".into()))?;
                authority_segments.insert(admission_position, bytes);
                let (mut bundle, encode) = prepare.take().ok_or_else(|| {
                    Error::Corrupted("Enrollment artifact already prepared".into())
                })?;
                bundle.authority_segments = std::mem::take(&mut authority_segments);
                limits.check_proof(&bundle.authority_segments)?;
                artifact = Some(encode(bundle)?);
                Ok(())
            };
            inner.commit_with_preparation(
                vec![IndexRecord::Member(member)],
                None,
                epoch,
                &[],
                || {},
                CommitPreparation::AtomicLocal(&mut validate_bundle),
            )?;
            artifact.ok_or_else(|| Error::Corrupted("Enrollment artifact missing".into()))
        })
    }
    /// Revoke another device and open a random key epoch for remaining members.
    pub fn revoke_device(&self, device: DeviceId) -> Result<KeyEpoch> {
        self.audited(crate::core::audit::AuditOperation::Device, || {
            let mut inner = self.lock_inner()?;
            inner.flush_pending_records()?;
            if device == inner.device_id {
                return Err(Error::InvalidConfig(
                    "Cannot revoke the current device".into(),
                ));
            }
            if !inner.membership.is_authorized(&device, u64::MAX) {
                return Err(Error::InvalidConfig(
                    "Device is unknown or already revoked".into(),
                ));
            }
            let through = apply::applied_deps(&inner.db.read()?, &inner.device_id)?
                .iter()
                .find(|dep| dep.device == device)
                .map_or(0, |dep| dep.seq);
            let public = inner.membership.recovery_pk;
            let verify = inner.membership.recovery_verify_pk;
            let records = inner.new_epoch_records(public, verify, Some((device, through)), None)?;
            inner.commit(records)?;
            Ok(inner.current_epoch)
        })
    }
}

/// Refuse an admission that would make the vault's lifetime member count, and
/// so its possible author count, exceed the limit. Retired and revoked members
/// still count: they stay in every complete author list they wrote into.
pub(super) fn refuse_beyond_author_limit(
    membership: &crate::core::index::MembershipView,
) -> Result<()> {
    if membership.member_count() >= crate::core::index::membership::author_limit() {
        return Err(Error::InvalidConfig(format!(
            "A vault admits at most {} devices over its lifetime, revoked and retired ones \
             included, because every device that ever wrote stays in each later author list",
            crate::core::index::MAX_VAULT_AUTHORS
        )));
    }
    if membership.unrevoked_count() >= crate::core::index::membership::unrevoked_limit() {
        return Err(Error::InvalidConfig(format!(
            "A vault has at most {} unrevoked members, because every anchor needs a vote \
             from each active writing member; revoke a device before admitting another",
            crate::core::index::MAX_UNREVOKED_MEMBERS
        )));
    }
    Ok(())
}

#[cfg(test)]
mod enrollment_reuse_tests;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn with_deferred_record(source: &Vault, bytes: &[u8]) -> Result<Vec<u8>> {
        let inner = source.lock_inner()?;
        let header = segment::peek_header(bytes)?;
        let index_key = inner
            .index_keys
            .get(&header.epoch)
            .ok_or(Error::ContentUnavailable)?;
        let original = inner.decode_index_segment(bytes, index_key)?;
        let mut bodies = original.record_bodies.clone();
        assert!(!bodies.is_empty());
        // Field 23 is outside format 1; the signed body must be rejected as unknown.
        bodies[0] = crate::core::wire::HashedBytes::new(vec![0xba, 0x01, 0]);
        segment::encode_raw_record_bodies_for_test(&original, &bodies, index_key, inner.device()?)
    }

    #[test]
    fn deferred_record_is_rejected_by_import_and_enrollment_bootstrap() -> Result<()> {
        let root = tempfile::tempdir()?;
        let source = Vault::create(root.path().join("source"), "pw")?;
        let receiver = enroll(root.path(), "receiver", &source);
        let mut policy = source.vault_policy()?;
        policy.key_epoch_rotation_ms = 3 * crate::core::DAY_MS;
        source.set_vault_policy(policy)?;
        source.flush_pending_records()?;
        let source_id = source.device_id()?;
        let original = source
            .export_segments_since(&[])?
            .into_iter()
            .filter(|(_, bytes)| {
                segment::peek_header(bytes).is_ok_and(|header| header.device == source_id)
            })
            .max_by_key(|(_, bytes)| segment::peek_header(bytes).map(|h| h.seq).unwrap_or(0))
            .ok_or(Error::ContentUnavailable)?
            .1;
        let before = receiver.local_frontier()?;
        assert!(
            receiver
                .import_segment(&with_deferred_record(&source, &original)?)
                .is_err()
        );
        assert_eq!(receiver.local_frontier()?, before);

        let pending = PendingDevice::new("deferred-bootstrap")?;
        let mut bundle = source.enroll_device(&pending.request()?)?;
        let index = bundle
            .authority_segments
            .iter()
            .rposition(|bytes| segment::peek_header(bytes).is_ok_and(|h| h.device == source_id))
            .ok_or(Error::ContentUnavailable)?;
        bundle.authority_segments[index] =
            with_deferred_record(&source, &bundle.authority_segments[index])?;
        let target = root.path().join("rejected");
        assert!(
            pending
                .complete(&target, "pw", &bundle, LogicalArtifactLimits::default())
                .is_err()
        );
        assert!(!target.exists());
        Ok(())
    }

    #[test]
    fn revocation_cutoff_binds_exact_observed_segment_before_effects() -> Result<()> {
        let root = tempfile::tempdir()?;
        let a = Vault::create(root.path().join("a"), "pw")?;
        let b = enroll(root.path(), "b", &a);
        b.write_file("observed", b"exact signed source")?;
        b.flush_pending_records()?;
        exchange(&b, &a);
        exchange(&a, &b);
        let target = b.device_id()?;
        let observed = a
            .local_frontier()?
            .into_iter()
            .find(|p| p.device == target)
            .unwrap();
        a.revoke_device(target)?;
        let own = a.device_id()?;
        let published = a
            .local_frontier()?
            .into_iter()
            .find(|p| p.device == own)
            .unwrap();
        let (_, bytes) = a.segment(&own, published.seq)?.unwrap();
        let (source, key) = {
            let inner = a.lock_inner()?;
            let header = segment::peek_header(&bytes)?;
            let key = inner.index_keys.get(&header.epoch).unwrap().snapshot();
            (inner.decode_index_segment(&bytes, &key)?, key)
        };
        let ordinal = source
            .records
            .iter()
            .position(|record| matches!(record, IndexRecord::Revoke { .. }))
            .unwrap();
        let IndexRecord::Revoke { device } = &source.records[ordinal] else {
            unreachable!()
        };
        assert_eq!(*device, target);
        assert!(source.causality.listed.contains(&observed));
        let mut changed = source.clone();
        changed
            .causality
            .listed
            .iter_mut()
            .find(|r| r.device == target)
            .unwrap()
            .hash[0] ^= 1;
        let invalid = {
            let inner = a.lock_inner()?;
            segment::encode(&changed, &key, inner.device()?)?
        };
        let before = b.local_frontier()?;
        assert!(!matches!(
            b.import_segment(&invalid),
            Ok(ImportOutcome::Imported)
        ));
        assert_eq!(b.local_frontier()?, before);
        assert!(b.is_member(&target)?);
        assert!(matches!(b.import_segment(&bytes)?, ImportOutcome::Imported));
        assert!(!b.is_member(&target)?);
        assert_eq!(b.read_file("observed")?, b"exact signed source");

        let silent = enroll(root.path(), "silent", &a);
        let silent_id = silent.device_id()?;
        a.revoke_device(silent_id)?;
        let tip = a
            .local_frontier()?
            .into_iter()
            .find(|position| position.device == own)
            .ok_or(Error::Aborted)?;
        let (_, wire) = a.segment(&own, tip.seq)?.ok_or(Error::Aborted)?;
        let inner = a.lock_inner()?;
        let header = segment::peek_header(&wire)?;
        let key = inner.index_keys.get(&header.epoch).unwrap().snapshot();
        let source = inner.decode_index_segment(&wire, &key)?;
        assert!(
            source
                .causality
                .listed
                .iter()
                .all(|position| position.device != silent_id)
        );
        assert!(source.records.iter().any(|record| matches!(
            record,
            IndexRecord::Revoke { device } if *device == silent_id
        )));
        Ok(())
    }

    #[test]
    fn policy_authority_context_publishes_only_with_commit_and_preserves_read_snapshots()
    -> Result<()> {
        fn verified(inner: &VaultInner) -> Result<VerifiedPolicyAuthority> {
            let events = inner.authority_events()?;
            let membership = MembershipView::rebuild(&inner.trust_anchor, &events)?;
            VerifiedAuthorityMembership { events, membership }.policy_authority(None)
        }
        let directory = tempfile::tempdir()?;
        let vault = Vault::create(directory.path().join("signed-authority"), "password")?;
        vault.set_retention_policy(crate::core::index::RetentionPolicy::default())?;
        let (old, publication, original, carrier, meta) = {
            let inner = vault.lock_inner()?;
            let old = verified(&inner)?;
            let publication = crate::core::storage::policy_order::current(&inner.db.read()?)?
                .ok_or_else(|| Error::Corrupted("Missing snapshot policy fixture".into()))?;
            let tx = inner.db.read()?;
            let original = tx
                .index_events()?
                .into_iter()
                .map(|(_, event)| event)
                .find(|event| {
                    event.device == publication.device
                        && event.seq == publication.seq
                        && matches!(event.record, IndexRecord::RetentionPolicy(_))
                })
                .ok_or_else(|| Error::Corrupted("Missing signed snapshot original".into()))?;
            let key = segment_key(&publication.device, publication.seq);
            let carrier = tx
                .get_plain::<Vec<u8>>(Table::Segments, &key)?
                .ok_or_else(|| Error::Corrupted("Missing signed snapshot carrier".into()))?;
            let meta = tx
                .segment_meta(&publication.device, publication.seq)?
                .ok_or_else(|| Error::Corrupted("Missing signed snapshot metadata".into()))?;
            (old, publication, original, carrier, meta)
        };
        let pending = PendingDevice::new("signed context change")?;
        vault.enroll_device(&pending.request()?)?;
        let new = {
            let inner = vault.lock_inner()?;
            verified(&inner)?
        };
        assert_ne!(old.commitment(), new.commitment());
        let mut store = MetadataStore::create(directory.path().join("snapshot.redb"))?;
        store.unlock(&[0x73; 32], false)?;
        store.adopt_policy_authority(&old)?;
        let tx = store.write()?;
        let key = segment_key(&publication.device, publication.seq);
        tx.put_plain(Table::Segments, &key, &carrier)?;
        tx.put_plain(Table::SegmentMeta, &key, &meta)?;
        tx.put_index_event(&original)?;
        crate::core::storage::policy_order::put(&tx, &publication)?;
        tx.commit()?;
        let held = store.read()?;
        let old_fingerprint = held.policy_authority();
        let old_certificate = held.get_raw(
            Table::Settings,
            crate::core::storage::policy_order::WINNER_KEY,
        )?;
        for commit in [false, true] {
            let tx = store.write_with_policy_authority(&new)?;
            assert_ne!(tx.policy_authority(), old_fingerprint);
            assert!(crate::core::storage::policy_order::current(&tx).is_err());
            crate::core::storage::policy_order::reset(&tx)?;
            tx.clear(Table::RetentionPolicyOrder)?;
            tx.clear(Table::RetentionPolicies)?;
            crate::core::storage::policy_order::expect_original(&tx, &original)?;
            crate::core::storage::policy_order::put(&tx, &publication)?;
            assert!(crate::core::storage::policy_order::current(&tx)?.is_some());
            assert_eq!(store.read()?.policy_authority(), old_fingerprint);
            assert_eq!(
                held.get_raw(
                    Table::Settings,
                    crate::core::storage::policy_order::WINNER_KEY
                )?,
                old_certificate
            );
            if commit {
                tx.commit()?;
            } else {
                drop(tx);
            }
            let current = store.read()?;
            assert_eq!(current.policy_authority() == old_fingerprint, !commit);
            assert!(crate::core::storage::policy_order::current(&current)?.is_some());
            assert!(crate::core::storage::policy_order::current(&held)?.is_some());
            assert_eq!(held.policy_authority(), old_fingerprint);
        }
        assert!(store.adopt_policy_authority(&old).is_err());
        let tx = store.write()?;
        tx.put_raw(
            Table::Settings,
            crate::core::storage::policy_order::WINNER_KEY,
            &old_certificate
                .ok_or_else(|| Error::Corrupted("Missing held policy certificate".into()))?,
        )?;
        tx.commit()?;
        assert!(crate::core::storage::policy_order::current(&store.read()?).is_err());
        assert!(crate::core::storage::policy_order::current(&held)?.is_some());
        drop(held);
        drop(store);
        let mut store = MetadataStore::open(directory.path().join("snapshot.redb"))?;
        store.unlock(&[0x73; 32], false)?;
        assert!(crate::core::storage::policy_order::current(&store.read()?).is_err());
        store.adopt_policy_authority(&new)?;
        assert!(crate::core::storage::policy_order::current(&store.read()?).is_err());
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn page_lock_failure_keeps_both_key_maps_and_database_unchanged() -> Result<()> {
        const CHILD: &str = "CIPHERFS_KEY_INSTALL_FAILURE_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let output = std::process::Command::new(std::env::current_exe()?)
                .args(["core::vault::devices::tests::page_lock_failure_keeps_both_key_maps_and_database_unchanged", "--exact", "--nocapture"])
                .env(CHILD, "1").output()?;
            assert!(
                output.status.success(),
                "Key-install failure child failed: {} {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return Ok(());
        }
        let root = tempfile::tempdir()?;
        let vault = Vault::create(root.path(), "password")?;
        let mut inner = vault.lock_inner()?;
        let epochs = copy_epoch_keys(&inner.epoch_keys);
        let indexes = copy_epoch_keys(&inner.index_keys);
        let persisted = inner.db.read()?.epoch_keys()?;
        // Retained key handles keep their pages locked. Make the next pair
        // allocate a fresh page regardless of available slots on those pages.
        inner.epoch_key_pool = Default::default();
        let status = std::fs::read_to_string("/proc/self/status")?;
        let locked_size_bytes = status
            .lines()
            .find_map(|line| {
                line.strip_prefix("VmLck:")
                    .and_then(|tail| tail.split_whitespace().next())
                    .and_then(|number| number.parse::<u64>().ok())
            })
            .ok_or_else(|| Error::Other("Locked memory counter unavailable".into()))?
            * 1024;
        let original = rustix::process::getrlimit(rustix::process::Resource::Memlock);
        // First reject the pair's page, then allow it and reject the verifier's
        // locked roots. Only the isolated child changes its limit.
        for extra_bytes in [0, region::page::size() as u64] {
            rustix::process::setrlimit(
                rustix::process::Resource::Memlock,
                rustix::process::Rlimit {
                    current: Some(locked_size_bytes + extra_bytes),
                    maximum: original.maximum,
                },
            )
            .map_err(|_| Error::Other("Fixture memory limit unavailable".into()))?;
            assert!(inner.new_epoch_records(None, None, None, None).is_err());
            assert!(copy_epoch_keys(&inner.epoch_keys) == epochs);
            assert!(copy_epoch_keys(&inner.index_keys) == indexes);
            assert!(inner.db.read()?.epoch_keys()? == persisted);
        }
        Ok(())
    }

    #[test]
    fn enrollment_public_json_keeps_original_signature_body_and_typed_fields()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let pending = PendingDevice::new("synthetic public request")?;
        let request = pending.request()?;
        let original = request.encode_protobuf()?;
        let json = serde_json::to_value(&request)?;
        assert_eq!(json["device"], request.device.to_string());
        assert!(
            json["kx_pk"]
                .as_str()
                .is_some_and(|value| value.starts_with("x-wing-"))
        );
        assert!(
            json["signature"]
                .as_str()
                .is_some_and(|value| value.starts_with("ed25519-"))
        );
        let restored: EnrollmentRequest = serde_json::from_value(json.clone())?;
        restored.verify()?;
        assert_eq!(restored.encode_protobuf()?, original);
        assert_eq!(restored.authenticated.body(), request.authenticated.body());
        let mut invalid = json;
        invalid["signature"] = serde_json::Value::String(request.device.to_string());
        assert!(serde_json::from_value::<EnrollmentRequest>(invalid).is_err());
        assert!(format!("{request:?}").contains("x-wing-"));
        Ok(())
    }

    fn author_cutoff_before_admission(mut source: Segment, tx: &impl TxRead) -> Segment {
        let mut tips = Vec::new();
        for parent in crate::core::index::causality::direct_parents(&source).unwrap() {
            tips.extend(
                crate::core::storage::source_clocks::authority_frontier(tx, parent)
                    .unwrap()
                    .into_iter()
                    .filter(|tip| tip.device == parent.device),
            );
        }
        source.causality.authority =
            crate::core::index::authority::from_parent_tips(&source, tips).unwrap();
        author_segment(source)
    }
    fn author_segment(mut segment: Segment) -> Segment {
        segment.prepare_record_bodies().unwrap();
        segment
    }
    /// The creator's recovery setup: the epoch it opened, that epoch's key,
    /// the segment that opened it and that segment's author list.
    fn recovery_setup(
        creator: &Vault,
    ) -> (KeyEpoch, Zeroizing<[u8; 32]>, SegmentRef, Vec<SegmentRef>) {
        let device = creator.device_id().unwrap();
        let (_, bytes) = creator.segment(&device, 2).unwrap().unwrap();
        let inner = creator.lock_inner().unwrap();
        let header = segment::verify_signature(&bytes).unwrap();
        let setup = segment::decode_from_epoch_keys(
            &bytes,
            &inner.index_keys[&header.epoch],
            Some(inner.genesis_key_epoch),
            &inner.epoch_keys,
            &crate::core::index::manifest::NoPages,
        )
        .unwrap();
        let epoch = setup
            .records
            .iter()
            .find_map(|record| match record {
                IndexRecord::EpochKeys {
                    epoch,
                    recovery_rotation: Some(_),
                    ..
                } => Some(*epoch),
                _ => None,
            })
            .unwrap();
        let reference = SegmentRef {
            device,
            seq: 2,
            hash: segment::segment_hash(&bytes),
        };
        (
            epoch,
            inner.epoch_keys[&epoch].snapshot(),
            reference,
            crate::core::storage::source_clocks::read(&inner.db.read().unwrap(), reference)
                .unwrap(),
        )
    }
    /// A forged segment that depends on the setup carries its complete past.
    fn after_setup(mut source: Segment, setup_frontier: &[SegmentRef]) -> Segment {
        use crate::core::index::causality;
        let parents = causality::parents_of(
            source.device,
            source.seq,
            source.prev,
            &source.causality.listed,
        )
        .unwrap();
        let past = causality::complete_past(source.device, source.seq, &parents, |_| {
            Ok(setup_frontier.to_vec())
        })
        .unwrap();
        source.causality.listed = causality::list_past(&past, &[], Some(source.device)).unwrap();
        source
    }
    use crate::core::index::{ImportOutcome, RetentionPolicy, SegmentRef};
    use std::sync::atomic::{AtomicU64, Ordering};
    struct TestClock(AtomicU64);
    impl Clock for TestClock {
        fn now_ms(&self) -> u64 {
            self.0.load(Ordering::SeqCst)
        }
    }
    fn enroll(root: &std::path::Path, name: &str, source: &Vault) -> Vault {
        let pending = PendingDevice::new(name).unwrap();
        let bundle = source.enroll_device(&pending.request().unwrap()).unwrap();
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
        let mut pending: Vec<_> = from
            .export_segments_since(&[])
            .unwrap()
            .into_iter()
            .map(|(_, b)| b)
            .collect();
        for _ in 0..20 {
            let before = pending.len();
            pending.retain(|b| {
                matches!(
                    to.import_segment(b).unwrap(),
                    ImportOutcome::Deferred { .. }
                )
            });
            if pending.is_empty() {
                to.ratify_recovery_devices().unwrap();
                return;
            }
            if before == pending.len() {
                break;
            }
        }
        if !pending.is_empty() {
            let deferred: Vec<_> = pending
                .iter()
                .map(|bytes| {
                    let header = segment::verify_signature(bytes).unwrap();
                    (header.device, header.seq, to.import_segment(bytes).unwrap())
                })
                .collect();
            panic!(
                "deferred segments from {} to {}: {deferred:?}",
                from.device_id().unwrap(),
                to.device_id().unwrap()
            );
        }
    }
    fn own_seq(vault: &Vault) -> u64 {
        vault.flush_pending_records().unwrap();
        let d = vault.device_id().unwrap();
        vault
            .local_frontier()
            .unwrap()
            .into_iter()
            .find(|s| s.device == d)
            .map_or(0, |s| s.seq)
    }

    #[test]
    fn partitions_that_each_fill_the_author_limit_keep_the_same_first_admissions() {
        crate::core::index::membership::set_author_limit_for_test(4);
        let root = tempfile::tempdir().unwrap();
        let a = Vault::create(root.path().join("a"), "pw").unwrap();
        let b = enroll(root.path(), "b", &a);
        exchange(&b, &a);
        // Partitioned, each side admits up to the limit of four devices.
        let c = enroll(root.path(), "c", &a);
        let d = enroll(root.path(), "d", &a);
        let e = enroll(root.path(), "e", &b);
        let f = enroll(root.path(), "f", &b);
        let extra = PendingDevice::new("g").unwrap();
        assert!(a.enroll_device(&extra.request().unwrap()).is_err());
        assert!(b.enroll_device(&extra.request().unwrap()).is_err());
        exchange(&a, &b);
        exchange(&b, &a);
        let devices: Vec<_> = [&a, &b, &c, &d, &e, &f]
            .iter()
            .map(|vault| vault.device_id().unwrap())
            .collect();
        let members = |vault: &Vault| -> Vec<bool> {
            devices
                .iter()
                .map(|device| vault.is_member(device).unwrap())
                .collect()
        };
        // Both sides keep the same first four admissions in canonical order.
        assert_eq!(members(&a), members(&b));
        assert_eq!(members(&a).iter().filter(|member| **member).count(), 4);
        assert!(members(&a)[0] && members(&a)[1]);
        assert!(a.enroll_device(&extra.request().unwrap()).is_err());
        crate::core::index::membership::set_author_limit_for_test(
            crate::core::index::MAX_VAULT_AUTHORS,
        );
    }

    #[test]
    fn a_revoked_member_still_counts_toward_the_lifetime_author_limit() {
        crate::core::index::membership::set_author_limit_for_test(4);
        let root = tempfile::tempdir().unwrap();
        let a = Vault::create(root.path().join("a"), "pw").unwrap();
        let _b = enroll(root.path(), "b", &a);
        let _c = enroll(root.path(), "c", &a);
        let d = enroll(root.path(), "d", &a);
        a.revoke_device(d.device_id().unwrap()).unwrap();
        let extra = PendingDevice::new("e").unwrap();
        let Err(refused) = a.enroll_device(&extra.request().unwrap()) else {
            panic!("an enrollment beyond the lifetime limit was accepted");
        };
        assert!(refused.to_string().contains("author list"));
        crate::core::index::membership::set_author_limit_for_test(
            crate::core::index::MAX_VAULT_AUTHORS,
        );
    }

    #[test]
    fn a_writer_admits_no_member_beyond_the_unrevoked_limit() {
        crate::core::index::membership::set_writer_limits_for_test(
            3,
            crate::core::index::MAX_LISTED_AUTHORS,
        );
        let root = tempfile::tempdir().unwrap();
        let a = Vault::create(root.path().join("a"), "pw").unwrap();
        let _b = enroll(root.path(), "b", &a);
        let c = enroll(root.path(), "c", &a);
        let extra = PendingDevice::new("d").unwrap();
        let Err(refused) = a.enroll_device(&extra.request().unwrap()) else {
            panic!("an admission beyond the unrevoked limit was accepted");
        };
        assert!(refused.to_string().contains("unrevoked"));
        a.revoke_device(c.device_id().unwrap()).unwrap();
        let _d = enroll(root.path(), "d", &a);
        crate::core::index::membership::set_writer_limits_for_test(
            crate::core::index::MAX_UNREVOKED_MEMBERS,
            crate::core::index::MAX_LISTED_AUTHORS,
        );
    }

    #[test]
    fn a_writer_holds_back_a_new_author_while_its_own_list_is_full() {
        let root = tempfile::tempdir().unwrap();
        let a = Vault::create(root.path().join("a"), "pw").unwrap();
        let b = enroll(root.path(), "b", &a);
        let c = enroll(root.path(), "c", &a);
        crate::core::index::membership::set_writer_limits_for_test(
            crate::core::index::MAX_UNREVOKED_MEMBERS,
            crate::core::storage::source_clocks::LIST_VOTE_MARGIN + 1,
        );
        b.write_file("from-b", b"b").unwrap();
        exchange(&b, &a);
        let b_id = b.device_id().unwrap();
        let applied = |vault: &Vault, device| {
            vault
                .local_frontier()
                .unwrap()
                .into_iter()
                .find(|tip| tip.device == device)
                .map_or(0, |tip| tip.seq)
        };
        assert_eq!(applied(&a, b_id), applied(&b, b_id));
        c.write_file("from-c", b"c").unwrap();
        let c_id = c.device_id().unwrap();
        let own: Vec<_> = c
            .export_segments_since(&[])
            .unwrap()
            .into_iter()
            .map(|(_, bytes)| bytes)
            .filter(|bytes| {
                crate::core::index::segment::verify_signature(bytes)
                    .unwrap()
                    .device
                    == c_id
            })
            .collect();
        assert!(!own.is_empty());
        let outcomes: Vec<_> = own
            .iter()
            .map(|bytes| a.import_segment(bytes).unwrap())
            .collect();
        assert!(outcomes.contains(&ImportOutcome::Held), "{outcomes:?}");
        assert!(!outcomes.contains(&ImportOutcome::Imported), "{outcomes:?}");
        crate::core::index::membership::set_writer_limits_for_test(
            crate::core::index::MAX_UNREVOKED_MEMBERS,
            crate::core::index::MAX_LISTED_AUTHORS,
        );
        exchange(&c, &a);
        assert_eq!(applied(&a, c_id), applied(&c, c_id));
    }

    #[test]
    fn revocation_preserves_old_reads_but_denies_new_keys_and_old_key_self_enrollment() {
        let root = tempfile::tempdir().unwrap();
        let a = Vault::create(root.path().join("a"), "pw").unwrap();
        let b = enroll(root.path(), "b", &a);
        a.write_file("old", b"before").unwrap();
        exchange(&a, &b);
        b.add_content_source(a.cached_ciphertext_source().unwrap())
            .unwrap();
        let genesis_epoch = a.lock_inner().unwrap().genesis_key_epoch;
        let old = a
            .lock_inner()
            .unwrap()
            .epoch_keys
            .get(&genesis_epoch)
            .unwrap()
            .snapshot();
        a.revoke_device(b.device_id().unwrap()).unwrap();
        a.write_file("new", b"after").unwrap();
        exchange(&a, &b);
        assert_eq!(b.read_file("old").unwrap(), b"before");
        assert!(!a.is_member(&b.device_id().unwrap()).unwrap());
        assert!(
            !b.lock_inner()
                .unwrap()
                .epoch_keys
                .contains_key(&a.current_epoch().unwrap())
        );
        assert!(b.write_file("denied", b"x").is_err());
        assert!(a.revoke_device(a.device_id().unwrap()).is_err());
        let attacker = DeviceKey::generate().unwrap();
        let m = MemberRecord {
            owner_label: "default".into(),
            access_role: crate::core::index::AccessRole::ReadWrite,
            max_format: crate::core::wire::LOCAL_MAX_FORMAT,
            readable_content_schemes: None,
            device: attacker.device_id(),
            name: "forged".into(),
            kx_pk: attacker.kx_public(),
            role: Role::Full,
            added_by: attacker.device_id(),
            sealed_epoch_key_bundle: vec![],
            recovery_proof: vec![],
            enrollment_epoch: genesis_epoch,
        };
        let segment = author_segment(Segment {
            causality: crate::core::index::SegmentCausality {
                base: crate::core::index::SourceBase::Anchor({
                    let guard = a.lock_inner().unwrap();
                    guard.trust_anchor.genesis_hash
                }),
                ..Default::default()
            },
            format: crate::core::wire::LOCAL_MAX_FORMAT,
            record_commits: Vec::new(),
            record_bodies: vec![],
            vault_id: a.vault_id().unwrap(),
            device: attacker.device_id(),
            seq: 1,
            prev: None,
            epoch: genesis_epoch,
            time_ms: now_ms(),
            batch: None,
            records: vec![IndexRecord::Member(m)],
        });
        let bytes = segment::encode(&segment, &segment::index_key(&old), &attacker).unwrap();
        assert!(matches!(
            a.import_segment(&bytes).unwrap(),
            ImportOutcome::Rejected(_)
        ));
        assert!(!a.is_member(&attacker.device_id()).unwrap());
        // A rejected publisher cannot poison the already authenticated master key.
        let malicious_key = random_key();
        let malicious_epoch = KeyEpoch::for_key(&malicious_key);
        let mut wrong = BTreeMap::new();
        wrong.insert(genesis_epoch, Zeroizing::new([9; 32]));
        let aad = member_wrap_aad(&a.vault_id().unwrap(), malicious_epoch);
        let own = b.device_id().unwrap();
        let through = own_seq(&b);
        let prev = b
            .local_frontier()
            .unwrap()
            .into_iter()
            .find(|f| f.device == own)
            .map(|f| f.hash);
        let a_kx_public = {
            let inner = a.lock_inner().unwrap();
            inner.device().unwrap().kx_public()
        };
        let record = IndexRecord::EpochKeys {
            epoch: malicious_epoch,
            parents: vec![genesis_epoch],
            recovery_pk: None,
            recovery_verify_pk: None,
            wraps: vec![(
                a.device_id().unwrap(),
                crate::core::crypto::seal::seal(
                    &a_kx_public,
                    &*malicious_key,
                    crate::core::format::labels::EPOCH_MEMBER_WRAP,
                    &aad,
                )
                .unwrap(),
            )],
            recovery_wrap: vec![],
            recovery_rotation: None,
            historical_key_epochs: vec![],
            prev_key_under_new: seal_previous_keys(
                &malicious_key,
                &wrong,
                &a.vault_id().unwrap(),
                malicious_epoch,
            )
            .unwrap(),
        };
        let segment = author_segment(Segment {
            causality: crate::core::index::SegmentCausality {
                base: crate::core::index::SourceBase::Anchor({
                    let guard = a.lock_inner().unwrap();
                    guard.trust_anchor.genesis_hash
                }),
                ..Default::default()
            },
            format: crate::core::wire::LOCAL_MAX_FORMAT,
            record_commits: Vec::new(),
            record_bodies: vec![],
            vault_id: a.vault_id().unwrap(),
            device: own,
            seq: through + 1,
            prev,
            epoch: genesis_epoch,
            time_ms: now_ms(),
            batch: None,
            records: vec![record],
        });
        let inner = b.lock_inner().unwrap();
        let bytes =
            segment::encode(&segment, &segment::index_key(&old), inner.device().unwrap()).unwrap();
        drop(inner);
        assert!(matches!(
            a.import_segment(&bytes).unwrap(),
            ImportOutcome::Rejected(_)
        ));
        assert_eq!(a.read_file("old").unwrap(), b"before");
        assert_eq!(
            **a.lock_inner()
                .unwrap()
                .epoch_keys
                .get(&genesis_epoch)
                .unwrap(),
            *old
        );
    }

    #[test]
    fn late_revocation_undoes_every_effect_and_orphan_revoker_in_both_orders_reopen_and_replay() {
        let root = tempfile::tempdir().unwrap();
        let c = Arc::new(TestClock(AtomicU64::new(1000)));
        let a = Vault::create_with_clock(root.path().join("a"), "pw", c.clone()).unwrap();
        let d = enroll(root.path(), "d", &a);
        let b = enroll(root.path(), "b", &a);
        let early = enroll(root.path(), "early", &a);
        let late = enroll(root.path(), "late", &a);
        exchange(&a, &b);
        exchange(&a, &early);
        exchange(&a, &late);
        b.write_file("f", b"old").unwrap();
        let old = b.head("f").unwrap().version;
        b.mark_published(own_seq(&b)).unwrap();
        exchange(&b, &a);
        exchange(&b, &early);
        exchange(&b, &late);
        a.revoke_device(b.device_id().unwrap()).unwrap();
        c.0.store(2000, Ordering::SeqCst);
        b.write_file("f", b"rejected").unwrap();
        b.mark_published(own_seq(&b)).unwrap();
        b.set_retention_policy(RetentionPolicy {
            grace_ms: (0 as u64) * crate::core::index::retirement::DAY_MS,
            min_versions_per_file: 0,
            ..RetentionPolicy::default()
        })
        .unwrap();
        b.purge_version(&old).unwrap();
        let orphan = enroll(root.path(), "orphan", &b);
        orphan.revoke_device(d.device_id().unwrap()).unwrap();
        exchange(&b, &early);
        exchange(&orphan, &early);
        assert_eq!(
            early.head("f").unwrap().version,
            b.head("f").unwrap().version
        );
        assert!(!early.is_member(&d.device_id().unwrap()).unwrap());
        exchange(&a, &early);
        exchange(&a, &late);
        exchange(&b, &late);
        exchange(&orphan, &late);
        for observer in [&early, &late] {
            assert_eq!(observer.head("f").unwrap().version, old);
            assert_eq!(
                observer.retention_policy().unwrap(),
                RetentionPolicy::default()
            );
            assert!(observer.retirements().unwrap().is_empty());
            assert!(observer.is_member(&d.device_id().unwrap()).unwrap());
            assert!(!observer.is_member(&orphan.device_id().unwrap()).unwrap());
        }
        let before = early.head("f").unwrap().version;
        drop(late);
        let late = Vault::open_with_clock(root.path().join("late"), "pw", c.clone()).unwrap();
        assert_eq!(late.head("f").unwrap().version, before);
        assert!(late.is_member(&d.device_id().unwrap()).unwrap());
        let joined = enroll(root.path(), "replay", &early);
        exchange(&early, &joined);
        assert_eq!(joined.head("f").unwrap().version, old);
        assert!(joined.is_member(&d.device_id().unwrap()).unwrap());
        assert!(joined.retirements().unwrap().is_empty());
    }

    #[test]
    fn mutual_revocation_selects_one_winner_and_retains_survivor_history_from_losing_branch() {
        let root = tempfile::tempdir().unwrap();
        let clock = Arc::new(TestClock(AtomicU64::new(1000)));
        let a = Vault::create_with_clock(root.path().join("a"), "pw", clock.clone()).unwrap();
        let b = enroll(root.path(), "b", &a);
        let c = enroll(root.path(), "c", &a);
        exchange(&a, &b);
        exchange(&a, &c);
        b.write_file("b-old", b"old").unwrap();
        exchange(&b, &a);
        exchange(&b, &c);
        a.revoke_device(b.device_id().unwrap()).unwrap();
        b.revoke_device(a.device_id().unwrap()).unwrap();
        let (winner, loser) = if a.device_id().unwrap() < b.device_id().unwrap() {
            (&a, &b)
        } else {
            (&b, &a)
        };
        // A surviving third device first writes under the eventual losing branch.
        exchange(loser, &c);
        c.write_file("concurrent", b"valid survivor content")
            .unwrap();
        let losing_epoch = c.current_epoch().unwrap();
        exchange(winner, &c);
        exchange(&c, winner);
        exchange(winner, loser);
        exchange(&c, loser);
        assert!(winner.is_member(&winner.device_id().unwrap()).unwrap());
        assert!(!winner.is_member(&loser.device_id().unwrap()).unwrap());
        assert!(c.is_member(&winner.device_id().unwrap()).unwrap());
        assert!(!c.is_member(&loser.device_id().unwrap()).unwrap());
        winner
            .add_content_source(c.cached_ciphertext_source().unwrap())
            .unwrap();
        assert_eq!(
            winner.read_file("concurrent").unwrap(),
            b"valid survivor content"
        );
        assert_ne!(losing_epoch, c.current_epoch().unwrap());
        assert!(
            c.lock_inner()
                .unwrap()
                .epoch_keys
                .contains_key(&losing_epoch)
        );
        let joined = enroll(root.path(), "new-member", &c);
        exchange(&c, &joined);
        assert!(
            joined
                .lock_inner()
                .unwrap()
                .epoch_keys
                .contains_key(&losing_epoch)
        );
        assert_eq!(joined.head("concurrent").unwrap().size, 22);
        assert_eq!(
            winner
                .lock_inner()
                .unwrap()
                .membership
                .revoked_devices()
                .len(),
            1
        );
    }

    #[test]
    fn revoked_rotators_two_epochs_retain_survivor_originals_and_no_authority() -> Result<()> {
        let root = tempfile::tempdir()?;
        let clock = Arc::new(TestClock(AtomicU64::new(SystemClock.now_ms())));
        let (owner, recovery) = Vault::create_with_recovery_key(root.path().join("owner"), "pw")?;
        owner.set_clock(clock.clone())?;
        owner.set_vault_policy(crate::core::VaultPolicy {
            key_epoch_rotation_ms: crate::core::DAY_MS,
            ..owner.vault_policy()?
        })?;
        let rotator = enroll(root.path(), "rotator", &owner);
        let survivor = enroll(root.path(), "survivor", &owner);
        let excluded = enroll(root.path(), "excluded-on-losing-branch", &owner);
        exchange(&owner, &rotator);
        exchange(&owner, &survivor);
        rotator.set_clock(clock.clone())?;
        survivor.set_clock(clock.clone())?;
        let rotator_id = rotator.device_id()?;
        owner.revoke_device(rotator_id)?;

        // The first discarded opening is an ordinary scheduled rotation.
        clock.0.fetch_add(2 * 86_400_000, Ordering::SeqCst);
        assert!(rotator.rotate_epoch_if_due()?);
        let first = rotator.current_epoch()?;
        rotator.write_file("above-cutoff", b"revoked writes stay rejected")?;
        exchange(&rotator, &survivor);
        survivor.write_file("first-history", b"first survivor signature")?;
        let first_seq = own_seq(&survivor);

        // The next discarded openings contain both a different exclusion and
        // a different recovery key. Only the survivor's two keys are carried.
        let carrier = rotator.revoke_device(excluded.device_id()?)?;
        let discarded_recovery = rotator.rotate_recovery_key()?;
        let second = rotator.current_epoch()?;
        exchange(&rotator, &survivor);
        survivor.write_file("second-history", b"second survivor signature")?;
        own_seq(&survivor);
        clock.0.fetch_add(2 * 86_400_000, Ordering::SeqCst);
        assert!(rotator.rotate_epoch_if_due()?);
        let unused = rotator.current_epoch()?;
        exchange(&rotator, &survivor);
        let winner_before = owner.current_epoch()?;
        let survivor_id = survivor.device_id()?;
        let (_, first_original) = survivor
            .segment(&survivor_id, first_seq)?
            .ok_or(Error::Aborted)?;
        assert!(matches!(
            owner.import_segment(&first_original)?,
            ImportOutcome::Deferred { .. }
        ));

        // Simulate selecting the winning encryption key without issuing the
        // repair. A later write still waits behind the unreadable predecessor.
        let limits = LogicalArtifactLimits::default();
        survivor.import_authority_keys(&owner.export_authority_proof(limits)?, limits)?;
        survivor.lock_inner()?.current_epoch = winner_before;
        survivor.write_file("without-repair", b"waiting behind original history")?;
        let later_seq = own_seq(&survivor);
        let (_, later_original) = survivor
            .segment(&survivor_id, later_seq)?
            .ok_or(Error::Aborted)?;
        assert_eq!(
            segment::verify_signature(&later_original)?.epoch,
            winner_before
        );
        assert!(matches!(
            owner.import_segment(&later_original)?,
            ImportOutcome::Deferred { .. }
        ));

        exchange(&owner, &survivor);
        let repaired = survivor.current_epoch()?;
        {
            let inner = survivor.lock_inner()?;
            let opening = &inner.membership.epochs[&repaired];
            let winning = &inner.membership.epochs[&winner_before];
            assert_eq!(opening.generation, winning.generation + 1);
            assert_eq!(opening.excluded, winning.excluded);
            assert_eq!(opening.recovery_pk, Some(recovery.public_key()));
            assert_ne!(opening.recovery_pk, Some(discarded_recovery.public_key()));
            let IndexRecord::EpochKeys {
                parents,
                historical_key_epochs,
                ..
            } = &opening.record
            else {
                return Err(Error::Aborted);
            };
            let mut expected = vec![first, carrier, second];
            expected.sort();
            assert_eq!(historical_key_epochs, &expected);
            assert_eq!(parents, &[winner_before]);
            assert!(
                expected
                    .iter()
                    .all(|id| !inner.membership.epochs.contains_key(id))
            );
        }
        survivor.write_file("after-repair", b"accepted after history repair")?;
        exchange(&survivor, &owner);
        owner.add_content_source(survivor.cached_ciphertext_source()?)?;
        assert!(!owner.has_epoch_key(unused)?);
        let (_, seen) = owner
            .segment(&survivor_id, first_seq)?
            .ok_or(Error::Aborted)?;
        assert_eq!(seen, first_original);
        let joined = enroll(root.path(), "after-repair-join", &owner);
        exchange(&owner, &joined);
        joined.add_content_source(survivor.cached_ciphertext_source()?)?;
        for reader in [&owner, &joined] {
            assert_eq!(
                reader.read_file("first-history")?,
                b"first survivor signature"
            );
            assert_eq!(
                reader.read_file("second-history")?,
                b"second survivor signature"
            );
            assert_eq!(
                reader.read_file("after-repair")?,
                b"accepted after history repair"
            );
            assert_eq!(
                reader.read_file("without-repair")?,
                b"waiting behind original history"
            );
            assert!(reader.read_file("above-cutoff").is_err());
            assert!(reader.is_member(&excluded.device_id()?)?);
            assert!(!reader.is_member(&rotator_id)?);
        }
        clock.0.fetch_add(2 * 86_400_000, Ordering::SeqCst);
        assert!(owner.rotate_epoch_if_due()?);
        let inner = owner.lock_inner()?;
        let IndexRecord::EpochKeys {
            historical_key_epochs,
            prev_key_under_new,
            ..
        } = &inner.membership.epochs[&inner.current_epoch].record
        else {
            return Err(Error::Aborted);
        };
        assert!(historical_key_epochs.is_empty());
        let aead: crate::core::wire::generated::AeadCiphertext =
            crate::core::wire::decode_message(prev_key_under_new)?;
        assert_eq!(aead.ciphertext.len(), 90);
        Ok(())
    }

    #[test]
    fn recovery_rotation_rewraps_peers_without_secret_and_authenticates_current_store_join() {
        let root = tempfile::tempdir().unwrap();
        let (a, old) = Vault::create_with_recovery_key(root.path().join("a"), "pw").unwrap();
        let b = enroll(root.path(), "b", &a);
        let info = a.init_info().unwrap();
        let first = a
            .recovery_envelope(crate::core::LogicalArtifactLimits::default())
            .unwrap()
            .unwrap()
            .1;
        let recovery_joined = Vault::join_with_recovery_key(
            root.path().join("recovery"),
            "pw",
            "recovered",
            &info,
            &old,
            &a.recovery_join_objects(crate::core::LogicalArtifactLimits::default())
                .unwrap(),
            crate::core::LogicalArtifactLimits::default(),
        )
        .unwrap();
        assert!(
            recovery_joined
                .is_member(&recovery_joined.device_id().unwrap())
                .unwrap()
        );
        let b_device = b.device_id().unwrap();
        let b_key = b.lock_inner().unwrap().local_key.snapshot();
        let new = a.rotate_recovery_key().unwrap();
        exchange(&a, &b);
        assert_eq!(b.device_id().unwrap(), b_device);
        assert_eq!(*b.lock_inner().unwrap().local_key, *b_key);
        let second = a
            .recovery_envelope(crate::core::LogicalArtifactLimits::default())
            .unwrap()
            .unwrap()
            .1;
        for (index, objects) in [[first.clone(), second.clone()], [second, first]]
            .into_iter()
            .enumerate()
        {
            let mut recovery_objects = a.lock_inner().unwrap().authority_segments().unwrap();
            recovery_objects.extend(objects);
            let rejected = root.path().join(format!("old-fails-{index}"));
            assert!(matches!(
                Vault::join_with_recovery_key(
                    &rejected,
                    "pw",
                    "old",
                    &info,
                    &old,
                    &recovery_objects,
                    crate::core::LogicalArtifactLimits::default()
                ),
                Err(Error::InvalidPassword)
            ));
            assert!(!rejected.exists());
            let joined = Vault::join_with_recovery_key(
                root.path().join(format!("new-joins-{index}")),
                "pw",
                "new",
                &info,
                &new,
                &recovery_objects,
                crate::core::LogicalArtifactLimits::default(),
            )
            .unwrap();
            assert_eq!(joined.current_epoch().unwrap(), a.current_epoch().unwrap());
        }
        drop(b);
        assert!(matches!(
            Vault::reset_password_with_recovery_key(root.path().join("b"), &old, "bad"),
            Err(Error::InvalidPassword)
        ));
        let b =
            Vault::reset_password_with_recovery_key(root.path().join("b"), &new, "new").unwrap();
        assert_eq!(b.device_id().unwrap(), b_device);
        let mut fake_info = info;
        fake_info.trust_anchor.genesis_hash = [9; 32];
        assert!(
            Vault::join_with_recovery_key(
                root.path().join("fake"),
                "pw",
                "fake",
                &fake_info,
                &new,
                &a.recovery_join_objects(crate::core::LogicalArtifactLimits::default())
                    .unwrap(),
                crate::core::LogicalArtifactLimits::default()
            )
            .is_err()
        );
    }

    #[test]
    fn bootstrap_rejects_bad_previous_missing_dependency_and_forged_dependency_hash() {
        let root = tempfile::tempdir().unwrap();
        let a = Vault::create(root.path().join("a"), "pw").unwrap();
        let b = enroll(root.path(), "b", &a);
        b.write_file("non-authority", b"x").unwrap();
        exchange(&b, &a);
        a.write_file("chain", b"x").unwrap();
        for case in 0..4 {
            let pending = PendingDevice::new(format!("case-{case}")).unwrap();
            let mut bundle = a.enroll_device(&pending.request().unwrap()).unwrap();
            let inner = a.lock_inner().unwrap();
            // A forged previous hash is visible only beside the predecessor
            // it contradicts, so case 0 edits the segment after genesis.
            let index = if case == 0 {
                bundle
                    .authority_segments
                    .iter()
                    .position(|bytes| {
                        let header = segment::peek_header(bytes).unwrap();
                        header.device == inner.device_id && header.seq == 2
                    })
                    .unwrap()
            } else {
                bundle
                    .authority_segments
                    .iter()
                    .rposition(|bytes| {
                        segment::peek_header(bytes).unwrap().device == inner.device_id
                    })
                    .unwrap()
            };
            let header = segment::peek_header(&bundle.authority_segments[index]).unwrap();
            let mut entry = inner
                .decode_index_segment(
                    &bundle.authority_segments[index],
                    inner.index_keys.get(&header.epoch).unwrap(),
                )
                .unwrap();
            match case {
                0 => entry.prev = Some([99; 32]),
                1 => {
                    entry.causality.listed.push(SegmentRef {
                        device: DeviceId([55; 32]),
                        seq: 1,
                        hash: [55; 32],
                    });
                    entry
                        .causality
                        .listed
                        .sort_by_key(|reference| reference.device);
                }
                2 => entry.causality.listed[0].hash = [77; 32],
                _ => {
                    bundle.authority_segments.retain(|bytes| {
                        let h = segment::peek_header(bytes).unwrap();
                        !(h.device == inner.device_id && h.seq == 2)
                    });
                }
            }
            if case != 3 {
                bundle.authority_segments[index] = segment::encode(
                    &entry,
                    inner.index_keys.get(&header.epoch).unwrap(),
                    inner.device().unwrap(),
                )
                .unwrap();
            }
            drop(inner);
            let path = root.path().join(format!("invalid-{case}"));
            assert!(
                pending
                    .complete(
                        &path,
                        "pw",
                        &bundle,
                        crate::core::LogicalArtifactLimits::default()
                    )
                    .is_err(),
                "invalid bundle case {case} was accepted"
            );
            assert!(!path.exists());
        }
    }

    #[test]
    fn signed_read_write_controls_cannot_manage_devices() -> Result<()> {
        use crate::core::index::{AccessRole, VaultPolicy};

        let root = tempfile::tempdir()?;
        let admin = Vault::create(root.path().join("admin"), "pw")?;
        let pending = PendingDevice::new("writer")?.with_access_role(AccessRole::ReadWrite);
        let bundle = admin.enroll_device(&pending.request()?)?;
        let writer = pending.complete(
            root.path().join("writer"),
            "pw",
            &bundle,
            crate::core::LogicalArtifactLimits::default(),
        )?;
        let target = admin
            .enroll_device(&PendingDevice::new("target")?.request()?)?
            .member
            .device;
        exchange(&admin, &writer);
        let target_device = DeviceKey::generate()?;
        let prior_retention = admin.retention_policy()?;
        let prior_policy = admin.vault_policy()?;
        let prior_epoch = admin.current_epoch()?;
        let member = MemberRecord {
            device: target_device.device_id(),
            added_by: writer.device_id()?,
            kx_pk: target_device.kx_public(),
            name: "unauthorized enrollment".into(),
            ..bundle.member
        };
        let records = vec![
            IndexRecord::Member(member),
            IndexRecord::RetentionPolicy(RetentionPolicy {
                grace_ms: 1,
                ..prior_retention.clone()
            }),
            IndexRecord::VaultPolicy(VaultPolicy {
                recovery_notice_ms: crate::core::DAY_MS,
                ..prior_policy.clone()
            }),
        ];
        writer.lock_inner()?.commit(records)?;
        exchange(&writer, &admin);
        assert!(!admin.is_member(&target_device.device_id())?);
        assert_eq!(admin.retention_policy()?, prior_retention);
        assert_eq!(admin.vault_policy()?, prior_policy);

        for include_revocation in [false, true] {
            let mut inner = writer.lock_inner()?;
            let mut records = inner.new_epoch_records(None, None, None, None)?;
            let IndexRecord::EpochKeys { epoch, wraps, .. } = &mut records[0] else {
                unreachable!()
            };
            let epoch = *epoch;
            wraps.retain(|(device, _)| *device != target);
            if include_revocation {
                records.insert(0, IndexRecord::Revoke { device: target });
            }
            inner.commit(records)?;
            drop(inner);
            exchange(&writer, &admin);
            assert!(admin.is_member(&target)?);
            assert_eq!(admin.current_epoch()?, prior_epoch);
            assert!(!admin.lock_inner()?.membership.epochs.contains_key(&epoch));
        }

        // A correctly authored ordinary rotation by the same writer takes effect.
        let mut inner = writer.lock_inner()?;
        let records = inner.new_epoch_records(None, None, None, None)?;
        inner.commit(records)?;
        drop(inner);
        exchange(&writer, &admin);
        assert_ne!(admin.current_epoch()?, prior_epoch);
        assert_eq!(admin.current_epoch()?, writer.current_epoch()?);

        let new_retention = RetentionPolicy {
            grace_ms: 2,
            ..prior_retention
        };
        admin.set_retention_policy(new_retention.clone())?;
        exchange(&admin, &writer);
        assert_eq!(writer.retention_policy()?, new_retention);

        let inner = admin.lock_inner()?;
        let tx = inner.db.read()?;
        let position = tx.frontier(&inner.device_id)?.unwrap();
        let mut source = crate::core::index::causal_source::CausalSource::read(
            &tx,
            SegmentRef {
                device: inner.device_id,
                seq: position.seq,
                hash: position.hash,
            },
        )?;
        assert!(inner.membership.admin_at_source(&source, 0));
        source.frontier.to_mut().clear();
        assert!(!inner.membership.admin_at_source(&source, 0));
        Ok(())
    }

    #[test]
    fn stale_recovery_proof_and_its_descendant_cannot_revoke_or_self_ratify() {
        let root = tempfile::tempdir().unwrap();
        let (a, old) = Vault::create_with_recovery_key(root.path().join("a"), "pw").unwrap();
        let d = enroll(root.path(), "d", &a);
        let observer = enroll(root.path(), "observer", &a);
        let late = enroll(root.path(), "late", &a);
        exchange(&a, &observer);
        exchange(&a, &late);
        let genesis_epoch = a.lock_inner().unwrap().genesis_key_epoch;
        let zero = a.lock_inner().unwrap().epoch_keys[&genesis_epoch].snapshot();
        // The old key was bound by the setup epoch, not by genesis.
        let (setup, setup_key, setup_ref, setup_frontier) = recovery_setup(&a);
        a.rotate_recovery_key().unwrap();
        exchange(&a, &observer);
        let f = DeviceKey::generate().unwrap();
        let c = DeviceKey::generate().unwrap();
        let mut member = MemberRecord {
            owner_label: "default".into(),
            access_role: crate::core::index::AccessRole::ReadWrite,
            max_format: crate::core::wire::LOCAL_MAX_FORMAT,
            readable_content_schemes: None,
            device: f.device_id(),
            name: "stale".into(),
            kx_pk: f.kx_public(),
            role: Role::Full,
            added_by: f.device_id(),
            sealed_epoch_key_bundle: seal_admission_keys(
                &f.kx_public(),
                &BTreeMap::from([(genesis_epoch, zero.clone()), (setup, setup_key.clone())]),
                &a.vault_id().unwrap(),
                setup,
                f.device_id(),
            )
            .unwrap(),
            enrollment_epoch: setup,
            recovery_proof: vec![],
        };
        member.recovery_proof = crate::core::vault::recovery::signed_enrollment_proof(
            a.vault_id().unwrap(),
            &member,
            &old,
        )
        .unwrap();
        let public = a.lock_inner().unwrap().membership.recovery_pk;
        let verify = a.lock_inner().unwrap().membership.recovery_verify_pk;
        let key = random_key();
        let epoch = KeyEpoch::for_key(&key);
        let aad = member_wrap_aad(&a.vault_id().unwrap(), epoch);
        let descendant = MemberRecord {
            owner_label: "default".into(),
            access_role: crate::core::index::AccessRole::ReadWrite,
            max_format: crate::core::wire::LOCAL_MAX_FORMAT,
            readable_content_schemes: None,
            device: c.device_id(),
            name: "descendant".into(),
            kx_pk: c.kx_public(),
            role: Role::Full,
            added_by: f.device_id(),
            sealed_epoch_key_bundle: seal_admission_keys(
                &c.kx_public(),
                &BTreeMap::from([(epoch, key.clone())]),
                &a.vault_id().unwrap(),
                epoch,
                c.device_id(),
            )
            .unwrap(),
            recovery_proof: vec![],
            enrollment_epoch: epoch,
        };
        let records = vec![
            IndexRecord::Member(member),
            IndexRecord::EpochKeys {
                epoch,
                parents: vec![genesis_epoch],
                recovery_pk: public,
                recovery_verify_pk: verify,
                wraps: vec![(
                    f.device_id(),
                    crate::core::crypto::seal::seal(
                        &f.kx_public(),
                        &*key,
                        crate::core::format::labels::EPOCH_MEMBER_WRAP,
                        &aad,
                    )
                    .unwrap(),
                )],
                recovery_wrap: vec![],
                recovery_rotation: None,
                historical_key_epochs: vec![],
                prev_key_under_new: seal_previous_keys(
                    &key,
                    &BTreeMap::<KeyEpoch, Zeroizing<[u8; 32]>>::new(),
                    &a.vault_id().unwrap(),
                    epoch,
                )
                .unwrap(),
            },
            IndexRecord::Revoke {
                device: d.device_id().unwrap(),
            },
            IndexRecord::Member(descendant),
        ];
        // The stale proof is checked at the setup epoch in its causal past.
        let late_inner = late.lock_inner().unwrap();
        let entry = author_cutoff_before_admission(
            after_setup(
                Segment {
                    causality: crate::core::index::SegmentCausality {
                        base: crate::core::index::SourceBase::Anchor({
                            let guard = a.lock_inner().unwrap();
                            guard.trust_anchor.genesis_hash
                        }),
                        listed: vec![setup_ref],
                        ..Default::default()
                    },
                    format: crate::core::wire::LOCAL_MAX_FORMAT,
                    record_commits: Vec::new(),
                    record_bodies: vec![],
                    vault_id: a.vault_id().unwrap(),
                    device: f.device_id(),
                    seq: 1,
                    prev: None,
                    epoch: genesis_epoch,
                    time_ms: now_ms(),
                    batch: None,
                    records,
                },
                &setup_frontier,
            ),
            &late_inner.db.read().unwrap(),
        );
        drop(late_inner);
        let bytes = segment::encode(&entry, &segment::index_key(&zero), &f).unwrap();
        assert!(matches!(
            observer.import_segment(&bytes).unwrap(),
            ImportOutcome::Rejected(_)
        ));
        let outcome = late.import_segment(&bytes).unwrap();
        assert!(matches!(outcome, ImportOutcome::Imported), "{outcome:?}");
        // A descendant's revocation must also disappear when the old proof is
        // invalidated by a recovery rotation delivered after these segments.
        let key = random_key();
        let descendant_epoch = KeyEpoch::for_key(&key);
        let descendant = author_segment(Segment {
            causality: crate::core::index::SegmentCausality {
                base: crate::core::index::SourceBase::Anchor({
                    let guard = a.lock_inner().unwrap();
                    guard.trust_anchor.genesis_hash
                }),
                listed: vec![SegmentRef {
                    device: f.device_id(),
                    seq: 1,
                    hash: segment::segment_hash(&bytes),
                }],
                ..Default::default()
            },
            format: crate::core::wire::LOCAL_MAX_FORMAT,
            record_commits: Vec::new(),
            record_bodies: vec![],
            vault_id: a.vault_id().unwrap(),
            device: c.device_id(),
            seq: 1,
            prev: None,
            epoch: genesis_epoch,
            time_ms: now_ms(),
            batch: None,
            records: vec![
                IndexRecord::Revoke {
                    device: d.device_id().unwrap(),
                },
                IndexRecord::EpochKeys {
                    epoch: descendant_epoch,
                    parents: vec![genesis_epoch],
                    recovery_pk: Some(old.public_key()),
                    recovery_verify_pk: Some(old.verification_key()),
                    wraps: vec![],
                    recovery_wrap: vec![],
                    recovery_rotation: None,
                    historical_key_epochs: vec![],
                    prev_key_under_new: seal_previous_keys(
                        &key,
                        &BTreeMap::from([(genesis_epoch, zero.clone())]),
                        &a.vault_id().unwrap(),
                        descendant_epoch,
                    )
                    .unwrap(),
                },
            ],
        });
        let child = segment::encode(&descendant, &segment::index_key(&zero), &c).unwrap();
        assert!(matches!(
            late.import_segment(&child).unwrap(),
            ImportOutcome::Rejected(_)
        ));
        assert!(late.is_member(&d.device_id().unwrap()).unwrap());
        exchange(&a, &late);
        assert!(late.is_member(&d.device_id().unwrap()).unwrap());
        assert!(!late.is_member(&c.device_id()).unwrap());
        assert!(!observer.is_member(&f.device_id()).unwrap());
        assert!(!observer.is_member(&c.device_id()).unwrap());
        assert!(observer.is_member(&d.device_id().unwrap()).unwrap());
        let joined = enroll(root.path(), "replay-stale", &observer);
        exchange(&observer, &joined);
        assert!(joined.is_member(&d.device_id().unwrap()).unwrap());
        assert!(!joined.is_member(&f.device_id()).unwrap());
        drop(observer);
        let observer = Vault::open(root.path().join("observer"), "pw").unwrap();
        assert!(observer.is_member(&d.device_id().unwrap()).unwrap());
    }

    #[test]
    fn revoke_cutoff_cannot_erase_the_revokers_own_admission() {
        let root = tempfile::tempdir().unwrap();
        let a = Vault::create(root.path().join("a"), "pw").unwrap();
        let b = enroll(root.path(), "b", &a);
        b.write_file("valid", b"kept").unwrap();
        exchange(&b, &a);
        let inner = b.lock_inner().unwrap();
        let tx = inner.db.read().unwrap();
        let own = tx.frontier(&inner.device_id).unwrap().unwrap();
        let genesis_epoch = inner.genesis_key_epoch;
        let master = inner.epoch_keys[&genesis_epoch].snapshot();
        let key = random_key();
        let epoch = KeyEpoch::for_key(&key);
        let entry = author_cutoff_before_admission(
            Segment {
                causality: crate::core::index::SegmentCausality {
                    base: crate::core::index::SourceBase::Anchor(inner.trust_anchor.genesis_hash),
                    listed: vec![SegmentRef {
                        device: a.device_id().unwrap(),
                        seq: 1,
                        hash: inner.trust_anchor.genesis_hash,
                    }],
                    ..Default::default()
                },
                format: crate::core::wire::LOCAL_MAX_FORMAT,
                record_commits: Vec::new(),
                record_bodies: vec![],
                vault_id: inner.vault_id,
                device: inner.device_id,
                seq: own.seq + 1,
                prev: Some(own.hash),
                epoch: genesis_epoch,
                time_ms: now_ms(),
                batch: None,
                records: vec![
                    IndexRecord::Revoke {
                        device: a.device_id().unwrap(),
                    },
                    IndexRecord::EpochKeys {
                        epoch,
                        parents: vec![genesis_epoch],
                        recovery_pk: None,
                        recovery_verify_pk: None,
                        wraps: vec![],
                        recovery_wrap: vec![],
                        recovery_rotation: None,
                        historical_key_epochs: vec![],
                        prev_key_under_new: seal_previous_keys(
                            &key,
                            &BTreeMap::from([(genesis_epoch, master.clone())]),
                            &inner.vault_id,
                            epoch,
                        )
                        .unwrap(),
                    },
                ],
            },
            &inner.db.read().unwrap(),
        );
        let bytes = segment::encode(
            &entry,
            &segment::index_key(&master),
            inner.device().unwrap(),
        )
        .unwrap();
        drop(tx);
        drop(inner);
        a.import_segment(&bytes).unwrap();
        assert!(a.is_member(&a.device_id().unwrap()).unwrap());
        assert!(a.is_member(&b.device_id().unwrap()).unwrap());
        assert_eq!(a.head("valid").unwrap().size, 4);
    }

    #[test]
    fn member_updates_survive_reopen_and_replay_but_require_the_owner_and_cutoff() {
        let root = tempfile::tempdir().unwrap();
        let a = Vault::create(root.path().join("a"), "pw").unwrap();
        let b = enroll(root.path(), "b", &a);
        let early = enroll(root.path(), "early", &a);
        let late = enroll(root.path(), "late", &a);
        b.set_role(Role::Partial).unwrap();
        let b_id = b.device_id().unwrap();
        b.lock_inner()
            .unwrap()
            .commit(vec![IndexRecord::MemberUpdate {
                max_format: None,
                name: Some("accepted name".into()),
                role: None,
                readable_content_schemes: None,
            }])
            .unwrap();
        drop(b);
        let b = Vault::open(root.path().join("b"), "pw").unwrap();
        assert_eq!(b.role().unwrap(), Role::Partial);
        assert_eq!(
            b.list_devices()
                .unwrap()
                .into_iter()
                .find(|d| d.is_self)
                .unwrap()
                .name,
            "accepted name"
        );
        exchange(&b, &a);
        exchange(&a, &early);
        exchange(&a, &late);
        a.revoke_device(b_id).unwrap();
        // B has not received the cutoff and signs an authentic later update.
        b.set_role(Role::Full).unwrap();
        b.lock_inner()
            .unwrap()
            .commit(vec![IndexRecord::MemberUpdate {
                max_format: None,
                name: Some("post-cut name".into()),
                role: None,
                readable_content_schemes: None,
            }])
            .unwrap();
        exchange(&a, &early);
        exchange(&b, &early);
        exchange(&b, &late);
        assert_eq!(
            late.list_devices()
                .unwrap()
                .into_iter()
                .find(|d| d.device == b_id)
                .unwrap()
                .role,
            Role::Full
        );
        exchange(&a, &late);
        // Even an active device cannot publish another member's name or role.
        early
            .lock_inner()
            .unwrap()
            .commit(vec![IndexRecord::MemberUpdate {
                max_format: None,
                name: Some("wrong signer".into()),
                role: Some(Role::Full),
                readable_content_schemes: None,
            }])
            .unwrap();
        exchange(&early, &late);
        let assert_historical = |vault: &Vault| {
            let device = vault
                .list_devices()
                .unwrap()
                .into_iter()
                .find(|d| d.device == b_id)
                .unwrap();
            assert_eq!(device.role, Role::Partial);
            assert_eq!(device.name, "accepted name");
            assert!(device.revoked);
        };
        assert_historical(&early);
        assert_historical(&late);
        let fresh = enroll(root.path(), "role-replay", &late);
        exchange(&late, &fresh);
        assert_historical(&fresh);
        drop(late);
        assert_historical(&Vault::open(root.path().join("late"), "pw").unwrap());
    }

    #[test]
    fn revoke_cutoff_cannot_erase_an_ancestors_recovery_ratification() {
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
        exchange(&r, &a);
        exchange(&a, &r);
        let c = enroll(root.path(), "c", &r);
        exchange(&r, &c);
        c.write_file("valid", b"retained").unwrap();
        exchange(&c, &a);
        let r_position = c
            .local_frontier()
            .unwrap()
            .into_iter()
            .find(|reference| reference.device == r.device_id().unwrap())
            .unwrap();
        let inner = c.lock_inner().unwrap();
        let own = inner
            .db
            .read()
            .unwrap()
            .frontier(&inner.device_id)
            .unwrap()
            .unwrap();
        let key = random_key();
        let epoch = KeyEpoch::for_key(&key);
        let forged = author_cutoff_before_admission(
            Segment {
                causality: crate::core::index::SegmentCausality {
                    base: crate::core::index::SourceBase::Anchor(inner.trust_anchor.genesis_hash),
                    listed: {
                        let mut listed = vec![
                            SegmentRef {
                                device: a.device_id().unwrap(),
                                seq: 1,
                                hash: inner.trust_anchor.genesis_hash,
                            },
                            r_position,
                        ];
                        listed.sort_by_key(|point| point.device);
                        listed
                    },
                    ..Default::default()
                },
                format: crate::core::wire::LOCAL_MAX_FORMAT,
                record_commits: Vec::new(),
                record_bodies: vec![],
                vault_id: inner.vault_id,
                device: inner.device_id,
                seq: own.seq + 1,
                prev: Some(own.hash),
                epoch: inner.genesis_key_epoch,
                time_ms: now_ms(),
                batch: None,
                records: vec![
                    IndexRecord::Revoke {
                        device: a.device_id().unwrap(),
                    },
                    IndexRecord::EpochKeys {
                        epoch,
                        parents: vec![inner.genesis_key_epoch],
                        recovery_pk: Some(recovery.public_key()),
                        recovery_verify_pk: Some(recovery.verification_key()),
                        wraps: vec![],
                        recovery_wrap: vec![],
                        recovery_rotation: None,
                        historical_key_epochs: vec![],
                        prev_key_under_new: seal_previous_keys(
                            &key,
                            &BTreeMap::from([(
                                inner.genesis_key_epoch,
                                inner.epoch_keys[&inner.genesis_key_epoch].snapshot(),
                            )]),
                            &inner.vault_id,
                            epoch,
                        )
                        .unwrap(),
                    },
                ],
            },
            &inner.db.read().unwrap(),
        );
        let bytes = segment::encode(
            &forged,
            inner.index_keys.get(&inner.genesis_key_epoch).unwrap(),
            inner.device().unwrap(),
        )
        .unwrap();
        drop(inner);
        a.import_segment(&bytes).unwrap();
        assert!(a.is_member(&a.device_id().unwrap()).unwrap());
        assert!(
            a.lock_inner()
                .unwrap()
                .membership
                .can_manage_devices(&r.device_id().unwrap())
        );
        assert_eq!(a.head("valid").unwrap().size, 8);
    }

    /// R joined with the recovery key and A ratified it. Then, each unseen by
    /// the others, R revokes G, G revokes H and H rotates the recovery key.
    /// With R admitted, G's revocation is void, H's rotation holds and R's
    /// proof is stale; without R, G's revocation holds and the rotation is void.
    fn looping_branches(
        root: &std::path::Path,
    ) -> Result<(Vault, Vault, Vault, Vault, Vault, RecoveryKey, Vec<Vault>)> {
        let (a, old_key) = Vault::create_with_recovery_key(root.join("a"), "pw")?;
        let g = enroll(root, "g", &a);
        let h = enroll(root, "h", &a);
        let observers = vec![enroll(root, "o1", &a), enroll(root, "o2", &a)];
        exchange(&a, &g);
        let limits = crate::core::LogicalArtifactLimits::default();
        let u = Vault::join_with_recovery_key(
            root.join("u"),
            "pw",
            "unratified",
            &a.init_info()?,
            &old_key,
            &a.recovery_join_objects(limits)?,
            limits,
        )?;
        // Recovery introductions use the wall clock; give U a strictly
        // earlier canonical timestamp without adding a causal dependency.
        std::thread::sleep(std::time::Duration::from_millis(10));
        let r = Vault::join_with_recovery_key(
            root.join("r"),
            "pw",
            "r",
            &a.init_info()?,
            &old_key,
            &a.recovery_join_objects(limits)?,
            limits,
        )?;
        exchange(&r, &a);
        a.ratify_recovery_devices()?;
        exchange(&a, &r);
        for observer in &observers {
            deliver(&a, observer)?;
        }
        let clock = Arc::new(TestClock(AtomicU64::new(now_ms())));
        for vault in [&r, &g, &h] {
            vault.set_clock(clock.clone())?;
        }

        r.revoke_device(g.device_id()?)?;
        clock.0.fetch_add(10, Ordering::SeqCst);
        g.revoke_device(h.device_id()?)?;
        clock.0.fetch_add(10, Ordering::SeqCst);
        h.rotate_recovery_key()?;
        Ok((a, g, h, r, u, old_key, observers))
    }

    /// Delivers every original one way and takes no action on the receiver.
    fn deliver(from: &Vault, to: &Vault) -> Result<()> {
        let mut pending: Vec<_> = from
            .export_segments_since(&[])?
            .into_iter()
            .map(|(_, bytes)| bytes)
            .collect();
        for _ in 0..20 {
            let before = pending.len();
            let mut deferred = Vec::new();
            for bytes in pending {
                if matches!(to.import_segment(&bytes)?, ImportOutcome::Deferred { .. }) {
                    deferred.push(bytes);
                }
            }
            pending = deferred;
            if pending.is_empty() || pending.len() == before {
                break;
            }
        }
        Ok(())
    }

    #[test]
    fn looping_revocations_and_recovery_rotation_void_the_recovery_admission() -> Result<()> {
        let root = tempfile::tempdir()?;
        let (a, g, h, r, _u, old_key, _observers) = looping_branches(root.path())?;

        // The branches carry authenticated originals. Merge the verified inputs
        // before any store or checkpoint can choose which originals to retain.
        let mut merged = BTreeMap::new();
        for vault in [&r, &g, &h] {
            for event in vault.lock_inner()?.authority_events()? {
                merged.insert((event.device, event.seq, event.ordinal), event);
            }
        }
        let anchor = a.init_info()?.trust_anchor;
        let merged = merged.into_values().collect::<Vec<_>>();
        let view = MembershipView::rebuild(&anchor, &merged)?;
        // The looping recovery admission is void, so its revocation has no
        // effect, G's revocation holds and H's rotation lies above its cutoff.
        let (r_id, g_id, h_id) = (r.device_id()?, g.device_id()?, h.device_id()?);
        assert!(!view.is_member(&r_id));
        assert!(view.is_member(&g_id) && view.accepted_through(&g_id).is_none());
        assert!(view.is_member(&h_id) && view.accepted_through(&h_id).is_some());
        assert_eq!(view.recovery_verify_pk, Some(old_key.verification_key()));
        // Without H's rotation nothing loops and the ordinary answer stands.
        let rotation_seq = merged
            .iter()
            .filter(|event| {
                event.device == h_id
                    && matches!(
                        event.record,
                        IndexRecord::EpochKeys {
                            recovery_rotation: Some(_),
                            ..
                        }
                    )
            })
            .map(|event| event.seq)
            .min()
            .ok_or(Error::Aborted)?;
        let without_rotation = merged
            .iter()
            .filter(|event| event.device != h_id || event.seq < rotation_seq)
            .cloned()
            .collect::<Vec<_>>();
        let plain = MembershipView::rebuild(&anchor, &without_rotation)?;
        assert!(plain.is_member(&r_id));
        assert!(plain.accepted_through(&g_id).is_some());
        assert!(plain.accepted_through(&h_id).is_none());
        if let Some(path) = std::env::var_os("CIPHERFS_STORE_AUTHORITY_FIXTURE_PATH") {
            let fixture = std::path::PathBuf::from(path).join("authority-cycle");
            std::fs::create_dir_all(&fixture)?;
            let init = serde_json::json!({
                "format": "cipherfs-init-info",
                "version": 1,
                "trust_anchor": anchor,
                "stores": [],
            });
            std::fs::write(fixture.join("init-info.json"), init.to_string())?;
            let expected = serde_json::json!({
                "r": hex::encode(r_id.0),
                "g": hex::encode(g_id.0),
                "h": hex::encode(h_id.0),
                "h_cutoff": view.accepted_through(&h_id),
                "recovery_verifier": hex::encode(old_key.verification_key()),
            });
            std::fs::write(fixture.join("expected.json"), expected.to_string())?;
            for (branch, vault) in [("r", &r), ("g", &g), ("h", &h)] {
                let inner = vault.lock_inner()?;
                let path = fixture.join(branch);
                std::fs::create_dir_all(&path)?;
                for (index, original) in inner.authority_segments()?.into_iter().enumerate() {
                    let header = segment::peek_header(&original)?;
                    std::fs::write(path.join(format!("{index}.cfs")), original)?;
                    // Synthetic fixture keys allow the independent reader to
                    // authenticate the same three original branches.
                    let key = inner.index_keys[&header.epoch].snapshot();
                    std::fs::write(path.join(format!("{index}.index-key")), &*key)?;
                }
            }
            // Only change delivery order. Records within one signed source stay together.
            let mut probes = Vec::new();
            let probe_dir = fixture.join("versions");
            std::fs::create_dir_all(&probe_dir)?;
            for (name, vault) in [("r", &r), ("g", &g)] {
                vault.write_file(name, name.as_bytes())?;
                vault.flush_pending_records()?;
                let id = vault.current_path_version(name)?;
                let mut bytes = Vec::new();
                vault.read_version_to_writer(&id, &mut bytes)?;
                assert_eq!(bytes, name.as_bytes());
                let stored = {
                    let inner = vault.lock_inner()?;
                    let tx = inner.db.read()?;
                    tx.version(&id)?.ok_or(Error::Aborted)?
                };
                let (_, wire) = vault
                    .segment(&stored.device, stored.seq)?
                    .ok_or(Error::Aborted)?;
                let epoch = segment::peek_header(&wire)?.epoch;
                let key = vault.lock_inner()?.index_keys[&epoch].snapshot();
                std::fs::write(probe_dir.join(format!("{name}.wire")), wire)?;
                std::fs::write(probe_dir.join(format!("{name}.index-key")), &*key)?;
                probes.push((vault, stored));
            }
            let mut cases = serde_json::Map::new();
            for (name, events, baseline) in [
                ("ordinary", &without_rotation, &plain),
                ("cycle", &merged, &view),
            ] {
                let mut groups = BTreeMap::new();
                for event in events {
                    groups
                        .entry((event.device, event.seq))
                        .or_insert_with(Vec::new)
                        .push(event.clone());
                }
                let mut sources: Vec<_> = groups.into_values().collect();
                assert!(sources.len() > 2);
                let mut expected = None;
                for round in 0..10 {
                    if round == 1 {
                        sources.reverse();
                    } else if round > 1 {
                        let count = sources.len();
                        for i in 0..count {
                            sources.swap(i, (i * 7 + round) % count);
                        }
                    }
                    let shuffled = sources.iter().flatten().cloned().collect::<Vec<_>>();
                    let replay = MembershipView::rebuild(&anchor, &shuffled)?;
                    assert_eq!(&replay, baseline, "{name} order {round}");
                    let mut members = BTreeMap::new();
                    for member in replay.members() {
                        let id = member.device;
                        members.insert(
                            hex::encode(id.0),
                            (replay.accepted_through(&id), replay.can_manage_devices(&id)),
                        );
                    }
                    let mut readable = Vec::new();
                    for (vault, stored) in &probes {
                        let inner = vault.lock_inner()?;
                        let tx = inner.db.write()?;
                        if crate::core::index::apply::checkpoint_version_selected(
                            &tx, stored, &replay,
                        )? {
                            readable.push(hex::encode(stored.record.id.0));
                        }
                    }
                    readable.sort();
                    assert_eq!(readable.len(), 1);
                    let snapshot = serde_json::json!({
                        "members": members,
                        "epoch": replay.current_epoch().map(|epoch| hex::encode(epoch.0)),
                        "readable": readable,
                    });
                    assert_eq!(expected.get_or_insert_with(|| snapshot.clone()), &snapshot);
                }
                cases.insert(name.to_owned(), expected.ok_or(Error::Aborted)?);
            }
            cases.insert("rotation_seq".to_owned(), rotation_seq.into());
            std::fs::write(
                fixture.join("orders.json"),
                serde_json::Value::Object(cases).to_string(),
            )?;
        }
        Ok(())
    }

    #[test]
    fn unratified_recovery_before_loop_remains_admitted() -> Result<()> {
        let root = tempfile::tempdir()?;
        let (a, g, h, r, u, old_key, _observers) = looping_branches(root.path())?;
        let mut merged = BTreeMap::new();
        for vault in [&u, &r, &g, &h] {
            for event in vault.lock_inner()?.authority_events()? {
                merged.insert((event.device, event.seq, event.ordinal), event);
            }
        }
        let merged = merged.into_values().collect::<Vec<_>>();
        let (u_id, r_id, g_id, h_id) = (
            u.device_id()?,
            r.device_id()?,
            g.device_id()?,
            h.device_id()?,
        );
        let intro_time = |device| {
            merged
                .iter()
                .find(|event| {
                    event.device == device && matches!(event.record, IndexRecord::Member(_))
                })
                .map(|event| event.time_ms)
        };
        assert!(intro_time(u_id) < intro_time(r_id));
        let anchor = a.init_info()?.trust_anchor;
        let view = MembershipView::rebuild(&anchor, &merged)?;
        assert!(view.is_member(&u_id));
        assert!(!view.can_manage_devices(&u_id));
        assert!(!view.is_member(&r_id));
        assert!(view.is_member(&g_id) && view.accepted_through(&g_id).is_none());
        assert!(view.is_member(&h_id) && view.accepted_through(&h_id).is_some());
        assert_eq!(view.recovery_verify_pk, Some(old_key.verification_key()));
        if let Some(path) = std::env::var_os("CIPHERFS_STORE_AUTHORITY_FIXTURE_PATH") {
            let fixture = std::path::PathBuf::from(path).join("unapproved-before-cycle");
            std::fs::create_dir_all(&fixture)?;
            std::fs::write(
                fixture.join("init-info.json"),
                serde_json::json!({
                    "format": "cipherfs-init-info",
                    "version": 1,
                    "trust_anchor": anchor,
                    "stores": [],
                })
                .to_string(),
            )?;
            std::fs::write(
                fixture.join("expected.json"),
                serde_json::json!({
                    "u": hex::encode(u_id.0),
                    "r": hex::encode(r_id.0),
                    "g": hex::encode(g_id.0),
                    "h": hex::encode(h_id.0),
                    "h_cutoff": view.accepted_through(&h_id),
                    "recovery_verifier": hex::encode(old_key.verification_key()),
                })
                .to_string(),
            )?;
            for (branch, vault) in [("u", &u), ("r", &r), ("g", &g), ("h", &h)] {
                let inner = vault.lock_inner()?;
                let path = fixture.join(branch);
                std::fs::create_dir_all(&path)?;
                for (index, original) in inner.authority_segments()?.into_iter().enumerate() {
                    let header = segment::peek_header(&original)?;
                    std::fs::write(path.join(format!("{index}.cfs")), original)?;
                    let key = inner.index_keys[&header.epoch].snapshot();
                    std::fs::write(path.join(format!("{index}.index-key")), &*key)?;
                }
            }
        }
        Ok(())
    }

    /// Q pairs Z while S revokes Q below that admission, P revokes S below that
    /// revocation and Z revokes P below P's revocation. No branch has imported
    /// another, and no recovery admission takes part. `order` is the wall-clock
    /// order of the revocations: 0 is Z's, 1 is P's and 2 is S's.
    fn paired_loop_branches(
        root: &std::path::Path,
        order: [usize; 3],
    ) -> Result<(Vault, Vault, Vault, Vault, Vault, Vec<Vault>)> {
        let (a, _key) = Vault::create_with_recovery_key(root.join("a"), "pw")?;
        let p = enroll(root, "p", &a);
        let s = enroll(root, "s", &a);
        let q = enroll(root, "q", &a);
        let observers = vec![enroll(root, "o1", &a), enroll(root, "o2", &a)];
        exchange(&a, &p);
        exchange(&a, &s);
        let z = enroll(root, "z", &q);
        let clock = Arc::new(TestClock(AtomicU64::new(now_ms())));
        for vault in [&z, &p, &s] {
            vault.set_clock(clock.clone())?;
        }
        for step in order {
            match step {
                0 => {
                    z.revoke_device(p.device_id()?)?;
                }
                1 => {
                    p.revoke_device(s.device_id()?)?;
                }
                _ => {
                    s.revoke_device(q.device_id()?)?;
                }
            }
            clock.0.fetch_add(10, Ordering::SeqCst);
        }
        Ok((a, p, s, q, z, observers))
    }

    #[test]
    fn looping_revocations_void_the_paired_admission_they_cut() -> Result<()> {
        // Z's revocation voids P's, which lets S's stand and cut Z's admission;
        // without Z, P's revocation holds, S's is void and Z returns. The loop
        // forms only when the revocations take this canonical order.
        let outcomes = [
            ([0, 1, 2], false, false, true, false),
            ([0, 2, 1], false, false, false, true),
            ([1, 0, 2], true, false, true, false),
            ([1, 2, 0], true, false, true, false),
            ([2, 0, 1], false, false, false, true),
            ([2, 1, 0], false, false, false, true),
        ];
        for (order, z_member, p_cut, s_cut, q_cut) in outcomes {
            let root = tempfile::tempdir()?;
            let (a, p, s, q, z, _observers) = paired_loop_branches(root.path(), order)?;
            let mut merged = BTreeMap::new();
            for vault in [&z, &p, &s, &q] {
                for event in vault.lock_inner()?.authority_events()? {
                    merged.insert((event.device, event.seq, event.ordinal), event);
                }
            }
            let anchor = a.init_info()?.trust_anchor;
            let merged = merged.into_values().collect::<Vec<_>>();
            let view = MembershipView::rebuild(&anchor, &merged)
                .map_err(|error| Error::Other(format!("{order:?}: {error}")))?;
            let (p_id, s_id, q_id, z_id) = (
                p.device_id()?,
                s.device_id()?,
                q.device_id()?,
                z.device_id()?,
            );
            assert_eq!(view.is_member(&z_id), z_member, "{order:?}: Z");
            for (name, device, cut) in [("P", p_id, p_cut), ("S", s_id, s_cut), ("Q", q_id, q_cut)]
            {
                assert!(view.is_member(&device), "{order:?}: {name} admitted");
                assert_eq!(
                    view.accepted_through(&device).is_some(),
                    cut,
                    "{order:?}: {name} cutoff"
                );
            }
            if order != [0, 1, 2] {
                continue;
            }
            // The looping admission is void: Z's revocation has no effect, P's
            // holds and S's lies above its cutoff, so Q keeps its position.
            let expected = serde_json::json!({
                "z": hex::encode(z_id.0),
                "p": hex::encode(p_id.0),
                "s": hex::encode(s_id.0),
                "q": hex::encode(q_id.0),
                "s_cutoff": view.accepted_through(&s_id),
            });
            write_branch_fixture(
                "paired-cycle",
                &anchor,
                &expected,
                [("z", &z), ("p", &p), ("s", &s), ("q", &q)],
            )?;
        }
        Ok(())
    }

    /// Writes signed branches and their index keys for the independent reader
    /// when `CIPHERFS_STORE_AUTHORITY_FIXTURE_PATH` is set.
    fn write_branch_fixture<const N: usize>(
        name: &str,
        anchor: &TrustAnchor,
        expected: &serde_json::Value,
        branches: [(&str, &Vault); N],
    ) -> Result<()> {
        let Some(path) = std::env::var_os("CIPHERFS_STORE_AUTHORITY_FIXTURE_PATH") else {
            return Ok(());
        };
        let fixture = std::path::PathBuf::from(path).join(name);
        std::fs::create_dir_all(&fixture)?;
        let init = serde_json::json!({
            "format": "cipherfs-init-info",
            "version": 1,
            "trust_anchor": anchor,
            "stores": [],
        });
        std::fs::write(fixture.join("init-info.json"), init.to_string())?;
        std::fs::write(fixture.join("expected.json"), expected.to_string())?;
        for (branch, vault) in branches {
            let inner = vault.lock_inner()?;
            let path = fixture.join(branch);
            std::fs::create_dir_all(&path)?;
            for (index, original) in inner.authority_segments()?.into_iter().enumerate() {
                let header = segment::peek_header(&original)?;
                std::fs::write(path.join(format!("{index}.cfs")), original)?;
                let key = inner.index_keys[&header.epoch].snapshot();
                std::fs::write(path.join(format!("{index}.index-key")), &*key)?;
            }
        }
        Ok(())
    }

    #[test]
    fn revocation_and_epoch_opening_share_one_original_above_segment_target() -> Result<()> {
        let root = tempfile::tempdir()?;
        let (vault, _) = Vault::create_with_recovery_key(root.path().join("a"), "pw")?;
        let target = enroll(root.path(), "target", &vault).device_id()?;
        vault
            .lock_inner()?
            .write_options
            .publisher
            .segment_target_bytes = 1024;

        let opened = vault.revoke_device(target)?;
        let anchor = vault.init_info()?.trust_anchor;
        let events = vault.lock_inner()?.authority_events()?;
        let view = MembershipView::rebuild(&anchor, &events)?;
        assert_eq!(view.accepted_through(&target), Some(0));
        assert_ne!(opened, vault.lock_inner()?.genesis_key_epoch);
        write_branch_fixture(
            "revocation-above-segment-target",
            &anchor,
            &serde_json::json!({"target": hex::encode(target.0)}),
            [("writer", &vault)],
        )
    }

    #[test]
    fn recovery_rotation_and_epoch_opening_share_one_original_above_segment_target() -> Result<()> {
        let root = tempfile::tempdir()?;
        let (vault, _) = Vault::create_with_recovery_key(root.path().join("a"), "pw")?;
        vault
            .lock_inner()?
            .write_options
            .publisher
            .segment_target_bytes = 1024;

        let recovery = vault.rotate_recovery_key()?;
        let anchor = vault.init_info()?.trust_anchor;
        let events = vault.lock_inner()?.authority_events()?;
        let view = MembershipView::rebuild(&anchor, &events)?;
        assert_eq!(view.recovery_verify_pk, Some(recovery.verification_key()));
        Ok(())
    }

    /// Q ratifies the recovery-joined Z. Then, each unseen by the others, Z
    /// revokes P, P revokes S, and S revokes Q below that ratification. Every
    /// admission stands in every state: only Z's management authority depends
    /// on the loop, so its states differ in their cutoffs alone.
    #[test]
    fn looping_ratification_with_unchanged_members_voids_the_latest_device() -> Result<()> {
        let root = tempfile::tempdir()?;
        let root = root.path();
        let (a, key) = Vault::create_with_recovery_key(root.join("a"), "pw")?;
        let p = enroll(root, "p", &a);
        let s = enroll(root, "s", &a);
        let q = enroll(root, "q", &a);
        exchange(&a, &p);
        exchange(&a, &s);
        let limits = crate::core::LogicalArtifactLimits::default();
        let z = Vault::join_with_recovery_key(
            root.join("z"),
            "pw",
            "z",
            &a.init_info()?,
            &key,
            &a.recovery_join_objects(limits)?,
            limits,
        )?;
        // Q imports Z and ratifies it; Z then holds that ratification.
        exchange(&z, &q);
        exchange(&q, &z);
        let (p_id, s_id, q_id, z_id) = (
            p.device_id()?,
            s.device_id()?,
            q.device_id()?,
            z.device_id()?,
        );
        let clock = Arc::new(TestClock(AtomicU64::new(now_ms())));
        for vault in [&z, &p, &s] {
            vault.set_clock(clock.clone())?;
        }
        z.revoke_device(p_id)?;
        clock.0.fetch_add(10, Ordering::SeqCst);
        p.revoke_device(s_id)?;
        clock.0.fetch_add(10, Ordering::SeqCst);
        s.revoke_device(q_id)?;
        let mut merged = BTreeMap::new();
        for vault in [&z, &p, &s, &q] {
            for event in vault.lock_inner()?.authority_events()? {
                merged.insert((event.device, event.seq, event.ordinal), event);
            }
        }
        let anchor = a.init_info()?.trust_anchor;
        let merged = merged.into_values().collect::<Vec<_>>();
        let view = MembershipView::rebuild(&anchor, &merged)?;
        // With Q's ratification Z's revocation wins and S's cuts Q below that
        // ratification; without it P's wins and S's has no effect. No state
        // changes an admission, so the latest added device, Z, is void.
        assert!(!view.is_member(&z_id), "Z admitted");
        for (name, device, cut) in [("P", p_id, false), ("S", s_id, true), ("Q", q_id, false)] {
            assert!(view.is_member(&device), "{name} admitted");
            assert_eq!(
                view.accepted_through(&device).is_some(),
                cut,
                "{name} cutoff"
            );
        }
        let expected = serde_json::json!({
            "z": hex::encode(z_id.0),
            "p": hex::encode(p_id.0),
            "s": hex::encode(s_id.0),
            "q": hex::encode(q_id.0),
            "s_cutoff": view.accepted_through(&s_id),
        });
        write_branch_fixture(
            "ratified-cycle",
            &anchor,
            &expected,
            [("z", &z), ("p", &p), ("s", &s), ("q", &q)],
        )
    }

    #[test]
    fn looping_paired_branches_converge_on_every_arrival_order() -> Result<()> {
        // P is the device that Z's void revocation names. It keeps working
        // whether it sees that revocation after or before the branch that
        // voids it.
        for revoked_first in [false, true] {
            paired_branches_converge(revoked_first)
                .map_err(|error| Error::Other(format!("revoked first {revoked_first}: {error}")))?;
        }
        Ok(())
    }

    fn paired_branches_converge(revoked_first: bool) -> Result<()> {
        let root = tempfile::tempdir()?;
        let (a, p, s, q, z, observers) = paired_loop_branches(root.path(), [0, 1, 2])?;
        let (p_id, s_id, q_id, z_id) = (
            p.device_id()?,
            s.device_id()?,
            q.device_id()?,
            z.device_id()?,
        );
        let step = |label: &str, result: Result<()>| {
            result.map_err(|error| Error::Other(format!("{label}: {error}")))
        };
        // Z's segment depends on Q's admission of Z, which only Q's branch
        // carries, so every receiver also gets Q's branch.
        let orders: [(&str, &Vault, [(&str, &Vault); 4]); 3] = [
            (
                "o1",
                &observers[0],
                [("q", &q), ("z", &z), ("p", &p), ("s", &s)],
            ),
            (
                "o2",
                &observers[1],
                [("s", &s), ("p", &p), ("z", &z), ("q", &q)],
            ),
            ("a", &a, [("p", &p), ("s", &s), ("q", &q), ("z", &z)]),
        ];
        for (name, receiver, order) in &orders {
            if *name == "o1" {
                // Before P's and S's branches arrive, Z is admitted and its
                // revocation of P stands.
                for (branch, source) in &order[..2] {
                    step(
                        &format!("{name} receives {branch} first"),
                        deliver(source, receiver),
                    )?;
                }
                assert!(receiver.is_member(&z_id)?, "{name}: Z without the loop");
                assert!(!receiver.is_member(&p_id)?, "{name}: P without the loop");
            }
            for round in 0..2 {
                for (branch, source) in order {
                    step(
                        &format!("{name} receives {branch}, round {round}"),
                        deliver(source, receiver),
                    )?;
                }
            }
            assert!(!receiver.is_member(&z_id)?, "{name}: Z admitted");
            assert!(receiver.is_member(&p_id)?, "{name}: P revoked");
            assert!(!receiver.is_member(&s_id)?, "{name}: S kept");
            assert!(receiver.is_member(&q_id)?, "{name}: Q revoked");
        }
        // The surviving manager reaches the same view and keeps working.
        if revoked_first {
            // Without S's branch nothing loops: Z's revocation stands and cuts P.
            step("p receives q before s", deliver(&q, &p))?;
            step("p receives z before s", deliver(&z, &p))?;
            assert!(p.is_member(&z_id)?, "p: Z without S");
            assert!(!p.is_member(&p_id)?, "p: Z's revocation without S");
        }
        for round in 0..2 {
            step(&format!("p receives s, round {round}"), deliver(&s, &p))?;
            step(&format!("p receives q, round {round}"), deliver(&q, &p))?;
            step(&format!("p receives z, round {round}"), deliver(&z, &p))?;
        }
        assert!(p.is_member(&p_id)?, "p: still revoked");
        assert!(!p.is_member(&z_id)?, "p: Z admitted");
        assert!(!p.is_member(&s_id)?, "p: S kept");
        step(
            "p writes after the loop",
            p.write_file("after", b"written after the loop was resolved")
                .map(|_| ()),
        )?;
        step("a receives p after the loop", deliver(&p, &a))?;
        let head = a
            .head("after")
            .map_err(|error| Error::Other(format!("a reads the head written by p: {error}")))?;
        assert_eq!(head.size, 35);
        Ok(())
    }

    #[test]
    fn looping_authority_branches_converge_on_every_arrival_order() -> Result<()> {
        // G is the device that R's void revocation names. It keeps working
        // whether it sees that revocation after or before the branch that
        // voids it.
        for revoked_first in [false, true] {
            authority_branches_converge(revoked_first)
                .map_err(|error| Error::Other(format!("revoked first {revoked_first}: {error}")))?;
        }
        Ok(())
    }

    fn authority_branches_converge(revoked_first: bool) -> Result<()> {
        let root = tempfile::tempdir()?;
        let (a, g, h, r, _u, _old_key, observers) = looping_branches(root.path())?;
        let (r_id, g_id, h_id) = (r.device_id()?, g.device_id()?, h.device_id()?);
        let step = |label: &str, result: Result<()>| {
            result.map_err(|error| Error::Other(format!("{label}: {error}")))
        };
        let orders: [(&str, &Vault, [(&str, &Vault); 3]); 3] = [
            ("o1", &observers[0], [("r", &r), ("g", &g), ("h", &h)]),
            ("o2", &observers[1], [("h", &h), ("g", &g), ("r", &r)]),
            ("a", &a, [("g", &g), ("h", &h), ("r", &r)]),
        ];
        for (name, receiver, order) in &orders {
            // A branch delivered early can wait for one delivered later, so
            // every branch is offered twice.
            for round in 0..2 {
                for (branch, source) in order {
                    step(
                        &format!("{name} receives {branch}, round {round}"),
                        deliver(source, receiver),
                    )?;
                }
            }
            assert!(!receiver.is_member(&r_id)?, "{name}: R admitted");
            assert!(receiver.is_member(&g_id)?, "{name}: G revoked");
            assert!(!receiver.is_member(&h_id)?, "{name}: H kept");
        }
        // The surviving manager reaches the same view and keeps working.
        if revoked_first {
            // Without H's branch nothing loops: R's revocation stands and cuts G.
            step("g receives r before h", deliver(&r, &g))?;
            assert!(!g.is_member(&g_id)?, "g: R's revocation without H");
        }
        for round in 0..2 {
            step(&format!("g receives h, round {round}"), deliver(&h, &g))?;
            step(&format!("g receives r, round {round}"), deliver(&r, &g))?;
        }
        assert!(g.is_member(&g_id)?, "g: still revoked");
        assert!(!g.is_member(&r_id)?, "g: R admitted");
        assert!(!g.is_member(&h_id)?, "g: H kept");
        step(
            "g writes after the loop",
            g.write_file("after", b"written after the loop was resolved")
                .map(|_| ()),
        )?;
        step("a receives g after the loop", deliver(&g, &a))?;
        let head = a
            .head("after")
            .map_err(|error| Error::Other(format!("a reads the head written by g: {error}")))?;
        assert_eq!(head.size, 35);
        Ok(())
    }

    #[test]
    fn a_stale_recovery_holder_cannot_forge_rotation_and_roll_back_a_ratified_rotator() {
        let root = tempfile::tempdir().unwrap();
        let (a, old) = Vault::create_with_recovery_key(root.path().join("a"), "pw").unwrap();
        // The old key was bound by the setup epoch, not by genesis.
        let (setup, setup_key, setup_ref, setup_frontier) = recovery_setup(&a);
        let early = enroll(root.path(), "early", &a);
        let late = enroll(root.path(), "late", &a);
        let b = Vault::join_with_recovery_key(
            root.path().join("b"),
            "pw",
            "b",
            &a.init_info().unwrap(),
            &old,
            &a.recovery_join_objects(crate::core::LogicalArtifactLimits::default())
                .unwrap(),
            crate::core::LogicalArtifactLimits::default(),
        )
        .unwrap();
        assert!(b.rotate_recovery_key().is_err());
        exchange(&b, &a);
        exchange(&a, &b);
        exchange(&a, &early);
        exchange(&a, &late);
        let new = b.rotate_recovery_key().unwrap();
        exchange(&b, &a);
        exchange(&b, &early);
        let f = DeviceKey::generate().unwrap();
        let forged_recovery = RecoveryKey::generate().unwrap();
        let genesis_epoch = a.lock_inner().unwrap().genesis_key_epoch;
        let master = a.lock_inner().unwrap().epoch_keys[&genesis_epoch].snapshot();
        let vault_id = a.vault_id().unwrap();
        let mut member = MemberRecord {
            owner_label: "default".into(),
            access_role: crate::core::index::AccessRole::ReadWrite,
            max_format: crate::core::wire::LOCAL_MAX_FORMAT,
            readable_content_schemes: None,
            device: f.device_id(),
            name: "forged".into(),
            kx_pk: f.kx_public(),
            role: Role::Full,
            added_by: f.device_id(),
            sealed_epoch_key_bundle: seal_admission_keys(
                &f.kx_public(),
                &BTreeMap::from([(genesis_epoch, master.clone()), (setup, setup_key.clone())]),
                &vault_id,
                setup,
                f.device_id(),
            )
            .unwrap(),
            recovery_proof: vec![],
            enrollment_epoch: setup,
        };
        member.recovery_proof = crate::core::vault::recovery::signed_enrollment_proof(
            a.vault_id().unwrap(),
            &member,
            &old,
        )
        .unwrap();
        let key = random_key();
        let epoch = KeyEpoch::for_key(&key);
        // The stale proof is checked at the setup epoch in its causal past.
        let late_inner = late.lock_inner().unwrap();
        let entry = author_cutoff_before_admission(
            after_setup(
                Segment {
                    causality: crate::core::index::SegmentCausality {
                        base: crate::core::index::SourceBase::Anchor({
                            let guard = a.lock_inner().unwrap();
                            guard.trust_anchor.genesis_hash
                        }),
                        listed: vec![setup_ref],
                        ..Default::default()
                    },
                    format: crate::core::wire::LOCAL_MAX_FORMAT,
                    record_commits: Vec::new(),
                    record_bodies: vec![],
                    vault_id: a.vault_id().unwrap(),
                    device: f.device_id(),
                    seq: 1,
                    prev: None,
                    epoch: genesis_epoch,
                    time_ms: late_inner.clock.now_ms(),
                    batch: None,
                    records: vec![
                        IndexRecord::Member(member),
                        IndexRecord::EpochKeys {
                            epoch,
                            parents: vec![setup],
                            recovery_pk: Some(forged_recovery.public_key()),
                            recovery_verify_pk: Some(forged_recovery.verification_key()),
                            wraps: vec![],
                            recovery_wrap: vec![],
                            // Validly self-signed: only authority, not the signature, is at issue.
                            recovery_rotation: Some(
                                crate::core::index::recovery_binding::sign_rotation(
                                    &a.lock_inner().unwrap().trust_anchor,
                                    &forged_recovery,
                                    epoch,
                                )
                                .unwrap()
                                .to_vec(),
                            ),
                            historical_key_epochs: vec![],
                            prev_key_under_new: seal_previous_keys(
                                &key,
                                &BTreeMap::from([(setup, setup_key.clone())]),
                                &vault_id,
                                epoch,
                            )
                            .unwrap(),
                        },
                    ],
                },
                &setup_frontier,
            ),
            &late_inner.db.read().unwrap(),
        );
        drop(late_inner);
        let bytes = segment::encode(&entry, &segment::index_key(&master), &f).unwrap();
        early.import_segment(&bytes).unwrap();
        let outcome = late.import_segment(&bytes).unwrap();
        assert!(matches!(outcome, ImportOutcome::Imported), "{outcome:?}");
        // A stale view may admit a provisional identity. It cannot apply the
        // identity's fake rotation, and its old-epoch grant cannot survive the
        // newer genuine recovery rotation with which that grant is concurrent.
        late.ratify_recovery_devices().unwrap();
        assert_eq!(
            late.lock_inner().unwrap().membership.recovery_pk,
            Some(old.public_key())
        );
        assert_eq!(late.current_epoch().unwrap(), setup);
        let stale_grant = late
            .local_frontier()
            .unwrap()
            .into_iter()
            .find(|reference| reference.device == late.device_id().unwrap())
            .unwrap();
        // Even a subsequent fake rotation that includes a stale view's real
        // old-epoch approval must lose that authority when the genuine newer
        // rotation arrives. The original unapproved records remain unapproved.
        let late_inner = late.lock_inner().unwrap();
        let subsequent = author_cutoff_before_admission(
            Segment {
                causality: crate::core::index::SegmentCausality {
                    base: entry.causality.base,
                    listed: vec![stale_grant],
                    ..Default::default()
                },
                format: crate::core::wire::LOCAL_MAX_FORMAT,
                record_commits: Vec::new(),
                record_bodies: vec![],
                seq: 2,
                prev: Some(segment::segment_hash(&bytes)),
                records: entry.records[1..].to_vec(),
                ..entry
            },
            &late_inner.db.read().unwrap(),
        );
        drop(late_inner);
        let subsequent = segment::encode(&subsequent, &segment::index_key(&master), &f).unwrap();
        late.import_segment(&subsequent).unwrap();
        exchange(&b, &late);
        for observer in [&a, &early, &late] {
            assert!(!observer.is_member(&f.device_id()).unwrap());
            assert!(observer.is_member(&b.device_id().unwrap()).unwrap());
            assert_eq!(
                observer.lock_inner().unwrap().membership.recovery_pk,
                Some(new.public_key())
            );
            assert_eq!(
                observer.current_epoch().unwrap(),
                b.current_epoch().unwrap()
            );
        }
        let fresh = enroll(root.path(), "fresh-rotation", &late);
        exchange(&late, &fresh);
        assert!(!fresh.is_member(&f.device_id()).unwrap());
        assert!(fresh.is_member(&b.device_id().unwrap()).unwrap());
        assert_eq!(
            fresh.lock_inner().unwrap().membership.recovery_pk,
            Some(new.public_key())
        );
        drop(late);
        let reopened = Vault::open(root.path().join("late"), "pw").unwrap();
        assert!(!reopened.is_member(&f.device_id()).unwrap());
        assert!(reopened.is_member(&b.device_id().unwrap()).unwrap());
        assert_eq!(
            reopened.lock_inner().unwrap().membership.recovery_pk,
            Some(new.public_key())
        );
    }

    #[test]
    fn recovery_self_join_is_provisional_until_independent_sync_ratification() {
        let root = tempfile::tempdir().unwrap();
        let (a, old) = Vault::create_with_recovery_key(root.path().join("a"), "pw").unwrap();
        a.write_file("remote", b"remote history").unwrap();
        let recovered = Vault::join_with_recovery_key(
            root.path().join("r"),
            "pw",
            "recovered",
            &a.init_info().unwrap(),
            &old,
            &a.recovery_join_objects(crate::core::LogicalArtifactLimits::default())
                .unwrap(),
            crate::core::LogicalArtifactLimits::default(),
        )
        .unwrap();
        let identity = recovered.device_id().unwrap();
        assert!(
            recovered
                .rotate_recovery_key()
                .unwrap_err()
                .to_string()
                .contains("provisional")
        );
        assert!(recovered.revoke_device(a.device_id().unwrap()).is_err());
        assert!(
            recovered
                .enroll_device(&PendingDevice::new("blocked").unwrap().request().unwrap())
                .is_err()
        );
        assert_eq!(recovered.ratify_recovery_devices().unwrap(), 0);
        recovered.write_file("local", b"first write").unwrap();
        // A lone disaster-recovery device retains content access, but cannot
        // manage devices while no independent old device can acknowledge it.
        let before_ratification = Vault::join_with_recovery_key(
            root.path().join("before-ratification"),
            "pw",
            "before",
            &a.init_info().unwrap(),
            &old,
            &recovered
                .recovery_join_objects(crate::core::LogicalArtifactLimits::default())
                .unwrap(),
            crate::core::LogicalArtifactLimits::default(),
        )
        .unwrap();
        exchange(&recovered, &before_ratification);
        assert_eq!(before_ratification.head("local").unwrap().size, 11);
        exchange(&recovered, &a);
        exchange(&a, &recovered);
        assert!(
            recovered
                .lock_inner()
                .unwrap()
                .membership
                .can_manage_devices(&identity)
        );
        let new = recovered.rotate_recovery_key().unwrap();
        assert_eq!(recovered.device_id().unwrap(), identity);
        let joined = Vault::join_with_recovery_key(
            root.path().join("new"),
            "pw",
            "new",
            &a.init_info().unwrap(),
            &new,
            &recovered
                .recovery_join_objects(crate::core::LogicalArtifactLimits::default())
                .unwrap(),
            crate::core::LogicalArtifactLimits::default(),
        )
        .unwrap();
        exchange(&recovered, &joined);
        assert_eq!(joined.head("local").unwrap().size, 11);
        assert!(joined.is_member(&recovered.device_id().unwrap()).unwrap());
    }
}
