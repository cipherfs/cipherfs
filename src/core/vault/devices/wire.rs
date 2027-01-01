//! Protobuf enrollment transport retaining original authenticated bodies.

use super::*;
use crate::core::LogicalArtifactLimits;
use crate::core::artifact_limits::ArtifactSchema;
use crate::core::storage::StoreConfig;
use crate::core::wire::{
    HashedBytes, SignedBytes, generated as spb, index as value, metadata_generated as mpb,
    pairing_generated as pb,
};
use prost::Message;

const ENROLLMENT_DOMAIN: &str = crate::core::format::labels::DEVICE_ENROLLMENT;
const MAX_ENROLLMENT_BYTES: usize = 32 * 1024 * 1024;

impl EnrollmentRequest {
    #[cfg(test)]
    pub(super) fn signed(device: &DeviceKey, name: String, role: Role) -> Result<Self> {
        Self::signed_with_declarations(
            device,
            name,
            role,
            None,
            crate::core::index::AccessRole::ReadWrite,
        )
    }

    pub(super) fn signed_with_declarations(
        device: &DeviceKey,
        name: String,
        role: Role,
        owner_label: Option<String>,
        access_role: crate::core::index::AccessRole,
    ) -> Result<Self> {
        if let Some(label) = &owner_label {
            crate::core::index::validate_owner_label_for_write(label)?;
        }
        let body = pb::EnrollmentRequestBody {
            device_id: value::device_to_bytes(device.device_id()),
            key_exchange_public_key: Some(value::recipient_key_to_proto(&device.kx_public())),
            name,
            storage_role: value::role_to_proto(role),
            owner_label,
            access_role: value::access_role_to_proto(access_role),
            max_format: crate::core::wire::LOCAL_MAX_FORMAT,
            readable_content_schemes: None,
        }
        .encode_to_vec();
        Self::from_authenticated(SignedBytes::sign_with_domain(
            ENROLLMENT_DOMAIN,
            body,
            device,
        )?)
    }

    fn from_authenticated(authenticated: SignedBytes) -> Result<Self> {
        authenticated.verify_signature_with_domain(ENROLLMENT_DOMAIN)?;
        crate::core::wire::validate_message_profile("EnrollmentRequestBody", authenticated.body())?;
        let decoded = pb::EnrollmentRequestBody::decode(authenticated.body())
            .map_err(|_| Error::Corrupted("Invalid enrollment request body".into()))?;
        if decoded.max_format == 0 {
            return Err(Error::Corrupted(
                "Enrollment format capability must be at least one".into(),
            ));
        }
        let device = value::device_from_bytes(&decoded.device_id)?;
        if authenticated.signer()
            != &crate::core::crypto::PublicKey::new(
                crate::core::crypto::PublicKeyAlgorithm::Ed25519,
                &device.0,
            )?
        {
            return Err(Error::Corrupted("Enrollment signer mismatch".into()));
        }
        let kx_pk = value::recipient_key_from_proto(
            decoded
                .key_exchange_public_key
                .as_ref()
                .ok_or_else(|| Error::Corrupted("Enrollment recipient missing".into()))?,
        )?;
        if let Some(label) = &decoded.owner_label {
            crate::core::index::validate_owner_label_for_write(label)?;
        }
        let result = Self {
            device,
            kx_pk,
            name: decoded.name,
            role: value::role_from_proto(decoded.storage_role)?,
            max_format: decoded.max_format,
            owner_label: decoded.owner_label,
            access_role: value::access_role_from_proto(decoded.access_role)?,
            signature: authenticated.signature().as_bytes().to_vec(),
            authenticated,
        };
        if result.name.is_empty() || result.name.len() > 256 {
            return Err(Error::InvalidConfig(
                "Device name must contain 1–256 bytes".into(),
            ));
        }
        Ok(result)
    }

    pub(super) fn validate_authenticated(&self) -> Result<()> {
        let original = Self::from_authenticated(self.authenticated.clone())?;
        if self.device != original.device
            || self.kx_pk != original.kx_pk
            || self.name != original.name
            || self.role != original.role
            || self.max_format != original.max_format
            || self.owner_label != original.owner_label
            || self.access_role != original.access_role
            || self.signature != original.signature
        {
            return Err(Error::Corrupted(
                "Enrollment request projection mismatch".into(),
            ));
        }
        Ok(())
    }

    /// Encode an enrollment request while preserving its original signed body.
    pub fn encode_protobuf(&self) -> Result<Vec<u8>> {
        self.verify()?;
        Ok(pb::EnrollmentRequest {
            request: Some(self.authenticated.to_protobuf()),
        }
        .encode_to_vec())
    }

    /// Verify an original signed protobuf body before exposing its public fields.
    pub fn decode_protobuf(bytes: &[u8]) -> Result<Self> {
        check_size(bytes)?;
        crate::core::wire::validate_message_profile("EnrollmentRequest", bytes)?;
        let decoded = pb::EnrollmentRequest::decode(bytes)
            .map_err(|_| Error::Corrupted("Invalid enrollment request encoding".into()))?;
        Self::from_authenticated(SignedBytes::from_protobuf_with_domain(
            ENROLLMENT_DOMAIN,
            decoded
                .request
                .ok_or_else(|| Error::Corrupted("Enrollment signed body missing".into()))?,
        )?)
    }
}

impl EnrollmentBundle {
    pub(super) fn validate_original(&self) -> Result<()> {
        crate::core::index::validate_record_body(
            &self.member_record_body,
            &IndexRecord::Member(self.member.clone()),
            self.member.added_by,
        )
    }

    /// Encode enrollment material within local aggregate budgets while
    /// preserving the original signed admission body.
    pub fn encode_protobuf(&self, limits: LogicalArtifactLimits) -> Result<Vec<u8>> {
        self.validate_original()?;
        limits.check_proof(&self.authority_segments)?;
        let bytes = limits.encode(&pb::EnrollmentBundle {
            init_info: Some(init_to_proto(&self.init_info)?),
            member_body: self.member_record_body.body().to_vec(),
            authority_segments: Some(pb::AuthorityProof {
                segments: self.authority_segments.clone(),
            }),
            open_candidates: self.open_candidates.clone(),
            anchor_head: self
                .anchor_head
                .as_ref()
                .map(crate::core::wire::index::digest_to_proto),
        })?;
        crate::core::artifact_limits::preflight(&bytes, ArtifactSchema::EnrollmentBundle, limits)?;
        Ok(bytes)
    }

    /// Decode a locally bounded enrollment candidate without admitting a device.
    /// Completing enrollment must verify the original signed authority chains.
    pub fn decode_protobuf(bytes: &[u8], limits: LogicalArtifactLimits) -> Result<Self> {
        let decoded = limits
            .decode::<pb::EnrollmentBundle>(bytes, ArtifactSchema::EnrollmentBundle)
            .map_err(|_| Error::Corrupted("Invalid enrollment bundle encoding".into()))?;
        let member_record_body = HashedBytes::new(decoded.member_body);
        // The claimed author is only a decoding hint. PendingDevice::complete
        // verifies the original signed chains and matches the exact admission.
        crate::core::wire::validate_message_profile("IndexRecordBody", member_record_body.body())?;
        let projection = spb::IndexRecordBody::decode(member_record_body.body())
            .map_err(|_| Error::Corrupted("Invalid enrollment admission body".into()))?;
        let Some(spb::index_record_body::Kind::Member(member)) = projection.kind else {
            return Err(Error::Corrupted(
                "Enrollment admission is not a member record".into(),
            ));
        };
        let author = value::device_from_bytes(&member.added_by_device_id)?;
        let IndexRecord::Member(member) =
            crate::core::index::decode_record_body(&member_record_body, author)?
        else {
            return Err(Error::Corrupted(
                "Enrollment admission is not a member record".into(),
            ));
        };
        let mut previous = None;
        for bytes in &decoded.open_candidates {
            let identity =
                crate::core::index::finality::SignedCandidate::from_canonical_bytes(bytes)?
                    .hash()?;
            if previous.is_some_and(|previous| previous >= identity) {
                return Err(Error::Corrupted(
                    "Enrollment open candidates are not in ascending order".into(),
                ));
            }
            previous = Some(identity);
        }
        let result =
            Self {
                init_info: init_from_proto(decoded.init_info.as_ref().ok_or_else(|| {
                    Error::Corrupted("Enrollment init information missing".into())
                })?)?,
                member,
                member_record_body,
                authority_segments: decoded
                    .authority_segments
                    .ok_or_else(|| Error::Corrupted("Enrollment authority proof missing".into()))?
                    .segments,
                open_candidates: decoded.open_candidates,
                anchor_head: decoded
                    .anchor_head
                    .as_ref()
                    .map(crate::core::wire::index::digest_from_proto)
                    .transpose()?,
                clock: None,
            };
        result.validate_original()?;
        Ok(result)
    }
}

fn check_size(bytes: &[u8]) -> Result<()> {
    if bytes.len() > MAX_ENROLLMENT_BYTES {
        return Err(Error::Unsupported(
            "Enrollment exceeds the transport size limit".into(),
        ));
    }
    Ok(())
}

pub(in crate::core) fn init_to_proto(info: &InitInfo) -> Result<pb::InitInfo> {
    Ok(pb::InitInfo {
        trust_anchor: Some(value::anchor_to_proto(&info.trust_anchor)),
        stores: info
            .stores
            .iter()
            .map(store_to_proto)
            .collect::<Result<_>>()?,
    })
}

pub(in crate::core) fn init_from_proto(info: &pb::InitInfo) -> Result<InitInfo> {
    let stores = info
        .stores
        .iter()
        .map(store_from_proto)
        .collect::<Result<Vec<_>>>()?;
    let mut ids = std::collections::BTreeSet::new();
    if stores.iter().any(|store| !ids.insert(store.id)) {
        return Err(Error::Corrupted(
            "Duplicate enrollment store identity".into(),
        ));
    }
    Ok(InitInfo {
        trust_anchor: value::anchor_from_proto(
            info.trust_anchor
                .as_ref()
                .ok_or_else(|| Error::Corrupted("Enrollment trust anchor missing".into()))?,
        )?,
        stores,
    })
}

pub(in crate::core) fn store_to_proto(store: &StoreConfig) -> Result<mpb::StoreConfig> {
    crate::core::wire::database::store_to_proto(store)
}

pub(in crate::core) fn store_from_proto(store: &mpb::StoreConfig) -> Result<StoreConfig> {
    crate::core::wire::database::store_from_proto(store)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_polish_authenticated_enrollment_bundle_rejects_duplicate_anchor_identity()
    -> Result<()> {
        let root = tempfile::tempdir()?;
        let source = Vault::create(root.path().join("source"), "synthetic password")?;
        let pending = PendingDevice::new("format polish enrollment")?;
        let request = pending.request()?;
        let bundle = source.enroll_device(&request)?;
        let limits = LogicalArtifactLimits::default();
        let encoded = bundle.encode_protobuf(limits)?;
        // Valid authenticated admission and authority proof control.
        EnrollmentBundle::decode_protobuf(&encoded, limits)?;

        fn put_bytes(tag: u8, bytes: &[u8], output: &mut Vec<u8>) {
            output.push((tag << 3) | 2);
            prost::encoding::encode_varint(bytes.len() as u64, output);
            output.extend_from_slice(bytes);
        }

        let mut projection = pb::EnrollmentBundle::decode(encoded.as_slice())
            .map_err(|_| Error::Corrupted("Synthetic enrollment bundle is invalid".into()))?;
        let init = projection
            .init_info
            .take()
            .ok_or_else(|| Error::Corrupted("Synthetic enrollment init info missing".into()))?;
        let anchor = init
            .trust_anchor
            .ok_or_else(|| Error::Corrupted("Synthetic enrollment anchor missing".into()))?;
        let mut anchor_wire = anchor.encode_to_vec();
        anchor_wire.extend_from_slice(&[0x0a, 0x10]);
        anchor_wire.extend_from_slice(&anchor.vault_id);
        let mut init_wire = Vec::new();
        put_bytes(1, &anchor_wire, &mut init_wire);
        for store in init.stores {
            put_bytes(2, &store.encode_to_vec(), &mut init_wire);
        }
        let mut malformed = Vec::new();
        put_bytes(1, &init_wire, &mut malformed);
        put_bytes(2, &projection.member_body, &mut malformed);
        put_bytes(
            3,
            &projection
                .authority_segments
                .ok_or_else(|| Error::Corrupted("Synthetic authority proof missing".into()))?
                .encode_to_vec(),
            &mut malformed,
        );
        assert!(EnrollmentBundle::decode_protobuf(&malformed, limits).is_err());
        Ok(())
    }

    #[test]
    fn enrollment_artifact_at_the_encoded_size_limit_is_atomic() -> Result<()> {
        let root = tempfile::tempdir()?;
        let source = Vault::create(root.path().join("source"), "synthetic password")?;
        let pending = PendingDevice::new("bounded enrollment")?;
        let request = pending.request()?;
        let limits = LogicalArtifactLimits::default();
        let result = source.enroll_device_with_artifact(&request, limits, |bundle| {
            let encoded = bundle.encode_protobuf(limits)?;
            let short = LogicalArtifactLimits::new(encoded.len() as u64 - 1)?;
            bundle.encode_protobuf(short)
        });
        assert!(matches!(result, Err(Error::BudgetExceeded(_))));
        assert!(!source.is_member(&request.device)?);

        let encoded = source.enroll_device_with_artifact(&request, limits, |bundle| {
            let encoded = bundle.encode_protobuf(limits)?;
            let exact = LogicalArtifactLimits::new(encoded.len() as u64)?;
            bundle.encode_protobuf(exact)
        })?;
        assert!(source.is_member(&request.device)?);
        let bundle = EnrollmentBundle::decode_protobuf(&encoded, limits)?;
        pending.complete(
            root.path().join("joiner"),
            "synthetic password",
            &bundle,
            limits,
        )?;
        Ok(())
    }

    #[test]
    fn open_candidates_are_optional_canonical_and_ascending() -> Result<()> {
        use crate::core::index::ObjectName;
        use crate::core::index::finality::AnchorCandidate;
        let root = tempfile::tempdir()?;
        let source = Vault::create(root.path().join("source"), "synthetic password")?;
        let pending = PendingDevice::new("open candidates")?;
        let mut bundle = source.enroll_device(&pending.request()?)?;
        let limits = LogicalArtifactLimits::default();
        // An absent field is an empty list.
        assert!(bundle.open_candidates.is_empty());
        assert!(
            EnrollmentBundle::decode_protobuf(&bundle.encode_protobuf(limits)?, limits)?
                .open_candidates
                .is_empty()
        );
        let candidate = |height: u64| -> Result<AnchorCandidate> {
            Ok(AnchorCandidate {
                vault_id: bundle.init_info.trust_anchor.vault_id,
                previous_anchor: [1; 32],
                height,
                checkpoint: ObjectName::Checkpoint {
                    publisher: bundle.member.added_by,
                    publication_seq: 1,
                    hash: [3; 32],
                    len: 4,
                },
                frontier: vec![crate::core::index::SegmentRef {
                    device: bundle.member.added_by,
                    seq: 1,
                    hash: [2; 32],
                }],
                authority_tips: Vec::new(),
                configuration_digest: [7; 32],
                finalized_epoch_ms: 1,
                compacted_versions: Vec::new(),
                head_bitmap_pages: Default::default(),
                retired_bitmap_pages: Default::default(),
                released_bitmap_pages: Default::default(),
                compacted_packs: Vec::new(),
                plans: Vec::new(),
                upgrade_to_format: 0,
                listed: Default::default(),
            }
            .relative_to(&Default::default())?)
        };
        let mut both = vec![candidate(2)?, candidate(3)?];
        both.sort_by_key(|candidate| candidate.hash().unwrap_or_default());
        bundle.open_candidates = both
            .iter()
            .map(|candidate| candidate.canonical_bytes())
            .collect::<Result<_>>()?;
        let decoded = EnrollmentBundle::decode_protobuf(&bundle.encode_protobuf(limits)?, limits)?;
        assert_eq!(decoded.open_candidates, bundle.open_candidates);
        bundle.open_candidates.reverse();
        assert!(
            EnrollmentBundle::decode_protobuf(&bundle.encode_protobuf(limits)?, limits).is_err()
        );
        bundle.open_candidates = vec![vec![1, 2, 3]];
        assert!(
            EnrollmentBundle::decode_protobuf(&bundle.encode_protobuf(limits)?, limits).is_err()
        );
        Ok(())
    }

    #[test]
    fn signed_enrollment_rejects_projection_and_signature_changes() -> Result<()> {
        let device = DeviceKey::generate()?;
        let request = EnrollmentRequest::signed(&device, "synthetic member".into(), Role::Full)?;
        let encoded = request.encode_protobuf()?;
        let decoded = EnrollmentRequest::decode_protobuf(&encoded)?;
        assert_eq!(decoded.encode_protobuf()?, encoded);

        let mut changed = decoded.clone();
        changed.name = "changed projection".into();
        assert!(changed.encode_protobuf().is_err());
        let mut signed = decoded.authenticated.to_protobuf();
        signed.body.push(0);
        let tampered = pb::EnrollmentRequest {
            request: Some(signed),
        }
        .encode_to_vec();
        assert!(EnrollmentRequest::decode_protobuf(&tampered).is_err());
        Ok(())
    }
}
