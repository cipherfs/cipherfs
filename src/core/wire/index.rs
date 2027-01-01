//! Shared index-domain projections; original body carriers remain separate.

use crate::core::crypto::{
    AlgorithmFamily, AlgorithmScope, Digest, EncryptionAlgorithm, HashAlgorithm, PublicKey,
    PublicKeyAlgorithm,
    hybrid_kem::{RecipientKey, validated_encapsulation_key},
};
use crate::core::index::{
    DeviceId, KeyEpoch, ObjectName, PackLocator, Role, SegmentRef, TrustAnchor, VaultId,
};
use crate::core::{Error, Result};

use super::{generated as pb, primitives::ensure_usable, required};
use prost::Message;

pub(in crate::core) fn digest_to_proto(value: &[u8; 32]) -> pb::Digest {
    pb::Digest {
        algorithm: HashAlgorithm::Blake3.id() as i32,
        value: value.to_vec(),
    }
}

pub(in crate::core) fn digest_from_proto(value: &pb::Digest) -> Result<[u8; 32]> {
    let digest = Digest::try_from(value)?;
    ensure_usable(
        AlgorithmFamily::Hash,
        digest.algorithm().id(),
        AlgorithmScope::IdentityHash,
    )?;
    crate::core::helpers::try_bytes_into(digest.as_bytes())
}

pub(in crate::core) fn unit_to_proto(unit: &crate::core::index::UnitRef) -> pb::UnitRef {
    pb::UnitRef {
        unit_id: Some(digest_to_proto(&unit.id)),
        plaintext_length_bytes: unit.plain_len,
    }
}

/// A unit reference; its plaintext length must be 1 to the unit maximum.
pub(in crate::core) fn unit_from_proto(unit: &pb::UnitRef) -> Result<crate::core::index::UnitRef> {
    if unit.plaintext_length_bytes == 0
        || unit.plaintext_length_bytes > crate::core::index::MAX_UNIT_PLAINTEXT_BYTES
    {
        return Err(Error::Corrupted("Invalid content unit".into()));
    }
    Ok(crate::core::index::UnitRef {
        id: digest_from_proto(required(unit.unit_id.as_ref(), "unit identity")?)?,
        plain_len: unit.plaintext_length_bytes,
    })
}

pub(in crate::core) fn ed25519_to_proto(value: &[u8; 32]) -> pb::PublicKey {
    pb::PublicKey {
        algorithm: PublicKeyAlgorithm::Ed25519.id() as i32,
        value: value.to_vec(),
    }
}

pub(in crate::core) fn recipient_key_to_proto(value: &RecipientKey) -> pb::PublicKey {
    pb::PublicKey {
        algorithm: PublicKeyAlgorithm::XWing.id() as i32,
        value: value.to_vec(),
    }
}

fn key_from_proto(
    value: &pb::PublicKey,
    algorithm: PublicKeyAlgorithm,
    scope: AlgorithmScope,
) -> Result<PublicKey> {
    let key = PublicKey::try_from(value)?;
    if key.algorithm() != algorithm {
        return Err(Error::Corrupted(
            "Public key algorithm does not match its purpose".into(),
        ));
    }
    ensure_usable(AlgorithmFamily::PublicKey, key.algorithm().id(), scope)?;
    Ok(key)
}

pub(in crate::core) fn ed25519_from_proto(value: &pb::PublicKey) -> Result<[u8; 32]> {
    let key = key_from_proto(
        value,
        PublicKeyAlgorithm::Ed25519,
        AlgorithmScope::Signature,
    )?;
    let bytes = crate::core::helpers::try_bytes_into(key.as_bytes())?;
    crate::core::crypto::validate_ed25519_public_key(&bytes)?;
    Ok(bytes)
}

pub(in crate::core) fn recipient_key_from_proto(value: &pb::PublicKey) -> Result<RecipientKey> {
    let key = key_from_proto(
        value,
        PublicKeyAlgorithm::XWing,
        AlgorithmScope::KeyAgreement,
    )?;
    let bytes = crate::core::helpers::try_bytes_into(key.as_bytes())?;
    validated_encapsulation_key(&bytes)?;
    Ok(bytes)
}

pub(in crate::core) fn device_to_bytes(value: DeviceId) -> Vec<u8> {
    value.0.to_vec()
}

pub(in crate::core) fn device_from_bytes(value: &[u8]) -> Result<DeviceId> {
    let bytes = crate::core::helpers::try_bytes_into(value)?;
    crate::core::crypto::validate_ed25519_public_key(&bytes)?;
    Ok(DeviceId(bytes))
}

#[cfg(test)]
pub(in crate::core) fn device_to_proto(value: DeviceId) -> pb::PublicKey {
    ed25519_to_proto(&value.0)
}

pub(in crate::core) fn epoch_to_proto(value: KeyEpoch) -> pb::Digest {
    digest_to_proto(&value.0)
}

pub(in crate::core) fn epoch_from_proto(value: &pb::Digest) -> Result<KeyEpoch> {
    Ok(KeyEpoch(digest_from_proto(value)?))
}

pub(in crate::core) fn role_to_proto(value: Role) -> i32 {
    match value {
        Role::Full => pb::StorageRole::Full as i32,
        Role::Partial => pb::StorageRole::Partial as i32,
    }
}

pub(in crate::core) fn role_from_proto(value: i32) -> Result<Role> {
    match pb::StorageRole::try_from(value) {
        Ok(pb::StorageRole::Full) => Ok(Role::Full),
        Ok(pb::StorageRole::Partial) => Ok(Role::Partial),
        _ => Err(Error::Corrupted("Unknown member role".into())),
    }
}

pub(in crate::core) fn access_role_to_proto(value: crate::core::index::AccessRole) -> i32 {
    match value {
        crate::core::index::AccessRole::ReadWrite => 1,
        crate::core::index::AccessRole::ReadOnly => 2,
        crate::core::index::AccessRole::Admin => 3,
    }
}

pub(in crate::core) fn access_role_from_proto(
    value: i32,
) -> Result<crate::core::index::AccessRole> {
    match value {
        1 => Ok(crate::core::index::AccessRole::ReadWrite),
        2 => Ok(crate::core::index::AccessRole::ReadOnly),
        3 => Ok(crate::core::index::AccessRole::Admin),
        _ => Err(Error::Corrupted("Unknown member access role".into())),
    }
}

pub(in crate::core) fn anchor_to_proto(value: &TrustAnchor) -> pb::TrustAnchor {
    pb::TrustAnchor {
        vault_id: value.vault_id.0.to_vec(),
        genesis_device_id: device_to_bytes(value.genesis_device),
        genesis_hash: Some(digest_to_proto(&value.genesis_hash)),
    }
}

pub(in crate::core) fn anchor_from_proto(value: &pb::TrustAnchor) -> Result<TrustAnchor> {
    Ok(TrustAnchor {
        vault_id: VaultId(crate::core::helpers::try_bytes_into(&value.vault_id)?),
        genesis_device: device_from_bytes(&value.genesis_device_id)?,
        genesis_hash: digest_from_proto(required(value.genesis_hash.as_ref(), "genesis hash")?)?,
    })
}

pub(in crate::core) fn segment_ref_to_proto(value: &SegmentRef) -> pb::SegmentRef {
    pb::SegmentRef {
        device_id: device_to_bytes(value.device),
        sequence: value.seq,
        hash: Some(digest_to_proto(&value.hash)),
    }
}

pub(in crate::core) fn segment_ref_from_proto(value: &pb::SegmentRef) -> Result<SegmentRef> {
    Ok(SegmentRef {
        device: device_from_bytes(&value.device_id)?,
        seq: value.sequence,
        hash: digest_from_proto(required(value.hash.as_ref(), "segment reference hash")?)?,
    })
}

pub(in crate::core) fn page_ref_to_proto(value: &ObjectName) -> Result<pb::PageReference> {
    let ObjectName::CheckpointData { hash, len } = *value else {
        return Err(Error::Corrupted(
            "Page reference must name a k/ page object".into(),
        ));
    };
    if len < crate::core::format::page_frame::OVERHEAD_BYTES as u64
        || len > crate::core::format::page_frame::PAGE_MAX_BYTES as u64
    {
        return Err(Error::Corrupted("Invalid k/ page reference length".into()));
    }
    Ok(pb::PageReference {
        hash: Some(digest_to_proto(&hash)),
        length_bytes: len,
    })
}

pub(in crate::core) fn page_ref_from_proto(value: &pb::PageReference) -> Result<ObjectName> {
    let hash = digest_from_proto(required(value.hash.as_ref(), "page reference hash")?)?;
    if value.length_bytes < crate::core::format::page_frame::OVERHEAD_BYTES as u64
        || value.length_bytes > crate::core::format::page_frame::PAGE_MAX_BYTES as u64
    {
        return Err(Error::Corrupted("Invalid k/ page reference length".into()));
    }
    Ok(ObjectName::CheckpointData {
        hash,
        len: value.length_bytes,
    })
}

pub(in crate::core) fn checkpoint_manifest_object_to_proto(
    value: &ObjectName,
) -> Result<pb::CheckpointManifestObject> {
    let ObjectName::Checkpoint {
        publisher,
        publication_seq,
        hash,
        len,
    } = *value
    else {
        return Err(Error::Corrupted(
            "Checkpoint reference must name a c/ manifest object".into(),
        ));
    };
    if publication_seq == 0 || len == 0 || len > crate::core::index::MAX_MANIFEST_OR_RECOVERY_BYTES
    {
        return Err(Error::Corrupted(
            "Invalid checkpoint manifest identity".into(),
        ));
    }
    Ok(pb::CheckpointManifestObject {
        publisher_device_id: device_to_bytes(publisher),
        publication_sequence: publication_seq,
        hash: Some(digest_to_proto(&hash)),
        length_bytes: len,
    })
}

pub(in crate::core) fn checkpoint_manifest_object_from_proto(
    value: &pb::CheckpointManifestObject,
) -> Result<ObjectName> {
    if value.publication_sequence == 0
        || value.length_bytes == 0
        || value.length_bytes > crate::core::index::MAX_MANIFEST_OR_RECOVERY_BYTES
    {
        return Err(Error::Corrupted(
            "Invalid checkpoint manifest identity".into(),
        ));
    }
    Ok(ObjectName::Checkpoint {
        publisher: device_from_bytes(&value.publisher_device_id)?,
        publication_seq: value.publication_sequence,
        hash: digest_from_proto(required(value.hash.as_ref(), "checkpoint manifest hash")?)?,
        len: value.length_bytes,
    })
}

/// A scheme is written as its number, known to this build or not; every
/// number a reader kept round-trips unchanged.
fn scheme_to_proto(value: crate::core::index::ContentScheme) -> u32 {
    value.code()
}

/// Any positive 31-bit scheme number is kept as it is; zero and wider
/// numbers are invalid.
fn scheme_from_proto(value: u32) -> Result<crate::core::index::ContentScheme> {
    crate::core::index::ContentScheme::from_code(value)
}

/// Explicit subtree bytes: the root is written by omission, never as zeros.
pub(in crate::core) fn subtree_from_proto(
    value: Option<&[u8]>,
) -> Result<crate::core::index::SubtreeId> {
    use crate::core::index::SubtreeId;
    match value {
        None => Ok(SubtreeId::ROOT),
        Some(bytes) => {
            let subtree = SubtreeId(crate::core::helpers::try_bytes_into(bytes)?);
            if subtree == SubtreeId::ROOT {
                return Err(Error::Corrupted(
                    "The root subtree is written by omission".into(),
                ));
            }
            Ok(subtree)
        }
    }
}

pub(in crate::core) fn locator_to_proto(value: &PackLocator) -> Result<pb::PackLocator> {
    let pack = value
        .pack
        .pack_id()
        .ok_or_else(|| Error::Corrupted("Pack locator requires a complete pack identity".into()))?;
    Ok(pb::PackLocator {
        slot: pack.slot(),
        hash: Some(digest_to_proto(&pack.hash())),
        length_bytes: pack.length_bytes(),
        groups: value
            .groups
            .iter()
            .map(|group| pb::PackUnitGroup {
                scheme: scheme_to_proto(group.scheme),
                key_epoch: Some(epoch_to_proto(group.epoch)),
                subtree_id: (group.subtree != crate::core::index::SubtreeId::ROOT)
                    .then(|| group.subtree.0.to_vec()),
                units: group
                    .units
                    .iter()
                    .map(|(unit, offset, length)| pb::PackUnit {
                        unit_id: Some(digest_to_proto(unit)),
                        offset_bytes: *offset,
                        ciphertext_length_bytes: *length,
                    })
                    .collect(),
            })
            .collect(),
    })
}

/// Encoded length of a pack locator's fixed header fields (`slot`, `hash`, `length_bytes`).
pub(in crate::core) fn locator_header_len(pack: crate::core::index::PackId) -> usize {
    pb::PackLocator {
        slot: pack.slot(),
        hash: Some(digest_to_proto(&pack.hash())),
        length_bytes: pack.length_bytes(),
        groups: Vec::new(),
    }
    .encoded_len()
}

/// Encoded length of a unit group message without units.
pub(in crate::core) fn group_header_len(encryption: crate::core::index::UnitEncryption) -> usize {
    pb::PackUnitGroup {
        scheme: scheme_to_proto(encryption.scheme),
        key_epoch: Some(epoch_to_proto(encryption.epoch)),
        subtree_id: (encryption.subtree != crate::core::index::SubtreeId::ROOT)
            .then(|| encryption.subtree.0.to_vec()),
        units: Vec::new(),
    }
    .encoded_len()
}

/// Encoded length of one located unit message; unit identities have fixed width.
pub(in crate::core) fn unit_len(offset: u64, length: u64) -> usize {
    pb::PackUnit {
        unit_id: Some(digest_to_proto(&[0; 32])),
        offset_bytes: offset,
        ciphertext_length_bytes: length,
    }
    .encoded_len()
}

pub(in crate::core) fn locator_from_proto(
    value: &pb::PackLocator,
    author: DeviceId,
) -> Result<PackLocator> {
    let pack = crate::core::index::PackId::new(
        author,
        value.slot,
        digest_from_proto(required(value.hash.as_ref(), "pack hash")?)?,
        value.length_bytes,
    )
    .map_err(|error| Error::Corrupted(error.to_string()))?;
    let groups = value
        .groups
        .iter()
        .map(|group| {
            Ok(crate::core::index::PackUnitGroup {
                scheme: scheme_from_proto(group.scheme)?,
                epoch: epoch_from_proto(required(group.key_epoch.as_ref(), "group key epoch")?)?,
                subtree: subtree_from_proto(group.subtree_id.as_deref())?,
                units: group
                    .units
                    .iter()
                    .map(|unit| {
                        Ok((
                            digest_from_proto(required(
                                unit.unit_id.as_ref(),
                                "pack unit identity",
                            )?)?,
                            unit.offset_bytes,
                            unit.ciphertext_length_bytes,
                        ))
                    })
                    .collect::<Result<_>>()?,
            })
        })
        .collect::<Result<_>>()?;
    let locator = PackLocator {
        pack: ObjectName::pack_slot(pack),
        groups,
    };
    if !locator.is_well_formed() {
        return Err(Error::Corrupted("Invalid pack locator".into()));
    }
    Ok(locator)
}

pub(in crate::core) fn fixed_aead_to_proto(value: &[u8]) -> Result<pb::AeadCiphertext> {
    super::reject_duplicate_fields(value, &[1, 2, 3])?;
    let value: pb::AeadCiphertext = super::decode_message(value)?;
    validate_fixed_aead(&value)?;
    Ok(value)
}

pub(in crate::core) fn fixed_aead_from_proto(value: &pb::AeadCiphertext) -> Result<Vec<u8>> {
    validate_fixed_aead(value)?;
    Ok(prost::Message::encode_to_vec(value))
}

fn validate_fixed_aead(value: &pb::AeadCiphertext) -> Result<()> {
    let id = u32::try_from(value.algorithm)
        .map_err(|_| Error::Corrupted("Unknown AEAD identifier".into()))?;
    let algorithm = EncryptionAlgorithm::try_from(id)?;
    ensure_usable(
        AlgorithmFamily::Aead,
        algorithm.id(),
        AlgorithmScope::SealedBoxAead,
    )?;
    if algorithm != EncryptionAlgorithm::XChaCha20Poly1305
        || value.nonce.len() != 24
        || value.ciphertext.len() < 16
    {
        return Err(Error::Corrupted("Invalid fixed AEAD framing".into()));
    }
    Ok(())
}

pub(in crate::core) fn sealed_box_to_proto(value: &[u8]) -> Result<pb::SealedBox> {
    super::reject_duplicate_fields(value, &[1, 2])?;
    let value: pb::SealedBox = super::decode_message(value)?;
    validate_sealed_box(&value)?;
    Ok(value)
}

pub(in crate::core) fn sealed_box_from_proto(value: &pb::SealedBox) -> Result<Vec<u8>> {
    validate_sealed_box(value)?;
    Ok(prost::Message::encode_to_vec(value))
}

fn validate_sealed_box(value: &pb::SealedBox) -> Result<()> {
    crate::core::crypto::seal::kem_from_proto(required(
        value.kem_ciphertext.as_ref(),
        "sealed-box KEM ciphertext",
    )?)?;
    validate_fixed_aead(required(value.ciphertext.as_ref(), "sealed ciphertext")?)?;
    Ok(())
}

pub(in crate::core) fn optional_ed25519_to_proto(
    value: &Option<[u8; 32]>,
) -> Option<pb::PublicKey> {
    value.as_ref().map(ed25519_to_proto)
}

pub(in crate::core) fn optional_ed25519_from_proto(
    value: Option<&pb::PublicKey>,
) -> Result<Option<[u8; 32]>> {
    value.map(ed25519_from_proto).transpose()
}
