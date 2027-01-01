//! Shared real-vault fixtures for store and authenticated QUIC format regressions.

use cipherfs::core::{
    Error, ImportOutcome, Vault,
    crypto::DeviceKey,
    index::{KeyEpoch, ObjectIdentityKey, ObjectName, SegmentRef, segment},
    vault::{EnrollmentRequest, PendingDevice},
    wire::{SignedBytes, generated as pb},
};
use prost::Message;
use std::path::Path;

pub(super) type TestResult<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

#[derive(Clone, PartialEq, ::prost::Message)]
struct FixtureEnrollmentRequest {
    #[prost(message, optional, tag = "1")]
    request: Option<pb::SignedBytes>,
}

#[derive(Clone, PartialEq, ::prost::Message)]
struct FixtureEnrollmentRequestBody {
    #[prost(bytes = "vec", tag = "1")]
    device_id: Vec<u8>,
    #[prost(message, optional, tag = "2")]
    key_exchange_public_key: Option<pb::PublicKey>,
    #[prost(enumeration = "pb::AccessRole", tag = "3")]
    access_role: i32,
    #[prost(enumeration = "pb::StorageRole", tag = "4")]
    storage_role: i32,
    #[prost(string, tag = "5")]
    name: String,
    #[prost(string, optional, tag = "6")]
    owner_label: Option<String>,
    #[prost(uint32, tag = "7")]
    max_format: u32,
    #[prost(message, optional, tag = "8")]
    readable_content_schemes: Option<pb::ContentSchemeSet>,
}

pub(super) fn enroll(path: &Path, name: &str, owner: &Vault, max_format: u32) -> TestResult<Vault> {
    let pending = PendingDevice::new(name)?;
    let mut request = pending.request()?;
    if max_format != 1 {
        // Simulate a future peer using the same real identity and KX recipient.
        let encoded = request.encode_protobuf()?;
        let mut carrier = FixtureEnrollmentRequest::decode(encoded.as_slice())?;
        let signed = carrier
            .request
            .as_ref()
            .ok_or_else(|| Error::Corrupted("Missing fixture request".into()))?;
        let mut body = FixtureEnrollmentRequestBody::decode(signed.body.as_slice())?;
        body.max_format = max_format;
        let seed = pending.device_secret_seed();
        let key = DeviceKey::from_seed(&seed)?;
        carrier.request = Some(
            SignedBytes::sign_with_domain(
                cipherfs::core::format::labels::DEVICE_ENROLLMENT,
                body.encode_to_vec(),
                &key,
            )?
            .to_protobuf(),
        );
        request = EnrollmentRequest::decode_protobuf(&carrier.encode_to_vec())?;
    }
    let bundle = owner.enroll_device(&request)?;
    Ok(pending.complete(
        path.join(name),
        "pw",
        &bundle,
        cipherfs::core::LogicalArtifactLimits::default(),
    )?)
}

pub(super) fn import_all(source: &Vault, target: &Vault) -> TestResult {
    source.flush_pending_records()?;
    for (_, bytes) in source.export_segments_since(&[])? {
        assert!(matches!(
            target.import_segment(&bytes)?,
            ImportOutcome::Imported | ImportOutcome::Duplicate
        ));
    }
    Ok(())
}

pub(super) fn key(vault: &Vault) -> TestResult<DeviceKey> {
    let seed = vault.device_secret_seed()?;
    Ok(DeviceKey::from_seed(&seed)?)
}

pub(super) fn rewrite_header(
    vault: &Vault,
    original: &[u8],
    format: u32,
    seq: u64,
) -> TestResult<Vec<u8>> {
    let mut bytes = original.to_vec();
    bytes[8..12].copy_from_slice(&format.to_be_bytes());
    bytes[64..72].copy_from_slice(&seq.to_be_bytes());
    let signed_len = bytes.len() - cipherfs::core::crypto::SIGNATURE_BYTES;
    let signature = key(vault)?.sign(&bytes[..signed_len]);
    bytes[signed_len..].copy_from_slice(&signature);
    Ok(bytes)
}

pub(super) fn latest(vault: &Vault) -> TestResult<Vec<u8>> {
    vault.flush_pending_records()?;
    let author = vault.device_id()?;
    Ok(vault
        .export_segments_since(&[])?
        .into_iter()
        .filter_map(|(name, bytes)| match name {
            ObjectName::Segment { device, seq, .. } if device == author => Some((seq, bytes)),
            _ => None,
        })
        .max_by_key(|(seq, _)| *seq)
        .ok_or_else(|| Error::Corrupted("Missing fixture segment".into()))?
        .1)
}

pub(super) fn genesis_epoch_of(vault: &Vault) -> TestResult<KeyEpoch> {
    let genesis_device = vault.init_info()?.trust_anchor.genesis_device;
    vault
        .members()?
        .into_iter()
        .find(|member| member.device == genesis_device)
        .map(|member| member.enrollment_epoch)
        .ok_or_else(|| Error::Corrupted("Missing genesis member".into()).into())
}

pub(super) fn causal_segment(
    vault: &Vault,
    original: &[u8],
    dependency: SegmentRef,
) -> TestResult<Vec<u8>> {
    let header = segment::peek_header(original)?;
    let signer = key(vault)?;
    let index_key = index_key_for(vault, header.epoch)?;
    let genesis_epoch = genesis_epoch_of(vault)?;
    let identity = ObjectIdentityKey::from_master(&*epoch_key_for(vault, genesis_epoch)?)?;
    let mut decoded = segment::decode_with_identity_key(original, &index_key, &identity)?;
    // Author a new conditional claim naming the dependency in the author list.
    let listed = &mut decoded.causality.listed;
    listed.retain(|reference| reference.device != dependency.device);
    listed.push(dependency);
    listed.sort_by_key(|reference| reference.device);
    Ok(segment::encode(&decoded, &index_key, &signer)?)
}

pub(super) fn epoch_aad(
    vault: &Vault,
    epoch: cipherfs::core::index::KeyEpoch,
) -> TestResult<Vec<u8>> {
    let mut aad = Vec::new();
    aad.extend_from_slice(&vault.vault_id()?.0);
    aad.extend_from_slice(
        &cipherfs::core::crypto::HashAlgorithm::Blake3
            .id()
            .to_be_bytes(),
    );
    aad.extend_from_slice(&epoch.0);
    Ok(aad)
}

pub(super) fn index_key_for(
    vault: &Vault,
    epoch: cipherfs::core::index::KeyEpoch,
) -> TestResult<zeroize::Zeroizing<[u8; 32]>> {
    Ok(segment::index_key(&*epoch_key_for(vault, epoch)?))
}

pub(super) fn epoch_key_for(
    vault: &Vault,
    epoch: cipherfs::core::index::KeyEpoch,
) -> TestResult<zeroize::Zeroizing<[u8; 32]>> {
    let signer = key(vault)?;
    let member = vault
        .members()?
        .into_iter()
        .find(|member| member.device == signer.device_id())
        .ok_or_else(|| Error::Corrupted("Missing fixture member".into()))?;
    let mut aad = epoch_aad(vault, member.enrollment_epoch)?;
    aad.extend_from_slice(&member.device.0);
    let plain = signer.open_sealed(
        &member.sealed_epoch_key_bundle,
        cipherfs::core::format::labels::MEMBER_ADMISSION_BUNDLE,
        &aad,
    )?;
    let bundle = pb::EpochKeyBundle::decode(plain.as_slice())?;
    let material = bundle
        .keys
        .iter()
        .find(|material| {
            material
                .key_epoch
                .as_ref()
                .is_some_and(|known| known.value.as_slice() == epoch.0)
        })
        .ok_or_else(|| Error::Corrupted("Missing fixture epoch key".into()))?;
    Ok(zeroize::Zeroizing::new(
        material.key_secret.as_slice().try_into()?,
    ))
}
