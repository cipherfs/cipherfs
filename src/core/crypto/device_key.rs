//! Long-term device identity derived from one 32-byte seed.
//!
//! The ed25519 signing key built from the seed is byte-compatible with an Iroh
//! `SecretKey`, so the device's `DeviceId` is also its Iroh `NodeId`. The X-Wing
//! seed is derived from the same seed under its own context.

use crate::core::index::DeviceId;
use crate::core::{Error, Result};
use curve25519_dalek::{edwards::CompressedEdwardsY, scalar::Scalar};
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
use zeroize::Zeroizing;

/// Length of an ed25519 signature in bytes.
pub const SIGNATURE_BYTES: usize = 64;

const KX_CONTEXT: &str = crate::core::format::labels::DEVICE_KX;

/// A device's signing and key-agreement keys. Neither Debug nor Clone.
pub struct DeviceKey {
    seed: super::memory::LockedKey,
    device_id: DeviceId,
}

impl DeviceKey {
    /// Create a fresh random device identity.
    pub fn generate() -> Result<Self> {
        let mut seed = Zeroizing::new([0u8; 32]);
        crate::core::crypto::fill_random(&mut *seed)?;
        Self::from_seed(&seed)
    }

    /// Rebuild a device identity from its stored seed.
    pub fn from_seed(seed: &[u8; 32]) -> Result<Self> {
        super::memory::harden_process_memory()?;
        let seed = super::memory::LockedKey::new(seed)?;
        let device_id = DeviceId(SigningKey::from_bytes(&seed).verifying_key().to_bytes());
        Ok(Self { seed, device_id })
    }

    /// The secret seed; it is also the Iroh secret key bytes.
    pub fn seed_bytes(&self) -> &[u8; 32] {
        &self.seed
    }

    /// The device identity: its ed25519 public key, equal to the Iroh NodeId.
    pub fn device_id(&self) -> DeviceId {
        self.device_id
    }

    /// The X-Wing public key used to seal secrets to this device.
    pub fn kx_public(&self) -> super::hybrid_kem::RecipientKey {
        super::hybrid_kem::recipient_public_key(&self.kx_secret())
    }

    /// The X-Wing seed for opening sealed boxes addressed to this device.
    pub(in crate::core) fn kx_secret(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(blake3::derive_key(KX_CONTEXT, &*self.seed))
    }

    /// Open a sealed box addressed to this device's X-Wing key.
    pub fn open_sealed(
        &self,
        sealed: &[u8],
        label: &str,
        context_fields: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        crate::core::crypto::seal::open(&self.kx_secret(), sealed, label, context_fields)
    }

    /// Sign a message with the device's ed25519 key.
    pub fn sign(&self, message: &[u8]) -> [u8; SIGNATURE_BYTES] {
        SigningKey::from_bytes(&self.seed).sign(message).to_bytes()
    }
}

/// Admit a canonical, non-small-order Ed25519 verification key.
pub fn validate_ed25519_public_key(bytes: &[u8; 32]) -> Result<()> {
    let point = CompressedEdwardsY(*bytes)
        .decompress()
        .ok_or_else(|| Error::Corrupted("Invalid Ed25519 public key".into()))?;
    if point.compress().to_bytes() != *bytes || point.is_small_order() {
        return Err(Error::Corrupted("Invalid Ed25519 public key".into()));
    }
    Ok(())
}

/// Verify a device signature; any failure is reported as corruption.
pub fn verify_device_signature(
    device: &DeviceId,
    message: &[u8],
    signature: &[u8; SIGNATURE_BYTES],
) -> Result<()> {
    validate_ed25519_public_key(&device.0)?;
    let mut encoded_point = [0u8; 32];
    encoded_point.copy_from_slice(&signature[..32]);
    let point = CompressedEdwardsY(encoded_point)
        .decompress()
        .ok_or_else(|| Error::Corrupted("Invalid Ed25519 signature point".into()))?;
    if point.compress().to_bytes() != signature[..32] || point.is_small_order() {
        return Err(Error::Corrupted("Invalid Ed25519 signature point".into()));
    }
    let mut scalar = [0u8; 32];
    scalar.copy_from_slice(&signature[32..]);
    if !bool::from(Scalar::from_canonical_bytes(scalar).is_some()) {
        return Err(Error::Corrupted("Invalid Ed25519 signature scalar".into()));
    }
    let key = VerifyingKey::from_bytes(&device.0)
        .map_err(|_| Error::Corrupted("Invalid device public key".into()))?;
    key.verify_strict(message, &ed25519_dalek::Signature::from_bytes(signature))
        .map_err(|_| Error::Corrupted("Invalid device signature".into()))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::core::index::{KeyEpoch, segment};
    use crate::core::wire::{HashedBytes, generated as pb, index as values};
    use prost::Message;

    const STORED_SEGMENT: &[u8] = include_bytes!("../../../tests/core/vectors/segment.cfs");

    fn identity_point() -> [u8; 32] {
        let mut point = [0; 32];
        point[0] = 1;
        point
    }

    fn order_two_point() -> [u8; 32] {
        // Canonical (x = 0, y = -1), distinct from the identity.
        let mut point = [0xff; 32];
        point[0] = 0xec;
        point[31] = 0x7f;
        point
    }

    #[derive(serde::Deserialize)]
    struct StrictVector {
        name: String,
        public_key_hex: String,
        signature_hex: String,
        message_hex: String,
        valid: bool,
    }

    fn decode_hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|start| u8::from_str_radix(&text[start..start + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn strict_vectors_match_the_shared_reader_table() {
        let vectors: Vec<StrictVector> = serde_json::from_str(include_str!(
            "../../../tests/core/ed25519-strict-vectors.json"
        ))
        .unwrap();
        for vector in vectors {
            let key: [u8; 32] = decode_hex(&vector.public_key_hex).try_into().unwrap();
            let signature: [u8; 64] = decode_hex(&vector.signature_hex).try_into().unwrap();
            let message = decode_hex(&vector.message_hex);
            assert_eq!(
                verify_device_signature(&DeviceId(key), &message, &signature).is_ok(),
                vector.valid,
                "{}",
                vector.name
            );
        }
    }

    #[test]
    fn enrollment_rejects_weak_identity_before_adding_a_member() -> Result<()> {
        use crate::core::vault::{EnrollmentRequest, PendingDevice, Vault};

        let root = tempfile::tempdir().unwrap();
        let vault = Vault::create(root.path().join("vault"), "pw")?;
        let pending = PendingDevice::new("joining device")?;
        let request = pending.request()?;
        let mut wire = crate::core::wire::pairing_generated::EnrollmentRequest::decode(
            request.encode_protobuf()?.as_slice(),
        )
        .unwrap();
        let signed = wire.request.as_mut().unwrap();
        let mut body = crate::core::wire::pairing_generated::EnrollmentRequestBody::decode(
            signed.body.as_slice(),
        )
        .unwrap();
        let weak_device = values::device_to_proto(DeviceId(identity_point()));
        body.device_id = identity_point().to_vec();
        signed.body = body.encode_to_vec();
        signed.signer_public_key = Some(weak_device);
        let mut forged_signature = vec![0; SIGNATURE_BYTES];
        forged_signature[..32].copy_from_slice(&identity_point());
        signed.signature.as_mut().unwrap().value = forged_signature;

        let members_before = vault.members()?;
        let admission = EnrollmentRequest::decode_protobuf(&wire.encode_to_vec())
            .and_then(|request| vault.enroll_device(&request));
        assert!(matches!(admission, Err(Error::Corrupted(message))
            if message == "Invalid Ed25519 public key"));
        assert_eq!(vault.members()?, members_before);

        let admitted = vault.enroll_device(&request)?;
        assert_eq!(admitted.member.device, request.device);
        assert_eq!(vault.members()?.len(), members_before.len() + 1);
        Ok(())
    }

    #[test]
    fn signed_segment_rejects_unused_weak_recovery_verification_key() -> Result<()> {
        let signer = DeviceKey::from_seed(&[0x61; 32])?;
        let recovery = DeviceKey::from_seed(&[0x73; 32])?;
        let mut original = segment::decode(STORED_SEGMENT, &[0x72; 32])?;
        original.record_commits.clear();
        original.causality.authority.sequence = 1;

        let rotation = |verification_key| {
            HashedBytes::new(
                pb::IndexRecordBody {
                    kind: Some(pb::index_record_body::Kind::EpochKeys(pb::EpochKeys {
                        key_epoch: Some(values::epoch_to_proto(KeyEpoch([0x74; 32]))),
                        recovery_public_key: Some(values::recipient_key_to_proto(
                            &recovery.kx_public(),
                        )),
                        recovery_verification_public_key: Some(values::device_to_proto(DeviceId(
                            verification_key,
                        ))),
                        recovery_rotation: Some(pb::Signature {
                            algorithm: 1,
                            value: vec![0x75; 64],
                        }),
                        ..Default::default()
                    })),
                }
                .encode_to_vec(),
            )
        };
        let seal = |body| {
            segment::encode_raw_record_bodies_for_test(&original, &[body], &[0x72; 32], &signer)
        };
        let valid = seal(rotation(recovery.device_id().0))?;
        assert_eq!(segment::decode(&valid, &[0x72; 32])?.records.len(), 1);

        for weak in [identity_point(), order_two_point()] {
            let wire = seal(rotation(weak))?;
            // The legitimate member signed this carrier; only its unused
            // recovery verification key is inadmissible.
            segment::verify_signature(&wire)?;
            assert!(matches!(segment::decode(&wire, &[0x72; 32]),
                Err(Error::Corrupted(message)) if message == "Invalid Ed25519 public key"));
        }
        Ok(())
    }

    #[test]
    fn stored_segment_rejects_weak_signer_and_signature_point() -> Result<()> {
        segment::decode(STORED_SEGMENT, &[0x72; 32])?;
        let mut forged = STORED_SEGMENT.to_vec();
        forged[32..64].copy_from_slice(&identity_point());
        let signature_start = forged.len() - SIGNATURE_BYTES;
        forged[signature_start..].fill(0);
        forged[signature_start..signature_start + 32].copy_from_slice(&identity_point());
        assert!(matches!(segment::decode(&forged, &[0x72; 32]),
            Err(Error::Corrupted(message)) if message == "Invalid Ed25519 public key"));

        let mut weak_r = STORED_SEGMENT.to_vec();
        weak_r[signature_start..signature_start + 32].copy_from_slice(&order_two_point());
        assert!(matches!(segment::decode(&weak_r, &[0x72; 32]),
            Err(Error::Corrupted(message)) if message == "Invalid Ed25519 signature point"));
        Ok(())
    }

    #[test]
    fn seed_round_trips_and_signatures_bind_the_device() {
        let key = DeviceKey::generate().unwrap();
        let again = DeviceKey::from_seed(key.seed_bytes()).unwrap();
        assert_eq!(key.device_id(), again.device_id());
        assert_eq!(key.kx_public(), again.kx_public());
        let signature = key.sign(b"message");
        verify_device_signature(&key.device_id(), b"message", &signature).unwrap();
        assert!(verify_device_signature(&key.device_id(), b"other", &signature).is_err());
        let other = DeviceKey::generate().unwrap();
        assert!(verify_device_signature(&other.device_id(), b"message", &signature).is_err());
        assert_ne!(&key.kx_public()[..], &key.device_id().0[..]);
    }
}
