//! X-Wing recipient key admission and ciphertext framing.

use crate::core::{Error, Result};
use curve25519_dalek::MontgomeryPoint;
use x_wing::{
    DecapsulationKeyRejectNonContrib, Decapsulator, EncapsulationKey, KeyExport, TryKeyInit,
};

pub const RECIPIENT_KEY_BYTES: usize = 1216;
pub(in crate::core) const KEM_CIPHERTEXT_BYTES: usize = 1120;
const ML_KEM_COEFFICIENT_BYTES: usize = 1152;
const ML_KEM_MODULUS: u16 = 3329;
const X25519_BYTES: usize = 32;

pub(in crate::core) type RecipientKey = [u8; RECIPIENT_KEY_BYTES];
pub(in crate::core) type KemCiphertext = [u8; KEM_CIPHERTEXT_BYTES];

pub(in crate::core) fn recipient_public_key(seed: &[u8; 32]) -> RecipientKey {
    DecapsulationKeyRejectNonContrib::from(*seed)
        .encapsulation_key()
        .to_bytes()
        .into()
}

pub(in crate::core) fn validate_x25519_coordinate(value: &[u8; X25519_BYTES]) -> Result<()> {
    let mut modulus = [0xff; X25519_BYTES];
    modulus[0] = 0xed;
    modulus[31] = 0x7f;
    if value.iter().rev().cmp(modulus.iter().rev()).is_ge() {
        return Err(Error::Corrupted("Noncanonical X25519 coordinate".into()));
    }
    Ok(())
}

pub(in crate::core) fn validated_encapsulation_key(
    value: &RecipientKey,
) -> Result<EncapsulationKey> {
    let coordinates = value.last_chunk::<X25519_BYTES>().ok_or_else(|| {
        Error::Corrupted("Missing X25519 coordinate in X-Wing recipient key".into())
    })?;
    validate_x25519_coordinate(coordinates)?;
    if MontgomeryPoint(*coordinates)
        .mul_clamped([0x42; 32])
        .to_bytes()
        == [0; 32]
    {
        return Err(Error::Corrupted(
            "Non-contributory X-Wing recipient key".into(),
        ));
    }

    let (coefficients, _) = value[..ML_KEM_COEFFICIENT_BYTES].as_chunks::<3>();
    for &[a, b, c] in coefficients {
        let low = u16::from(a) | (u16::from(b & 0x0f) << 8);
        let high = u16::from(b >> 4) | (u16::from(c) << 4);
        if low >= ML_KEM_MODULUS || high >= ML_KEM_MODULUS {
            return Err(Error::Corrupted(
                "Noncanonical ML-KEM public coefficient".into(),
            ));
        }
    }

    EncapsulationKey::new_from_slice(value)
        .map_err(|_| Error::Corrupted("Invalid X-Wing recipient key".into()))
}

pub(in crate::core) fn validate_kem_ciphertext(value: &KemCiphertext) -> Result<()> {
    let coordinate = value
        .last_chunk::<X25519_BYTES>()
        .ok_or_else(|| Error::Corrupted("Missing X25519 coordinate in X-Wing ciphertext".into()))?;
    validate_x25519_coordinate(coordinate)?;
    if MontgomeryPoint(*coordinate)
        .mul_clamped([0x42; 32])
        .to_bytes()
        == [0; 32]
    {
        return Err(Error::Corrupted(
            "Non-contributory X25519 coordinate in X-Wing ciphertext".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::wire::{generated as pb, index::recipient_key_from_proto};

    #[test]
    fn recipient_admission_checks_unused_keys_and_rejects_invalid_coordinates() -> Result<()> {
        let public = recipient_public_key(&[9; 32]);
        let mut wire = pb::PublicKey {
            algorithm: super::super::PublicKeyAlgorithm::XWing.id() as i32,
            value: public.to_vec(),
        };
        assert_eq!(recipient_key_from_proto(&wire)?, public);
        wire.value.pop();
        assert!(recipient_key_from_proto(&wire).is_err());
        wire.value = public.to_vec();
        wire.value[RECIPIENT_KEY_BYTES - 1] |= 0x80;
        assert!(recipient_key_from_proto(&wire).is_err());
        wire.value[RECIPIENT_KEY_BYTES - X25519_BYTES..].fill(0);
        assert!(recipient_key_from_proto(&wire).is_err());
        wire.value = public.to_vec();
        // Set the first 12-bit coefficient to 3329, retaining its neighbor.
        wire.value[0] = 0x01;
        wire.value[1] = (wire.value[1] & 0xf0) | 0x0d;
        assert!(EncapsulationKey::new_from_slice(&wire.value).is_err());
        assert!(recipient_key_from_proto(&wire).is_err());

        let author = crate::core::crypto::DeviceKey::from_seed(&[9; 32])?.device_id();
        let member = crate::core::index::MemberRecord {
            device: author,
            name: "fixture member".into(),
            kx_pk: public,
            role: crate::core::index::Role::Full,
            owner_label: "fixture owner".into(),
            access_role: crate::core::index::AccessRole::ReadWrite,
            added_by: author,
            sealed_epoch_key_bundle: Vec::new(),
            recovery_proof: Vec::new(),
            enrollment_epoch: crate::core::index::KeyEpoch([0; 32]),
            max_format: 1,
            readable_content_schemes: None,
        };
        let mut stored = crate::core::wire::records::member_to_proto(&member)?;
        assert_eq!(
            crate::core::wire::records::member_from_proto(&stored)?,
            member
        );
        stored.key_exchange_public_key = Some(wire);
        assert!(crate::core::wire::records::member_from_proto(&stored).is_err());
        Ok(())
    }
}
