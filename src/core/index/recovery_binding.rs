//! Recovery-key self-signature that binds a recovery rotation to its vault.
//!
//! The signature proves only that the holder of the recovery key accepted
//! this vault identity, these two public keys and this epoch. It does not
//! prove that the rotation is the latest one; freshness needs other evidence.

use super::membership::TrustAnchor;
use super::{DeviceId, KeyEpoch};
use crate::core::crypto::RecoveryKey;
use crate::core::crypto::hybrid_kem::RecipientKey;
use crate::core::{Error, Result};

const HASH_BLAKE3: u32 = 1;
const PUBLIC_KEY_ED25519: u32 = 1;
const PUBLIC_KEY_X_WING: u32 = 2;

/// Exact signed message: every field has a fixed length, so the encoding is unique.
pub(in crate::core) fn rotation_message(
    anchor: &TrustAnchor,
    recovery_pk: &RecipientKey,
    recovery_verify_pk: &[u8; 32],
    epoch: KeyEpoch,
) -> Vec<u8> {
    [
        crate::core::format::labels::RECOVERY_ROTATION.as_bytes(),
        &[0],
        &anchor.vault_id.0,
        &PUBLIC_KEY_ED25519.to_be_bytes(),
        &anchor.genesis_device.0,
        &HASH_BLAKE3.to_be_bytes(),
        &anchor.genesis_hash,
        &PUBLIC_KEY_X_WING.to_be_bytes(),
        recovery_pk,
        &PUBLIC_KEY_ED25519.to_be_bytes(),
        recovery_verify_pk,
        &HASH_BLAKE3.to_be_bytes(),
        &epoch.0,
    ]
    .concat()
}

/// Sign a recovery rotation that opens `epoch` with the new recovery key.
pub(in crate::core) fn sign_rotation(
    anchor: &TrustAnchor,
    recovery: &RecoveryKey,
    epoch: KeyEpoch,
) -> Result<[u8; 64]> {
    if anchor.genesis_hash == [0; 32] {
        return Err(Error::Corrupted(
            "A recovery rotation needs an anchored vault".into(),
        ));
    }
    let recovery_pk = recovery.public_key();
    let recovery_verify_pk = recovery.verification_key();
    let signature = recovery.sign(&rotation_message(
        anchor,
        &recovery_pk,
        &recovery_verify_pk,
        epoch,
    ));
    crate::core::helpers::try_bytes_into(&signature)
}

/// Whether `signature` is a valid self-signature by `recovery_verify_pk` binding
/// `(anchor, recovery_pk, recovery_verify_pk, epoch)`.
pub(in crate::core) fn verify_rotation_signature(
    anchor: &TrustAnchor,
    recovery_pk: &RecipientKey,
    recovery_verify_pk: &[u8; 32],
    epoch: KeyEpoch,
    signature: &[u8; 64],
) -> bool {
    crate::core::crypto::verify_device_signature(
        &DeviceId(*recovery_verify_pk),
        &rotation_message(anchor, recovery_pk, recovery_verify_pk, epoch),
        signature,
    )
    .is_ok()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::core::index::VaultId;

    fn anchor() -> TrustAnchor {
        TrustAnchor {
            vault_id: VaultId([1; 16]),
            genesis_device: crate::core::crypto::DeviceKey::from_seed(&[2; 32])
                .unwrap()
                .device_id(),
            genesis_hash: [3; 32],
        }
    }

    #[test]
    fn rotation_signature_binds_vault_keys_and_epoch() {
        let key = RecoveryKey::generate().unwrap();
        let epoch = KeyEpoch([4; 32]);
        let signature = sign_rotation(&anchor(), &key, epoch).unwrap();
        assert!(verify_rotation_signature(
            &anchor(),
            &key.public_key(),
            &key.verification_key(),
            epoch,
            &signature
        ));
        assert_eq!(
            rotation_message(&anchor(), &key.public_key(), &key.verification_key(), epoch).len(),
            30 + 16 + 4 + 32 + 4 + 32 + 4 + 1216 + 4 + 32 + 4 + 32
        );
        for size in [1215, 1216, 1217] {
            let mut bytes = key.public_key().to_vec();
            bytes.resize(size, 0);
            let recipient = RecipientKey::try_from(bytes.as_slice());
            assert_eq!(recipient.is_ok(), size == 1216);
            if let Ok(pk) = recipient {
                let message = rotation_message(&anchor(), &pk, &key.verification_key(), epoch);
                assert_eq!(message.len(), 1410);
            }
        }
        let mut other = anchor();
        other.genesis_hash = [5; 32];
        assert!(!verify_rotation_signature(
            &other,
            &key.public_key(),
            &key.verification_key(),
            epoch,
            &signature
        ));
        let mut other = anchor();
        other.vault_id = VaultId([6; 16]);
        assert!(!verify_rotation_signature(
            &other,
            &key.public_key(),
            &key.verification_key(),
            epoch,
            &signature
        ));
        let other_key = RecoveryKey::generate().unwrap();
        assert!(!verify_rotation_signature(
            &anchor(),
            &key.public_key(),
            &key.verification_key(),
            KeyEpoch([7; 32]),
            &signature
        ));
        assert!(!verify_rotation_signature(
            &anchor(),
            &other_key.public_key(),
            &key.verification_key(),
            epoch,
            &signature
        ));
        assert!(!verify_rotation_signature(
            &anchor(),
            &key.public_key(),
            &other_key.verification_key(),
            epoch,
            &signature
        ));
    }
}
