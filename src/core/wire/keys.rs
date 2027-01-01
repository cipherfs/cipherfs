//! Zeroizing protobuf key bundles and explicitly authenticated local AEAD frames.

use std::collections::BTreeMap;

use chacha20poly1305::XChaCha20Poly1305;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use prost::Message;
use zeroize::{Zeroize, Zeroizing};

use super::{
    borrowed::{require_bytes, visit_fields},
    generated as pb, index, required,
};
use crate::core::crypto::{AlgorithmFamily, AlgorithmScope, EncryptionAlgorithm};
use crate::core::index::KeyEpoch;
use crate::core::{Error, Result};

struct SecretBundle(pb::EpochKeyBundle);

pub(in crate::core) fn admission_bundle_key_count(sealed: &[u8]) -> Option<usize> {
    let frame = super::decode_message::<pb::SealedBox>(sealed).ok()?;
    let material_bytes = frame.ciphertext?.ciphertext.len().checked_sub(16)?;
    (material_bytes >= 74 && material_bytes.is_multiple_of(74)).then_some(material_bytes / 74)
}

impl Drop for SecretBundle {
    fn drop(&mut self) {
        for entry in &mut self.0.keys {
            entry.key_secret.zeroize();
        }
    }
}

/// Encode secret keys once, clearing all generated-message copies on every path.
pub(in crate::core) fn encode_epoch_keys<K: std::ops::Deref<Target = [u8; 32]>>(
    keys: &BTreeMap<KeyEpoch, K>,
) -> Zeroizing<Vec<u8>> {
    let bundle = SecretBundle(pb::EpochKeyBundle {
        keys: keys
            .iter()
            .map(|(epoch, key)| pb::EpochKeyMaterial {
                key_epoch: Some(index::epoch_to_proto(*epoch)),
                key_secret: key.to_vec(),
            })
            .collect(),
    });
    Zeroizing::new(bundle.0.encode_to_vec())
}

/// Decode a canonical ordered key map with guarded partial-message cleanup.
pub(in crate::core) fn decode_epoch_keys(
    bytes: &[u8],
) -> Result<BTreeMap<KeyEpoch, Zeroizing<[u8; 32]>>> {
    let keys = decode_epoch_key_material(bytes)?;
    if keys
        .iter()
        .any(|(epoch, key)| KeyEpoch::for_key(key) != *epoch)
    {
        return Err(Error::Corrupted("Epoch key identity mismatch".into()));
    }
    Ok(keys)
}

/// Read a canonical admission bundle and retain the material whose identity binds to its key.
pub(in crate::core) fn decode_admission_epoch_keys(
    bytes: &[u8],
) -> Result<BTreeMap<KeyEpoch, Zeroizing<[u8; 32]>>> {
    let mut keys = decode_epoch_key_material(bytes)?;
    if encode_epoch_keys(&keys).as_slice() != bytes {
        return Err(Error::Corrupted(
            "Noncanonical admission epoch-key bundle".into(),
        ));
    }
    keys.retain(|epoch, key| {
        let valid = KeyEpoch::for_key(key) == *epoch;
        if !valid {
            tracing::warn!(
                ?epoch,
                "Ignoring admission key with a mismatched epoch identity"
            );
        }
        valid
    });
    Ok(keys)
}

fn decode_epoch_key_material(bytes: &[u8]) -> Result<BTreeMap<KeyEpoch, Zeroizing<[u8; 32]>>> {
    if bytes.len() > crate::core::index::segment::MAX_SEGMENT_BYTES {
        return Err(Error::Corrupted("Epoch-key bundle exceeds 32 MiB".into()));
    }
    super::validate_message_profile("EpochKeyBundle", bytes)?;
    let mut output = BTreeMap::new();
    let mut previous = None;
    visit_fields(bytes, |tag, wire_type, body| {
        if tag != 1 {
            return Ok(());
        }
        require_bytes(wire_type)?;
        super::validate_message_profile("EpochKeyMaterial", body)?;
        let mut epoch = None;
        let mut key = Zeroizing::new([0u8; 32]);
        let mut key_present = false;
        visit_fields(body, |tag, wire_type, field| {
            match tag {
                1 => {
                    require_bytes(wire_type)?;
                    let digest: pb::Digest = super::decode_message(field)?;
                    epoch = Some(index::epoch_from_proto(&digest)?);
                }
                2 => {
                    require_bytes(wire_type)?;
                    if field.len() != 32 {
                        return Err(Error::Corrupted("Invalid epoch key length".into()));
                    }
                    key.copy_from_slice(field);
                    key_present = true;
                }
                _ => {}
            }
            Ok(())
        })?;
        let epoch = required(epoch, "epoch-key identity")?;
        if !key_present {
            return Err(Error::Corrupted("Missing epoch key".into()));
        }
        if previous.is_some_and(|known| known >= epoch) {
            return Err(Error::Corrupted(
                "Epoch keys must be strictly ordered".into(),
            ));
        }
        output.insert(epoch, key);
        previous = Some(epoch);
        Ok(())
    })?;
    Ok(output)
}

fn authenticated_aad(label: &str, fields: &[u8], algorithm: EncryptionAlgorithm) -> Vec<u8> {
    let mut aad = label.as_bytes().to_vec();
    aad.push(0);
    aad.extend_from_slice(&algorithm.id().to_be_bytes());
    aad.extend_from_slice(fields);
    aad
}

/// Seal using the current existing primitive, binding algorithm and nonce to context.
pub(in crate::core) fn seal_aead(
    key: &[u8; 32],
    plaintext: &[u8],
    label: &str,
    context_fields: &[u8],
    scope: AlgorithmScope,
) -> Result<pb::AeadCiphertext> {
    let algorithm = EncryptionAlgorithm::XChaCha20Poly1305;
    super::ensure_usable(AlgorithmFamily::Aead, algorithm.id(), scope)?;
    let mut nonce = vec![0u8; 24];
    crate::core::crypto::fill_random(&mut nonce)?;
    let aad = authenticated_aad(label, context_fields, algorithm);
    let ciphertext = XChaCha20Poly1305::new(key.into())
        .encrypt(
            crate::core::crypto::aead_nonce(&nonce)?,
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| Error::Corrupted("Local key-wrap encryption failed".into()))?;
    Ok(pb::AeadCiphertext {
        algorithm: algorithm.id() as i32,
        nonce,
        ciphertext,
    })
}

/// Validate explicit tags before authenticating the original nonce and ciphertext.
pub(in crate::core) fn open_aead(
    key: &[u8; 32],
    frame: &pb::AeadCiphertext,
    label: &str,
    context_fields: &[u8],
    scope: AlgorithmScope,
) -> Result<Zeroizing<Vec<u8>>> {
    let algorithm = EncryptionAlgorithm::try_from(frame.algorithm as u32)?;
    super::ensure_usable(AlgorithmFamily::Aead, algorithm.id(), scope)?;
    if algorithm != EncryptionAlgorithm::XChaCha20Poly1305
        || frame.nonce.len() != 24
        || frame.ciphertext.len() < 16
    {
        return Err(Error::Corrupted("Invalid local key-wrap frame".into()));
    }
    let aad = authenticated_aad(label, context_fields, algorithm);
    XChaCha20Poly1305::new(key.into())
        .decrypt(
            crate::core::crypto::aead_nonce(&frame.nonce)?,
            Payload {
                msg: &frame.ciphertext,
                aad: &aad,
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| Error::Corrupted("Local key-wrap authentication failed".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_polish_epoch_bundle_is_strict_and_preserves_secret_safety() -> Result<()> {
        let key1 = Zeroizing::new([17u8; 32]);
        let key2 = Zeroizing::new([18u8; 32]);
        let keys = BTreeMap::from([
            (KeyEpoch::for_key(&key2), key2),
            (KeyEpoch::for_key(&key1), key1),
        ]);
        let encoded = encode_epoch_keys(&keys);
        assert!(decode_epoch_keys(&encoded)? == keys);
        let mut invalid = SecretBundle(pb::EpochKeyBundle::default());
        invalid
            .0
            .merge(encoded.as_slice())
            .map_err(|_| Error::Corrupted("Fixture key bundle failed to decode".into()))?;
        let second = invalid
            .0
            .keys
            .get(1)
            .ok_or_else(|| Error::Corrupted("Fixture key entry missing".into()))?
            .clone();
        invalid.0.keys.push(second);
        let duplicate = Zeroizing::new(invalid.0.encode_to_vec());
        assert!(decode_epoch_keys(&duplicate).is_err());
        let entry = invalid
            .0
            .keys
            .first()
            .ok_or_else(|| Error::Corrupted("Fixture key entry missing".into()))?;
        let mut duplicate_epoch = entry.encode_to_vec();
        let epoch = entry
            .key_epoch
            .as_ref()
            .ok_or_else(|| Error::Corrupted("Fixture key epoch missing".into()))?
            .encode_to_vec();
        duplicate_epoch.push(0x0a);
        duplicate_epoch.push(epoch.len() as u8);
        duplicate_epoch.extend_from_slice(&epoch);
        let mut duplicate_entry = Vec::with_capacity(duplicate_epoch.len() + 2);
        duplicate_entry.extend_from_slice(&[0x0a, duplicate_epoch.len() as u8]);
        duplicate_entry.extend_from_slice(&duplicate_epoch);
        let duplicate_bundle = Zeroizing::new(duplicate_entry);
        assert!(decode_epoch_keys(&duplicate_bundle).is_err());
        let mut repeated_key = entry.encode_to_vec();
        repeated_key.extend_from_slice(&[0x12, 0x20]);
        repeated_key.extend_from_slice(&entry.key_secret);
        let mut repeated_key_bundle = Vec::with_capacity(repeated_key.len() + 2);
        repeated_key_bundle.extend_from_slice(&[0x0a, repeated_key.len() as u8]);
        repeated_key_bundle.extend_from_slice(&repeated_key);
        assert!(decode_epoch_keys(&Zeroizing::new(repeated_key_bundle)).is_err());
        let mut unknown_entry = entry.encode_to_vec();
        unknown_entry.extend_from_slice(&[0xa0, 0x06, 1]);
        let mut unknown_bundle = Vec::with_capacity(unknown_entry.len() + 5);
        unknown_bundle.extend_from_slice(&[0x0a, unknown_entry.len() as u8]);
        unknown_bundle.extend_from_slice(&unknown_entry);
        unknown_bundle.extend_from_slice(&[0xa0, 0x06, 1]);
        assert!(decode_epoch_keys(&Zeroizing::new(unknown_bundle)).is_err());
        invalid.0.keys.pop();
        invalid
            .0
            .keys
            .get_mut(1)
            .ok_or_else(|| Error::Corrupted("Fixture key entry missing".into()))?
            .key_secret
            .pop();
        let short_key = Zeroizing::new(invalid.0.encode_to_vec());
        assert!(decode_epoch_keys(&short_key).is_err());
        let mut partial = Zeroizing::new(encoded.to_vec());
        partial.push(0);
        assert!(decode_epoch_keys(&partial).is_err());
        Ok(())
    }

    #[test]
    fn tagged_wrap_authenticates_context_metadata_and_rejects_unknown_algorithms() -> Result<()> {
        let key = Zeroizing::new([19u8; 32]);
        let plaintext = Zeroizing::new(vec![20u8; 68]);
        let context = b"synthetic wrap context";
        let scope = AlgorithmScope::LocalAead;
        let frame = seal_aead(&key, &plaintext, "test label", context, scope)?;
        assert!(
            open_aead(&key, &frame, "test label", context, scope)?.as_slice()
                == plaintext.as_slice()
        );
        assert!(open_aead(&key, &frame, "test label", b"different context", scope).is_err());
        assert!(open_aead(&[21u8; 32], &frame, "test label", context, scope).is_err());
        let mut altered = frame.clone();
        altered.nonce[0] ^= 1;
        assert!(open_aead(&key, &altered, "test label", context, scope).is_err());
        for algorithm in [0, 2, 99] {
            altered = frame.clone();
            altered.algorithm = algorithm;
            assert!(open_aead(&key, &altered, "test label", context, scope).is_err());
        }
        Ok(())
    }
}
