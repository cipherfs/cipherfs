//! Zeroizing protobuf plaintext for independently wrapped device-local secrets.

use super::metadata_generated as pb;
use crate::core::{Error, Result};
use prost::Message;
use prost::encoding::{DecodeContext, WireType, decode_key, decode_varint, skip_field};
use zeroize::{Zeroize, Zeroizing};

impl Zeroize for pb::LocalUnlockSecrets {
    fn zeroize(&mut self) {
        self.device_seed_secret.zeroize();
        self.local_storage_key_secret.zeroize();
    }
}

/// Encode only the secret plaintext; callers retain the existing wrap boundary.
pub(in crate::core) fn encode_local_secrets(seed: &[u8; 32], key: &[u8; 32]) -> Zeroizing<Vec<u8>> {
    let message = Zeroizing::new(pb::LocalUnlockSecrets {
        device_seed_secret: seed.to_vec(),
        local_storage_key_secret: key.to_vec(),
    });
    Zeroizing::new(message.encode_to_vec())
}

/// Restore the existing in-memory layout, never a positional wire representation.
pub(in crate::core) fn decode_local_secrets(body: &[u8]) -> Result<Zeroizing<[u8; 64]>> {
    if body.len() > crate::core::index::segment::MAX_SEGMENT_BYTES {
        return Err(Error::Corrupted(
            "Local secrets exceed the size limit".into(),
        ));
    }
    super::validate_message_profile("LocalUnlockSecrets", body)?;
    // Read borrowed protobuf fields directly into the guarded fixed buffer. Prost's
    // Vec byte adapter otherwise makes an intermediate non-zeroizing Bytes copy.
    let mut secrets = Zeroizing::new([0; 64]);
    let mut cursor = body;
    let mut seed_present = false;
    let mut key_present = false;
    while !cursor.is_empty() {
        let (tag, wire_type) = decode_key(&mut cursor)
            .map_err(|_| Error::Corrupted("Invalid local secrets protobuf".into()))?;
        match tag {
            1 | 2 => {
                if wire_type != WireType::LengthDelimited
                    || decode_varint(&mut cursor)
                        .map_err(|_| Error::Corrupted("Invalid local secrets protobuf".into()))?
                        != 32
                {
                    return Err(Error::Corrupted("Invalid local secrets key lengths".into()));
                }
                let field = cursor
                    .get(..32)
                    .ok_or_else(|| Error::Corrupted("Truncated local secrets field".into()))?;
                if tag == 1 {
                    if seed_present {
                        return Err(Error::Corrupted("Repeated local secrets field".into()));
                    }
                    secrets[..32].copy_from_slice(field);
                    seed_present = true;
                } else {
                    if key_present {
                        return Err(Error::Corrupted("Repeated local secrets field".into()));
                    }
                    secrets[32..].copy_from_slice(field);
                    key_present = true;
                }
                cursor = &cursor[32..];
            }
            _ => skip_field(wire_type, tag, &mut cursor, DecodeContext::default())
                .map_err(|_| Error::Corrupted("Invalid local secrets protobuf".into()))?,
        }
    }
    if !seed_present || !key_present {
        return Err(Error::Corrupted("Missing local secrets fields".into()));
    }
    Ok(secrets)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_polish_local_secret_protobuf_keeps_lengths_and_rejects_duplicates() -> Result<()> {
        let seed = Zeroizing::new([1; 32]);
        let key = Zeroizing::new([2; 32]);
        let mut encoded = encode_local_secrets(&seed, &key);
        let decoded = decode_local_secrets(&encoded)?;
        assert!(decoded[..32] == seed[..]);
        assert!(decoded[32..] == key[..]);
        encoded.extend_from_slice(&[0xa0, 0x06, 7]);
        assert!(decode_local_secrets(&encoded).is_err());
        let mut duplicate_seed = encode_local_secrets(&seed, &key).to_vec();
        duplicate_seed.extend_from_slice(&[0x0a, 0x20]);
        duplicate_seed.extend_from_slice(&seed[..]);
        assert!(decode_local_secrets(&duplicate_seed).is_err());
        let mut duplicate_key = encode_local_secrets(&seed, &key).to_vec();
        duplicate_key.extend_from_slice(&[0x12, 0x20]);
        duplicate_key.extend_from_slice(&key[..]);
        assert!(decode_local_secrets(&duplicate_key).is_err());
        for (seed_length, key_length) in [(0, 32), (31, 32), (33, 32), (32, 0), (32, 31), (32, 33)]
        {
            let message = Zeroizing::new(pb::LocalUnlockSecrets {
                device_seed_secret: vec![1; seed_length],
                local_storage_key_secret: vec![2; key_length],
            });
            let body = Zeroizing::new(message.encode_to_vec());
            assert!(decode_local_secrets(&body).is_err());
        }
        assert!(decode_local_secrets(&[1; 64]).is_err());
        let mut malformed = encode_local_secrets(&seed, &key);
        malformed.extend_from_slice(&[0x1a, 0x05, 0x01]);
        assert!(decode_local_secrets(&malformed).is_err());
        Ok(())
    }
}
