//! User-held recovery secret with distinct X-Wing and enrollment signing seeds.

use crate::core::{Error, Result};
use ed25519_dalek::{Signer, SigningKey};
use zeroize::Zeroizing;

pub(in crate::core) const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const KEY_BYTES: usize = 32;
const CHECK_BYTES: usize = 2;
const ENCODED_CHARS: usize = ((KEY_BYTES + CHECK_BYTES) * 8).div_ceil(5);
/// A secret shown once when a vault is created and kept by the user.
///
/// Its text form is 55 Crockford base32 characters in groups of five,
/// including a checksum that catches typing mistakes.
pub struct RecoveryKey(super::memory::LockedKey);

impl std::fmt::Debug for RecoveryKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("RecoveryKey(***)")
    }
}

impl RecoveryKey {
    /// A fixed synthetic key for public test vectors.
    #[cfg(test)]
    pub(in crate::core) fn from_secret_for_test(secret: [u8; KEY_BYTES]) -> Result<Self> {
        Ok(Self(super::memory::LockedKey::new(&secret)?))
    }

    pub(in crate::core) fn generate() -> Result<Self> {
        super::memory::harden_process_memory()?;
        let mut key = Zeroizing::new([0u8; KEY_BYTES]);
        crate::core::crypto::fill_random(&mut *key)?;
        Ok(Self(super::memory::LockedKey::new(&key)?))
    }

    fn checksum(key: &[u8; KEY_BYTES]) -> [u8; CHECK_BYTES] {
        let hash = blake3::derive_key(crate::core::format::labels::RECOVERY_CHECKSUM, key);
        [hash[0], hash[1]]
    }

    /// The text the user writes down; it contains the whole secret.
    pub fn to_text(&self) -> agent_first_data::secret::SecretString {
        let mut bytes = Zeroizing::new([0u8; KEY_BYTES + CHECK_BYTES]);
        bytes[..KEY_BYTES].copy_from_slice(&*self.0);
        bytes[KEY_BYTES..].copy_from_slice(&Self::checksum(&self.0));
        let mut text = Zeroizing::new(String::with_capacity(ENCODED_CHARS + 10));
        for index in 0..ENCODED_CHARS {
            if index > 0 && index % 5 == 0 {
                text.push('-');
            }
            let mut value = 0usize;
            for bit in index * 5..index * 5 + 5 {
                let set = bytes
                    .get(bit / 8)
                    .is_some_and(|byte| byte & (0x80 >> (bit % 8)) != 0);
                value = (value << 1) | usize::from(set);
            }
            text.push(char::from(ALPHABET[value]));
        }
        // Move the finished buffer out; the emptied guard has nothing left to wipe.
        agent_first_data::secret::SecretString::new(std::mem::take(&mut *text))
    }

    /// Parse user input, ignoring case, spaces and hyphens and accepting the
    /// Crockford substitutes `I`/`L` for `1` and `O` for `0`.
    pub fn parse(text: &str) -> Result<Self> {
        super::memory::harden_process_memory()?;
        let invalid = || Error::InvalidConfig("Invalid recovery key".into());
        let mut bytes = Zeroizing::new([0u8; KEY_BYTES + CHECK_BYTES]);
        let mut count = 0usize;
        for character in text.chars() {
            if character == '-' || character.is_whitespace() {
                continue;
            }
            let character = match character.to_ascii_uppercase() {
                'I' | 'L' => '1',
                'O' => '0',
                other => other,
            };
            let value = ALPHABET
                .iter()
                .position(|candidate| char::from(*candidate) == character)
                .ok_or_else(invalid)?;
            if count == ENCODED_CHARS {
                return Err(invalid());
            }
            for offset in 0..5 {
                let bit = count * 5 + offset;
                if value & (0x10 >> offset) == 0 {
                    continue;
                }
                // Padding bits beyond the checksum must be zero.
                let byte = bytes.get_mut(bit / 8).ok_or_else(invalid)?;
                *byte |= 0x80 >> (bit % 8);
            }
            count += 1;
        }
        if count != ENCODED_CHARS {
            return Err(invalid());
        }
        let mut key = Zeroizing::new([0u8; KEY_BYTES]);
        key.copy_from_slice(&bytes[..KEY_BYTES]);
        if bytes[KEY_BYTES..] != Self::checksum(&key) {
            return Err(invalid());
        }
        Ok(Self(super::memory::LockedKey::new(&key)?))
    }

    /// The X-Wing public key used by devices to seal recovery wraps.
    pub fn public_key(&self) -> super::hybrid_kem::RecipientKey {
        super::hybrid_kem::recipient_public_key(&self.kx_seed())
    }

    fn kx_seed(&self) -> Zeroizing<[u8; KEY_BYTES]> {
        Zeroizing::new(blake3::derive_key(
            crate::core::format::labels::RECOVERY_KX,
            &*self.0,
        ))
    }

    fn signing_key(&self) -> SigningKey {
        let seed = Zeroizing::new(blake3::derive_key(
            crate::core::format::labels::RECOVERY_SIGNING_KEY,
            &*self.0,
        ));
        SigningKey::from_bytes(&seed)
    }

    /// Verification key for recovery enrollment proofs, anchored in genesis.
    pub fn verification_key(&self) -> [u8; 32] {
        self.signing_key().verifying_key().to_bytes()
    }

    pub(in crate::core) fn sign(&self, bytes: &[u8]) -> Vec<u8> {
        self.signing_key().sign(bytes).to_bytes().to_vec()
    }

    /// Open an envelope sealed to this recovery public key.
    pub fn open_sealed(
        &self,
        sealed: &[u8],
        label: &str,
        context_fields: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        super::seal::open(&self.kx_seed(), sealed, label, context_fields)
            .map_err(|_| Error::InvalidPassword)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn text_round_trips_tolerates_formatting_and_rejects_typos() {
        // A fixed key keeps the 16-bit checksum outcome deterministic.
        let key = RecoveryKey(
            super::super::memory::LockedKey::new(b"cipherfs fixed recovery key 0001").unwrap(),
        );
        let secret = key.to_text();
        let text = secret.expose_secret();
        assert_eq!(text.len(), ENCODED_CHARS + 10);
        let parsed = RecoveryKey::parse(&text.to_lowercase().replace('-', " ")).unwrap();
        assert_eq!(*parsed.0, *key.0);
        let substituted = text.replace('1', "l").replace('0', "o");
        assert_eq!(*RecoveryKey::parse(&substituted).unwrap().0, *key.0);
        // Changing any one character fails the checksum or the padding check.
        for index in (0..text.len()).filter(|index| text.as_bytes()[*index] != b'-') {
            let mut changed = text.as_bytes().to_vec();
            changed[index] = if changed[index] == b'2' { b'3' } else { b'2' };
            assert!(RecoveryKey::parse(std::str::from_utf8(&changed).unwrap()).is_err());
        }
        assert!(RecoveryKey::parse(&text[..text.len() - 1]).is_err());
        assert!(RecoveryKey::parse(&format!("{text}2")).is_err());
        assert!(RecoveryKey::parse("U").is_err());
        assert_eq!(format!("{key:?}"), "RecoveryKey(***)");
    }

    #[test]
    fn asymmetric_wrap_and_enrollment_key_are_bound_to_the_secret() {
        let key = RecoveryKey::generate().unwrap();
        let wrap =
            super::super::seal::seal(&key.public_key(), b"keys", "test label", b"local").unwrap();
        assert_eq!(
            key.open_sealed(&wrap, "test label", b"local")
                .unwrap()
                .as_slice(),
            b"keys"
        );
        assert!(
            RecoveryKey::generate()
                .unwrap()
                .open_sealed(&wrap, "test label", b"local")
                .is_err()
        );
        assert!(key.open_sealed(&wrap, "test label", b"other").is_err());
        assert_ne!(
            key.public_key().as_slice(),
            key.verification_key().as_slice()
        );
    }
}
