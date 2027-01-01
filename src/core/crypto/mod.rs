//! # Cryptography Module
//!
//! Provides encryption/decryption, key management, and related functionality.
//!
//! ## Encryption Algorithms
//!
//! - **XChaCha20-Poly1305**: 256-bit key and random 192-bit nonce
//! - **Argon2id**: Key derivation, GPU/ASIC resistant
//!
//! ## Quick Start
//!
//! ```rust,no_run
//! use cipherfs::core::crypto::{XChaCha20Cipher, KeyManager, Cipher};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! // Create cipher
//! let cipher = XChaCha20Cipher::new();
//!
//! // Generate key
//! let key = cipher.generate_key();
//!
//! // Encrypt data
//! let plaintext = b"Hello, World!";
//! let (nonce, encrypted) = cipher.encrypt(plaintext, &key)?;
//!
//! // Decrypt data
//! let decrypted = cipher.decrypt(&encrypted, &nonce, &key)?;
//! # Ok(())
//! # }
//! ```

pub use self::algorithm_value::{
    Digest, ID_TEXT_ALPHABET, ID_TEXT_ENCODING, PublicKey, Signature, id_text_length,
    normalize_id_input,
};
pub(in crate::core) use self::algorithm_value::{
    decode_value as decode_id_text, encode_value as encode_id_text,
};
pub use self::algorithms::{
    AlgorithmFamily, AlgorithmInfo, AlgorithmScope, AlgorithmStatus, ChunkingAlgorithm,
    KdfAlgorithm, ObjectNameEncoding, PublicKeyAlgorithm, SignatureAlgorithm, algorithm_info,
    algorithm_registry, public_key_algorithm_length, signature_algorithm_length,
};
pub(in crate::core) use self::cipher::ContentCipher;
pub use self::cipher::{Cipher, XChaCha20Cipher};
pub use self::device_key::{
    DeviceKey, SIGNATURE_BYTES, validate_ed25519_public_key, verify_device_signature,
};
pub use self::key_manager::{
    ARGON2_MAX_ITERATIONS, ARGON2_MAX_MEMORY_KIB, ARGON2_MAX_PARALLELISM, Argon2Params, KeyManager,
    PasswordRewrap,
};
pub use self::recovery_key::RecoveryKey;

/// Key type
pub type Key = [u8; 32];

/// Nonce type (XChaCha20 uses 192-bit = 24 bytes)
pub type Nonce = [u8; 24];

/// Encryption algorithm type
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum EncryptionAlgorithm {
    /// XChaCha20-Poly1305 (default)
    XChaCha20Poly1305 = 1,
}

impl Default for EncryptionAlgorithm {
    fn default() -> Self {
        Self::XChaCha20Poly1305
    }
}

impl TryFrom<u8> for EncryptionAlgorithm {
    type Error = crate::core::Error;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::XChaCha20Poly1305),
            _ => Err(crate::core::Error::Corrupted(format!(
                "Unknown encryption algorithm: {}",
                value
            ))),
        }
    }
}

/// Hash algorithm type
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum HashAlgorithm {
    /// Blake3 (default, 32-byte output)
    Blake3 = 1,
}

impl Default for HashAlgorithm {
    fn default() -> Self {
        Self::Blake3
    }
}

impl TryFrom<u8> for HashAlgorithm {
    type Error = crate::core::Error;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::Blake3),
            _ => Err(crate::core::Error::Corrupted(format!(
                "Unknown hash algorithm: {}",
                value
            ))),
        }
    }
}

/// Get output length of hash algorithm
pub fn hash_algorithm_length(algorithm: HashAlgorithm) -> usize {
    match algorithm {
        HashAlgorithm::Blake3 => 32,
    }
}

/// Get nonce length of encryption algorithm
pub fn encryption_algorithm_nonce_length(algorithm: EncryptionAlgorithm) -> usize {
    match algorithm {
        EncryptionAlgorithm::XChaCha20Poly1305 => 24, // 192-bit
    }
}

/// Calculate Blake3 hash
pub fn hash_blake3(data: &[u8]) -> Vec<u8> {
    use blake3::Hasher;
    let mut hasher = Hasher::new();
    hasher.update(data);
    hasher.finalize().as_bytes().to_vec()
}

/// Fill `dest` from the operating system CSPRNG.
#[cfg_attr(test, track_caller)]
pub fn fill_random(dest: &mut [u8]) -> crate::core::Result<()> {
    #[cfg(all(test, feature = "sync"))]
    if fixed_randomness::fill(dest) {
        return Ok(());
    }
    use rand::TryRng;
    rand::rngs::SysRng
        .try_fill_bytes(dest)
        .map_err(|_| crate::core::Error::encryption("Operating system randomness unavailable"))
}

/// Fill `dest` from the operating system CSPRNG where no error can be
/// returned; aborts the operation by panicking if the OS source fails, as
/// `OsRng::fill_bytes` always did.
#[cfg_attr(test, track_caller)]
pub fn fill_random_infallible(dest: &mut [u8]) {
    #[cfg(all(test, feature = "sync"))]
    if fixed_randomness::fill(dest) {
        return;
    }
    use rand::Rng;
    rand::rand_core::UnwrapErr(rand::rngs::SysRng).fill_bytes(dest);
}

/// The operating system CSPRNG as a generator, for libraries that draw from one.
pub(in crate::core) struct SystemRandom;

impl rand::TryRng for SystemRandom {
    type Error = std::convert::Infallible;

    fn try_next_u32(&mut self) -> std::result::Result<u32, Self::Error> {
        let mut bytes = [0u8; 4];
        fill_random_infallible(&mut bytes);
        Ok(u32::from_le_bytes(bytes))
    }

    fn try_next_u64(&mut self) -> std::result::Result<u64, Self::Error> {
        let mut bytes = [0u8; 8];
        fill_random_infallible(&mut bytes);
        Ok(u64::from_le_bytes(bytes))
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> std::result::Result<(), Self::Error> {
        fill_random_infallible(dest);
        Ok(())
    }
}

impl rand::TryCryptoRng for SystemRandom {}

/// Repeatable bytes in place of the operating system CSPRNG, for the test that
/// rebuilds a published store byte for byte. Only test builds contain it, and it
/// covers only the thread that holds the guard.
#[cfg(all(test, feature = "sync"))]
pub(in crate::core) mod fixed_randomness {
    use std::cell::RefCell;
    use std::collections::BTreeMap;

    thread_local! {
        static DRAWS: RefCell<Option<BTreeMap<String, u64>>> = const { RefCell::new(None) };
    }

    /// Restores the operating system CSPRNG when dropped.
    pub(in crate::core) struct Guard(());

    pub(in crate::core) fn install() -> Guard {
        DRAWS.with(|draws| *draws.borrow_mut() = Some(BTreeMap::new()));
        Guard(())
    }

    impl Drop for Guard {
        fn drop(&mut self) {
            DRAWS.with(|draws| *draws.borrow_mut() = None);
        }
    }

    /// Each source file that draws has its own sequence, so a draw that is added
    /// for local storage does not move the ones that reach a store.
    #[track_caller]
    pub(super) fn fill(dest: &mut [u8]) -> bool {
        let file = std::panic::Location::caller().file().replace('\\', "/");
        let mut parts = file.rsplit('/');
        let name = parts.next().unwrap_or_default();
        let source = format!("{}/{name}", parts.next().unwrap_or_default());
        DRAWS.with(|draws| {
            let mut draws = draws.borrow_mut();
            let Some(draws) = draws.as_mut() else {
                return false;
            };
            let count = draws.entry(source.clone()).or_default();
            *count += 1;
            blake3::Hasher::new_derive_key("cipherfs synthetic test randomness")
                .update(format!("{source} {count}").as_bytes())
                .finalize_xof()
                .fill(dest);
            true
        })
    }
}

/// Borrow `bytes` as a fixed-size AEAD nonce, rejecting a wrong length.
pub(in crate::core) fn aead_nonce<U: chacha20poly1305::aead::array::ArraySize>(
    bytes: &[u8],
) -> crate::core::Result<&chacha20poly1305::aead::array::Array<u8, U>> {
    <&chacha20poly1305::aead::array::Array<u8, U>>::try_from(bytes)
        .map_err(|_| crate::core::Error::Corrupted("Invalid AEAD nonce length".into()))
}

mod algorithm_value;
mod algorithms;
mod cipher;
mod device_key;
pub(in crate::core) mod hybrid_kem;
mod key_manager;
pub mod memory;
pub(in crate::core) mod recovery_key;
pub mod seal;
pub(in crate::core) mod text;

#[cfg(test)]
#[allow(clippy::unwrap_used)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn test_algorithm_default() {
        let algo = EncryptionAlgorithm::default();
        assert_eq!(algo, EncryptionAlgorithm::XChaCha20Poly1305);
    }
}
