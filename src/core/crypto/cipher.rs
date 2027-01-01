//! # Encryption/Decryption Interface
//!
//! Provides unified encryption/decryption interface.

use super::{EncryptionAlgorithm, Key, Nonce};
use crate::core::{Error, Result};

/// File-content AEAD selected by an authenticated file manifest.
///
/// Uses each algorithm's actual nonce size, as does the public `Cipher` API.
#[derive(Debug, Clone, Copy)]
pub(in crate::core) struct ContentCipher(EncryptionAlgorithm);

impl ContentCipher {
    pub(in crate::core) fn new(algorithm: EncryptionAlgorithm) -> Self {
        Self(algorithm)
    }

    pub(in crate::core) fn nonce_size(&self) -> usize {
        super::encryption_algorithm_nonce_length(self.0)
    }

    pub(in crate::core) fn tag_size(&self) -> usize {
        16
    }

    pub(in crate::core) fn encrypt_with_aad(
        &self,
        plaintext: &[u8],
        aad: &[u8],
        key: &Key,
    ) -> Result<(Vec<u8>, Vec<u8>)> {
        let mut nonce = vec![0; self.nonce_size()];
        super::fill_random(&mut nonce)
            .map_err(|_| Error::encryption("Failed to generate a content nonce"))?;
        let ciphertext = match self.0 {
            EncryptionAlgorithm::XChaCha20Poly1305 => {
                encrypt_content::<chacha20poly1305::XChaCha20Poly1305>(plaintext, &nonce, aad, key)?
            }
        };
        Ok((nonce, ciphertext))
    }

    pub(in crate::core) fn encrypt_owned_with_aad(
        &self,
        mut plaintext: Vec<u8>,
        aad: &[u8],
        key: &Key,
    ) -> Result<(Vec<u8>, Vec<u8>)> {
        let mut nonce = vec![0; self.nonce_size()];
        super::fill_random(&mut nonce)
            .map_err(|_| Error::encryption("Failed to generate a content nonce"))?;
        plaintext
            .try_reserve_exact(self.tag_size())
            .map_err(|error| Error::encryption(format!("Cannot reserve content tag: {error}")))?;
        match self.0 {
            EncryptionAlgorithm::XChaCha20Poly1305 => encrypt_content_in_place::<
                chacha20poly1305::XChaCha20Poly1305,
            >(
                &mut plaintext, &nonce, aad, key
            )?,
        }
        Ok((nonce, plaintext))
    }

    pub(in crate::core) fn decrypt_with_aad(
        &self,
        ciphertext: &[u8],
        nonce: &[u8],
        aad: &[u8],
        key: &Key,
    ) -> Result<Vec<u8>> {
        let mut plaintext = ciphertext.to_vec();
        self.decrypt_in_place_with_aad(&mut plaintext, nonce, aad, key)?;
        Ok(plaintext)
    }

    pub(in crate::core) fn decrypt_in_place_with_aad(
        &self,
        ciphertext: &mut Vec<u8>,
        nonce: &[u8],
        aad: &[u8],
        key: &Key,
    ) -> Result<()> {
        if nonce.len() != self.nonce_size() {
            return Err(Error::decryption("Invalid content nonce length"));
        }
        if ciphertext.len() < self.tag_size() {
            return Err(Error::decryption("Truncated content authentication tag"));
        }
        match self.0 {
            EncryptionAlgorithm::XChaCha20Poly1305 => decrypt_content_in_place::<
                chacha20poly1305::XChaCha20Poly1305,
            >(ciphertext, nonce, aad, key),
        }
    }
}

fn encrypt_content<C>(plaintext: &[u8], nonce: &[u8], aad: &[u8], key: &Key) -> Result<Vec<u8>>
where
    C: chacha20poly1305::aead::Aead + chacha20poly1305::aead::KeyInit,
{
    use chacha20poly1305::aead::Payload;
    let cipher = C::new_from_slice(key)
        .map_err(|_| Error::encryption("Content key initialization failed"))?;
    cipher
        .encrypt(
            crate::core::crypto::aead_nonce(nonce)?,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| Error::encryption("Content encryption failed"))
}

fn encrypt_content_in_place<C>(
    plaintext: &mut Vec<u8>,
    nonce: &[u8],
    aad: &[u8],
    key: &Key,
) -> Result<()>
where
    C: chacha20poly1305::aead::AeadInOut + chacha20poly1305::aead::KeyInit,
{
    let cipher = C::new_from_slice(key)
        .map_err(|_| Error::encryption("Content key initialization failed"))?;
    cipher
        .encrypt_in_place(crate::core::crypto::aead_nonce(nonce)?, aad, plaintext)
        .map_err(|_| Error::encryption("Content encryption failed"))
}

fn decrypt_content_in_place<C>(
    ciphertext: &mut Vec<u8>,
    nonce: &[u8],
    aad: &[u8],
    key: &Key,
) -> Result<()>
where
    C: chacha20poly1305::aead::AeadInOut + chacha20poly1305::aead::KeyInit,
{
    let cipher = C::new_from_slice(key)
        .map_err(|_| Error::decryption("Content key initialization failed"))?;
    cipher
        .decrypt_in_place(crate::core::crypto::aead_nonce(nonce)?, aad, ciphertext)
        .map_err(|_| Error::decryption("Content authentication failed"))
}

/// Encryption interface
///
/// All encryption algorithms must implement this trait.
pub trait Cipher: Send + Sync {
    /// Get encryption algorithm
    fn algorithm(&self) -> EncryptionAlgorithm;

    /// Get nonce size (bytes)
    fn nonce_size(&self) -> usize {
        24 // Default for XChaCha20
    }

    /// Get authentication tag size (bytes)
    fn tag_size(&self) -> usize {
        16 // Default tag size
    }

    /// Encrypt data
    ///
    /// # Parameters
    ///
    /// - `plaintext`: Plaintext data
    /// - `key`: Encryption key
    ///
    /// # Returns
    ///
    /// Returns `(nonce, ciphertext)`, where nonce is randomly generated at
    /// the algorithm's actual nonce size,
    /// and ciphertext contains encrypted data with authentication tag.
    ///
    /// # Example
    ///
    /// ```rust,no_run
    /// use cipherfs::core::crypto::{Cipher, XChaCha20Cipher};
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let cipher = XChaCha20Cipher::new();
    /// let key = cipher.generate_key();
    ///
    /// let plaintext = b"Hello, World!";
    /// let (nonce, ciphertext) = cipher.encrypt(plaintext, &key)?;
    /// # Ok(())
    /// # }
    /// ```
    fn encrypt(&self, plaintext: &[u8], key: &Key) -> Result<(Vec<u8>, Vec<u8>)>;

    /// Decrypt data
    ///
    /// # Parameters
    ///
    /// - `ciphertext`: Ciphertext data (includes authentication tag)
    /// - `nonce`: Nonce used during encryption, with exactly `nonce_size()` bytes
    /// - `key`: Decryption key
    ///
    /// # Returns
    ///
    /// Returns decrypted plaintext data.
    ///
    /// # Errors
    ///
    /// Returns `Error::DecryptionError` if ciphertext is tampered with or authentication fails.
    ///
    /// # Example
    ///
    /// ```rust,no_run
    /// use cipherfs::core::crypto::{Cipher, XChaCha20Cipher};
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let cipher = XChaCha20Cipher::new();
    /// let key = cipher.generate_key();
    ///
    /// let plaintext = b"Hello, World!";
    /// let (nonce, ciphertext) = cipher.encrypt(plaintext, &key)?;
    ///
    /// let decrypted = cipher.decrypt(&ciphertext, &nonce, &key)?;
    /// assert_eq!(decrypted, plaintext);
    /// # Ok(())
    /// # }
    /// ```
    fn decrypt(&self, ciphertext: &[u8], nonce: &[u8], key: &Key) -> Result<Vec<u8>>;

    /// Generate random key
    ///
    /// # Returns
    ///
    /// Returns a 256-bit (32 byte) random key.
    fn generate_key(&self) -> Key {
        let mut key = [0u8; 32];
        super::fill_random_infallible(&mut key);
        key
    }

    /// Generate random nonce
    ///
    /// # Returns
    ///
    /// Returns a randomly generated nonce with exactly `nonce_size()` bytes.
    fn generate_nonce(&self) -> Vec<u8> {
        let mut nonce = vec![0u8; self.nonce_size()];
        super::fill_random_infallible(&mut nonce);
        nonce
    }
}

/// XChaCha20-Poly1305 encryption implementation
///
/// This is the default encryption algorithm for CipherFS.
///
/// # Why XChaCha20-Poly1305?
///
/// - **192-bit nonce**: Makes random nonce collisions negligibly unlikely
/// - **No counter needed**: Can safely generate nonce randomly
/// - **Cross-platform performance**: Pure software implementation, no hardware acceleration needed
/// - **Wide support**: Supported by libsodium, ring, and other libraries
#[derive(Debug, Clone, Default)]
pub struct XChaCha20Cipher;

impl XChaCha20Cipher {
    /// Create new XChaCha20-Poly1305 cipher
    pub fn new() -> Self {
        Self
    }
}

impl Cipher for XChaCha20Cipher {
    fn algorithm(&self) -> EncryptionAlgorithm {
        EncryptionAlgorithm::XChaCha20Poly1305
    }

    fn encrypt(&self, plaintext: &[u8], key: &Key) -> Result<(Vec<u8>, Vec<u8>)> {
        use chacha20poly1305::XChaCha20Poly1305;
        use chacha20poly1305::aead::{Aead, KeyInit};

        // Generate random nonce
        let nonce = self.generate_nonce();

        // Create cipher
        let cipher = XChaCha20Poly1305::new(key.into());
        let xnonce = crate::core::crypto::aead_nonce(&nonce)?;

        // Encrypt
        cipher
            .encrypt(xnonce, plaintext)
            .map(|ciphertext| (nonce, ciphertext))
            .map_err(|e| Error::encryption(format!("XChaCha20 encryption failed: {}", e)))
    }

    fn decrypt(&self, ciphertext: &[u8], nonce: &[u8], key: &Key) -> Result<Vec<u8>> {
        use chacha20poly1305::XChaCha20Poly1305;
        use chacha20poly1305::aead::{Aead, KeyInit};

        // Verify nonce length
        if nonce.len() != 24 {
            return Err(Error::decryption(format!(
                "Invalid nonce length: expected 24, got {}",
                nonce.len()
            )));
        }

        // Create cipher
        let cipher = XChaCha20Poly1305::new(key.into());
        let xnonce = crate::core::crypto::aead_nonce(nonce)?;

        // Decrypt
        cipher
            .decrypt(xnonce, ciphertext)
            .map_err(|e| Error::decryption(format!("XChaCha20 decryption failed: {}", e)))
    }
}

impl XChaCha20Cipher {
    /// Encrypt with a fresh random nonce and authenticated context.
    pub fn encrypt_with_aad(
        &self,
        plaintext: &[u8],
        aad: &[u8],
        key: &Key,
    ) -> Result<(Nonce, Vec<u8>)> {
        use chacha20poly1305::XChaCha20Poly1305;
        use chacha20poly1305::aead::{Aead, KeyInit, Payload};

        let mut nonce = [0u8; 24];
        super::fill_random(&mut nonce)?;
        let cipher = XChaCha20Poly1305::new(key.into());
        let ciphertext = cipher
            .encrypt(
                crate::core::crypto::aead_nonce(&nonce)?,
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|e| Error::encryption(format!("XChaCha20 encryption failed: {}", e)))?;
        Ok((nonce, ciphertext))
    }

    /// Authenticate both ciphertext and its context before releasing plaintext.
    pub fn decrypt_with_aad(
        &self,
        ciphertext: &[u8],
        nonce: &[u8],
        aad: &[u8],
        key: &Key,
    ) -> Result<Vec<u8>> {
        use chacha20poly1305::XChaCha20Poly1305;
        use chacha20poly1305::aead::{Aead, KeyInit, Payload};

        if nonce.len() != 24 {
            return Err(Error::decryption("Invalid XChaCha20 nonce length"));
        }
        let cipher = XChaCha20Poly1305::new(key.into());
        cipher
            .decrypt(
                crate::core::crypto::aead_nonce(nonce)?,
                Payload {
                    msg: ciphertext,
                    aad,
                },
            )
            .map_err(|e| Error::decryption(format!("XChaCha20 authentication failed: {}", e)))
    }

    /// Encrypt data with specified nonce
    pub fn encrypt_with_nonce(
        &self,
        plaintext: &[u8],
        nonce: &Nonce,
        key: &Key,
    ) -> Result<Vec<u8>> {
        use chacha20poly1305::XChaCha20Poly1305;
        use chacha20poly1305::aead::{Aead, KeyInit};

        // Create cipher
        let cipher = XChaCha20Poly1305::new(key.into());
        let xnonce = crate::core::crypto::aead_nonce(nonce)?;

        // Encrypt
        cipher
            .encrypt(xnonce, plaintext)
            .map_err(|e| Error::encryption(format!("XChaCha20 encryption failed: {}", e)))
    }

    /// Encrypt data with a nonce slice containing exactly 24 bytes.
    pub fn encrypt_with_nonce_slice(
        &self,
        plaintext: &[u8],
        nonce: &[u8],
        key: &Key,
    ) -> Result<Vec<u8>> {
        use chacha20poly1305::XChaCha20Poly1305;
        use chacha20poly1305::aead::{Aead, KeyInit};

        // Verify nonce length
        if nonce.len() != 24 {
            return Err(Error::encryption(format!(
                "Invalid nonce length: expected 24, got {}",
                nonce.len()
            )));
        }

        // Create cipher
        let cipher = XChaCha20Poly1305::new(key.into());
        let xnonce = crate::core::crypto::aead_nonce(nonce)?;

        // Encrypt
        cipher
            .encrypt(xnonce, plaintext)
            .map_err(|e| Error::encryption(format!("XChaCha20 encryption failed: {}", e)))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const CONTENT_ALGORITHMS: [EncryptionAlgorithm; 1] = [EncryptionAlgorithm::XChaCha20Poly1305];

    fn primitive_ciphers() -> [(Box<dyn Cipher>, usize); 1] {
        [(Box::new(XChaCha20Cipher::new()), 24)]
    }

    #[test]
    fn primitive_trait_roundtrips_with_actual_nonce_lengths() {
        let key = [0x93; 32];
        for (cipher, nonce_size_bytes) in primitive_ciphers() {
            assert_eq!(cipher.nonce_size(), nonce_size_bytes);
            let generated_nonce = cipher.generate_nonce();
            assert_eq!(generated_nonce.len(), nonce_size_bytes);
            assert_ne!(generated_nonce, cipher.generate_nonce());
            for plaintext in [b"".as_slice(), b"binary\0content\r\n\xff".as_slice()] {
                let (nonce, ciphertext) = cipher.encrypt(plaintext, &key).unwrap();
                assert_eq!(nonce.len(), nonce_size_bytes);
                assert_eq!(ciphertext.len(), plaintext.len() + 16);
                assert_eq!(
                    cipher.decrypt(&ciphertext, &nonce, &key).unwrap(),
                    plaintext,
                    "algorithm {:?}",
                    cipher.algorithm(),
                );
            }
        }
    }

    #[test]
    fn primitive_trait_rejects_noncanonical_and_padded_nonces() {
        let key = [0x93; 32];
        for (cipher, nonce_size_bytes) in primitive_ciphers() {
            let (nonce, ciphertext) = cipher.encrypt(b"private content", &key).unwrap();
            for nonce_len_bytes in [0, 11, 12, 13, 23, 24, 25] {
                if nonce_len_bytes == nonce_size_bytes {
                    continue;
                }
                let mut invalid_nonce = nonce.clone();
                invalid_nonce.resize(nonce_len_bytes, 0);
                assert!(
                    cipher.decrypt(&ciphertext, &invalid_nonce, &key).is_err(),
                    "algorithm {:?} accepted {nonce_len_bytes} bytes",
                    cipher.algorithm(),
                );
            }
        }
    }

    #[test]
    fn primitive_trait_authenticates_key_nonce_ciphertext_and_tag() {
        let key = [0x93; 32];
        for (cipher, _) in primitive_ciphers() {
            let (nonce, ciphertext) = cipher.encrypt(b"private content", &key).unwrap();
            assert!(cipher.decrypt(&ciphertext, &nonce, &[0x94; 32]).is_err());
            let mut changed_nonce = nonce.clone();
            changed_nonce[0] ^= 1;
            assert!(cipher.decrypt(&ciphertext, &changed_nonce, &key).is_err());
            for changed_index in [0, ciphertext.len() - 1] {
                let mut changed_ciphertext = ciphertext.clone();
                changed_ciphertext[changed_index] ^= 1;
                assert!(cipher.decrypt(&changed_ciphertext, &nonce, &key).is_err());
            }
            assert!(cipher.decrypt(&ciphertext[..15], &nonce, &key).is_err());
            assert!(cipher.decrypt(&[], &nonce, &key).is_err());
        }
    }

    #[test]
    fn content_cipher_roundtrips_empty_and_storage_boundary_lengths() {
        let key = [0x93; 32];
        let aad = b"authenticated-file-manifest/context";
        for algorithm in CONTENT_ALGORITHMS {
            let cipher = ContentCipher::new(algorithm);
            for size_bytes in [0, 1, 4095, 4096, 65_536, 65_537, 1024 * 1024 + 19] {
                let plaintext: Vec<u8> = (0..size_bytes)
                    .map(|index| (index as u8).wrapping_mul(37))
                    .collect();
                let (nonce, ciphertext) = cipher.encrypt_with_aad(&plaintext, aad, &key).unwrap();
                assert_eq!(nonce.len(), cipher.nonce_size());
                assert_eq!(ciphertext.len(), size_bytes + cipher.tag_size());
                assert_eq!(
                    cipher
                        .decrypt_with_aad(&ciphertext, &nonce, aad, &key)
                        .unwrap(),
                    plaintext,
                    "algorithm {algorithm:?}, plaintext length {size_bytes}",
                );
            }
        }
    }

    #[test]
    fn owned_content_buffers_match_the_primitive_and_reuse_reserved_space() {
        let key = [0x93; 32];
        let aad = b"authenticated-file-manifest/context";
        for algorithm in CONTENT_ALGORITHMS {
            let cipher = ContentCipher::new(algorithm);
            for plaintext in [b"".as_slice(), b"binary\0content\r\n\xff".as_slice()] {
                let mut buffer = Vec::with_capacity(plaintext.len() + cipher.tag_size());
                buffer.extend_from_slice(plaintext);
                let original = buffer.as_ptr();
                let (nonce, mut ciphertext) =
                    cipher.encrypt_owned_with_aad(buffer, aad, &key).unwrap();
                let expected = match algorithm {
                    EncryptionAlgorithm::XChaCha20Poly1305 => {
                        encrypt_content::<chacha20poly1305::XChaCha20Poly1305>(
                            plaintext, &nonce, aad, &key,
                        )
                    }
                }
                .unwrap();
                assert_eq!(ciphertext, expected);
                assert_eq!(ciphertext.as_ptr(), original);
                cipher
                    .decrypt_in_place_with_aad(&mut ciphertext, &nonce, aad, &key)
                    .unwrap();
                assert_eq!(ciphertext, plaintext);
                assert_eq!(ciphertext.as_ptr(), original);
            }
        }
    }

    #[test]
    fn content_cipher_authenticates_key_context_nonce_and_ciphertext() {
        let key = [0x93; 32];
        let aad = b"file-identity/storage-kind/ordinal/plaintext-length";
        for algorithm in CONTENT_ALGORITHMS {
            let cipher = ContentCipher::new(algorithm);
            let (nonce, ciphertext) = cipher
                .encrypt_with_aad(b"private content", aad, &key)
                .unwrap();
            assert!(
                cipher
                    .decrypt_with_aad(&ciphertext, &nonce, aad, &[0x94; 32])
                    .is_err()
            );
            assert!(
                cipher
                    .decrypt_with_aad(&ciphertext, &nonce, b"another-file/context", &key)
                    .is_err()
            );
            assert!(
                cipher
                    .decrypt_with_aad(&ciphertext, &nonce, b"", &key)
                    .is_err()
            );
            let mut changed_nonce = nonce.clone();
            changed_nonce[0] ^= 1;
            assert!(
                cipher
                    .decrypt_with_aad(&ciphertext, &changed_nonce, aad, &key)
                    .is_err()
            );
            for changed_index in [0, ciphertext.len() - 1] {
                let mut changed_ciphertext = ciphertext.clone();
                changed_ciphertext[changed_index] ^= 1;
                assert!(
                    cipher
                        .decrypt_with_aad(&changed_ciphertext, &nonce, aad, &key)
                        .is_err()
                );
            }
        }
    }

    #[test]
    fn content_cipher_rejects_truncated_tags_and_noncanonical_nonce_lengths() {
        let key = [0x93; 32];
        for algorithm in CONTENT_ALGORITHMS {
            let cipher = ContentCipher::new(algorithm);
            let (nonce, ciphertext) = cipher.encrypt_with_aad(b"", b"context", &key).unwrap();
            for nonce_len_bytes in [0, 11, 12, 13, 23, 24, 25] {
                if nonce_len_bytes == cipher.nonce_size() {
                    continue;
                }
                let mut noncanonical_nonce = nonce.clone();
                noncanonical_nonce.resize(nonce_len_bytes, 0);
                assert!(
                    cipher
                        .decrypt_with_aad(&ciphertext, &noncanonical_nonce, b"context", &key)
                        .is_err()
                );
            }
            for truncated_len_bytes in [0, cipher.tag_size() - 1] {
                assert!(
                    cipher
                        .decrypt_with_aad(
                            &ciphertext[..truncated_len_bytes],
                            &nonce,
                            b"context",
                            &key,
                        )
                        .is_err()
                );
            }
        }
    }

    #[test]
    fn content_cipher_uses_fresh_nonces_and_cannot_cross_algorithms() {
        let key = [0x93; 32];
        for algorithm in CONTENT_ALGORITHMS {
            let cipher = ContentCipher::new(algorithm);
            let (nonce, ciphertext) = cipher.encrypt_with_aad(b"same", b"context", &key).unwrap();
            let (next_nonce, next_ciphertext) =
                cipher.encrypt_with_aad(b"same", b"context", &key).unwrap();
            assert_ne!(nonce, next_nonce);
            assert_ne!(ciphertext, next_ciphertext);
            for other_algorithm in CONTENT_ALGORITHMS {
                if other_algorithm != algorithm {
                    assert!(
                        ContentCipher::new(other_algorithm)
                            .decrypt_with_aad(&ciphertext, &nonce, b"context", &key)
                            .is_err()
                    );
                }
            }
        }
    }

    #[test]
    fn test_encrypt_decrypt_roundtrip() {
        let cipher = XChaCha20Cipher::new();
        let key = cipher.generate_key();
        let plaintext = b"Hello, World!";

        let (nonce, ciphertext) = cipher.encrypt(plaintext, &key).unwrap();
        let decrypted = cipher.decrypt(&ciphertext, &nonce, &key).unwrap();

        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn test_different_nonce_different_ciphertext() {
        let cipher = XChaCha20Cipher::new();
        let key = cipher.generate_key();
        let plaintext = b"Same content";

        let (nonce1, ciphertext1) = cipher.encrypt(plaintext, &key).unwrap();
        let (nonce2, ciphertext2) = cipher.encrypt(plaintext, &key).unwrap();

        // Nonces should be different
        assert_ne!(nonce1, nonce2);

        // Ciphertexts should be different
        assert_ne!(ciphertext1, ciphertext2);

        // But both should decrypt correctly
        assert_eq!(
            cipher.decrypt(&ciphertext1, &nonce1, &key).unwrap(),
            plaintext
        );
        assert_eq!(
            cipher.decrypt(&ciphertext2, &nonce2, &key).unwrap(),
            plaintext
        );
    }

    #[test]
    fn test_authenticated_context_cannot_be_changed() {
        let cipher = XChaCha20Cipher::new();
        let key = cipher.generate_key();
        let (nonce, ciphertext) = cipher
            .encrypt_with_aad(b"secret", b"file-id/chunk-0", &key)
            .unwrap();
        assert_eq!(
            cipher
                .decrypt_with_aad(&ciphertext, &nonce, b"file-id/chunk-0", &key)
                .unwrap(),
            b"secret",
        );
        assert!(
            cipher
                .decrypt_with_aad(&ciphertext, &nonce, b"file-id/chunk-1", &key)
                .is_err()
        );
        assert!(
            cipher
                .decrypt_with_aad(&ciphertext, &nonce, b"other-file/chunk-0", &key)
                .is_err()
        );
        assert!(
            cipher
                .decrypt_with_aad(&ciphertext, &nonce[..23], b"file-id/chunk-0", &key)
                .is_err()
        );
    }

    #[test]
    fn test_tampered_ciphertext_fails() {
        let cipher = XChaCha20Cipher::new();
        let key = cipher.generate_key();
        let plaintext = b"Secret data";

        let (nonce, mut ciphertext) = cipher.encrypt(plaintext, &key).unwrap();

        // Tamper with ciphertext
        ciphertext[0] ^= 0xff;

        // Decryption should fail
        assert!(cipher.decrypt(&ciphertext, &nonce, &key).is_err());
    }

    #[test]
    fn test_wrong_nonce_fails() {
        let cipher = XChaCha20Cipher::new();
        let key = cipher.generate_key();
        let plaintext = b"Secret data";

        let (_nonce, ciphertext) = cipher.encrypt(plaintext, &key).unwrap();

        // Use wrong nonce
        let wrong_nonce = cipher.generate_nonce();

        // Decryption should fail
        assert!(cipher.decrypt(&ciphertext, &wrong_nonce, &key).is_err());
    }

    #[test]
    fn test_empty_data() {
        let cipher = XChaCha20Cipher::new();
        let key = cipher.generate_key();
        let plaintext = b"";

        let (nonce, ciphertext) = cipher.encrypt(plaintext, &key).unwrap();
        let decrypted = cipher.decrypt(&ciphertext, &nonce, &key).unwrap();

        assert_eq!(decrypted, plaintext);
    }

    #[test]
    fn test_large_data() {
        let cipher = XChaCha20Cipher::new();
        let key = cipher.generate_key();
        let plaintext = vec![0u8; 1024 * 1024]; // 1MB

        let (nonce, ciphertext) = cipher.encrypt(&plaintext, &key).unwrap();
        let decrypted = cipher.decrypt(&ciphertext, &nonce, &key).unwrap();

        assert_eq!(decrypted, plaintext);
    }
}
