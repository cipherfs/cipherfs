//! # Key Management
//!
//! Provides key derivation, storage, and management functionality.
//!
//! ## Key Hierarchy
//!
//! ```text
//! Password
//!     │ Argon2id (m=64MB, t=3, p=4)
//!     ▼
//! KEK (Key Encryption Key)
//!     │ XChaCha20-Poly1305
//!     ▼
//! Master Key (encrypted storage)
//!     │ HKDF
//!     ├──► Metadata Key
//!     ├──► Content Key
//!     └──► Sync Key
//! ```

use super::{Key, Nonce};
use crate::core::{Error, Result};
use argon2::{Algorithm, Argon2, Params, Version, password_hash::phc::SaltString};
use chacha20poly1305::XChaCha20Poly1305;
use zeroize::Zeroize;

/// Key Encryption Key (KEK)
pub type Kek = Key;

/// Master Key
pub type MasterKey = Key;

/// Largest accepted Argon2id memory cost, in KiB (256 MiB).
pub const ARGON2_MAX_MEMORY_KIB: u32 = 256 * 1024;
/// Largest accepted Argon2id iteration count.
pub const ARGON2_MAX_ITERATIONS: u32 = 10;
/// Largest accepted Argon2id parallelism.
pub const ARGON2_MAX_PARALLELISM: u32 = 16;

/// Argon2id parameters
#[derive(Debug, Clone)]
pub struct Argon2Params {
    /// Memory cost (KB)
    pub m_cost: u32,

    /// Time cost (iterations)
    pub t_cost: u32,

    /// Parallelism
    pub parallelism: u32,

    /// Output length (bytes)
    pub output_len: usize,
}

impl Default for Argon2Params {
    fn default() -> Self {
        Self {
            // 64 MB
            m_cost: 64 * 1024,
            // 3 iterations
            t_cost: 3,
            // 4 threads
            parallelism: 4,
            // 256-bit output
            output_len: 32,
        }
    }
}

/// Key manager
///
/// Responsible for key derivation, encrypted storage, and rotation.
pub struct KeyManager {
    /// Argon2id parameters
    argon2_params: Argon2Params,
}

impl KeyManager {
    /// Create new key manager
    pub fn new() -> Self {
        Self {
            argon2_params: Argon2Params::default(),
        }
    }

    /// Create key manager with custom parameters
    pub fn with_params(params: Argon2Params) -> Self {
        Self {
            argon2_params: params,
        }
    }

    /// Derive KEK (Key Encryption Key) from password
    ///
    /// # Parameters
    ///
    /// - `password`: User password
    /// - `salt`: Salt value (should be randomly generated and stored)
    ///
    /// # Returns
    ///
    /// Returns derived KEK.
    ///
    /// # Example
    ///
    /// ```rust,no_run
    /// use cipherfs::core::crypto::KeyManager;
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let manager = KeyManager::new();
    /// let salt = manager.generate_salt();
    /// let kek = manager.derive_kek("my-password", &salt)?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn derive_kek(&self, password: &str, salt: &SaltString) -> Result<Kek> {
        // Stored parameters are untrusted until the wrapped master key opens.
        // Bound their work before Argon2 allocates memory or hashes a password.
        if self.argon2_params.output_len != 32
            || self.argon2_params.m_cost > ARGON2_MAX_MEMORY_KIB
            || self.argon2_params.t_cost > ARGON2_MAX_ITERATIONS
            || self.argon2_params.parallelism > ARGON2_MAX_PARALLELISM
        {
            return Err(Error::InvalidConfig(
                "Argon2 parameters exceed supported limits".into(),
            ));
        }
        // Create Argon2id instance
        let argon2 = Argon2::new(
            Algorithm::Argon2id,
            Version::V0x13,
            Params::new(
                self.argon2_params.m_cost,
                self.argon2_params.t_cost,
                self.argon2_params.parallelism,
                None,
            )
            .map_err(|e| Error::KeyDerivationError(format!("Invalid Argon2 params: {}", e)))?,
        );

        // Derive directly into a zeroizing buffer, avoiding an extra password-hash copy.
        let salt_bytes = salt.to_salt();
        let mut kek = zeroize::Zeroizing::new([0u8; 32]);
        argon2
            .hash_password_into(password.as_bytes(), &salt_bytes, &mut *kek)
            .map_err(|_| Error::KeyDerivationError("Argon2 hashing failed".into()))?;
        Ok(*kek)
    }

    /// Generate random salt
    ///
    /// # Returns
    ///
    /// Returns a randomly generated SaltString.
    pub fn generate_salt(&self) -> SaltString {
        SaltString::generate()
    }

    /// Generate random nonce
    ///
    /// # Returns
    ///
    /// Returns a randomly generated 24-byte nonce.
    pub fn generate_nonce(&self) -> Nonce {
        let mut nonce = [0u8; 24];
        super::fill_random_infallible(&mut nonce);
        nonce
    }

    /// Get Argon2 parameters
    pub fn argon2_params(&self) -> &Argon2Params {
        &self.argon2_params
    }

    /// Encrypt master key
    ///
    /// Encrypt master key using KEK.
    ///
    /// # Parameters
    ///
    /// - `master_key`: Master key to encrypt
    /// - `kek`: Key encryption key
    ///
    /// # Returns
    ///
    /// Returns `(nonce, encrypted_master_key)`.
    pub fn encrypt_master_key(
        &self,
        master_key: &MasterKey,
        kek: &Kek,
    ) -> Result<(Nonce, Vec<u8>)> {
        use chacha20poly1305::aead::{Aead, KeyInit};

        let nonce = self.generate_nonce();
        let cipher = XChaCha20Poly1305::new(kek.into());
        let xnonce = crate::core::crypto::aead_nonce(&nonce)?;

        let encrypted = cipher
            .encrypt(xnonce, &master_key[..])
            .map_err(|e| Error::encryption(format!("Failed to encrypt master key: {}", e)))?;

        Ok((nonce, encrypted))
    }

    /// Decrypt master key
    ///
    /// Decrypt master key using KEK.
    ///
    /// # Parameters
    ///
    /// - `encrypted_master_key`: Encrypted master key
    /// - `nonce`: Nonce used during encryption
    /// - `kek`: Key encryption key
    ///
    /// # Returns
    ///
    /// Returns decrypted master key.
    pub fn decrypt_master_key(
        &self,
        encrypted_master_key: &[u8],
        nonce: &Nonce,
        kek: &Kek,
    ) -> Result<MasterKey> {
        use chacha20poly1305::aead::{Aead, KeyInit};

        let cipher = XChaCha20Poly1305::new(kek.into());
        let xnonce = crate::core::crypto::aead_nonce(nonce)?;

        let decrypted = zeroize::Zeroizing::new(
            cipher
                .decrypt(xnonce, encrypted_master_key)
                .map_err(|e| Error::decryption(format!("Failed to decrypt master key: {}", e)))?,
        );

        if decrypted.len() != 32 {
            return Err(Error::Corrupted(
                "Wrapped master key has an invalid length".into(),
            ));
        }

        let mut master_key = [0u8; 32];
        master_key.copy_from_slice(&decrypted);
        Ok(master_key)
    }

    /// Securely erase key
    ///
    /// Overwrite the supplied key buffer using optimization-resistant zeroize stores.
    ///
    /// # Parameters
    ///
    /// - `key`: Key to erase
    ///
    /// # Security
    ///
    /// - Uses compiler barrier to prevent optimization of erasure
    /// - Clears the supplied buffer before this method returns
    ///
    /// # Example
    ///
    /// ```rust,no_run
    /// use cipherfs::core::crypto::KeyManager;
    ///
    /// # fn main() {
    /// let manager = KeyManager::new();
    /// let mut key = [0x42u8; 32];
    ///
    /// // Use key...
    ///
    /// // Securely erase
    /// manager.secure_erase_key(&mut key);
    ///
    /// // Key is now all zeros
    /// assert_eq!(key, [0u8; 32]);
    /// # }
    /// ```
    pub fn secure_erase_key(&self, key: &mut Key) {
        key.zeroize();
    }

    /// Securely erase nonce
    ///
    /// Use zeroize to securely erase nonce memory.
    ///
    /// # Parameters
    ///
    /// - `nonce`: Nonce to erase
    pub fn secure_erase_nonce(&self, nonce: &mut Nonce) {
        nonce.zeroize();
    }

    /// Securely erase key slice
    ///
    /// Use zeroize to securely erase key slice memory.
    ///
    /// # Parameters
    ///
    /// - `data`: Data to erase
    pub fn secure_erase_slice(&self, data: &mut [u8]) {
        data.zeroize();
    }

    /// Securely erase string (password)
    ///
    /// Use zeroize to securely erase string memory.
    ///
    /// # Parameters
    ///
    /// - `password`: Password string to erase
    ///
    /// # Note
    ///
    /// This function replaces the string with an empty string. The original content will be securely erased.
    pub fn secure_erase_string(&self, password: &mut String) {
        // Convert string to byte vector, erase after conversion, then convert back to empty string
        let mut bytes = std::mem::take(password).into_bytes();
        bytes.zeroize();
        // bytes is dropped here, memory has been erased
    }

    /// Rewrap the existing master key under a new password-derived key.
    pub fn rewrap_password(
        &self,
        old_password: &str,
        new_password: &str,
        old_salt: &SaltString,
        new_salt: &SaltString,
        encrypted_master_key: &[u8],
        nonce: &Nonce,
    ) -> Result<PasswordRewrap> {
        let old_kek = zeroize::Zeroizing::new(self.derive_kek(old_password, old_salt)?);
        let new_kek = zeroize::Zeroizing::new(self.derive_kek(new_password, new_salt)?);
        let master_key = zeroize::Zeroizing::new(self.decrypt_master_key(
            encrypted_master_key,
            nonce,
            &old_kek,
        )?);
        let (nonce, encrypted_master_key) = self.encrypt_master_key(&master_key, &new_kek)?;
        Ok(PasswordRewrap {
            nonce,
            encrypted_master_key,
        })
    }

    /// Verify password is correct
    ///
    /// Verify password by attempting to decrypt master key.
    ///
    /// # Parameters
    ///
    /// - `password`: Password to verify
    /// - `salt`: Salt value
    /// - `encrypted_master_key`: Encrypted master key
    /// - `nonce`: Nonce used during encryption
    ///
    /// # Returns
    ///
    /// Returns `true` if password is correct, `false` otherwise.
    pub fn verify_password(
        &self,
        password: &str,
        salt: &SaltString,
        encrypted_master_key: &[u8],
        nonce: &Nonce,
    ) -> bool {
        // Derive KEK
        let kek = match self.derive_kek(password, salt) {
            Ok(k) => zeroize::Zeroizing::new(k),
            Err(_) => return false,
        };

        // Attempt to decrypt master key
        match self.decrypt_master_key(encrypted_master_key, nonce, &kek) {
            Ok(key) => {
                let _key = zeroize::Zeroizing::new(key);
                true
            }
            Err(_) => false,
        }
    }
}

impl Default for KeyManager {
    fn default() -> Self {
        Self::new()
    }
}

/// New password wrap for an unchanged master key.
#[derive(Debug, Clone)]
pub struct PasswordRewrap {
    /// Fresh nonce for the password wrap.
    pub nonce: Nonce,
    /// Master key encrypted under the new password-derived key.
    pub encrypted_master_key: Vec<u8>,
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn untrusted_kdf_limits_are_checked_before_work() {
        let salt = KeyManager::new().generate_salt();
        for params in [
            Argon2Params {
                m_cost: u32::MAX,
                ..Argon2Params::default()
            },
            Argon2Params {
                t_cost: u32::MAX,
                ..Argon2Params::default()
            },
            Argon2Params {
                parallelism: u32::MAX,
                ..Argon2Params::default()
            },
            Argon2Params {
                output_len: 64,
                ..Argon2Params::default()
            },
        ] {
            assert!(matches!(
                KeyManager::with_params(params).derive_kek("password", &salt),
                Err(Error::InvalidConfig(_))
            ));
        }
    }

    #[test]
    fn authenticated_wrong_length_master_key_returns_error_without_panicking() {
        use chacha20poly1305::aead::{Aead, KeyInit};
        let manager = KeyManager::new();
        let kek = [4u8; 32];
        let nonce = [8u8; 24];
        let cipher = XChaCha20Poly1305::new((&kek).into());
        for length_bytes in [0usize, 31, 33, 64] {
            let payload = cipher
                .encrypt(
                    crate::core::crypto::aead_nonce(&nonce).unwrap(),
                    vec![1; length_bytes].as_slice(),
                )
                .unwrap();
            assert!(matches!(
                manager.decrypt_master_key(&payload, &nonce, &kek),
                Err(Error::Corrupted(_))
            ));
        }
    }

    #[test]
    fn test_derive_kek() {
        let manager = KeyManager::new();
        let salt = manager.generate_salt();
        let password = "test-password";

        let kek = manager.derive_kek(password, &salt).unwrap();
        assert_eq!(kek.len(), 32);

        // Same password and salt should derive same KEK
        let kek2 = manager.derive_kek(password, &salt).unwrap();
        assert_eq!(kek, kek2);
    }

    #[test]
    fn password_rewrap_returns_a_usable_new_wrap() {
        let manager = KeyManager::new();
        let old_salt = manager.generate_salt();
        let new_salt = manager.generate_salt();
        let old_kek = manager.derive_kek("old password", &old_salt).unwrap();
        let master_key = [37; 32];
        let (old_nonce, old_ciphertext) =
            manager.encrypt_master_key(&master_key, &old_kek).unwrap();
        let wrapped = manager
            .rewrap_password(
                "old password",
                "new password",
                &old_salt,
                &new_salt,
                &old_ciphertext,
                &old_nonce,
            )
            .unwrap();
        let new_kek = manager.derive_kek("new password", &new_salt).unwrap();
        assert_eq!(
            manager
                .decrypt_master_key(&wrapped.encrypted_master_key, &wrapped.nonce, &new_kek,)
                .unwrap(),
            master_key
        );
    }

    #[test]
    fn test_different_passwords_different_kek() {
        let manager = KeyManager::new();
        let salt = manager.generate_salt();

        let kek1 = manager.derive_kek("password1", &salt).unwrap();
        let kek2 = manager.derive_kek("password2", &salt).unwrap();

        assert_ne!(kek1, kek2);
    }

    #[test]
    fn test_encrypt_decrypt_master_key() {
        let manager = KeyManager::new();
        let salt = manager.generate_salt();
        let kek = manager.derive_kek("password", &salt).unwrap();

        let master_key = [0x42u8; 32];
        let (nonce, encrypted) = manager.encrypt_master_key(&master_key, &kek).unwrap();

        let decrypted = manager
            .decrypt_master_key(&encrypted, &nonce, &kek)
            .unwrap();
        assert_eq!(decrypted, master_key);
    }

    #[test]
    fn test_secure_erase_key() {
        let manager = KeyManager::new();
        let mut key = [0x42u8; 32];

        // Ensure key is non-zero
        assert_ne!(key, [0u8; 32]);

        // Securely erase
        manager.secure_erase_key(&mut key);

        // Key should now be all zeros
        assert_eq!(key, [0u8; 32]);
    }

    #[test]
    fn test_secure_erase_nonce() {
        let manager = KeyManager::new();
        let mut nonce = [0xFFu8; 24];

        // Ensure nonce is non-zero
        assert_ne!(nonce, [0u8; 24]);

        // Securely erase
        manager.secure_erase_nonce(&mut nonce);

        // nonce should now be all zeros
        assert_eq!(nonce, [0u8; 24]);
    }

    #[test]
    fn test_secure_erase_slice() {
        let manager = KeyManager::new();
        let mut data = vec![0xABu8; 100];

        // Ensure data is non-zero
        assert!(!data.iter().all(|&b| b == 0));

        // Securely erase
        manager.secure_erase_slice(&mut data);

        // Data should now be all zeros
        assert!(data.iter().all(|&b| b == 0));
    }

    #[test]
    fn test_secure_erase_string() {
        let manager = KeyManager::new();
        let mut password = String::from("secret-password-12345");

        // Ensure password is non-empty
        assert!(!password.is_empty());

        // Securely erase
        manager.secure_erase_string(&mut password);

        // Password should now be empty
        assert!(password.is_empty());
    }
}
