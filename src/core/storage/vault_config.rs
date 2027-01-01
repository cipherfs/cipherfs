//! Device-local password and recovery configuration.

use crate::core::crypto::{AlgorithmFamily, AlgorithmScope, EncryptionAlgorithm, KdfAlgorithm};
use crate::core::wire::{ensure_usable, generated as pb, metadata_generated as mpb, required};
use crate::core::{Error, Result};
use argon2::password_hash::phc::SaltString;
use base64::Engine;

pub(crate) const MIN_ARGON2_SALT_BYTES: usize = 8;
pub(crate) const MAX_ARGON2_SALT_BYTES: usize = 48;

/// Local identity and storage key wrapped independently by password and recovery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultConfig {
    /// Password KEK wrap of the device seed and local storage key.
    pub password_wrap: Vec<u8>,
    /// Password-wrap nonce.
    pub nonce: Vec<u8>,
    /// Explicit password key-derivation algorithm.
    pub kdf_algorithm: KdfAlgorithm,
    /// Argon2id salt.
    pub salt: Vec<u8>,
    /// Argon2id memory cost, in kibibytes.
    pub argon2_m_cost: u32,
    /// Argon2id iteration count.
    pub argon2_t_cost: u32,
    /// Argon2id parallelism.
    pub argon2_parallelism: u32,
    /// Local wrapping algorithm.
    pub encryption_algorithm: EncryptionAlgorithm,
    /// X-Wing sealed wrap of the same device seed and local storage key.
    pub recovery_wrap: Vec<u8>,
    /// Recipient of the recovery wrap.
    pub recovery_pk: Option<crate::core::crypto::hybrid_kem::RecipientKey>,
}

impl VaultConfig {
    fn validate(&self) -> Result<()> {
        ensure_usable(
            AlgorithmFamily::Aead,
            self.encryption_algorithm.id(),
            AlgorithmScope::LocalAead,
        )?;
        ensure_usable(
            AlgorithmFamily::Kdf,
            self.kdf_algorithm.id(),
            AlgorithmScope::PasswordKdf,
        )?;
        if self.nonce.len() != 24 || self.password_wrap.len() < 16 {
            return Err(Error::Corrupted("Invalid password wrap framing".into()));
        }
        if self.argon2_m_cost > crate::core::crypto::ARGON2_MAX_MEMORY_KIB
            || self.argon2_t_cost > crate::core::crypto::ARGON2_MAX_ITERATIONS
            || self.argon2_parallelism > crate::core::crypto::ARGON2_MAX_PARALLELISM
        {
            return Err(Error::Corrupted(
                "Argon2 parameters exceed supported limits".into(),
            ));
        }
        argon2::Params::new(
            self.argon2_m_cost,
            self.argon2_t_cost,
            self.argon2_parallelism,
            Some(32),
        )
        .map_err(|_| Error::Corrupted("Invalid Argon2 parameters".into()))?;
        if !(MIN_ARGON2_SALT_BYTES..=MAX_ARGON2_SALT_BYTES).contains(&self.salt.len()) {
            return Err(Error::Corrupted("Invalid salt length".into()));
        }
        let encoded_salt = base64::engine::general_purpose::STANDARD_NO_PAD.encode(&self.salt);
        let _salt = SaltString::from_b64(&encoded_salt)
            .map_err(|_| Error::Corrupted("Invalid salt format".into()))?;
        Ok(())
    }

    pub(in crate::core) fn password_source(&self) -> Result<mpb::LocalPasswordUnlock> {
        self.validate()?;
        Ok(mpb::LocalPasswordUnlock {
            wrap: Some(pb::AeadCiphertext {
                algorithm: self.encryption_algorithm.id() as i32,
                nonce: self.nonce.clone(),
                ciphertext: self.password_wrap.clone(),
            }),
            kdf: Some(mpb::KdfParameters {
                algorithm: self.kdf_algorithm.id() as i32,
                salt: self.salt.clone(),
                parameters: Some(mpb::kdf_parameters::Parameters::Argon2id(
                    mpb::Argon2idParameters {
                        memory_kib: self.argon2_m_cost,
                        iterations: self.argon2_t_cost,
                        parallelism: self.argon2_parallelism,
                        output_length_bytes: 32,
                        version: 0x13,
                    },
                )),
            }),
        })
    }

    pub(in crate::core) fn from_password_source(value: mpb::LocalPasswordUnlock) -> Result<Self> {
        let password_wrap = required(value.wrap, "password wrap")?;
        let encryption_algorithm =
            EncryptionAlgorithm::try_from(algorithm_id(password_wrap.algorithm)?)?;
        let kdf = required(value.kdf, "password KDF")?;
        let kdf_algorithm = KdfAlgorithm::try_from(algorithm_id(kdf.algorithm)?)?;
        let mpb::kdf_parameters::Parameters::Argon2id(parameters) =
            required(kdf.parameters, "password KDF parameters")?;
        if kdf_algorithm != KdfAlgorithm::Argon2id
            || parameters.version != 0x13
            || parameters.output_length_bytes != 32
        {
            return Err(Error::Corrupted("Invalid password KDF parameters".into()));
        }
        let argon2_m_cost = parameters.memory_kib;
        let config = Self {
            password_wrap: password_wrap.ciphertext,
            nonce: password_wrap.nonce,
            salt: kdf.salt,
            argon2_m_cost,
            argon2_t_cost: parameters.iterations,
            argon2_parallelism: parameters.parallelism,
            encryption_algorithm,
            kdf_algorithm,
            recovery_wrap: Vec::new(),
            recovery_pk: None,
        };
        config.validate()?;
        Ok(config)
    }
}

fn algorithm_id(value: i32) -> Result<u32> {
    u32::try_from(value).map_err(|_| Error::Corrupted("Unknown configuration algorithm".into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::wire::decode_message;
    use prost::Message;

    #[test]
    fn argon2_salt_length_is_checked_by_the_vault_format() {
        let mut value = config();
        for salt in [vec![1; 7], vec![1; 49]] {
            value.salt = salt;
            assert!(
                matches!(value.validate(), Err(Error::Corrupted(message)) if message == "Invalid salt length")
            );
        }
        value.salt = vec![1; 8];
        assert!(value.validate().is_ok());
        value.salt = vec![1; 48];
        assert!(value.validate().is_ok());
    }

    fn config() -> VaultConfig {
        VaultConfig {
            password_wrap: vec![1; 80],
            recovery_wrap: Vec::new(),
            recovery_pk: None,
            nonce: vec![2; 24],
            salt: b"synthetic-salt".to_vec(),
            argon2_m_cost: 64,
            argon2_t_cost: 2,
            argon2_parallelism: 3,
            encryption_algorithm: EncryptionAlgorithm::XChaCha20Poly1305,
            kdf_algorithm: KdfAlgorithm::Argon2id,
        }
    }

    #[test]
    fn argon2_password_source_preserves_kib_and_rejects_invalid_parameters() -> Result<()> {
        let baseline = config().password_source()?;
        assert_eq!(
            VaultConfig::from_password_source(baseline.clone())?.argon2_m_cost,
            64
        );
        let mut invalid = Vec::new();
        for algorithm in [0, 99] {
            let mut value = baseline.clone();
            value
                .wrap
                .as_mut()
                .ok_or_else(|| Error::Corrupted("Test wrap missing".into()))?
                .algorithm = algorithm;
            invalid.push(value);
            let mut value = baseline.clone();
            value
                .kdf
                .as_mut()
                .ok_or_else(|| Error::Corrupted("Test KDF missing".into()))?
                .algorithm = algorithm;
            invalid.push(value);
        }
        let mut missing = baseline.clone();
        missing
            .kdf
            .as_mut()
            .ok_or_else(|| Error::Corrupted("Test KDF missing".into()))?
            .parameters = None;
        invalid.push(missing);
        for (memory, iterations, parallelism, output, version) in [
            (262145, 2, 3, 32, 0x13),
            (0, 2, 3, 32, 0x13),
            (u32::MAX, 2, 3, 32, 0x13),
            (65536, 0, 3, 32, 0x13),
            (65536, 11, 3, 32, 0x13),
            (65536, 2, 0, 32, 0x13),
            (65536, 2, 17, 32, 0x13),
            (65536, 2, 3, 31, 0x13),
            (65536, 2, 3, 32, 0x10),
        ] {
            let mut value = baseline.clone();
            value
                .kdf
                .as_mut()
                .ok_or_else(|| Error::Corrupted("Test KDF missing".into()))?
                .parameters = Some(mpb::kdf_parameters::Parameters::Argon2id(
                mpb::Argon2idParameters {
                    memory_kib: memory,
                    iterations,
                    parallelism,
                    output_length_bytes: output,
                    version,
                },
            ));
            invalid.push(value);
        }
        let mut short_nonce = baseline.clone();
        short_nonce
            .wrap
            .as_mut()
            .ok_or_else(|| Error::Corrupted("Test wrap missing".into()))?
            .nonce
            .pop();
        invalid.push(short_nonce);
        let mut missing_wrap = baseline.clone();
        missing_wrap.wrap = None;
        invalid.push(missing_wrap);
        for value in invalid {
            assert!(VaultConfig::from_password_source(value).is_err());
        }
        let mut unknown_fields = baseline.encode_to_vec();
        unknown_fields.extend_from_slice(&[0xa0, 0x06, 7]);
        assert!(
            decode_message::<crate::core::wire::metadata_generated::LocalPasswordUnlock>(
                &unknown_fields
            )
            .is_err()
        );
        assert!(
            decode_message::<crate::core::wire::metadata_generated::LocalPasswordUnlock>(&[0; 64])
                .is_err()
        );
        Ok(())
    }
}
