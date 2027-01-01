//! What an open vault is made of: format versions, text encoding and the
//! algorithms its wire format specifies and this device uses.

use super::Vault;
use crate::core::chunking::ChunkingStrategy;
use crate::core::crypto::{
    ChunkingAlgorithm, EncryptionAlgorithm, HashAlgorithm, ID_TEXT_ENCODING, SignatureAlgorithm,
};
use crate::core::{Error, Result};
use serde::Serialize;

/// Formats, encodings and algorithms of one vault, for display.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VaultFormatInfo {
    /// Shared wire format written by this device.
    pub wire_format: u32,
    /// Local database schema.
    pub database_schema: u32,
    /// Registered text encoding of IDs and object names.
    pub id_text_encoding: &'static str,
    /// Algorithms the wire format specifies and the local KDF.
    pub allowed: AllowedAlgorithms,
    /// Algorithms this device uses now.
    pub in_use: AlgorithmsInUse,
}

/// The wire algorithms and local KDF, as registered text identifiers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AllowedAlgorithms {
    /// Identity and content hash.
    pub hash: &'static str,
    /// Device and recovery signatures.
    pub signature: &'static str,
    /// Password key derivation.
    pub kdf: &'static str,
    /// Allowed authenticated encryption, in registry order.
    pub aead: Vec<&'static str>,
}

/// Algorithms and parameters in use on this device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AlgorithmsInUse {
    /// Identity and content hash.
    pub hash: &'static str,
    /// Device signatures.
    pub signature: &'static str,
    /// Index segments and snapshots.
    pub index_aead: &'static str,
    /// Local database values and key wrapping.
    pub local_aead: &'static str,
    /// Newly written file content.
    pub content_aead: &'static str,
    /// Password key derivation and its parameters.
    pub kdf: KdfParameters,
    /// Chunking of newly written content.
    pub chunking: ChunkingParameters,
}

/// Password KDF parameters of this device's vault configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct KdfParameters {
    /// Registered KDF text identifier.
    pub algorithm: &'static str,
    /// Argon2id memory cost in KiB.
    pub memory_kib: u32,
    /// Argon2id iterations.
    pub iterations: u32,
    /// Argon2id parallelism.
    pub parallelism: u32,
}

/// Chunking method of newly written content and its sizes in bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ChunkingParameters {
    /// Registered chunking text identifier.
    pub algorithm: &'static str,
    /// FastCDC minimum chunk size.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_size_bytes: Option<u64>,
    /// FastCDC average chunk size.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub average_size_bytes: Option<u64>,
    /// FastCDC maximum chunk size.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_size_bytes: Option<u64>,
    /// Fixed chunk size.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub chunk_size_bytes: Option<u64>,
}

impl Vault {
    /// Formats, encodings and algorithms of this vault and device.
    pub fn format_info(&self) -> Result<VaultFormatInfo> {
        self.audited(crate::core::audit::AuditOperation::Policy, || {
            let chunking = self.write_options()?;
            let inner = self.lock_inner()?;
            let config = inner
                .db
                .get_vault_config()?
                .ok_or_else(|| Error::Corrupted("Vault config missing".into()))?;
            let chunking_parameters = match &chunking.chunking {
                // Automatic selection is writer policy. The format describes its fallback.
                ChunkingStrategy::Automatic => ChunkingParameters {
                    algorithm: ChunkingAlgorithm::FastCdc2020.text_id(),
                    min_size_bytes: Some(
                        crate::core::chunking::ChunkingConfig::large().min_size as u64,
                    ),
                    average_size_bytes: Some(
                        crate::core::chunking::ChunkingConfig::large().avg_size as u64,
                    ),
                    max_size_bytes: Some(
                        crate::core::chunking::ChunkingConfig::large().max_size as u64,
                    ),
                    chunk_size_bytes: None,
                },
                ChunkingStrategy::FastCdc(config) => ChunkingParameters {
                    algorithm: ChunkingAlgorithm::FastCdc2020.text_id(),
                    min_size_bytes: Some(config.min_size as u64),
                    average_size_bytes: Some(config.avg_size as u64),
                    max_size_bytes: Some(config.max_size as u64),
                    chunk_size_bytes: None,
                },
                ChunkingStrategy::Fixed { chunk_size_bytes } => ChunkingParameters {
                    algorithm: ChunkingAlgorithm::Fixed.text_id(),
                    min_size_bytes: None,
                    average_size_bytes: None,
                    max_size_bytes: None,
                    chunk_size_bytes: Some(*chunk_size_bytes as u64),
                },
            };
            Ok(VaultFormatInfo {
                wire_format: inner.membership.write_format()?,
                database_schema: crate::core::storage::schema::CURRENT_SCHEMA,
                id_text_encoding: ID_TEXT_ENCODING,
                allowed: AllowedAlgorithms {
                    hash: HashAlgorithm::Blake3.text_id(),
                    signature: SignatureAlgorithm::Ed25519.text_id(),
                    kdf: config.kdf_algorithm.text_id(),
                    aead: vec![EncryptionAlgorithm::XChaCha20Poly1305.text_id()],
                },
                in_use: AlgorithmsInUse {
                    hash: HashAlgorithm::Blake3.text_id(),
                    signature: SignatureAlgorithm::Ed25519.text_id(),
                    index_aead: EncryptionAlgorithm::XChaCha20Poly1305.text_id(),
                    local_aead: config.encryption_algorithm.text_id(),
                    content_aead: chunking.encryption_algorithm.text_id(),
                    kdf: KdfParameters {
                        algorithm: config.kdf_algorithm.text_id(),
                        memory_kib: config.argon2_m_cost,
                        iterations: config.argon2_t_cost,
                        parallelism: config.argon2_parallelism,
                    },
                    chunking: chunking_parameters,
                },
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_new_vault_reports_its_wire_algorithms_and_defaults() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let vault = Vault::create(directory.path().join("vault"), "pw")?;
        let info = vault.format_info()?;
        assert_eq!(info.wire_format, 1);
        assert_eq!(info.database_schema, 1);
        assert_eq!(info.id_text_encoding, "base32-crockford");
        assert_eq!(info.allowed.aead, ["xchacha20poly1305"]);
        assert_eq!(
            (info.allowed.hash, info.allowed.signature, info.allowed.kdf),
            ("b3", "ed25519", "argon2id")
        );
        assert_eq!(info.in_use.index_aead, "xchacha20poly1305");
        assert_eq!(info.in_use.content_aead, "xchacha20poly1305");
        let argon2 = crate::core::crypto::Argon2Params::default();
        assert_eq!(
            (
                info.in_use.kdf.memory_kib,
                info.in_use.kdf.iterations,
                info.in_use.kdf.parallelism
            ),
            (argon2.m_cost, argon2.t_cost, argon2.parallelism)
        );
        assert_eq!(info.in_use.chunking.algorithm, "fastcdc-2020");
        assert_eq!(
            info.in_use.chunking.average_size_bytes,
            Some(crate::core::ChunkingConfig::default().avg_size as u64)
        );
        let mut options = vault.write_options()?;
        options.chunking = ChunkingStrategy::Fixed {
            chunk_size_bytes: 65536,
        };
        vault.set_write_options(options)?;
        let info = vault.format_info()?;
        assert_eq!(info.in_use.content_aead, "xchacha20poly1305");
        assert_eq!(info.in_use.chunking.algorithm, "fixed");
        assert_eq!(info.in_use.chunking.chunk_size_bytes, Some(65536));
        let json = serde_json::to_value(&info).map_err(|error| Error::Other(error.to_string()))?;
        assert_eq!(json["in_use"]["chunking"].get("min_size_bytes"), None);
        Ok(())
    }
}
