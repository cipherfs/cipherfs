//! Client-side encryption, automatic file storage, and transactional file semantics.
//!
//! [`Vault`] provides one streaming API for inline, packed, and FastCDC-chunked files.
//! Content memory is bounded by chunk size; metadata and history grow with stored data.
//! Files, paths, version snapshots, and causal changes are authenticated locally before
//! they become visible. Network backends belong in `cipherfs-sync`; adapters call this
//! core instead of copying databases or implementing independent security rules.
//!
//! This unpublished format uses XChaCha20-Poly1305 with a 192-bit nonce, Argon2id
//! password wrapping, and domain-separated keys and records. Each new unit is
//! compressed with Zstandard when that saves at least 10% and stored as it is
//! otherwise; the choice never changes a unit's identity or a version.
//!
//! Units are named by their plaintext within one subtree. A writer reuses an existing
//! copy, from this file or another, only in the same subtree and only when that copy
//! is in the current key epoch, was written or verified here, is not fenced off and
//! is available where the new version needs it; otherwise it stores the unit again.
//! Cross-file deduplication is therefore not promised.
//!
//! ```rust,no_run
//! use cipherfs::core::Vault;
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let vault = Vault::create("./my-vault", "password")?;
//! vault.write_from_reader("hello.txt", std::io::Cursor::new(b"hello"))?;
//! vault.read_to_writer("hello.txt", std::io::sink())?;
//! vault.close()?;
//! # Ok(())
//! # }
//! ```

#![warn(missing_docs)]

// Error types
pub mod error;

// Self-describing vault files
pub mod format;

// Helper utilities
pub mod helpers;

// Test helper utilities
#[cfg(test)]
pub mod test_helpers;

// Core modules
pub mod artifact_limits;
pub mod attributes;
/// Encrypted per-device access audit and typed adapter context.
pub mod audit;
mod cancellation;
pub use artifact_limits::{LocalArtifactOptions, LogicalArtifactLimits};
pub mod chunking;
pub mod crypto;
pub mod index;
pub mod owner;
pub mod performance;
pub mod storage;
#[cfg(feature = "sync")]
pub mod volumes;
pub mod wire;

#[cfg(feature = "work-metrics")]
pub mod work_metrics;
#[cfg(not(feature = "work-metrics"))]
mod work_metrics;

// Public API
pub use crate::core::attributes::{Attribute, ContentType};
pub use crate::core::error::{Error, Result};
pub use crate::core::owner::{LocalEndpoint, OwnerInfo, read_owner};
pub use work_metrics::SegmentSealReason;

// Main types
pub use crate::core::chunking::{Chunker, ChunkingConfig, FastCDCChunker, ReadChunks};
pub use crate::core::crypto::{
    AlgorithmFamily, AlgorithmInfo, AlgorithmScope, AlgorithmStatus, ChunkingAlgorithm, Cipher,
    Digest, EncryptionAlgorithm, HashAlgorithm, KdfAlgorithm, KeyManager, PublicKey,
    PublicKeyAlgorithm, RecoveryKey, Signature, SignatureAlgorithm, XChaCha20Cipher,
    algorithm_info, algorithm_registry, encryption_algorithm_nonce_length, hash_algorithm_length,
    public_key_algorithm_length, signature_algorithm_length,
};
pub use crate::core::crypto::{
    ID_TEXT_ALPHABET, ID_TEXT_ENCODING, ObjectNameEncoding, id_text_length, normalize_id_input,
};
pub use crate::core::storage::{ContentAddressedStorage, MetadataStore, StorageEngine};

// Vault API (high-level interface)
pub mod vault;
pub use index::retirement::DAY_MS;
pub use index::{DeviceId, FileId, ImportOutcome, ObjectName, PackId, VersionId};
pub use index::{RetentionPolicy, RetirementId, Role, StoreId, VaultPolicy};
pub use vault::{
    CheckpointCandidateOutcome, CheckpointCatalogueBatch, CheckpointCatalogueBuildProgress,
    CheckpointCatalogueJobId, CheckpointCatalogueJobOptions, CheckpointDataPreparation,
    CheckpointDiscoveryOptions, CheckpointDiscoveryProgress, CheckpointDiscoveryRequest,
    CheckpointExportDelivery, CheckpointExportNext, CheckpointExportProgress,
    CheckpointMaintenanceProgress, CheckpointPublicationReservation, Clock, ConflictContinuation,
    ConflictInfo, ConflictKind, ConflictPage, ContentFetchOptions, ContentFetchReport, DeviceInfo,
    DurabilityRequirement, EntryContinuation, EntryInfo, EntryKind, EntryPage, ExportOptions,
    ExportReport, FileBrief, FileInfo, FsckReport, HeadInfo, HistoryContinuation, HistoryPage,
    Holder, MAX_OBJECT_BODY_BYTES, MAX_PAGE_ENTRIES, MaintenanceReport, ObjectInfo,
    OnlyLocalContinuation, OnlyLocalPage, PackSlotReservation, PlaintextUnitCacheStats,
    PreparedCheckpointManifest, PreparedPackSlot, PreparedRemotePack, Publish, PublisherOptions,
    ReferenceRepairProgress, RemotePackOptions, RemotePackPlacement, RetirementContinuation,
    RetirementInfo, RetirementPage, RetirementState, ServerCachePolicy, StoragePolicy,
    StoreGcObservation, StoreGcView, SystemClock, TrashContinuation, TrashEntry, TrashPage,
    TrashRestoreReport, Vault, VaultCreateOptions, VaultFileHandle, VaultWriteOptions,
    VersionDurability, VersionInfo, WriteReceipt,
};

// Version information
/// Library version number
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
/// Version string (includes library name)
pub const VERSION_STRING: &str = concat!("cipherfs-core ", env!("CARGO_PKG_VERSION"));

/// CipherFS information
#[derive(Debug, Clone)]
pub struct CipherFSInfo {
    /// Version number
    pub version: &'static str,
    /// Feature list
    pub features: &'static [&'static str],
}

impl CipherFSInfo {
    /// Get CipherFS information
    pub fn info() -> Self {
        Self {
            version: VERSION,
            features: &[
                "End-to-end encryption (XChaCha20-Poly1305)",
                "Streaming content I/O with bounded chunk buffers",
                "Reference-based content with automatic ciphertext packing",
                "FastCDC with authenticated ciphertext reuse",
                "Signed per-device index logs with causal merge",
                "Shared version history, trash and conflict heads",
            ],
        }
    }
}

/// The summary a caller shows for `CipherFSInfo`: version, then one line per
/// feature. The library does not print; the CLI does.
impl std::fmt::Display for CipherFSInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        writeln!(f, "CipherFS Core v{}", self.version)?;
        writeln!(f)?;
        write!(f, "Core Features:")?;
        for feature in self.features {
            write!(f, "\n  - ✅ {feature}")?;
        }
        Ok(())
    }
}

impl Default for CipherFSInfo {
    fn default() -> Self {
        Self::info()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_version() {
        assert!(!VERSION.is_empty());
    }

    #[test]
    fn test_info() {
        let info = CipherFSInfo::info();
        assert_eq!(info.version, VERSION);
        assert!(!info.features.is_empty());
    }
}

pub use vault::{RecoveryClaimInfo, RecoveryDecision, RecoveryKeyStatus};
pub use vault::{epoch_ns_to_system_time, system_time_to_epoch_ns};
