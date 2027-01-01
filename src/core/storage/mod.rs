//! # Storage Module
//!
//! Provides storage engine, content-addressed storage (CAS), and related functionality.
//!
//! ## Architecture
//!
//! ```text
//! ┌─────────────────────────────────────┐
//! │          MetadataStore              │
//! │        (redb single database)       │
//! ├─────────────────────────────────────┤
//! │  ┌──────────┐  ┌──────────┐       │
//! │  │  Files   │  │ Chunks   │       │
//! │  └──────────┘  └──────────┘       │
//! │  ┌──────────┐                     │
//! │  │VaultCfg  │ (vault config)      │
//! │  └──────────┘                     │
//! └─────────────────────────────────────┘
//!           │
//!           ▼
//! ┌─────────────────────────────────────┐
//! │     ContentAddressedStorage         │
//! │          (CAS storage)              │
//! └─────────────────────────────────────┘
//! ```

use crate::core::Result;

// Keep the two warmed local databases within a combined 16 MiB page-cache
// budget by default, leaving headroom for concurrent transactions, authenticated
// originals and content in the 512 MiB client profile. Server / bulk-import
// deployments can raise this via `CIPHERFS_REDB_CACHE_MIB` (e.g. 2048 for 2 GiB).
fn local_database_builder() -> redb::Builder {
    const DEFAULT_CACHE_BYTES: usize = 8 * 1024 * 1024;
    let cache_bytes = std::env::var("CIPHERFS_REDB_CACHE_MIB")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .filter(|&mib| mib >= 1)
        .and_then(|mib| mib.checked_mul(1024 * 1024))
        .unwrap_or(DEFAULT_CACHE_BYTES);
    let mut builder = redb::Database::builder();
    builder.set_cache_size(cache_bytes);
    builder
}

#[allow(dead_code)]
pub(in crate::core) mod anchor_archive;
#[allow(dead_code)]
pub(in crate::core) mod anchor_conflicts;
pub(in crate::core) mod anchor_events;
pub(in crate::core) mod anchor_locks;
#[allow(dead_code)]
pub(in crate::core) mod anchor_retirements;
pub(in crate::core) mod authority_archive;
pub mod cas;
pub(in crate::core) mod checkpoint_attestations;
pub(in crate::core) mod checkpoint_contributions;
pub(in crate::core) mod checkpoint_controls;
pub(in crate::core) mod checkpoint_fence;
pub(in crate::core) mod checkpoint_input;
pub(in crate::core) mod checkpoint_members;
pub(in crate::core) mod checkpoint_merge;
pub(in crate::core) mod checkpoint_pack;
pub(in crate::core) mod checkpoint_pack_installation;
mod checkpoint_pool_group;
pub(in crate::core) mod checkpoint_reset;
pub(in crate::core) mod checkpoint_sources;
mod checkpoint_verifier_backend;
pub(in crate::core) mod checkpoint_views;
mod child_input;
mod credential_reference;
mod current_entry_ref;
pub(in crate::core) mod durability;
pub(in crate::core) mod entry_sources;
pub(in crate::core) mod entry_store;
pub(in crate::core) mod event_originals;
pub(in crate::core) mod finality;
pub(in crate::core) mod fsck;
pub mod kv;
pub(in crate::core) mod local_crypto;
pub(in crate::core) mod local_entries;
pub mod local_policy;
pub(in crate::core) mod local_value_pages;
pub(in crate::core) mod maintenance;
pub(in crate::core) mod manifest_pages;
pub mod metadata_store;
pub(in crate::core) mod missing_units;
pub(in crate::core) mod namespace_index;
mod original_current;
mod original_input_scan;
mod original_references;
mod original_semantics;
mod original_view;
mod own_input;
pub(in crate::core) mod pack_slots;
pub(in crate::core) mod pack_usage;
pub(in crate::core) mod pending;
pub(in crate::core) mod policy_candidates;
pub(in crate::core) mod policy_order;
mod proposal_input;
#[allow(dead_code)]
pub(in crate::core) mod reclaim_tasks;
pub(in crate::core) mod reclamation_plans;
pub(in crate::core) mod reference_repair;
pub(in crate::core) mod reference_store;
mod related_current;
pub(in crate::core) mod resend_scans;
mod retirement_control;
pub(in crate::core) mod retirement_outcomes;
pub(in crate::core) mod retirement_work;
pub(in crate::core) mod schema;
pub(in crate::core) mod source_clocks;
pub(in crate::core) mod source_index;
pub(in crate::core) mod table_generation;
pub(in crate::core) mod unit_index;
pub(in crate::core) mod unlock_sources;
pub(in crate::core) mod unpublished;
pub mod vault_config;
pub(in crate::core) mod verified_positions;
pub(in crate::core) mod version_children;
pub(in crate::core) mod version_location_group;
pub(in crate::core) mod version_order;
pub mod volume_descriptor;

pub(in crate::core) use self::cas::{CacheEviction, LocatedCiphertext};
pub use self::cas::{
    CiphertextSource, ContentAddressedStorage, EvictionReport, StatedEncryption, UnitCheck,
    UnitVerifier,
};
pub use self::credential_reference::CredentialReference;
#[cfg(all(test, feature = "sync"))]
pub(crate) use self::durability::allocated_bytes;
pub use self::durability::sync_directory;
pub use self::kv::{
    KvBackend, KvBytes, KvDatabase, KvDurability, KvKeyRange, KvReadTableBackend, KvReadTxBackend,
    KvTableError, KvWriteTableBackend, KvWriteTxBackend, MetadataBackendKind,
};
pub use self::local_policy::{
    LocalContentPolicy, StoreConfig, StoreLocation, VolumeConfig, validate_webdav_endpoint,
};
pub use self::metadata_store::{MetadataStore, UnitLocation};
pub use self::unlock_sources::{UnlockSourceInfo, UnlockSourceKind};
pub use self::vault_config::VaultConfig;

/// Storage engine interface
pub trait StorageEngine: Send + Sync {
    /// Read file
    fn read_file(&self, path: &str) -> Result<Vec<u8>>;

    /// Write file
    fn write_file(&self, path: &str, data: &[u8]) -> Result<()>;

    /// Delete file
    fn delete_file(&self, path: &str) -> Result<()>;

    /// Check if file exists
    fn exists(&self, path: &str) -> Result<bool>;
}

/// Open or create a redb database through an explicit file backend.
pub(crate) trait RedbFileBuilder {
    fn create_on_file(
        &self,
        file: std::fs::File,
    ) -> std::result::Result<redb::Database, redb::DatabaseError>;
}

impl RedbFileBuilder for redb::Builder {
    fn create_on_file(
        &self,
        file: std::fs::File,
    ) -> std::result::Result<redb::Database, redb::DatabaseError> {
        self.create_with_backend(redb::backends::FileBackend::new(file))
    }
}
