//! # CipherFS Sync
//!
//! Exchanges signed per-device index segments with dumb object stores and
//! peers. [`VaultSyncEngine`] works against any [`ObjectStore`]: a local or
//! cloud-synced folder ([`DirectoryObjectStore`]), S3, or a peer reached over
//! Iroh QUIC (with the iroh-p2p feature). Stores need no DAV locks; the WebDAV
//! profile verifies HTTP conditional creation before publishing immutable objects.

pub(crate) mod archive_store;
pub mod background;
pub mod content_source;
pub mod credential_sources;
pub mod credentials;
pub mod engine;
mod maintenance;
pub use maintenance::StoreMaintenanceOptions;
pub mod gc;
mod index_prune;
pub use index_prune::{IndexPruneReport, prune_index_containers};
mod checkpoint_prune;
pub use checkpoint_prune::{
    CheckpointPruneReport, prune_checkpoints, prune_checkpoints_with_grace,
};
mod index_space;
mod index_tail;
pub mod object_statistics;
pub mod object_store;
pub use cloud_folder::{
    CloudReadDiagnostics, CloudReadPoolSnapshot, cloud_read_diagnostics, uploads_confirmed,
};
/// Local application and System Settings instructions for denied directory access.
pub fn directory_authorization_message() -> String {
    cloud_folder::authorization_error().to_string()
}
mod cloud_folder;
pub mod pack_writer;
pub mod store_paths;
mod stored_artifact;
pub mod stores;
pub mod tls;
pub mod upload_backlog;
pub use crate::core::volumes;
pub use upload_backlog::{UploadBacklogPolicy, UploadBacklogSummary};

#[cfg(feature = "work-metrics")]
pub mod work_metrics;

#[cfg(feature = "iroh-p2p")]
pub mod address;
#[cfg(feature = "iroh-p2p")]
pub mod iroh_p2p;
#[cfg(feature = "iroh-p2p")]
mod node_addr;
#[cfg(feature = "iroh-p2p")]
pub mod p2p;
#[cfg(feature = "iroh-p2p")]
mod peer_artifact;

// S3 cloud storage
pub mod s3;
#[cfg(feature = "s3")]
pub mod s3_client;
#[cfg(feature = "iroh-p2p")]
pub mod synced_vault;

// Re-exports
pub use content_source::{StoreContentSource, UnitLocator, register_store_content_source};
pub use credentials::{
    CredentialContext, CredentialError, CredentialProvider, CredentialRequest, CredentialResult,
    EnvironmentCredentialProvider, MemoryCredentialProvider, S3Credentials,
    StaticCredentialProvider,
};
pub use engine::{
    CheckpointAttestationReport, CheckpointDiscoveryReport, CheckpointPublishReport,
    LostPackPreparation, StoreDescriptorStatus, SyncEngineError, SyncReport, VaultSyncEngine,
    store_descriptor_status,
};
pub use gc::{StoreGcReport, collect_store, synchronize_and_collect};
pub use object_store::{
    DirectoryObjectStore, Fetch, IndexAppendReport, IndexLayout, IndexTail, MAX_OBJECT_SIZE_BYTES,
    OBJECT_NAMESPACES, ObjectEntry, ObjectName, ObjectPage, ObjectStore, ObjectStoreError,
    ObjectStoreLimits, ObjectStoreResult, PutResult, STORE_DESCRIPTOR_NAME, UploadState,
    UploadTarget,
};
pub use pack_writer::{PACK_MAX_BYTES, PACK_MIN_BYTES, PACK_TARGET_BYTES};
#[cfg(feature = "s3")]
pub use s3_client::S3ObjectStore;
pub use store_paths::{
    DirectoryStorePathError, check_directory_store_root_length, validate_directory_store_root,
    validate_new_store_path,
};
pub use stores::{
    StoreReclaimReport, StoreTarget, WriterPermissionReport, check_store_reclaimer_permissions,
    check_store_writer_permissions, configure_exchange_store, configure_store_reclaimer,
    configured_background_stores, configured_background_stores_from_opened,
    configured_background_stores_with_credential_context, configured_s3_location,
    configured_stores, configured_stores_with_credential_context, describe_directory_store,
    join_with_recovery_key_with_credential_context,
    join_with_recovery_key_with_credential_context_and_maintenance, open_store,
    open_store_for_vault, open_store_for_vault_with_credential_context,
    open_store_with_credential_context, prune_store_checkpoints, prune_store_index, reclaim_store,
    register_configured_stores, register_configured_stores_with_context, store_id_for_location,
    store_label, validate_store_location,
};

pub use s3::S3Config;
#[cfg(feature = "webdav")]
pub use stores::{
    WebDavStoreRegistration, add_webdav_store_with_credentials, configured_webdav_location,
    prepare_webdav_store_registration,
};

#[cfg(feature = "iroh-p2p")]
pub use address::{node_addr_from_json, node_addr_to_json, node_id_from_text, node_id_to_text};
#[cfg(feature = "iroh-p2p")]
pub use background::BackgroundPeerStatus;
pub use background::{
    BackgroundContentStatus, BackgroundStoreStatus, BackgroundSync, BackgroundSyncError,
    BackgroundSyncErrorKind, BackgroundSyncOptions, object_store_error_kind,
};
#[cfg(feature = "iroh-p2p")]
pub use cipherfs::core::{
    EntryContinuation, EntryPage, HistoryContinuation, HistoryPage, MAX_PAGE_ENTRIES,
};
#[cfg(feature = "iroh-p2p")]
pub use iroh_p2p::{IrohNode, RelayConfig, RelayModeEnum};
#[cfg(feature = "iroh-p2p")]
pub use node_addr::{AddrInfo, NodeAddr, NodeId, RelayUrl};
#[cfg(feature = "iroh-p2p")]
pub use p2p::{P2pSyncError, P2pSyncNode, P2pSyncReport, peer_store_id};
#[cfg(feature = "iroh-p2p")]
pub use synced_vault::{DurabilityWaitError, SyncedVault, SyncedVaultError, SyncedVaultResult};

#[cfg(feature = "iroh-p2p")]
pub mod pairing;

#[cfg(feature = "webdav")]
pub mod webdav;
#[cfg(feature = "webdav")]
pub mod webdav_credentials;
#[cfg(feature = "webdav")]
pub use webdav::{WebDavLocation, WebDavObjectStore, WebDavTransportLimits};
#[cfg(feature = "webdav")]
pub use webdav_credentials::{
    StaticWebDavCredentialProvider, WebDavCredentialRequest, WebDavCredentials,
};

/// Independent encrypted access-audit publication.
pub mod audit;
pub use audit::{AuditCleanupReport, cleanup_audit, query_audit};
