//! Closed local-owner command protocol shared by clients and the service.
use cipherfs::core::{StoreId, storage::StoreLocation};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// A closed set of owner operations absent from the ordinary Web routes.
/// No variant accepts executable names, command lines or plaintext file bodies.
#[derive(Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum LocalCommand {
    /// Recursive namespace metadata, including explicit empty directories.
    Entries {
        path: String,
    },
    /// File metadata with the Core convenience API's prefix semantics.
    Files {
        prefix: String,
    },
    /// Immutable application-local policy; this query cannot change its owner.
    ArtifactPolicy {},
    /// Client feature checks without returning stored endpoint strings.
    ReadConfiguration {},
    /// Copy with the existing CLI's overwrite semantics.
    Copy {
        source: String,
        destination: String,
    },
    /// Every shown head, including tombstone-only conflict groups.
    HeadInfo {
        path: String,
    },
    /// Remove a genuinely empty directory under the Core mutation lock.
    RemoveDirectory {
        path: String,
    },
    /// Deleted files collapsed to the first component below a prefix.
    TrashList {
        prefix: String,
    },
    /// Restore deleted identities without replacing occupied paths.
    TrashRestore {
        prefix: String,
    },
    /// Authenticate every shown file, streaming its body into a sink.
    Check {
        deep: bool,
    },
    /// Stream local original/reference checks and optionally cached ciphertext hashes.
    Fsck {
        verify_data: bool,
    },
    /// Resume explicit authenticated content count repair without cache deletion.
    RepairReferences {
        maximum_occurrence_count: u32,
        restart: bool,
    },
    /// Read device-local configured stores.
    StoresList {},
    /// Probe delete access using the owner's configured S3 credential context.
    StoreCheckPermissions {
        id: StoreId,
        #[serde(default = "default_store_role")]
        role: String,
    },
    /// Change the device-local reclaimer setting.
    StoreSetCredentials {
        id: StoreId,
        role: String,
        credential_source: Option<String>,
        credential_name: Option<String>,
        clear: bool,
    },
    /// Preview or run reclamation.
    StoreReclaim {
        id: StoreId,
        apply: bool,
    },
    /// Report index containers a wider container of the same author duplicates;
    /// with `apply`, delete them using the owner's credentials.
    StorePruneIndex {
        id: StoreId,
        apply: bool,
    },
    /// Prune checkpoint objects using a grace interval in milliseconds.
    StorePruneCheckpoints {
        id: StoreId,
        grace_ms: u64,
        apply: bool,
    },
    /// One configured store and the state of its `cipherfs-store.json`.
    StoreShow {
        id: StoreId,
    },
    /// Inspect volume roots, optionally selecting a single online volume.
    StoreVolumeList {
        id: StoreId,
        volume_id: Option<StoreId>,
    },
    /// Convert a configured directory in place, without moving any objects.
    StoreVolumeConvert {
        id: StoreId,
    },
    /// Add a dedicated local disk without changing the logical store identity.
    StoreVolumeAdd {
        id: StoreId,
        path: std::path::PathBuf,
    },
    /// Change copies only after verified complete replicas exist.
    StoreVolumeCopies {
        id: StoreId,
        copies: u8,
    },
    /// Detach a member after copying and verifying every retained file.
    StoreVolumeDrain {
        id: StoreId,
        volume_id: StoreId,
    },
    StoreVolumeForget {
        id: StoreId,
        volume_id: StoreId,
    },
    /// Copy and verify surviving immutable packs; report unavailable paths.
    StoreVolumeRepair {
        id: StoreId,
    },
    /// Reconstruct the local derived file map from authenticated catalogues.
    StoreVolumeRebuildMap {
        id: StoreId,
    },
    /// Open a store, obtain its authenticated identity and configure it locally.
    StoreAdd {
        location: StoreLocation,
        /// Sequence shard width requested at descriptor creation.
        #[serde(default, rename = "sequence_shard_digits")]
        sequence_shard_chars: Option<u64>,
        /// Hash shard width requested at descriptor creation.
        #[serde(default)]
        hash_shard_chars: Option<u64>,
        #[serde(default)]
        credential_ref: Option<cipherfs::core::storage::CredentialReference>,
        /// Object-name encoding of the new store; the current one by default.
        #[serde(default)]
        name_encoding: cipherfs::core::ObjectNameEncoding,
    },
    /// Remove local configuration without deleting any remote objects.
    StoreRemove {
        id: StoreId,
    },
    /// Pin a directory through the shared Core policy interface.
    PinAdd {
        path: String,
    },
    /// Unpin a directory through the shared Core policy interface.
    PinRemove {
        path: String,
    },
    /// This device's own local-only patterns; `patterns` replaces them, absent reads them.
    LocalOnlyPatterns {
        #[serde(default)]
        patterns: Option<Vec<String>>,
    },
    /// Public recovery initialization information; never recovery key material.
    InitInfo {},
    RepairMemberKeys {
        device: cipherfs::core::DeviceId,
        carrier: cipherfs::core::index::KeyEpoch,
        missing: Vec<cipherfs::core::index::KeyEpoch>,
    },
    /// Rotate recovery authority and return the new secret exactly once.
    RecoveryRotate {},
    /// One exchange with a caller-selected Directory or S3 store.
    SyncStore {
        location: StoreLocation,
    },
    /// Peer operations run in the owner so a second process never opens redb.
    SyncPeer {
        peer: Option<String>,
        direct: bool,
        timeout_s: u64,
        port: u16,
        server: bool,
    },
    /// Register a temporary read source in the owner before a streamed download.
    RegisterReadPeer {
        peer: String,
        direct: bool,
    },
    /// Core streams a pinned selection into an exclusive local publication tree.
    Export {
        target_directory: PathBuf,
        include_history: bool,
        include_conflicts: bool,
        #[serde(default)]
        include_local_only: bool,
    },
}

fn default_store_role() -> String {
    "writer".into()
}

/// Parameters forwarded unchanged to the owner's peer service.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalPeerRequest {
    pub peer: Option<String>,
    pub direct: bool,
    pub timeout_s: u64,
    pub port: u16,
    pub server: bool,
}
