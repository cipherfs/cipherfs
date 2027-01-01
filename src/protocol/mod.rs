//! Shared HTTP DTOs, with no vault, database or platform dependency.

use serde::{Deserialize, Serialize};

// ============================================================================
// File Operations Types
// ============================================================================

/// File entry in list response
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub struct FileEntry {
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    /// Concurrent heads besides the shown one, including a shadowed file.
    pub conflict_count: u32,
    #[serde(rename = "size_bytes")]
    pub size: u64,
    #[serde(rename = "created_at_rfc3339")]
    pub created_at: Option<String>,
    #[serde(rename = "modified_at_rfc3339")]
    pub modified_at: Option<String>,
    /// The entry exists only on this device and is never synchronized.
    #[serde(default)]
    pub local_only: bool,
    /// Lowercase `type/subtype` of a file; empty for a directory.
    #[serde(default)]
    pub content_type: String,
    /// Open attributes, sorted by key.
    #[serde(default)]
    pub attributes: Vec<AttributeEntry>,
    /// An image embedded in the file, readable as a plaintext range.
    #[serde(default)]
    pub preview: Option<EntryPreview>,
}

/// One open attribute; the value is opaque bytes in standard base64.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct AttributeEntry {
    pub key: String,
    pub value_base64: String,
}

/// Where an image embedded in a file lies in its plaintext.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct EntryPreview {
    pub offset_bytes: u64,
    pub length_bytes: u64,
    pub content_type: String,
}

/// Attributes of one entry.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct AttributesResponse {
    pub path: String,
    pub attributes: Vec<AttributeEntry>,
}

/// Set one attribute of a file or directory.
#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SetAttributeRequest {
    pub path: String,
    pub key: String,
    pub value_base64: String,
}

/// Remove one attribute of a file or directory.
#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RemoveAttributeRequest {
    pub path: String,
    pub key: String,
}

/// File info response
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub struct FileInfo {
    pub path: String,
    #[serde(rename = "size_bytes")]
    pub size: u64,
    #[serde(rename = "created_at_rfc3339")]
    pub created_at: Option<String>,
    #[serde(rename = "modified_at_rfc3339")]
    pub modified_at: Option<String>,
    /// The file exists only on this device and is never synchronized.
    #[serde(default)]
    pub local_only: bool,
    /// Lowercase `type/subtype`.
    #[serde(default)]
    pub content_type: String,
    /// Open attributes, sorted by key.
    #[serde(default)]
    pub attributes: Vec<AttributeEntry>,
}

/// Delete file request
#[derive(Debug, Deserialize, Serialize, Clone, PartialEq)]
pub struct DeleteFileRequest {
    pub path: String,
}

/// Create directory request
#[derive(Debug, Deserialize, Serialize, Clone, PartialEq)]
pub struct CreateDirRequest {
    pub path: String,
    pub name: String,
}

/// Move file request (frontend version)
#[derive(Debug, Deserialize, Serialize, Clone, PartialEq)]
pub struct MoveRequestFrontend {
    pub from_path: String,
    pub to_path: String,
}

/// Copy file request (frontend version)
#[derive(Debug, Deserialize, Serialize, Clone, PartialEq)]
pub struct CopyRequestFrontend {
    pub from_path: String,
    pub to_path: String,
}

/// Batch operation request
#[derive(Debug, Deserialize, Serialize, Clone, PartialEq)]
pub struct BatchOperationRequest {
    pub paths: Vec<String>,
    pub operation: String,
    pub destination: Option<String>,
}

/// Search file request
#[derive(Debug, Deserialize, Serialize, Clone, PartialEq)]
pub struct SearchRequest {
    pub query: String,
    pub path: Option<String>,
}

// ============================================================================
// Vault Types
// ============================================================================

/// Vault statistics
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub struct VaultStats {
    #[serde(rename = "files_count")]
    pub total_files: usize,
    #[serde(rename = "size_bytes")]
    pub total_size: u64,
    pub version: String,
    pub path: String,
    pub encrypted: bool,
}

/// Unlock vault request
#[derive(Deserialize, Serialize, Clone)]
pub struct UnlockRequest {
    #[serde(rename = "password_secret")]
    #[serde(serialize_with = "agent_first_data::secret::serialize_exposed")]
    pub password: agent_first_data::secret::SecretString,
}

// ============================================================================
// Version History Types
// ============================================================================

/// One version of a file's shared history.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub struct VersionInfo {
    /// Version identity (b3-prefixed Bitcoin base58).
    pub version: String,
    /// Path attribute of this version.
    pub path: String,
    /// Publication time (RFC 3339).
    #[serde(rename = "timestamp_rfc3339")]
    pub timestamp: String,
    #[serde(rename = "size_bytes")]
    pub size: u64,
    /// Publishing device identity (ed25519-prefixed Bitcoin base58).
    pub origin_device: String,
    /// Publishing device name, when known.
    pub origin_name: Option<String>,
    pub is_tombstone: bool,
    pub is_current: bool,
}

/// Restore version request
#[derive(Debug, Deserialize, Serialize, Clone, PartialEq)]
pub struct RestoreVersionRequest {
    /// Version identity (b3-prefixed Bitcoin base58) from the history listing.
    pub version: String,
}

/// One known head at a conflicting path.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub struct ConflictHead {
    /// Stable random file identity (Bitcoin base58).
    pub file: String,
    /// Version identity (b3-prefixed Bitcoin base58).
    pub version: String,
    /// Publishing device identity (ed25519-prefixed Bitcoin base58).
    pub origin_device: String,
    pub origin_name: Option<String>,
    /// Publication time in Unix epoch milliseconds.
    pub time_epoch_ms: u64,
    pub is_tombstone: bool,
}

/// All known heads at a path with a version or path conflict.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub struct ConflictInfo {
    pub path: String,
    /// `version` or `path`.
    pub kind: String,
    pub heads: Vec<ConflictHead>,
}

/// Choose a known head without changing its content.
#[derive(Debug, Deserialize, Serialize, Clone, PartialEq)]
pub struct ResolveConflictRequest {
    pub path: String,
    /// Version identity (b3-prefixed Bitcoin base58).
    pub keep: String,
}

/// Preserve a chosen content head under an unoccupied destination.
#[derive(Debug, Deserialize, Serialize, Clone, PartialEq)]
pub struct KeepAndRenameRequest {
    pub path: String,
    /// Version identity (b3-prefixed Bitcoin base58).
    pub keep: String,
    pub destination_path: String,
}

// ============================================================================
// Sync Types
// ============================================================================

/// Sync status response
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub struct SyncStatus {
    pub available: bool,
    pub syncing: bool,
    #[serde(rename = "last_sync_rfc3339")]
    pub last_sync: Option<String>,
    #[serde(rename = "pending_operations_count")]
    pub pending_operations: Option<u64>,
    pub peers: Vec<PeerInfo>,
    pub last_error: Option<String>,
}

/// One configured background peer and its latest observed exchange.
#[derive(Debug, Serialize, Clone, Deserialize, PartialEq)]
pub struct PeerInfo {
    pub id: String,
    /// The peer's NodeAddr JSON document.
    pub address: String,
    /// `syncing`, `synced`, `waiting`, `failed` or `stopped`.
    pub status: String,
    #[serde(rename = "successful_syncs_count")]
    pub successful_syncs: u64,
    /// Safe category of the latest failed exchange, cleared by a success.
    pub last_error: Option<String>,
}

/// Configure a persistent Directory store on the vault owner.
#[derive(Debug, Deserialize, Serialize, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct DirectoryStoreRequest {
    pub path: std::path::PathBuf,
    #[serde(default)]
    pub cloud_folder: bool,
}

/// Start sync request
#[derive(Debug, Deserialize, Serialize, Clone, PartialEq)]
pub struct StartSyncRequest {
    #[serde(default)]
    pub sync_type: String,
    #[serde(default)]
    pub peer_address: Option<String>,
    #[serde(default)]
    pub store_directory_path: Option<std::path::PathBuf>,
    /// Require filesystem-provider upload confirmation for a Directory store.
    #[serde(default)]
    pub cloud_folder: bool,
    #[serde(default)]
    pub s3_config: Option<S3SyncConfig>,
    /// Public collection URL; credentials come from the matched session provider.
    #[serde(default)]
    pub webdav_endpoint_url: Option<String>,
}

/// Public reference to an owner-configured secret source.
#[derive(Deserialize, Clone, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialReference {
    pub source: String,
    pub name: String,
}

/// S3 location and an optional reference; raw credentials are never accepted.
#[derive(Deserialize, Clone, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct S3SyncConfig {
    pub bucket: String,
    pub region: String,
    #[serde(default)]
    pub credential_ref: Option<CredentialReference>,
    #[serde(default)]
    #[serde(rename = "endpoint_url")]
    pub endpoint: Option<String>,
    #[serde(default)]
    pub prefix: Option<String>,
    #[serde(default = "default_sync_tls")]
    pub use_tls: bool,
}

fn default_sync_tls() -> bool {
    true
}

impl std::fmt::Debug for S3SyncConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("S3SyncConfig")
            .field("has_credential_ref", &self.credential_ref.is_some())
            .finish_non_exhaustive()
    }
}

/// Counts returned only after the vault's authenticated causal commits finish.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub struct SyncCompletedResponse {
    pub status: String,
    pub sync_type: String,
    #[serde(rename = "uploaded_segments_count")]
    pub uploaded_segments: u64,
    pub uploaded_size_bytes: u64,
    #[serde(rename = "applied_segments_count")]
    pub applied_segments: u64,
    /// Segments left for a later round (not arrived yet or waiting for dependencies).
    #[serde(rename = "pending_segments_count")]
    pub pending_segments: u64,
    /// Recovery proof publication waits because it exceeded the store object limit.
    pub recovery_proof_deferred: bool,
}

/// Add peer request
#[derive(Debug, Deserialize, Serialize, Clone, PartialEq)]
pub struct AddPeerRequest {
    pub address: String,
    #[serde(default)]
    pub alias: Option<String>,
}

// ============================================================================
// Storage Types
// ============================================================================

/// Storage pool info
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct StoragePoolInfo {
    pub id: String,
    pub pool_type: String,
    pub path: String,
    #[serde(rename = "capacity_bytes")]
    pub capacity: u64,
    #[serde(rename = "used_bytes")]
    pub used: u64,
    pub priority: i32,
    pub read_only: bool,
    #[serde(rename = "created_at_epoch_ms")]
    pub created_at: u64,
    pub status: String,
}

/// Add storage pool request
#[derive(Debug, Deserialize, Serialize, Clone, PartialEq)]
pub struct AddStoragePoolRequest {
    pub pool_type: String,
    pub path: String,
    pub priority: i32,
}

// ============================================================================
// Vault Capabilities
// ============================================================================

/// Actual capabilities of the core and enabled synchronization adapters.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct VaultCapabilities {
    pub client_encryption: String,
    pub password_wrapping: String,
    pub automatic_storage_optimization: bool,
    pub version_snapshots_supported: bool,
    pub sync_backends: Vec<String>,
}

// ============================================================================
// Devices, roles and safe removal
// ============================================================================

/// One device's position in one device's log.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LogPosition {
    /// Device whose log this is (ed25519-prefixed Bitcoin base58).
    pub device: String,
    pub seq: u64,
}

/// A member device, its role and published synchronization position.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DeviceEntry {
    /// Device identity (ed25519-prefixed Bitcoin base58).
    pub device: String,
    pub name: String,
    /// `full` or `partial`.
    pub role: String,
    pub is_self: bool,
    pub revoked: bool,
    pub recovery_pending: bool,
    pub accepted_through_seq: Option<u64>,
    /// Time of its latest published position (RFC 3339).
    #[serde(rename = "last_sync_rfc3339")]
    pub last_sync: Option<String>,
    /// A full device whose content lags its index; counts as partial.
    pub catching_up: bool,
    pub index_frontier: Vec<LogPosition>,
    pub content_frontier: Vec<LogPosition>,
}

/// A version whose content only this device holds.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct OnlyLocalVersion {
    pub version: String,
    pub path: String,
    /// Publication time (RFC 3339).
    #[serde(rename = "timestamp_rfc3339")]
    pub timestamp: String,
    #[serde(rename = "size_bytes")]
    pub size: u64,
}

/// Whether removing this device loses content.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SafeToRemoveResponse {
    pub safe: bool,
    pub versions: Vec<OnlyLocalVersion>,
}

/// This device's role and local content choices.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DeviceSettings {
    /// `full` or `partial`.
    pub role: String,
    pub pinned_directories: Vec<String>,
    pub read_cache_max_bytes: u64,
}

/// Changes to this device's role and content choices; absent fields stay.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
pub struct DeviceSettingsUpdate {
    #[serde(default)]
    pub role: Option<String>,
    #[serde(default)]
    pub pinned_directories: Option<Vec<String>>,
    #[serde(default)]
    pub read_cache_max_bytes: Option<u64>,
}

/// Shared epoch rotation and recovery notice policy.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct VaultPolicySettings {
    pub key_epoch_rotation_ms: u64,
    pub recovery_notice_ms: u64,
    /// Published dormancy policy; exposing it does not activate finality.
    pub time_epoch_ms: u64,
    /// Gitignore-syntax patterns whose new matches stay on their creating device.
    #[serde(default)]
    pub local_only_patterns: Vec<String>,
    /// Names of in-tree rule files read with gitignore syntax.
    #[serde(default)]
    pub local_only_rule_files: Vec<String>,
}

/// Management settings to publish; the server supplies the publication time.
#[derive(Debug, Default, Deserialize, Serialize, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct VaultPolicyUpdate {
    pub key_epoch_rotation_ms: u64,
    pub recovery_notice_ms: u64,
    /// Replace the local-only patterns; absent keeps the published list.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_only_patterns: Option<Vec<String>>,
    /// Replace the local-only rule file names; absent keeps the published list.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_only_rule_files: Option<Vec<String>>,
}

/// Shared retention policy, synchronized with every device.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RetentionSettings {
    pub version_max_age_ms: u64,
    pub trash_max_age_ms: u64,
    pub min_versions_per_file: u32,
    pub grace_ms: u64,
    pub local_drop_margin_ms: u64,
    pub store_gc_delay_ms: u64,
}

/// One cancellable proposal and its reclamation deadlines.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub struct RetirementEntry {
    pub id: String,
    pub targets: Vec<String>,
    pub rejected_targets: Vec<String>,
    pub origin_device: String,
    pub reason: String,
    pub state: String,
    pub pending_since_epoch_ms: u64,
    pub effect_epoch_ms: u64,
    pub local_drop_epoch_ms: u64,
    pub store_gc_epoch_ms: u64,
}

/// Purge a path's history, a trash prefix or an individual version.
#[derive(Debug, Deserialize, Serialize, Clone, PartialEq)]
pub struct PurgeRequest {
    pub target: String,
}

/// Cancel a retirement by identity.
#[derive(Debug, Deserialize, Serialize, Clone, PartialEq)]
pub struct CancelRetirementRequest {
    pub id: String,
}

/// Revoke another device; the publisher cannot revoke itself.
#[derive(Deserialize, Serialize, Clone, PartialEq)]
pub struct RevokeDeviceRequest {
    pub device: String,
}
/// Revocation result and the required store-credential reminder.
#[derive(Serialize, Deserialize, Clone, PartialEq)]
pub struct RevokeDeviceResponse {
    pub epoch: String,
    pub notice: String,
}
/// One-time ticket input. The secret is never reflected in errors or logs.
#[derive(Deserialize, Serialize, Clone)]
pub struct PairingStartRequest {
    #[serde(serialize_with = "agent_first_data::secret::serialize_exposed")]
    pub ticket_secret: agent_first_data::secret::SecretString,
    #[serde(default)]
    pub direct: bool,
}
/// Both devices show this SAS before the existing device may confirm.
#[derive(Serialize, Deserialize, Clone)]
pub struct PairingStartResponse {
    pub pairing_id: String,
    #[serde(rename = "sas_secret")]
    #[serde(serialize_with = "agent_first_data::secret::serialize_exposed")]
    pub sas: agent_first_data::secret::SecretString,
}
/// Explicit existing-device confirmation of a previously displayed SAS.
#[derive(Deserialize, Serialize, Clone)]
pub struct PairingConfirmRequest {
    pub pairing_id: String,
    #[serde(rename = "confirmed_sas_secret")]
    #[serde(serialize_with = "agent_first_data::secret::serialize_exposed")]
    pub confirmed_sas: agent_first_data::secret::SecretString,
}
/// Approved identity; the ticket has now been consumed.
#[derive(Serialize, Deserialize, Clone, PartialEq)]
pub struct PairingConfirmResponse {
    pub device: String,
}
/// Cancel the existing device's pending consent and close the pairing connection.
#[derive(Deserialize, Serialize, Clone, PartialEq)]
pub struct PairingCancelRequest {
    pub pairing_id: String,
}

/// Session credentials are kept only in client memory.
#[derive(Serialize, Deserialize)]
pub struct SessionResponse {
    #[serde(rename = "token_secret")]
    #[serde(serialize_with = "agent_first_data::secret::serialize_exposed")]
    pub token: agent_first_data::secret::SecretString,
    #[serde(default)]
    #[serde(rename = "expires_at_rfc3339")]
    pub expires_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(rename = "recovery_key_secret")]
    #[serde(serialize_with = "agent_first_data::secret::serialize_exposed")]
    pub recovery_key: Option<agent_first_data::secret::SecretString>,
}

/// A locked/partially reported vault may omit statistics. Preserve that absence.
#[derive(Clone, Default, Debug, PartialEq, Serialize, Deserialize)]
pub struct VaultInfo {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unlocked: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(rename = "files_count")]
    pub total_files: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(rename = "size_bytes")]
    pub total_size: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encrypted: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub algorithm: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hash_algorithm: Option<String>,
}

/// `GET /vault/format`: formats, ID text encoding and algorithms of the vault.
/// Algorithms are registered text identifiers (see `docs/development/algorithms.md`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultFormat {
    /// Shared wire format written by this device.
    pub wire_format: u32,
    /// Local database schema.
    pub database_schema: u32,
    /// Text encoding of IDs and object names (`base32-crockford`).
    pub id_text_encoding: String,
    /// Algorithms specified by the wire format and local KDF.
    pub allowed: AllowedAlgorithms,
    /// Algorithms and parameters this device uses.
    pub in_use: AlgorithmsInUse,
    /// Configured stores and their object-name encodings.
    pub stores: Vec<StoreFormat>,
}

/// Wire algorithms and local KDF.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AllowedAlgorithms {
    pub hash: String,
    pub signature: String,
    pub kdf: String,
    pub aead: Vec<String>,
}

/// Algorithms in use on this device.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlgorithmsInUse {
    pub hash: String,
    pub signature: String,
    pub index_aead: String,
    pub local_aead: String,
    pub content_aead: String,
    pub kdf: KdfParameters,
    pub chunking: ChunkingParameters,
}

/// Password KDF and its parameters.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfParameters {
    pub algorithm: String,
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

/// Chunking of new content; FastCDC reports min/average/max, fixed a chunk size.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChunkingParameters {
    pub algorithm: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_size_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub average_size_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_size_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chunk_size_bytes: Option<u64>,
}

/// One configured store: identity, non-secret location label and encoding.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoreFormat {
    pub cloud_folder: bool,
    pub id: String,
    pub location: String,
    pub name_encoding: String,
}

/// Exact authenticated reference, represented using existing canonical strings.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SegmentReference {
    pub device: String,
    pub seq: u64,
    pub hash: String,
}

/// Read-only recovery notice status; all authorization remains on the server.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RecoveryNotice {
    pub claim: SegmentReference,
    pub time_epoch_ms: u64,
    pub notice_ms: u64,
    pub first_seen_epoch_ms: u64,
    pub can_object: bool,
    pub decision: String,
    pub objected: bool,
    pub revoked: bool,
    pub status: String,
    pub activated: bool,
    pub paused_at: Option<SegmentReference>,
}

/// A public configured alias, without a local filesystem path or credentials.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct VaultDescriptor {
    pub name: String,
    pub api_base_path: String,
}

/// Collapsed deleted files. Selection and restore eligibility belong to Core.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TrashEntry {
    pub path: String,
    pub kind: String,
    pub file_count: u64,
    pub size_bytes: u64,
    pub deleted_at_epoch_ms: u64,
}
#[derive(Serialize, Deserialize)]
pub struct TrashRestoreResult {
    #[serde(rename = "restored_count")]
    pub restored: u64,
    #[serde(rename = "skipped_occupied_count")]
    pub skipped_occupied: u64,
}

/// Read-only file or device access view; validation belongs to Core.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditQueryInput {
    pub file_id: Option<String>,
    pub device_id: Option<String>,
    pub from_epoch_ms: Option<u64>,
    pub through_epoch_ms: Option<u64>,
    pub result: Option<String>,
    pub limit_count: usize,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditCursor {
    pub snapshot_id: String,
    pub offset_count: usize,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum AuditQueryRequest {
    Query {
        query: AuditQueryInput,
    },
    Page {
        cursor: AuditCursor,
        limit_count: usize,
    },
}
/// Whitelisted view of verified events; additional Core fields remain available in JSON.
#[derive(Debug, Clone, Deserialize)]
pub struct AuditEventView {
    pub sequence: u64,
    pub event_kind: String,
    pub operation: String,
    pub operation_layer: String,
    pub recorded_at_epoch_ms: u64,
    pub actor: AuditActorView,
    pub file_id: Option<String>,
    pub version_id: Option<String>,
    pub source_scope_file_id: Option<String>,
    pub destination_scope_file_id: Option<String>,
    pub result: String,
    pub commit_state: String,
    pub delivery_state: String,
    pub input_bytes: Option<u64>,
    pub output_bytes: Option<u64>,
    pub count_accuracy: String,
}
#[derive(Debug, Clone, Deserialize)]
pub struct AuditActorView {
    pub device: String,
    pub application_id: Option<String>,
    pub identity_source: String,
    pub identity_assurance: String,
}
#[derive(Debug, Clone, Deserialize)]
pub struct AuditCoverageView {
    pub device_id: String,
    pub first_segment_sequence: u64,
    pub last_segment_sequence: u64,
    pub missing_prefix: bool,
    pub remote_tail_confirmed: bool,
}
#[derive(Debug, Clone, Deserialize)]
pub struct AuditPageView {
    pub events: Vec<AuditEventView>,
    pub coverage: Vec<AuditCoverageView>,
    pub next: Option<AuditCursor>,
}

/// Read-only audit guarantees and health for the access panel.
#[derive(Debug, Clone, Deserialize)]
pub struct AuditStatusView {
    pub accepting: bool,
    pub degraded: bool,
    pub lost_events_count: u64,
    pub audit_pending: Option<bool>,
    pub last_known: Option<AuditCountersView>,
    pub coverage: Vec<AuditEntryCoverageView>,
}
#[derive(Debug, Clone, Deserialize)]
pub struct AuditCountersView {
    pub lost_events_count: u64,
    pub last_durable_event_sequence: u64,
    pub last_published_segment_sequence: u64,
    pub outbox_length_bytes: u64,
    pub spool_length_bytes: u64,
    pub pending_operations_count: u64,
}
#[derive(Debug, Clone, Deserialize)]
pub struct AuditEntryCoverageView {
    pub entry_point: String,
    pub mode: String,
    pub boundary: String,
}

#[cfg(test)]
mod secret_tests {
    use super::{SessionResponse, UnlockRequest};
    use agent_first_data::secret::SecretString;

    #[test]
    fn credentials_cross_the_wire_but_never_reach_debug_output() {
        let request = UnlockRequest {
            password: SecretString::new("synthetic-password"),
        };
        assert_eq!(
            serde_json::to_string(&request).unwrap(),
            r#"{"password_secret":"synthetic-password"}"#
        );

        let response: SessionResponse = serde_json::from_str(
            r#"{"token_secret":"synthetic-token","expires_at_rfc3339":"2026-12-21T00:00:00Z","recovery_key_secret":"synthetic-key"}"#,
        )
        .unwrap();
        assert_eq!(response.token.expose_secret(), "synthetic-token");
        let key = response.recovery_key.as_ref().unwrap();
        assert_eq!(format!("{key:?} {key}"), "*** ***");
        assert_eq!(
            serde_json::to_value(&response).unwrap()["recovery_key_secret"],
            "synthetic-key"
        );
    }

    #[test]
    fn a_non_string_credential_is_rejected_without_echoing_it() {
        let error = serde_json::from_str::<UnlockRequest>(r#"{"password_secret":40213}"#)
            .err()
            .unwrap()
            .to_string();
        assert!(!error.contains("40213"), "{error}");
    }
}
